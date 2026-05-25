//! v1 (JAR / PKCS#7) SignerInfo signature verification tests.
//!
//! Gap-closure for the v1 PKCS#7 SignerInfo verify path:
//! droidsaw extracted the v1 cert from the PKCS#7 envelope BUT
//! NEVER VERIFIED the SignerInfo `encryptedDigest` against the embedded
//! public key. A tampered `*.RSA` SignerInfo with intact cert silently
//! passed droidsaw's v1 audit while AOSP `apksigner verify` rejected it.
//!
//! These tests lock the gap-closure: a known-good v1-signed APK emits
//! `V1_PKCS7_VERIFIED`; a tampered-encryptedDigest variant emits
//! `V1_PKCS7_SIGNERINFO_INVALID`; an algorithmically-unsupported variant
//! (DSA / ECDSA in v1.0) emits `V1_PKCS7_ALGORITHM_UNSUPPORTED` rather
//! than silently treating as valid.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    clippy::cast_possible_wrap,
    reason = "Test fixture synthesis: byte-encoding hand-rolled wire structures from small literal sizes; truncation/sign are deliberately bounded by the test author's chosen constants."
)]

use base64::Engine as _;
use droidsaw_apk::apk::Apk;
use droidsaw_apk::signing::{V1InvalidReason, V1NotVerifiedReason, V1SignatureValidity};
use rsa::RsaPrivateKey;
use rsa::pkcs1v15::Pkcs1v15Sign;
use sha2::{Digest, Sha256};
use std::io::Write;
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

/// Synthesize a v1-signed APK with a freshly generated RSA-2048 key, the
/// given DEX entry, then optionally tamper a single byte of the SignerInfo
/// `encryptedDigest` (the RSA signature) before final ZIP assembly.
///
/// `tamper`: when `Some(byte_offset_into_signature)`, that byte is XOR'd
/// with 0xFF before the PKCS#7 is written. The cert is unchanged so the
/// fingerprint pin still matches, but the signature no longer verifies
/// under the cert's pubkey.
fn synth_v1_apk(tamper: Option<usize>) -> anyhow::Result<Vec<u8>> {
    let mut rng = rand::rng();
    let sk = RsaPrivateKey::new(&mut rng, 2048)?;
    let cert_der = build_self_signed_cert_der(&sk)?;

    let dex = dex_minimal_header();
    let entries: &[(&str, &[u8])] = &[("classes.dex", &dex)];
    let (manifest_mf, cert_sf) = build_manifest_and_cert_sf(entries);

    // Sign the SHA-256 of CERT.SF with PKCS#1v1.5 — the canonical JAR-signing
    // shape (signedAttrs absent, signature is RSA over hash(*.SF)).
    let cert_sf_digest = Sha256::digest(cert_sf.as_bytes());
    let mut signature = sk.sign(Pkcs1v15Sign::new::<Sha256>(), &cert_sf_digest)?;

    if let Some(off) = tamper {
        // Flip one byte in the middle of the signature. RSA-2048 signature
        // is exactly 256 bytes; pick an offset bounded by that.
        if off < signature.len() {
            signature[off] ^= 0xFF;
        }
    }

    let cert_rsa = build_pkcs7_signeddata(&cert_der, &signature)?;

    let mut out = Vec::new();
    {
        let mut zw = ZipWriter::new(std::io::Cursor::new(&mut out));
        let opts: SimpleFileOptions =
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
        let meta = [
            ("META-INF/MANIFEST.MF", manifest_mf.as_bytes()),
            ("META-INF/CERT.SF", cert_sf.as_bytes()),
            ("META-INF/CERT.RSA", cert_rsa.as_slice()),
        ];
        for (name, bytes) in meta {
            zw.start_file(name, opts)
                .map_err(|e| anyhow::anyhow!(e.to_string()))?;
            zw.write_all(bytes)?;
        }
        for (name, bytes) in entries {
            zw.start_file(*name, opts)
                .map_err(|e| anyhow::anyhow!(e.to_string()))?;
            zw.write_all(bytes)?;
        }
        zw.finish().map_err(|e| anyhow::anyhow!(e.to_string()))?;
    }
    Ok(out)
}

fn build_manifest_and_cert_sf(entries: &[(&str, &[u8])]) -> (String, String) {
    let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);

    let mut mf = String::from("Manifest-Version: 1.0\r\nCreated-By: droidsaw-fixture\r\n\r\n");
    let mut sections: Vec<String> = Vec::with_capacity(entries.len());
    for (name, bytes) in entries {
        let section = format!(
            "Name: {name}\r\nSHA-256-Digest: {}\r\n\r\n",
            b64(&Sha256::digest(bytes))
        );
        mf.push_str(&section);
        sections.push(section);
    }
    let mf_digest = b64(&Sha256::digest(mf.as_bytes()));
    let mut sf = format!(
        "Signature-Version: 1.0\r\nCreated-By: droidsaw-fixture\r\nSHA-256-Digest-Manifest: {mf_digest}\r\n\r\n"
    );
    for ((name, _), section) in entries.iter().zip(sections.iter()) {
        sf.push_str(&format!(
            "Name: {name}\r\nSHA-256-Digest: {}\r\n\r\n",
            b64(&Sha256::digest(section.as_bytes()))
        ));
    }
    (mf, sf)
}

/// Build a self-signed cert with no X.509v3 extensions (matches the existing
/// `tests/fixture_ratchet.rs::build_self_signed_cert_der` helper).
fn build_self_signed_cert_der(sk: &rsa::RsaPrivateKey) -> anyhow::Result<Vec<u8>> {
    use der::Encode;
    use rsa::pkcs1v15::SigningKey;
    use rsa::signature::Keypair;
    use std::str::FromStr;
    use std::time::Duration;
    use x509_cert::Certificate;
    use x509_cert::builder::{Builder, CertificateBuilder};
    use x509_cert::name::Name;
    use x509_cert::serial_number::SerialNumber;
    use x509_cert::spki::SubjectPublicKeyInfo;
    use x509_cert::time::Validity;

    struct FixtureSelfSignedProfile {
        name: x509_cert::name::Name,
    }
    impl x509_cert::builder::profile::BuilderProfile for FixtureSelfSignedProfile {
        fn get_issuer(&self, _subject: &x509_cert::name::Name) -> x509_cert::name::Name {
            self.name.clone()
        }
        fn get_subject(&self) -> x509_cert::name::Name {
            self.name.clone()
        }
        fn build_extensions(
            &self,
            _spk: x509_cert::spki::SubjectPublicKeyInfoRef<'_>,
            _issuer_spk: x509_cert::spki::SubjectPublicKeyInfoRef<'_>,
            _tbs: &x509_cert::TbsCertificate,
        ) -> x509_cert::builder::Result<Vec<x509_cert::ext::Extension>> {
            Ok(Vec::new())
        }
    }

    let signing_key: SigningKey<Sha256> = SigningKey::new(sk.clone());
    let spki = SubjectPublicKeyInfo::from_key(&signing_key.verifying_key())?;
    let name = Name::from_str("CN=droidsaw-pkcs7-v1-sigverify-fixture")?;
    let profile = FixtureSelfSignedProfile { name };
    let serial = SerialNumber::from(1u32);
    let validity = Validity::from_now(Duration::from_secs(7 * 365 * 24 * 3600))?;
    let builder = CertificateBuilder::new(profile, serial, validity, spki)?;
    let cert: Certificate = builder.build::<_, rsa::pkcs1v15::Signature>(&signing_key)?;
    Ok(cert.to_der()?)
}

/// CMS SignedData envelope matching the canonical JAR shape (signedAttrs
/// absent; signature is RSA-PKCS#1v1.5 over hash of *.SF). Adapted from
/// `tests/fixture_ratchet.rs::build_pkcs7_signeddata`. Includes the
/// SignerInfo so the new v1 verifier exercises the full path.
fn build_pkcs7_signeddata(cert_der: &[u8], cert_sf_signature: &[u8]) -> anyhow::Result<Vec<u8>> {
    fn enc_len(n: usize, out: &mut Vec<u8>) {
        if n < 0x80 {
            out.push(n as u8);
        } else {
            let mut buf = Vec::new();
            let mut v = n;
            while v > 0 {
                buf.push(v as u8);
                v >>= 8;
            }
            buf.reverse();
            out.push(0x80 | buf.len() as u8);
            out.extend_from_slice(&buf);
        }
    }
    fn wrap(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut v = vec![tag];
        enc_len(body.len(), &mut v);
        v.extend_from_slice(body);
        v
    }
    const OID_SIGNED_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02];
    const OID_ID_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01];
    const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
    const OID_RSA_ENC: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];

    let oid_wrap = |oid: &[u8]| wrap(0x06, oid);
    let null = vec![0x05, 0x00];
    let sha256_alg = {
        let mut body = oid_wrap(OID_SHA256);
        body.extend_from_slice(&null);
        wrap(0x30, &body)
    };
    let digest_algorithms = wrap(0x31, &sha256_alg);
    let encap_content = wrap(0x30, &oid_wrap(OID_ID_DATA));
    let certs = wrap(0xA0, cert_der);

    let version_1 = vec![0x02, 0x01, 0x01];
    let empty_rdn_seq = wrap(0x30, &[]);
    let serial_1 = vec![0x02, 0x01, 0x01];
    let issuer_serial = {
        let mut body = empty_rdn_seq;
        body.extend_from_slice(&serial_1);
        wrap(0x30, &body)
    };
    let sig_alg_rsa = {
        let mut body = oid_wrap(OID_RSA_ENC);
        body.extend_from_slice(&null);
        wrap(0x30, &body)
    };
    let signer_info = {
        let mut body = version_1;
        body.extend_from_slice(&issuer_serial);
        body.extend_from_slice(&sha256_alg);
        body.extend_from_slice(&sig_alg_rsa);
        body.extend_from_slice(&wrap(0x04, cert_sf_signature));
        wrap(0x30, &body)
    };
    let signer_infos = wrap(0x31, &signer_info);

    let signed_data = {
        let mut body = vec![0x02, 0x01, 0x01];
        body.extend_from_slice(&digest_algorithms);
        body.extend_from_slice(&encap_content);
        body.extend_from_slice(&certs);
        body.extend_from_slice(&signer_infos);
        wrap(0x30, &body)
    };
    let signed_data_tagged = wrap(0xA0, &signed_data);
    let mut content_info_body = oid_wrap(OID_SIGNED_DATA);
    content_info_body.extend_from_slice(&signed_data_tagged);
    Ok(wrap(0x30, &content_info_body))
}

/// Minimal DEX header bytes (matches `tests/fixture_ratchet.rs::dex_minimal_header`).
fn dex_minimal_header() -> Vec<u8> {
    let mut header = vec![0u8; 0x70];
    header[0..8].copy_from_slice(b"dex\n035\0");
    header
}

/// Write `bytes` to a temp APK file and parse it via `Apk::parse`. Returns
/// the parsed `Apk`. Used to round-trip a synthesized APK through droidsaw's
/// real container parser so the SF capture pathway is exercised.
fn write_and_parse(bytes: &[u8]) -> anyhow::Result<(tempfile::TempPath, Apk)> {
    let mut tmp = tempfile::Builder::new()
        .prefix("v1-pkcs7-sigverify")
        .suffix(".apk")
        .tempfile()?;
    tmp.write_all(bytes)?;
    tmp.flush()?;
    let temp_path = tmp.into_temp_path();
    let apk = Apk::parse(temp_path.as_ref())?;
    Ok((temp_path, apk))
}

#[test]
fn known_good_v1_signed_apk_emits_v1_pkcs7_verified() {
    let bytes = synth_v1_apk(None).expect("synth");
    let (_temp, apk) = write_and_parse(&bytes).expect("parse");
    let info = apk.signing_info().expect("signing_info");

    assert!(info.v1_cert.is_some(), "v1 cert must be extracted");
    assert!(
        matches!(
            info.v1_signature_validity.as_ref(),
            Some(V1SignatureValidity::Verified(_))
        ),
        "known-good v1 SignerInfo must verify, got {:?}",
        info.v1_signature_validity
    );

    let findings = info.security_findings_at(std::time::SystemTime::now());
    assert!(
        findings.iter().any(|f| f.id == "V1_PKCS7_VERIFIED"),
        "expected V1_PKCS7_VERIFIED finding; got {:?}",
        findings.iter().map(|f| &f.id).collect::<Vec<_>>()
    );
    assert!(
        !findings
            .iter()
            .any(|f| f.id == "V1_PKCS7_SIGNERINFO_INVALID"),
        "must NOT emit V1_PKCS7_SIGNERINFO_INVALID on a known-good APK"
    );
}

#[test]
fn tampered_signerinfo_digest_emits_signerinfo_invalid() {
    // The verifier must catch a single-bit flip in the SignerInfo
    // encryptedDigest. Without the guard this APK silently passed droidsaw's
    // v1 audit; with the guard it must emit Critical.
    let bytes = synth_v1_apk(Some(42)).expect("synth tampered");
    let (_temp, apk) = write_and_parse(&bytes).expect("parse");
    let info = apk.signing_info().expect("signing_info");

    assert!(
        info.v1_cert.is_some(),
        "v1 cert still extracts (tamper is in signature, not cert)"
    );
    match info.v1_signature_validity.as_ref() {
        Some(V1SignatureValidity::SignerInfoInvalid {
            reason: V1InvalidReason::VerificationFailed,
        }) => {}
        other => panic!(
            "tampered SignerInfo digest must produce SignerInfoInvalid {{ VerificationFailed }}, got {other:?}"
        ),
    }

    let findings = info.security_findings_at(std::time::SystemTime::now());
    let invalid_finding = findings
        .iter()
        .find(|f| f.id == "V1_PKCS7_SIGNERINFO_INVALID")
        .expect("expected V1_PKCS7_SIGNERINFO_INVALID finding");
    assert_eq!(
        invalid_finding.severity,
        droidsaw_common::Severity::Critical,
        "tamper detection must be Critical-severity"
    );
    assert_eq!(
        invalid_finding.cwe,
        Some(347),
        "CWE-347 (Improper Verification of Cryptographic Signature)"
    );
    assert!(
        !findings.iter().any(|f| f.id == "V1_PKCS7_VERIFIED"),
        "must NOT emit V1_PKCS7_VERIFIED on a tampered APK"
    );
}

#[test]
fn tampered_signerinfo_at_different_offsets_all_fail() {
    // Sweep a few signature-byte positions to confirm the verifier catches
    // tampering anywhere in the encryptedDigest, not just at one offset.
    for offset in [0_usize, 1, 64, 128, 200, 255] {
        let bytes = synth_v1_apk(Some(offset)).expect("synth");
        let (_temp, apk) = write_and_parse(&bytes).expect("parse");
        let info = apk.signing_info().expect("signing_info");
        assert!(
            matches!(
                info.v1_signature_validity.as_ref(),
                Some(V1SignatureValidity::SignerInfoInvalid { .. })
            ),
            "tamper at offset {offset} must be caught, got {:?}",
            info.v1_signature_validity
        );
    }
}

#[test]
fn no_v1_signing_emits_no_v1_pkcs7_finding() {
    // APK without META-INF/*.RSA should not emit any V1_PKCS7_* findings.
    let mut out = Vec::new();
    {
        let mut zw = ZipWriter::new(std::io::Cursor::new(&mut out));
        let opts: SimpleFileOptions =
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
        zw.start_file("classes.dex", opts).unwrap();
        zw.write_all(&dex_minimal_header()).unwrap();
        zw.finish().unwrap();
    }
    let (_temp, apk) = write_and_parse(&out).expect("parse");
    let info = apk.signing_info().expect("signing_info");
    assert!(info.v1_cert.is_none(), "no v1 cert");
    assert!(
        info.v1_signature_validity.is_none(),
        "no v1 validity computed"
    );
    let findings = info.security_findings_at(std::time::SystemTime::now());
    for f in &findings {
        assert!(
            !f.id.starts_with("V1_PKCS7_"),
            "no V1_PKCS7_* finding when no v1 signing, got {}",
            f.id
        );
    }
}

// ---------------------------------------------------------------------------
// Stripped-signerInfos path must emit V1_PKCS7_NOT_VERIFIED
// (not silence). Three strip shapes: absent SET, empty SET, malformed SET.
// ---------------------------------------------------------------------------

/// Build a PKCS#7 SignedData envelope where the signerInfos SET is replaced
/// by `signerinfos_replacement` bytes.  Pass `&[]` to omit signerInfos
/// entirely (absent SET shape).  Pass `&[0x31, 0x00]` for an empty SET.
/// Pass truncated bytes for the malformed shape.
fn build_pkcs7_with_signerinfos_replacement(
    cert_der: &[u8],
    signerinfos_replacement: &[u8],
) -> Vec<u8> {
    fn enc_len(n: usize, out: &mut Vec<u8>) {
        if n < 0x80 {
            out.push(n as u8);
        } else {
            let mut buf = Vec::new();
            let mut v = n;
            while v > 0 {
                buf.push(v as u8);
                v >>= 8;
            }
            buf.reverse();
            out.push(0x80 | buf.len() as u8);
            out.extend_from_slice(&buf);
        }
    }
    fn wrap(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut v = vec![tag];
        enc_len(body.len(), &mut v);
        v.extend_from_slice(body);
        v
    }
    const OID_SIGNED_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02];
    const OID_ID_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01];
    const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];

    let oid_wrap = |oid: &[u8]| wrap(0x06, oid);
    let null = vec![0x05, 0x00];
    let sha256_alg = {
        let mut body = oid_wrap(OID_SHA256);
        body.extend_from_slice(&null);
        wrap(0x30, &body)
    };
    let digest_algorithms = wrap(0x31, &sha256_alg);
    let encap_content = wrap(0x30, &oid_wrap(OID_ID_DATA));
    let certs = wrap(0xA0, cert_der);

    let signed_data = {
        let mut body = vec![0x02, 0x01, 0x01]; // version
        body.extend_from_slice(&digest_algorithms);
        body.extend_from_slice(&encap_content);
        body.extend_from_slice(&certs);
        body.extend_from_slice(signerinfos_replacement); // stripped/empty/malformed
        wrap(0x30, &body)
    };
    let signed_data_tagged = wrap(0xA0, &signed_data);
    let mut content_info_body = oid_wrap(OID_SIGNED_DATA);
    content_info_body.extend_from_slice(&signed_data_tagged);
    wrap(0x30, &content_info_body)
}

/// Synthesize a v1-signed APK whose PKCS#7 has a custom signerInfos payload.
/// The cert is real (self-signed), but signerInfos is replaced so the verifier
/// cannot find a SignerInfo to extract.
fn synth_v1_apk_stripped_signerinfos(signerinfos_replacement: &[u8]) -> anyhow::Result<Vec<u8>> {
    let mut rng = rand::rng();
    let sk = RsaPrivateKey::new(&mut rng, 2048)?;
    let cert_der = build_self_signed_cert_der(&sk)?;

    let dex = dex_minimal_header();
    let entries: &[(&str, &[u8])] = &[("classes.dex", &dex)];
    let (manifest_mf, cert_sf) = build_manifest_and_cert_sf(entries);

    let cert_rsa =
        build_pkcs7_with_signerinfos_replacement(&cert_der, signerinfos_replacement);

    let mut out = Vec::new();
    {
        let mut zw = ZipWriter::new(std::io::Cursor::new(&mut out));
        let opts = SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        for (name, bytes) in [
            ("META-INF/MANIFEST.MF", manifest_mf.as_bytes()),
            ("META-INF/CERT.SF", cert_sf.as_bytes()),
            ("META-INF/CERT.RSA", cert_rsa.as_slice()),
        ] {
            zw.start_file(name, opts)
                .map_err(|e| anyhow::anyhow!(e.to_string()))?;
            zw.write_all(bytes)?;
        }
        for (name, bytes) in entries {
            zw.start_file(*name, opts)
                .map_err(|e| anyhow::anyhow!(e.to_string()))?;
            zw.write_all(bytes)?;
        }
        zw.finish().map_err(|e| anyhow::anyhow!(e.to_string()))?;
    }
    Ok(out)
}

/// Assert that the three strip-shapes all produce `V1_PKCS7_NOT_VERIFIED`
/// with reason `SignerInfosAbsent`.
fn assert_stripped_signerinfos_emits_not_verified(apk_bytes: &[u8], label: &str) {
    let (_temp, apk) = write_and_parse(apk_bytes)
        .unwrap_or_else(|e| panic!("{label}: parse failed: {e}"));
    let info = apk
        .signing_info()
        .unwrap_or_else(|e| panic!("{label}: signing_info failed: {e}"));

    // Cert must still extract — stripping signerInfos leaves cert intact.
    assert!(info.v1_cert.is_some(), "{label}: v1 cert must still extract");

    // Must emit NotVerified{SignerInfosAbsent}, not silence.
    assert_eq!(
        info.v1_signature_validity.as_ref(),
        Some(&V1SignatureValidity::NotVerified {
            reason: V1NotVerifiedReason::SignerInfosAbsent,
        }),
        "{label}: expected NotVerified{{SignerInfosAbsent}}, got {:?}",
        info.v1_signature_validity
    );

    let findings = info.security_findings_at(std::time::SystemTime::now());
    assert!(
        findings.iter().any(|f| f.id == "V1_PKCS7_NOT_VERIFIED"),
        "{label}: expected V1_PKCS7_NOT_VERIFIED finding; got {:?}",
        findings.iter().map(|f| &f.id).collect::<Vec<_>>()
    );
    assert!(
        !findings.iter().any(|f| f.id == "V1_PKCS7_VERIFIED"),
        "{label}: must NOT emit V1_PKCS7_VERIFIED when signerInfos stripped"
    );
    assert!(
        !findings.iter().any(|f| f.id == "V1_PKCS7_SIGNERINFO_INVALID"),
        "{label}: must NOT emit V1_PKCS7_SIGNERINFO_INVALID on stripped path"
    );
}

/// Shape 1: signerInfos SET absent entirely (no 0x31 tag at all).
/// An adversary omits the SET to suppress verification signal.
#[test]
fn stripped_signerinfos_absent_set_emits_not_verified() {
    let bytes = synth_v1_apk_stripped_signerinfos(&[]).expect("synth absent-SET");
    assert_stripped_signerinfos_emits_not_verified(&bytes, "absent-SET");
}

/// Shape 2: signerInfos SET present but empty (0x31 0x00).
/// Empty SET is the minimal strip that passes DER structural validation.
#[test]
fn stripped_signerinfos_empty_set_emits_not_verified() {
    let bytes = synth_v1_apk_stripped_signerinfos(&[0x31, 0x00]).expect("synth empty-SET");
    assert_stripped_signerinfos_emits_not_verified(&bytes, "empty-SET");
}

/// Shape 3: signerInfos SET present with a malformed (truncated) body.
/// The TLV length claims 10 bytes but only 3 are present — simulates
/// a partially-stripped or corrupted signerInfos block.
#[test]
fn stripped_signerinfos_malformed_set_emits_not_verified() {
    // 0x31 = SET tag, 0x0A = declared length 10, then only 3 bytes of body.
    let bytes =
        synth_v1_apk_stripped_signerinfos(&[0x31, 0x0A, 0x30, 0x01, 0x00])
            .expect("synth malformed-SET");
    assert_stripped_signerinfos_emits_not_verified(&bytes, "malformed-SET");
}
