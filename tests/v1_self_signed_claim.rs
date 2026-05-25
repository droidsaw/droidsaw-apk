//! v1 (JAR) certificate self-sign claim verification per
//! RFC 5280 §4.1.1.3.
//!
//! Gap-closure for the v1 cert-chain self-sign verification path:
//! droidsaw computed `v1_self_signed` from the `subject ==
//! issuer` DN string equality check. DN equality is a *claim* the
//! certificate makes about itself, not an *attestation*. The fix verifies
//! the certificate's signature under its own embedded SubjectPublicKeyInfo
//! and surfaces the cross-product with the DN claim as a five-way
//! [`V1SelfSignedClaim`].
//!
//! These tests lock the gap-closure: a known-good self-signed RSA cert
//! emits `V1_CERT_SELF_SIGN_VERIFIED`; a cert with a tampered signature
//! (DN equality still holds but signature does not verify under own pubkey)
//! emits `V1_CERT_SELF_SIGN_CLAIM_UNVERIFIED` Critical (CWE-347).

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    clippy::cast_possible_wrap,
    reason = "Test fixture synthesis: byte-encoding hand-rolled wire structures from small literal sizes; truncation/sign are deliberately bounded by the test author's chosen constants."
)]

use base64::Engine as _;
use droidsaw_apk::apk::Apk;
use droidsaw_apk::signing::{InvalidReason, V1SelfSignedClaim};
use rsa::RsaPrivateKey;
use rsa::pkcs1v15::Pkcs1v15Sign;
use sha2::{Digest, Sha256};
use std::io::Write;
use std::str::FromStr;
use std::time::Duration;
use x509_cert::Certificate;
use x509_cert::builder::profile::BuilderProfile;
use x509_cert::builder::{Builder, CertificateBuilder};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::SubjectPublicKeyInfo;
use x509_cert::time::Validity;
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

/// Synthesize a v1-signed APK with a freshly generated RSA-2048 key. When
/// `tamper_cert_sig` is true, a single byte deep inside the certificate's
/// own RSA signature (NOT the SignerInfo signature) is flipped so the
/// cert's signature no longer verifies under its embedded pubkey. The
/// embedded pubkey, subject DN, issuer DN, and SignerInfo are all left
/// intact — only the cert's self-signature is broken.
///
/// This is the named adversarial primitive: the DN-equality test
/// would still classify the cert as self-signed, but the cryptographic
/// truth says otherwise.
fn synth_v1_apk(tamper_cert_sig: bool) -> anyhow::Result<Vec<u8>> {
    let mut rng = rand::rng();
    let sk = RsaPrivateKey::new(&mut rng, 2048)?;
    let mut cert_der = build_self_signed_cert_der(&sk)?;

    if tamper_cert_sig {
        // The cert's signature BIT STRING is the trailing field of the outer
        // Certificate SEQUENCE. For an RSA-2048 PKCS#1v1.5 signature the value
        // is 256 bytes preceded by a 0x00 "unused bits" byte inside the
        // BIT STRING. Flipping a byte ~50 bytes from the end of the DER lands
        // deep inside the signature value (well past any tag/length bytes).
        let n = cert_der.len();
        if n >= 50 {
            cert_der[n - 50] ^= 0xFF;
        }
    }

    let dex = dex_minimal_header();
    let entries: &[(&str, &[u8])] = &[("classes.dex", &dex)];
    let (manifest_mf, cert_sf) = build_manifest_and_cert_sf(entries);

    // Sign hash(*.SF) with PKCS#1v1.5 — canonical JAR-signing shape.
    let cert_sf_digest = Sha256::digest(cert_sf.as_bytes());
    let signature = sk.sign(Pkcs1v15Sign::new::<Sha256>(), &cert_sf_digest)?;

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

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn build_manifest_and_cert_sf(entries: &[(&str, &[u8])]) -> (String, String) {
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

fn dex_minimal_header() -> Vec<u8> {
    // Minimum-shape dex header so the apk parser doesn't reject the entry
    // outright. Same idiom as `tests/v1_pkcs7_sigverify.rs`.
    let mut header = vec![0u8; 112];
    header[..8].copy_from_slice(b"dex\n035\0");
    header
}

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
    let name = Name::from_str("CN=droidsaw-self-sign-fixture")?;
    let profile = FixtureSelfSignedProfile { name };
    let serial = SerialNumber::from(1u32);
    let validity = Validity::from_now(Duration::from_secs(7 * 365 * 24 * 3600))?;
    let builder = CertificateBuilder::new(profile, serial, validity, spki)?;
    let cert: Certificate = builder.build::<_, rsa::pkcs1v15::Signature>(&signing_key)?;
    Ok(cert.to_der()?)
}

/// CMS SignedData envelope matching the canonical JAR shape (signedAttrs
/// absent; signature is RSA-PKCS#1v1.5 over hash of *.SF). Identical to
/// `tests/v1_pkcs7_sigverify.rs::build_pkcs7_signeddata`.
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

    // EncapsulatedContentInfo (data, no content)
    let oid_data = vec![0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01];
    let eci = wrap(0x30, &oid_data);

    // certificates [0] IMPLICIT — a SEQUENCE-of-Certificate. The single cert
    // bytes are already DER-encoded (begin with 0x30...). Concatenate them.
    let certs_body = cert_der;
    let certs = {
        let mut v = vec![0xA0];
        enc_len(certs_body.len(), &mut v);
        v.extend_from_slice(certs_body);
        v
    };

    // SignerInfo:
    //   SEQUENCE {
    //     version 1,
    //     sid (IssuerAndSerialNumber from cert),
    //     digestAlgorithm (SHA-256),
    //     signatureAlgorithm (rsaEncryption),
    //     signature (encryptedDigest)
    //   }
    let version = vec![0x02, 0x01, 0x01];
    // IssuerAndSerialNumber — extract issuer Name (RDNSequence) and serial
    // from the cert TBS. The cert DER's TBS is the first inner SEQUENCE.
    let (issuer_der, serial_der) = extract_issuer_and_serial(cert_der)?;
    let sid_body = [issuer_der.as_slice(), serial_der.as_slice()].concat();
    let sid = wrap(0x30, &sid_body);

    // digestAlgorithm: SHA-256 (2.16.840.1.101.3.4.2.1) with optional NULL params
    let digest_alg_body = vec![
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00,
    ];
    let digest_alg = wrap(0x30, &digest_alg_body);

    // signatureAlgorithm: rsaEncryption (1.2.840.113549.1.1.1) with NULL params
    let sig_alg_body = vec![
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00,
    ];
    let sig_alg = wrap(0x30, &sig_alg_body);

    // signature OCTET STRING
    let signature = wrap(0x04, cert_sf_signature);

    let signer_info_body =
        [version, sid, digest_alg, sig_alg, signature].concat();
    let signer_info = wrap(0x30, &signer_info_body);
    let signer_infos = wrap(0x31, &signer_info);

    // SignedData:
    //   version (1)
    //   digestAlgorithms (SET-OF AlgorithmIdentifier)
    //   encapContentInfo
    //   certificates [0]
    //   signerInfos (SET-OF SignerInfo)
    let sd_version = vec![0x02, 0x01, 0x01];
    let digest_algs = wrap(0x31, &digest_alg_body);
    let mut signed_data_body = Vec::new();
    signed_data_body.extend_from_slice(&sd_version);
    signed_data_body.extend_from_slice(&wrap(0x30, &digest_algs[2..])); // wrap inside SEQ for the SET? Actually SET is correct.
    signed_data_body.clear();
    signed_data_body.extend_from_slice(&sd_version);
    signed_data_body.extend_from_slice(&digest_algs);
    signed_data_body.extend_from_slice(&eci);
    signed_data_body.extend_from_slice(&certs);
    signed_data_body.extend_from_slice(&signer_infos);
    let signed_data = wrap(0x30, &signed_data_body);

    // ContentInfo: { contentType OID, content [0] EXPLICIT }
    let signed_data_oid = vec![
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02,
    ];
    let content_explicit = {
        let mut v = vec![0xA0];
        enc_len(signed_data.len(), &mut v);
        v.extend_from_slice(&signed_data);
        v
    };
    let mut ci_body = Vec::new();
    ci_body.extend_from_slice(&signed_data_oid);
    ci_body.extend_from_slice(&content_explicit);
    Ok(wrap(0x30, &ci_body))
}

/// Extract the IssuerAndSerialNumber components from a cert DER, suitable
/// for SignerInfo's `sid` field. Returns (issuer_seq_der, serial_int_der).
fn extract_issuer_and_serial(cert_der: &[u8]) -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
    use der::{Decode, Encode};
    use x509_cert::Certificate;
    let cert = Certificate::from_der(cert_der)?;
    let tbs = cert.tbs_certificate();
    let issuer_der = tbs.issuer().to_der()?;
    let serial_der = tbs.serial_number().to_der()?;
    Ok((issuer_der, serial_der))
}

/// Write `bytes` to a temp APK file and parse it via `Apk::parse`. Mirrors
/// the helper in `tests/v1_pkcs7_sigverify.rs`.
fn write_and_parse(bytes: &[u8]) -> anyhow::Result<(tempfile::TempPath, Apk)> {
    let mut tmp = tempfile::Builder::new()
        .prefix("v1-self-sign-claim")
        .suffix(".apk")
        .tempfile()?;
    tmp.write_all(bytes)?;
    tmp.flush()?;
    let temp_path = tmp.into_temp_path();
    let apk = Apk::parse(temp_path.as_ref())?;
    Ok((temp_path, apk))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn canonical_self_signed_cert_emits_verified_self_signed_finding() -> anyhow::Result<()> {
    let bytes = synth_v1_apk(/* tamper_cert_sig */ false)?;
    let (_temp, apk) = write_and_parse(&bytes)?;
    let signing = apk.signing_info()?;

    // Legacy bool: cryptographically + DN self-signed.
    assert!(
        signing.v1_self_signed,
        "v1_self_signed should be true for canonical self-signed cert"
    );

    // Typed enum: VerifiedSelfSigned (now carries Verified<V1SelfSignedClaims>).
    assert!(
        matches!(
            signing.v1_self_signed_claim,
            Some(V1SelfSignedClaim::VerifiedSelfSigned(_))
        ),
        "expected VerifiedSelfSigned, got {:?}",
        signing.v1_self_signed_claim
    );

    // Finding emitted.
    let findings = signing.security_findings();
    let ids: Vec<&str> = findings.iter().map(|f| f.id.as_str()).collect();
    assert!(
        ids.contains(&"V1_CERT_SELF_SIGN_VERIFIED"),
        "expected V1_CERT_SELF_SIGN_VERIFIED in {ids:?}"
    );
    assert!(
        !ids.contains(&"V1_CERT_SELF_SIGN_CLAIM_UNVERIFIED"),
        "must NOT emit V1_CERT_SELF_SIGN_CLAIM_UNVERIFIED for canonical cert"
    );
    Ok(())
}

/// Build an RSA-2048 cert where the signature is the cert's OWN key (so
/// the cert is cryptographically self-signed) but the subject DN differs
/// from the issuer DN (so the DN-equality check says "not self-signed").
/// This is the inverse adversarial primitive: a forged issuer DN
/// advertising the cert as CA-issued while really being self-signed.
fn build_dn_forged_self_signed_cert_der(sk: &rsa::RsaPrivateKey) -> anyhow::Result<Vec<u8>> {
    use der::Encode;
    use rsa::pkcs1v15::SigningKey;
    use rsa::signature::Keypair;

    struct DnForgedProfile {
        subject: Name,
        issuer: Name,
    }
    impl BuilderProfile for DnForgedProfile {
        fn get_issuer(&self, _subject: &Name) -> Name {
            self.issuer.clone()
        }
        fn get_subject(&self) -> Name {
            self.subject.clone()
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
    // Subject ≠ issuer DNs — DN-equality test will say "not self-signed".
    // But the signature is made by the cert's own key, so the crypto
    // truth is "self-signed". Classic CA-impersonation primitive.
    let subject = Name::from_str("CN=droidsaw-actual-signer")?;
    let issuer = Name::from_str("CN=droidsaw-claimed-issuer-ca")?;
    let profile = DnForgedProfile { subject, issuer };
    let serial = SerialNumber::from(1u32);
    let validity = Validity::from_now(Duration::from_secs(7 * 365 * 24 * 3600))?;
    let builder = CertificateBuilder::new(profile, serial, validity, spki)?;
    let cert: Certificate = builder.build::<_, rsa::pkcs1v15::Signature>(&signing_key)?;
    Ok(cert.to_der()?)
}

/// Synthesize a v1-signed APK whose v1 cert is DN-forged (subject DN ≠
/// issuer DN) but cryptographically self-signed (signature verifies under
/// own pubkey). Mirrors `synth_v1_apk` but uses
/// `build_dn_forged_self_signed_cert_der` for cert construction.
fn synth_v1_apk_with_dn_forged_cert() -> anyhow::Result<Vec<u8>> {
    let mut rng = rand::rng();
    let sk = RsaPrivateKey::new(&mut rng, 2048)?;
    let cert_der = build_dn_forged_self_signed_cert_der(&sk)?;

    let dex = dex_minimal_header();
    let entries: &[(&str, &[u8])] = &[("classes.dex", &dex)];
    let (manifest_mf, cert_sf) = build_manifest_and_cert_sf(entries);

    let cert_sf_digest = Sha256::digest(cert_sf.as_bytes());
    let signature = sk.sign(Pkcs1v15Sign::new::<Sha256>(), &cert_sf_digest)?;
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

#[test]
fn dn_forged_but_cryptographically_self_signed_emits_dn_issuer_forged_high() -> anyhow::Result<()> {
    let bytes = synth_v1_apk_with_dn_forged_cert()?;
    let (_temp, apk) = write_and_parse(&bytes)?;
    let signing = apk.signing_info()?;

    // Legacy bool: cryptographic truth says self-signed, but the conjunction
    // with DN-equality says NO (DNs disagree). So bool stays false.
    assert!(
        !signing.v1_self_signed,
        "v1_self_signed = (DN match AND crypto verifies); DN mismatch keeps it false"
    );

    // Typed enum: VerifiedSelfSignedDnMismatch carrying both DNs.
    match signing.v1_self_signed_claim.as_ref() {
        Some(V1SelfSignedClaim::VerifiedSelfSignedDnMismatch { subject, issuer }) => {
            assert!(
                subject.contains("droidsaw-actual-signer"),
                "subject should carry the cert's actual subject DN, got {subject:?}"
            );
            assert!(
                issuer.contains("droidsaw-claimed-issuer-ca"),
                "issuer should carry the forged issuer DN, got {issuer:?}"
            );
        }
        other => panic!("expected VerifiedSelfSignedDnMismatch, got {other:?}"),
    }

    // V1_CERT_DN_ISSUER_FORGED High finding emitted (CWE-290 authn-by-spoofing).
    let findings = signing.security_findings();
    let forged: Vec<_> = findings
        .iter()
        .filter(|f| f.id == "V1_CERT_DN_ISSUER_FORGED")
        .collect();
    assert_eq!(
        forged.len(),
        1,
        "expected exactly one V1_CERT_DN_ISSUER_FORGED, got findings={:?}",
        findings.iter().map(|f| f.id.as_str()).collect::<Vec<_>>()
    );
    let f = forged[0];
    assert_eq!(f.severity, droidsaw_apk::manifest::Severity::High);
    assert_eq!(f.cwe, Some(290));

    // Must NOT emit V1_CERT_SELF_SIGN_CLAIM_UNVERIFIED (that's the
    // DN-matches-but-crypto-fails primitive — opposite direction).
    assert!(
        !findings
            .iter()
            .any(|f| f.id == "V1_CERT_SELF_SIGN_CLAIM_UNVERIFIED"),
        "DN-forged primitive must not emit the DN-matches-but-crypto-fails finding"
    );
    Ok(())
}

#[test]
fn tampered_cert_signature_emits_self_sign_claim_unverified_critical() -> anyhow::Result<()> {
    let bytes = synth_v1_apk(/* tamper_cert_sig */ true)?;
    let (_temp, apk) = write_and_parse(&bytes)?;
    let signing = apk.signing_info()?;

    // Legacy bool: cryptographic truth says NOT self-signed (even though DNs match).
    assert!(
        !signing.v1_self_signed,
        "v1_self_signed must reflect cryptographic truth, not DN equality"
    );

    // Typed enum: ClaimedByDnButUnverified with VerificationFailed reason.
    match signing.v1_self_signed_claim.as_ref() {
        Some(V1SelfSignedClaim::ClaimedByDnButUnverified { reason }) => {
            assert!(
                matches!(reason, InvalidReason::VerificationFailed),
                "expected VerificationFailed, got {reason:?}"
            );
        }
        other => panic!("expected ClaimedByDnButUnverified, got {other:?}"),
    }

    // Critical finding emitted.
    let findings = signing.security_findings();
    let critical: Vec<&str> = findings
        .iter()
        .filter(|f| f.id == "V1_CERT_SELF_SIGN_CLAIM_UNVERIFIED")
        .map(|f| f.id.as_str())
        .collect();
    assert_eq!(
        critical.len(),
        1,
        "expected exactly one V1_CERT_SELF_SIGN_CLAIM_UNVERIFIED, got findings={:?}",
        findings.iter().map(|f| f.id.as_str()).collect::<Vec<_>>()
    );

    // Verify severity is Critical and CWE-347 (broken signature verification).
    let f = findings
        .iter()
        .find(|f| f.id == "V1_CERT_SELF_SIGN_CLAIM_UNVERIFIED")
        .expect("checked above");
    assert_eq!(f.severity, droidsaw_apk::manifest::Severity::Critical);
    assert_eq!(f.cwe, Some(347));
    Ok(())
}
