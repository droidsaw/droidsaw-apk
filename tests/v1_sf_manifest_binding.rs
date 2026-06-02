//! v1 `.SF` -> `MANIFEST.MF` digest-chain binding tests.
//!
//! Closes the middle-link gap in v1 signing chain verification. AOSP
//! `StrictJarVerifier.verifyManifestMainSection` checks two digest
//! links: (1) MANIFEST.MF whole -> .SF `SHA-256-Digest-Manifest`, and
//! (2) MANIFEST.MF per-`Name:` stanza -> .SF per-`Name:` `SHA-256-Digest`.
//!
//! Tests synthesize three v1-signed APKs:
//!
//! - **Benign**: every byte consistent. Neither
//!   `V1_SF_MANIFEST_DIGEST_MISMATCH` nor `V1_SF_STANZA_DIGEST_MISMATCH`
//!   fires.
//! - **Whole-MANIFEST.MF tamper**: MANIFEST.MF replaced wholesale post-
//!   sign with a new manifest whose per-entry digests match different
//!   (attacker-swapped) entry bytes. The .SF `SHA-256-Digest-Manifest`
//!   no longer matches `SHA-256(new MANIFEST.MF)` so the chain breaks.
//!   `V1_SF_MANIFEST_DIGEST_MISMATCH` fires.
//! - **Per-stanza tamper**: a single MANIFEST.MF stanza is modified
//!   without regenerating the .SF. The whole-MF digest also breaks but
//!   the per-stanza mismatch is the load-bearing signal.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    clippy::cast_possible_wrap,
    reason = "Test fixture synthesis: byte-encoding hand-rolled wire structures from small literal sizes; truncation/sign are deliberately bounded by the test author's chosen constants."
)]

use base64::Engine as _;
use droidsaw_apk::apk::Apk;
use rsa::RsaPrivateKey;
use rsa::pkcs1v15::Pkcs1v15Sign;
use sha2::{Digest, Sha256};
use std::io::Write;
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

/// Synthesize a v1-signed APK with a freshly generated RSA-2048 key.
/// `tamper` selects the tamper mode applied after the .SF is signed.
#[derive(Debug, Clone, Copy)]
enum Tamper {
    /// No tamper — benign known-good fixture.
    None,
    /// Replace MANIFEST.MF wholesale post-sign with a new manifest
    /// whose per-entry digests reflect different bytes. The `.SF` is
    /// left in place (still signed by the cert) so droidsaw extracts
    /// a verified `.SF` whose `SHA-256-Digest-Manifest` no longer
    /// matches `SHA-256(new MANIFEST.MF)`.
    WholeManifestSwap,
    /// Modify a single MANIFEST.MF stanza post-sign (insert an extra
    /// `\r\n` after a digest line). The per-stanza digest breaks; the
    /// whole-MF digest also breaks.
    SingleStanzaCorrupt,
    /// MANIFEST.MF declares two entries but the `.SF` binds only the
    /// first. The whole-MF `SHA-256-Digest-Manifest` is computed over
    /// the full two-entry MANIFEST.MF (so chain link 1 passes); the
    /// second stanza is present in the manifest but has no matching
    /// `.SF` per-`Name:` declaration. Exercises the inverse-direction
    /// `V1_MF_STANZA_MISSING_FROM_SF` check.
    MfStanzaUnboundInSf,
}

fn synth_v1_apk_with_tamper(tamper: Tamper) -> anyhow::Result<Vec<u8>> {
    let mut rng = rand::rng();
    let sk = RsaPrivateKey::new(&mut rng, 2048)?;
    let cert_der = build_self_signed_cert_der(&sk)?;

    let dex = dex_minimal_header();
    let dex2 = dex_minimal_header_modified();
    // The ZIP entry list and the MANIFEST.MF/.SF builders share the same
    // entry set in every case except `MfStanzaUnboundInSf`, where the
    // manifest carries a second stanza the `.SF` deliberately omits.
    let entries: Vec<(&str, &[u8])> = match tamper {
        Tamper::MfStanzaUnboundInSf => {
            vec![("classes.dex", &dex), ("classes2.dex", &dex2)]
        }
        _ => vec![("classes.dex", &dex)],
    };
    let (mut manifest_mf, mut cert_sf) = build_manifest_and_cert_sf(&entries);

    if matches!(tamper, Tamper::MfStanzaUnboundInSf) {
        // Rebuild the `.SF` so it binds only the FIRST entry while its
        // `SHA-256-Digest-Manifest` still covers the full two-entry
        // MANIFEST.MF. Chain link 1 (whole-MF digest) passes; the second
        // manifest stanza is present but unbound in the `.SF` —
        // exercising the inverse-direction missing-from-SF check.
        let bound: Vec<(&str, &[u8])> = vec![("classes.dex", &dex)];
        cert_sf = build_cert_sf_binding_subset(&manifest_mf, &entries, &bound);
    }

    // Sign hash(*.SF) — canonical JAR-detached shape.
    let cert_sf_digest = Sha256::digest(cert_sf.as_bytes());
    let signature = sk.sign(Pkcs1v15Sign::new::<Sha256>(), &cert_sf_digest)?;
    let cert_rsa = build_pkcs7_signeddata(&cert_der, &signature)?;

    // Apply the tamper to the MANIFEST.MF *after* the .SF has been
    // signed. The .SF still verifies cryptographically (the cert
    // signed hash(CERT.SF) and CERT.SF is unchanged), but the chain
    // from CERT.SF -> MANIFEST.MF is now broken.
    match tamper {
        Tamper::None => {}
        Tamper::WholeManifestSwap => {
            // Replace MANIFEST.MF wholesale with a new manifest that
            // describes attacker-swapped entries. Its internal
            // per-entry digests are consistent (the per-entry check
            // would pass), but its byte sequence is different so
            // SHA-256(new) != SHA-256(original).
            let attacker_dex = dex_minimal_header_modified();
            let attacker_entries: &[(&str, &[u8])] = &[("classes.dex", &attacker_dex)];
            let (new_mf, _new_sf) = build_manifest_and_cert_sf(attacker_entries);
            manifest_mf = new_mf;
        }
        Tamper::SingleStanzaCorrupt => {
            // Append a stray `\r\n` to the first stanza. The stanza
            // bytes change; the whole-MF SHA-256 changes too.
            if let Some(idx) = manifest_mf.find("\r\n\r\n") {
                let mut s = String::with_capacity(manifest_mf.len().saturating_add(2));
                s.push_str(&manifest_mf[..idx]);
                s.push_str("\r\n");
                s.push_str(&manifest_mf[idx..]);
                manifest_mf = s;
            }
        }
        Tamper::MfStanzaUnboundInSf => {
            // No MANIFEST.MF tamper: the asymmetry lives entirely in the
            // `.SF` (rebuilt above to omit the second stanza's binding).
        }
    }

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
        for (name, bytes) in &entries {
            zw.start_file(*name, opts)
                .map_err(|e| anyhow::anyhow!(e.to_string()))?;
            zw.write_all(bytes)?;
        }
        zw.finish().map_err(|e| anyhow::anyhow!(e.to_string()))?;
    }
    Ok(out)
}

fn write_and_parse(bytes: &[u8]) -> anyhow::Result<(tempfile::TempPath, Apk)> {
    let mut tmp = tempfile::Builder::new()
        .prefix("v1-sf-binding")
        .suffix(".apk")
        .tempfile()?;
    tmp.write_all(bytes)?;
    tmp.flush()?;
    let path = tmp.into_temp_path();
    let apk = Apk::parse(path.as_ref())?;
    Ok((path, apk))
}

#[test]
fn benign_v1_signed_apk_emits_no_sf_binding_mismatch() {
    let bytes = synth_v1_apk_with_tamper(Tamper::None).expect("synth");
    let (_p, apk) = write_and_parse(&bytes).expect("parse");
    let findings = apk.audit_security_at(std::time::SystemTime::now());
    let ids: Vec<&str> = findings.iter().map(|f| f.id.as_str()).collect();
    assert!(
        !ids.contains(&"V1_SF_MANIFEST_DIGEST_MISMATCH"),
        "benign fixture must NOT emit V1_SF_MANIFEST_DIGEST_MISMATCH; got {ids:?}"
    );
    assert!(
        !ids.contains(&"V1_SF_STANZA_DIGEST_MISMATCH"),
        "benign fixture must NOT emit V1_SF_STANZA_DIGEST_MISMATCH; got {ids:?}"
    );
    assert!(
        !ids.contains(&"V1_SF_STANZA_MISSING_FROM_MANIFEST"),
        "benign fixture must NOT emit V1_SF_STANZA_MISSING_FROM_MANIFEST; got {ids:?}"
    );
}

#[test]
fn whole_manifest_mf_swap_emits_v1_sf_manifest_digest_mismatch() {
    let bytes = synth_v1_apk_with_tamper(Tamper::WholeManifestSwap).expect("synth");
    let (_p, apk) = write_and_parse(&bytes).expect("parse");
    let findings = apk.audit_security_at(std::time::SystemTime::now());
    let ids: Vec<&str> = findings.iter().map(|f| f.id.as_str()).collect();
    assert!(
        ids.contains(&"V1_SF_MANIFEST_DIGEST_MISMATCH"),
        "MANIFEST.MF wholesale swap MUST emit V1_SF_MANIFEST_DIGEST_MISMATCH; got {ids:?}"
    );
    // The per-stanza digest also breaks (the swapped MF has a
    // different stanza body); confirm Critical-class is reached.
    assert!(
        ids.contains(&"V1_SF_STANZA_DIGEST_MISMATCH")
            || ids.contains(&"V1_SF_STANZA_MISSING_FROM_MANIFEST"),
        "wholesale swap should also trip a per-stanza mismatch; got {ids:?}"
    );
}

#[test]
fn single_stanza_corruption_emits_v1_sf_mismatch_findings() {
    let bytes = synth_v1_apk_with_tamper(Tamper::SingleStanzaCorrupt).expect("synth");
    let (_p, apk) = write_and_parse(&bytes).expect("parse");
    let findings = apk.audit_security_at(std::time::SystemTime::now());
    let ids: Vec<&str> = findings.iter().map(|f| f.id.as_str()).collect();
    assert!(
        ids.contains(&"V1_SF_MANIFEST_DIGEST_MISMATCH"),
        "single-stanza corruption changes the whole-MF SHA-256 too; got {ids:?}"
    );
}

#[test]
fn mf_stanza_unbound_in_sf_emits_v1_mf_stanza_missing_from_sf() {
    let bytes = synth_v1_apk_with_tamper(Tamper::MfStanzaUnboundInSf).expect("synth");
    let (_p, apk) = write_and_parse(&bytes).expect("parse");
    let findings = apk.audit_security_at(std::time::SystemTime::now());
    let ids: Vec<&str> = findings.iter().map(|f| f.id.as_str()).collect();
    // The second MANIFEST.MF stanza (classes2.dex) is present in the
    // manifest but the .SF binds only classes.dex — the inverse-direction
    // check must fire.
    assert!(
        ids.contains(&"V1_MF_STANZA_MISSING_FROM_SF"),
        "MANIFEST.MF stanza un-bound in .SF MUST emit V1_MF_STANZA_MISSING_FROM_SF; got {ids:?}"
    );
    // The whole-MF digest is computed over the full two-entry manifest,
    // so chain link 1 stays intact — this is the isolating signal that
    // distinguishes the inverse check from the digest-mismatch path.
    assert!(
        !ids.contains(&"V1_SF_MANIFEST_DIGEST_MISMATCH"),
        "whole-MF digest covers the full manifest; digest-mismatch must NOT fire; got {ids:?}"
    );
    // The finding is Critical, CWE-345.
    let f = findings
        .iter()
        .find(|f| f.id == "V1_MF_STANZA_MISSING_FROM_SF")
        .expect("finding present");
    assert_eq!(f.severity, droidsaw_apk::manifest::Severity::Critical);
    assert_eq!(f.cwe, Some(345));
}

/// Differential: drive `apksigner verify` on a real corpus APK with the
/// `Tamper::SingleStanzaCorrupt` mutation applied to its MANIFEST.MF.
/// Asserts apksigner rejects what droidsaw rejects.
///
/// Env-gated. The minimal in-test synthesized fixtures above omit
/// `AndroidManifest.xml` (apksigner requires it before signature
/// verification begins), so the differential here needs a real APK.
/// Operator runs:
///
/// ```sh
/// DROIDSAW_APKSIGNER_BIN=/path/to/apksigner \
/// DROIDSAW_V1_SF_DIFFERENTIAL_APK=/path/to/v1-signed.apk \
/// cargo test --test v1_sf_manifest_binding differential
/// ```
///
/// Without both env vars, the test is a no-op pass.
#[test]
fn differential_against_apksigner_on_real_corpus_apk() -> anyhow::Result<()> {
    let Ok(bin) = std::env::var("DROIDSAW_APKSIGNER_BIN") else {
        return Ok(());
    };
    let Ok(corpus_apk) = std::env::var("DROIDSAW_V1_SF_DIFFERENTIAL_APK") else {
        return Ok(());
    };

    // Benign: apksigner must accept the corpus APK as-is.
    let out_benign = std::process::Command::new(&bin)
        .args(["verify", "--verbose", &corpus_apk])
        .output()?;
    assert!(
        out_benign.status.success(),
        "apksigner must accept benign corpus APK ({corpus_apk}); stderr=\n{}",
        String::from_utf8_lossy(&out_benign.stderr)
    );

    // Tampered: rebuild the corpus APK with a corrupted MANIFEST.MF
    // and assert apksigner rejects it.
    let bytes = std::fs::read(&corpus_apk)?;
    let tampered = rebuild_corpus_apk_with_manifest_stanza_byte_flip(&bytes)?;
    let tampered_path = write_tmp_apk("real-corpus-stanza-corrupt", &tampered)?;
    let out_tampered = std::process::Command::new(&bin)
        .args([
            "verify",
            "--verbose",
            tampered_path.to_string_lossy().as_ref(),
        ])
        .output()?;
    assert!(
        !out_tampered.status.success(),
        "apksigner must reject corpus APK with MANIFEST.MF stanza-flip; got exit success. stdout:\n{}",
        String::from_utf8_lossy(&out_tampered.stdout)
    );

    // droidsaw must agree.
    let apk = Apk::parse(tampered_path.as_ref())?;
    let findings = apk.audit_security_at(std::time::SystemTime::now());
    let ids: Vec<&str> = findings.iter().map(|f| f.id.as_str()).collect();
    assert!(
        ids.contains(&"V1_SF_MANIFEST_DIGEST_MISMATCH"),
        "droidsaw must emit V1_SF_MANIFEST_DIGEST_MISMATCH on tampered corpus APK; got {ids:?}"
    );

    Ok(())
}

fn write_tmp_apk(label: &str, bytes: &[u8]) -> anyhow::Result<tempfile::TempPath> {
    let mut tmp = tempfile::Builder::new()
        .prefix(&format!("v1-sf-binding-{label}-"))
        .suffix(".apk")
        .tempfile()?;
    tmp.write_all(bytes)?;
    tmp.flush()?;
    Ok(tmp.into_temp_path())
}

/// Rebuild `bytes` (a real signed APK) with MANIFEST.MF stanza corruption.
/// Walks the ZIP, replaces MANIFEST.MF with a copy that has a stray
/// `\r\n` inserted before the first per-Name stanza terminator, and
/// repackages. The .SF and CERT.RSA are unchanged so the cert still
/// verifies but the chain breaks.
fn rebuild_corpus_apk_with_manifest_stanza_byte_flip(bytes: &[u8]) -> anyhow::Result<Vec<u8>> {
    use std::io::Cursor;
    let cursor = Cursor::new(bytes);
    let mut archive = zip::ZipArchive::new(cursor)?;
    let mut out = Vec::with_capacity(bytes.len());
    {
        let mut zw = ZipWriter::new(Cursor::new(&mut out));
        let opts: SimpleFileOptions = SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        for i in 0..archive.len() {
            let mut entry = archive.by_index(i)?;
            let name = entry.name().to_string();
            let mut data = Vec::new();
            std::io::Read::read_to_end(&mut entry, &mut data)?;
            if name == "META-INF/MANIFEST.MF" {
                // Insert a stray `\r\n` after the main-attrs blank
                // line. The whole-MF SHA-256 changes; the first
                // per-Name stanza's bytes shift but the .SF's digest
                // was computed against the original bytes.
                if let Some(idx) = find_blank_line(&data) {
                    let mut new_mf =
                        Vec::with_capacity(data.len().saturating_add(2));
                    new_mf.extend_from_slice(&data[..idx]);
                    new_mf.extend_from_slice(b"\r\n");
                    new_mf.extend_from_slice(&data[idx..]);
                    data = new_mf;
                }
            }
            zw.start_file(&name, opts)
                .map_err(|e| anyhow::anyhow!(e.to_string()))?;
            zw.write_all(&data)?;
        }
        zw.finish()
            .map_err(|e| anyhow::anyhow!(e.to_string()))?;
    }
    Ok(out)
}

fn find_blank_line(data: &[u8]) -> Option<usize> {
    // Find the first `\r\n\r\n` or `\n\n` and return the byte offset
    // immediately AFTER the terminator.
    let mut i: usize = 0;
    while i.saturating_add(3) < data.len() {
        if data.get(i..i.saturating_add(4)) == Some(b"\r\n\r\n".as_slice()) {
            return Some(i.saturating_add(4));
        }
        i = i.saturating_add(1);
    }
    let mut i: usize = 0;
    while i.saturating_add(1) < data.len() {
        if data.get(i..i.saturating_add(2)) == Some(b"\n\n".as_slice()) {
            return Some(i.saturating_add(2));
        }
        i = i.saturating_add(1);
    }
    None
}

// ----------------------------------------------------------------------------
// Fixture builders — kept in-test to match the existing pattern in
// `tests/v1_pkcs7_sigverify.rs`. Each helper is a near-verbatim sibling
// of the one over there; sharing through a test-only helper module is a
// fixture-harness refactor for a follow-up stream, not this one.
// ----------------------------------------------------------------------------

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

/// Build a `.SF` whose `SHA-256-Digest-Manifest` covers the full
/// `manifest_mf` (all `all_entries`), but whose per-`Name:` stanzas bind
/// only the `bound` subset. The per-`Name:` SF digest is `SHA-256` of the
/// corresponding MANIFEST.MF stanza bytes — recomputed here from
/// `all_entries` so the bound entries' digests match exactly what the
/// audit recomputes over the manifest stanza bytes.
fn build_cert_sf_binding_subset(
    manifest_mf: &str,
    all_entries: &[(&str, &[u8])],
    bound: &[(&str, &[u8])],
) -> String {
    let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);

    let mf_digest = b64(&Sha256::digest(manifest_mf.as_bytes()));
    let mut sf = format!(
        "Signature-Version: 1.0\r\nCreated-By: droidsaw-fixture\r\nSHA-256-Digest-Manifest: {mf_digest}\r\n\r\n"
    );
    for (name, bytes) in bound {
        // The MANIFEST.MF stanza for this entry is the exact byte block
        // the manifest builder emitted: `Name: ...\r\nSHA-256-Digest:
        // <b64(SHA-256(bytes))>\r\n\r\n`. The `.SF` per-Name digest is
        // SHA-256 of that stanza.
        debug_assert!(
            all_entries.iter().any(|(n, _)| n == name),
            "bound entry must be a subset of all_entries"
        );
        let stanza = format!(
            "Name: {name}\r\nSHA-256-Digest: {}\r\n\r\n",
            b64(&Sha256::digest(bytes))
        );
        sf.push_str(&format!(
            "Name: {name}\r\nSHA-256-Digest: {}\r\n\r\n",
            b64(&Sha256::digest(stanza.as_bytes()))
        ));
    }
    sf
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
    let name = Name::from_str("CN=droidsaw-sf-binding-fixture")?;
    let profile = FixtureSelfSignedProfile { name };
    let serial = SerialNumber::from(1u32);
    let validity = Validity::from_now(Duration::from_secs(7 * 365 * 24 * 3600))?;
    let builder = CertificateBuilder::new(profile, serial, validity, spki)?;
    let cert: Certificate = builder.build::<_, rsa::pkcs1v15::Signature>(&signing_key)?;
    Ok(cert.to_der()?)
}

/// CMS SignedData envelope matching the canonical JAR shape (signedAttrs
/// absent; signature is RSA-PKCS#1v1.5 over hash of *.SF). Verbatim from
/// `tests/v1_pkcs7_sigverify.rs::build_pkcs7_signeddata`; refactoring
/// this and `build_self_signed_cert_der` into a shared tests/common/mod.rs
/// is a fixture-harness stream of its own.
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

fn dex_minimal_header() -> Vec<u8> {
    let mut header = vec![0u8; 0x70];
    header[0..8].copy_from_slice(b"dex\n035\0");
    header
}

fn dex_minimal_header_modified() -> Vec<u8> {
    let mut header = dex_minimal_header();
    // Flip the version stamp so the bytes differ from the benign one.
    header[5] = b'9';
    header
}
