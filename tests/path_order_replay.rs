//! Path-order cert-replay attack detection.
//!
//! When an attacker controls `parse_multiple` path ordering (e.g. via
//! auto-split-discovery from an attacker-named directory), they can
//! replay a legitimate public cert (extractable from any installed APK
//! via `dumpsys package | grep Signature`) into their own
//! first-position split. First-wins-across-splits on the 5 primary
//! content slots (manifest, MF, SF, cert, NSC) then fills every slot
//! with attacker bytes while the cert sticks. `CrossSplitTrustMismatch`
//! is blind to this: fingerprint set is size 1 (identical cert) AND
//! every split contributed the cert (no missing-cert splits).
//!
//! `ZipAnomalyKind::BaseSplitNotFirst` closes the gap by tracking the
//! first split to contribute a v1 cert and comparing it to a
//! heuristic-identified base prefix (path-index-0 OR literal `"base"`
//! when uniquely present). This integration test exercises the
//! positive path with a real PKCS#7-signed APK pair.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    clippy::cast_possible_wrap,
    reason = "Test fixture synthesis: byte-encoding hand-rolled PKCS#7 wire structure from small literal sizes; truncation/sign deliberately bounded by the test author."
)]

use base64::Engine as _;
use droidsaw_apk::apk::{Apk, ZipAnomalyKind};
use rsa::RsaPrivateKey;
use rsa::pkcs1v15::Pkcs1v15Sign;
use sha2::{Digest, Sha256};
use std::io::Write;
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

fn synth_v1_apk(manifest_bytes: &[u8]) -> anyhow::Result<Vec<u8>> {
    let mut rng = rand::rng();
    let sk = RsaPrivateKey::new(&mut rng, 2048)?;
    let cert_der = build_self_signed_cert_der(&sk)?;

    let entries: &[(&str, &[u8])] = &[("AndroidManifest.xml", manifest_bytes)];
    let (manifest_mf, cert_sf) = build_manifest_and_cert_sf(entries);

    let cert_sf_digest = Sha256::digest(cert_sf.as_bytes());
    let signature = sk.sign(Pkcs1v15Sign::new::<Sha256>(), &cert_sf_digest)?;
    let cert_rsa = build_pkcs7_signeddata(&cert_der, &signature)?;

    synth_apk_with_cert_bytes(manifest_bytes, &manifest_mf, &cert_sf, &cert_rsa)
}

fn synth_apk_with_cert_bytes(
    manifest_bytes: &[u8],
    manifest_mf: &str,
    cert_sf: &str,
    cert_rsa: &[u8],
) -> anyhow::Result<Vec<u8>> {
    let mut out = Vec::new();
    {
        let mut zw = ZipWriter::new(std::io::Cursor::new(&mut out));
        let opts: SimpleFileOptions =
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
        for (name, bytes) in [
            ("META-INF/MANIFEST.MF", manifest_mf.as_bytes()),
            ("META-INF/CERT.SF", cert_sf.as_bytes()),
            ("META-INF/CERT.RSA", cert_rsa),
            ("AndroidManifest.xml", manifest_bytes),
        ] {
            zw.start_file(name, opts)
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
    let name = Name::from_str("CN=droidsaw-path-order-replay-fixture")?;
    let profile = FixtureSelfSignedProfile { name };
    let serial = SerialNumber::from(1u32);
    let validity = Validity::from_now(Duration::from_secs(7 * 365 * 24 * 3600))?;
    let builder = CertificateBuilder::new(profile, serial, validity, spki)?;
    let cert: Certificate = builder.build::<_, rsa::pkcs1v15::Signature>(&signing_key)?;
    Ok(cert.to_der()?)
}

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

#[test]
fn base_split_not_first_fires_on_path_order_replay_with_real_pkcs7() {
    // Synthesize the F3 attack: a single PKCS#7-signed APK (the
    // attacker's split) is parsed at path-index-0 ahead of a
    // benign-named "base.apk" split. Without the BaseSplitNotFirst
    // detector, the cert sticks from index-0 (attacker_pkg) while
    // attacker policy fills every primary content slot —
    // CrossSplitTrustMismatch is blind because (a) only the attacker
    // contributed a cert here (single-cert variant of the attack)
    // and (b) we never observe distinct fingerprints. The new
    // detector catches the path-order anomaly directly.
    let dir = tempfile::tempdir().expect("tempdir");
    let attacker_path = dir.path().join("attacker_pkg.apk");
    let base_path = dir.path().join("base.apk");
    let attacker_bytes = synth_v1_apk(b"ATTACKER_MANIFEST").expect("synth attacker apk");
    let base_bytes = b"BASE_MANIFEST_NO_CERT";
    let base_apk_bytes = {
        let mut out = Vec::new();
        let mut zw = ZipWriter::new(std::io::Cursor::new(&mut out));
        let opts: SimpleFileOptions =
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
        zw.start_file("AndroidManifest.xml", opts).expect("start");
        zw.write_all(base_bytes).expect("write base manifest");
        zw.finish().expect("finish");
        out
    };
    std::fs::write(&attacker_path, &attacker_bytes).expect("write attacker.apk");
    std::fs::write(&base_path, &base_apk_bytes).expect("write base.apk");
    let apk = Apk::parse_multiple(&[&attacker_path, &base_path]).expect("parse_multiple");
    let base_not_first: Vec<&ZipAnomalyKind> = apk
        .zip_anomalies
        .iter()
        .map(|a| &a.kind)
        .filter(|k| matches!(k, ZipAnomalyKind::BaseSplitNotFirst { .. }))
        .collect();
    assert_eq!(
        base_not_first.len(),
        1,
        "BaseSplitNotFirst must fire exactly once when first cert-bearing split ({attacker_pkg}) != heuristic-identified base ({base}); got {:?}",
        apk.zip_anomalies,
        attacker_pkg = "attacker_pkg",
        base = "base",
    );
    match base_not_first[0] {
        ZipAnomalyKind::BaseSplitNotFirst {
            first_cert_prefix,
            expected_base_prefix,
        } => {
            assert_eq!(first_cert_prefix, "attacker_pkg");
            assert_eq!(expected_base_prefix, "base");
        }
        _ => unreachable!("matches! above proved variant"),
    }
}

#[test]
fn base_split_not_first_quiet_when_real_cert_comes_from_base_at_index_0() {
    // Negative-case regression with a real PKCS#7-signed base: when
    // base.apk is at path-index-0 and is the sole cert contributor,
    // the heuristic-identified base (path-index-0 prefix "base")
    // matches first_cert_prefix → no anomaly.
    let dir = tempfile::tempdir().expect("tempdir");
    let base_path = dir.path().join("base.apk");
    let config_path = dir.path().join("config.apk");
    let base_apk_bytes = synth_v1_apk(b"BASE_MANIFEST").expect("synth base apk");
    let config_bytes = {
        let mut out = Vec::new();
        let mut zw = ZipWriter::new(std::io::Cursor::new(&mut out));
        let opts: SimpleFileOptions =
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
        zw.start_file("AndroidManifest.xml", opts).expect("start");
        zw.write_all(b"CONFIG_MANIFEST").expect("write");
        zw.finish().expect("finish");
        out
    };
    std::fs::write(&base_path, &base_apk_bytes).expect("write base.apk");
    std::fs::write(&config_path, &config_bytes).expect("write config.apk");
    let apk = Apk::parse_multiple(&[&base_path, &config_path]).expect("parse_multiple");
    let base_not_first_count = apk
        .zip_anomalies
        .iter()
        .filter(|a| matches!(a.kind, ZipAnomalyKind::BaseSplitNotFirst { .. }))
        .count();
    assert_eq!(
        base_not_first_count, 0,
        "BaseSplitNotFirst must NOT fire when base contributes cert from path-index-0; got {:?}",
        apk.zip_anomalies
    );
}
