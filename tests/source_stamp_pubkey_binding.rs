//! Source-stamp pubkey-binding invariant.
//!
//! Without the guard, droidsaw carried the stamp signer's pubkey material from
//! `parse_source_stamp` to `verify_source_stamp` via a thread-local
//! `STAMP_PUBKEY_CACHE`. A caller that parsed stamp A, then parsed stamp
//! B, then verified stamp A would (silently) verify A's signature
//! against B's pubkey — the second parse clobbered the first stamp's
//! cached key. The fix binds the pubkey directly to the `SourceStamp`
//! value as a `signer_pubkey` field, so measurement (which pubkey was
//! on the cert) and appraisal (signature verification) travel in the
//! same struct.
//!
//! This test exercises the load-bearing scenario: two distinct
//! self-signed RSA-2048 stamp certs, parsed in sequence, each stamp's
//! `signer_pubkey` must equal the cert it was parsed from — never the
//! other cert.
//!
//! Rationale: attestation-vs-measurement separation principle for
//! source-stamp binding.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    clippy::cast_possible_wrap,
    reason = "Test fixture synthesis: byte-encoding hand-rolled wire structures from small literal sizes; truncation/sign are deliberately bounded by the test author's chosen constants."
)]

use droidsaw_apk::signing::__fuzz_parse_source_stamp;
use rsa::RsaPrivateKey;
use std::str::FromStr;
use std::time::Duration;
use x509_cert::Certificate;
use x509_cert::builder::profile::BuilderProfile;
use x509_cert::builder::{Builder, CertificateBuilder};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::SubjectPublicKeyInfo;
use x509_cert::time::Validity;

// ---------------------------------------------------------------------------
// Fixture builders: a self-signed RSA-2048 cert and a minimal source-stamp
// wire-format payload that carries it.
// ---------------------------------------------------------------------------

struct SelfSignedProfile {
    name: Name,
}

impl BuilderProfile for SelfSignedProfile {
    fn get_issuer(&self, _subject: &Name) -> Name {
        self.name.clone()
    }
    fn get_subject(&self) -> Name {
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

/// Build an RSA-2048 self-signed cert with the given CN. Returns the cert
/// DER bytes. (We drop the private key — only the DER is needed downstream.)
fn build_self_signed_cert(cn: &str) -> anyhow::Result<Vec<u8>> {
    use der::Encode;
    use rsa::pkcs1v15::SigningKey;
    use rsa::signature::Keypair;
    use sha2::Sha256;

    let mut rng = rand::rng();
    let sk = RsaPrivateKey::new(&mut rng, 2048)?;
    let signing_key: SigningKey<Sha256> = SigningKey::new(sk.clone());
    let spki = SubjectPublicKeyInfo::from_key(&signing_key.verifying_key())?;
    let name = Name::from_str(&format!("CN={cn}"))?;
    let profile = SelfSignedProfile { name };
    let serial = SerialNumber::from(1u32);
    let validity = Validity::from_now(Duration::from_secs(7 * 365 * 24 * 3600))?;
    let builder = CertificateBuilder::new(profile, serial, validity, spki)?;
    let cert: Certificate = builder.build::<_, rsa::pkcs1v15::Signature>(&signing_key)?;
    Ok(cert.to_der()?)
}

/// Build a minimal source-stamp wire-format payload carrying `cert_der`.
/// Format per `parse_source_stamp`:
///   `data := LP(inner)`
///   `inner := LP(cert_der) || (block-id-specific trailing bytes; empty here)`
fn build_minimal_stamp_payload(cert_der: &[u8]) -> Vec<u8> {
    // inner = LP(cert_der)
    let mut inner = Vec::new();
    inner.extend_from_slice(&(cert_der.len() as u32).to_le_bytes());
    inner.extend_from_slice(cert_der);
    // outer = LP(inner)
    let mut data = Vec::new();
    data.extend_from_slice(&(inner.len() as u32).to_le_bytes());
    data.extend_from_slice(&inner);
    data
}

/// Extract the RSA modulus from a DER-encoded X.509 cert. Used to confirm
/// the pubkey on a parsed stamp matches the cert it was parsed from (and
/// distinguishes it from the other stamp's cert).
fn rsa_modulus_of(cert_der: &[u8]) -> Vec<u8> {
    use x509_cert::der::Decode;
    let cert = Certificate::from_der(cert_der).expect("test cert parses");
    let spki = cert.tbs_certificate().subject_public_key_info();
    let key_bits = spki.subject_public_key.raw_bytes();
    extract_rsa_modulus_from_pkcs1(key_bits).expect("modulus extracts")
}

/// Walk RSA PKCS#1 RSAPublicKey wrapper (which the SPKI's BIT STRING
/// contains for an rsaEncryption SPKI) to extract the modulus bytes.
/// Structure: `SEQUENCE { INTEGER modulus, INTEGER publicExponent }`.
fn extract_rsa_modulus_from_pkcs1(key_bytes: &[u8]) -> Option<Vec<u8>> {
    // Skip leading 0x00 padding byte that BIT STRING wrappers sometimes
    // include (the unused-bits marker on length-prefixed wire forms).
    let bytes = if !key_bytes.is_empty() && key_bytes[0] == 0x00 {
        &key_bytes[1..]
    } else {
        key_bytes
    };
    // Outer SEQUENCE tag = 0x30
    if bytes.first() != Some(&0x30) {
        return None;
    }
    // Skip the SEQUENCE tag + length
    let mut pos = 1;
    let len_byte = *bytes.get(pos)?;
    if len_byte & 0x80 != 0 {
        let n = (len_byte & 0x7F) as usize;
        pos += 1 + n;
    } else {
        pos += 1;
    }
    // Now at the first INTEGER (modulus) tag = 0x02
    if bytes.get(pos) != Some(&0x02) {
        return None;
    }
    pos += 1;
    let mod_len_byte = *bytes.get(pos)?;
    let mod_len = if mod_len_byte & 0x80 != 0 {
        let n = (mod_len_byte & 0x7F) as usize;
        let mut acc = 0usize;
        for i in 0..n {
            acc = (acc << 8) | (*bytes.get(pos + 1 + i)? as usize);
        }
        pos += 1 + n;
        acc
    } else {
        pos += 1;
        mod_len_byte as usize
    };
    let mut mod_bytes = bytes.get(pos..pos + mod_len)?.to_vec();
    // Strip leading 0x00 byte (DER INTEGER positive-encoding marker).
    if !mod_bytes.is_empty() && mod_bytes[0] == 0x00 {
        mod_bytes.remove(0);
    }
    Some(mod_bytes)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn parse_a_then_parse_b_does_not_clobber_a_pubkey() -> anyhow::Result<()> {
    // Build two distinct self-signed RSA-2048 certs. Their moduli differ
    // (random keygen) — that's the discriminator we'll use to confirm
    // each stamp ended up with its own cert's pubkey.
    let cert_a = build_self_signed_cert("droidsaw-stamp-a")?;
    let cert_b = build_self_signed_cert("droidsaw-stamp-b")?;
    let mod_a = rsa_modulus_of(&cert_a);
    let mod_b = rsa_modulus_of(&cert_b);
    assert_ne!(
        mod_a, mod_b,
        "test setup: cert A and cert B must have different RSA moduli"
    );

    let payload_a = build_minimal_stamp_payload(&cert_a);
    let payload_b = build_minimal_stamp_payload(&cert_b);

    // Parse stamp A, then stamp B — the historical thread-local clobber
    // happened here.  Block-id 0xdead_beef is a "no signatures" block so
    // we exercise only the cert-extraction + pubkey-binding path; the
    // signature parsers are tested elsewhere.
    let stamp_a = __fuzz_parse_source_stamp(&payload_a, 0xdead_beef).expect("stamp A parses");
    let stamp_b = __fuzz_parse_source_stamp(&payload_b, 0xdead_beef).expect("stamp B parses");

    // Invariant: stamp A's signer_pubkey holds A's RSA modulus, NOT B's.
    assert_eq!(
        stamp_a.signer_pubkey.rsa_modulus, mod_a,
        "stamp A's pubkey must reflect A's cert (was clobbered without the guard)"
    );
    assert_ne!(
        stamp_a.signer_pubkey.rsa_modulus, mod_b,
        "stamp A's pubkey must NOT reflect B's cert"
    );

    // And stamp B has B's modulus (sanity check the other direction).
    assert_eq!(
        stamp_b.signer_pubkey.rsa_modulus, mod_b,
        "stamp B's pubkey must reflect B's cert"
    );
    assert_ne!(
        stamp_b.signer_pubkey.rsa_modulus, mod_a,
        "stamp B's pubkey must NOT reflect A's cert"
    );

    // The key algorithm is also bound to each stamp directly, not shared.
    assert_eq!(stamp_a.signer_pubkey.algorithm, "RSA");
    assert_eq!(stamp_b.signer_pubkey.algorithm, "RSA");

    Ok(())
}

#[test]
fn signer_pubkey_carries_dsa_spki_or_ec_point_when_appropriate() -> anyhow::Result<()> {
    // RSA path only here (matches the RSA-2048 fixture). The DSA / EC
    // dispatch lives in extract_pubkey_from_cert and is exercised by the
    // existing tests/v3_rotation_lineage_verify.rs and the v2/v3 signer
    // verifier suite. This test asserts that the RSA-extracting path
    // populates `rsa_modulus` and `rsa_exponent` (and leaves the EC / DSA
    // fields empty), which is the invariant that the public
    // `StampSignerPubkey` field shape advertises.
    let cert = build_self_signed_cert("droidsaw-stamp-rsa-only")?;
    let payload = build_minimal_stamp_payload(&cert);
    let stamp = __fuzz_parse_source_stamp(&payload, 0xdead_beef).expect("stamp parses");

    assert_eq!(stamp.signer_pubkey.algorithm, "RSA");
    assert!(!stamp.signer_pubkey.rsa_modulus.is_empty());
    assert!(!stamp.signer_pubkey.rsa_exponent.is_empty());
    assert!(stamp.signer_pubkey.ec_curve.is_empty());
    assert!(stamp.signer_pubkey.ec_point.is_empty());
    assert!(stamp.signer_pubkey.dsa_spki.is_empty());
    Ok(())
}
