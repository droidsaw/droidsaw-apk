//! v3 proof-of-rotation lineage signature verification.
//!
//! AOSP `SigningCertificateLineage.readFromV3AttributeValue` defines a
//! lineage as a sequence of levels; each level above the root carries a
//! signature made by the prior level's signing key. Without per-hop
//! verification, a forged lineage with arbitrary new certs would pass
//! droidsaw's audit. These tests build real RSA-2048 lineages (well-
//! formed + tampered) and confirm the new walker reports verified vs
//! broken per AOSP `SigningCertificateLineage` semantics.
//!
//! Wire format per AOSP (LE u32 length-prefixes throughout):
//!
//! ```text
//! value         := version(u32=1) || nodes...
//! node          := LP(signed_data) || flags(u32) || sig_algo_id(u32) || LP(signature)
//! signed_data   := LP(cert_der) || sig_algo_id(u32)
//! ```
//!
//! The signature in node i is over node i's `signed_data` body, computed
//! by node i-1's signing key.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    clippy::cast_possible_wrap,
    reason = "Test fixture synthesis: byte-encoding hand-rolled wire structures from small literal sizes; truncation/sign are deliberately bounded by the test author's chosen constants."
)]

use droidsaw_apk::signing::{InvalidReason, RotationLineageVerification, SigningInfo};
use rsa::RsaPrivateKey;
use rsa::pkcs1v15::Pkcs1v15Sign;
use sha2::{Digest, Sha256};
use std::str::FromStr;
use std::time::Duration;
use x509_cert::Certificate;
use x509_cert::builder::profile::BuilderProfile;
use x509_cert::builder::{Builder, CertificateBuilder};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::SubjectPublicKeyInfo;
use x509_cert::time::Validity;

const ALGO_RSA_PKCS1V15_SHA256: u32 = 0x0103;

// ---------------------------------------------------------------------------
// Cert builder helpers (mirror the v2v3_cert_chain.rs profile).
// ---------------------------------------------------------------------------

struct LineageNodeProfile {
    subject: Name,
    issuer: Name,
}

impl BuilderProfile for LineageNodeProfile {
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

fn build_self_signed_with_key(cn: &str) -> anyhow::Result<(rsa::RsaPrivateKey, Vec<u8>)> {
    use der::Encode;
    use rsa::pkcs1v15::SigningKey;
    use rsa::signature::Keypair;

    let mut rng = rand::rng();
    let sk = RsaPrivateKey::new(&mut rng, 2048)?;
    let signing_key: SigningKey<Sha256> = SigningKey::new(sk.clone());
    let spki = SubjectPublicKeyInfo::from_key(&signing_key.verifying_key())?;
    let name = Name::from_str(&format!("CN={cn}"))?;
    let profile = LineageNodeProfile {
        subject: name.clone(),
        issuer: name,
    };
    let serial = SerialNumber::from(1u32);
    let validity = Validity::from_now(Duration::from_secs(7 * 365 * 24 * 3600))?;
    let builder = CertificateBuilder::new(profile, serial, validity, spki)?;
    let cert: Certificate = builder.build::<_, rsa::pkcs1v15::Signature>(&signing_key)?;
    Ok((sk, cert.to_der()?))
}

// ---------------------------------------------------------------------------
// AOSP lineage wire-format encoders.
// ---------------------------------------------------------------------------

fn lp(bytes: &[u8]) -> Vec<u8> {
    let mut v = (bytes.len() as u32).to_le_bytes().to_vec();
    v.extend_from_slice(bytes);
    v
}

/// Build a single lineage node's `signed_data` body:
///   `LP(cert_der) || sig_algo_id(u32)`
fn build_signed_data(cert_der: &[u8], inner_sig_algo_id: u32) -> Vec<u8> {
    let mut sd = lp(cert_der);
    sd.extend_from_slice(&inner_sig_algo_id.to_le_bytes());
    sd
}

/// Build a single lineage node:
///   `LP(signed_data) || flags(u32) || sig_algo_id(u32) || LP(signature)`
fn build_node(signed_data: &[u8], outer_sig_algo_id: u32, signature: &[u8]) -> Vec<u8> {
    let mut node = lp(signed_data);
    node.extend_from_slice(&0u32.to_le_bytes()); // flags
    node.extend_from_slice(&outer_sig_algo_id.to_le_bytes());
    node.extend(lp(signature));
    node
}

/// Build the proof-of-rotation attribute VALUE field:
///   `version(u32=1) || LP(node_0) || LP(node_1) || ...`
fn build_lineage_value(nodes: &[Vec<u8>]) -> Vec<u8> {
    let mut value = 1u32.to_le_bytes().to_vec(); // version
    for node in nodes {
        value.extend(lp(node));
    }
    value
}

/// Sign `data` with `sk` using RSA-PKCS#1v1.5 over SHA-256 (algo_id 0x0103).
fn sign_pkcs1v15_sha256(sk: &RsaPrivateKey, data: &[u8]) -> anyhow::Result<Vec<u8>> {
    let h = Sha256::digest(data);
    let sig = sk.sign(Pkcs1v15Sign::new::<Sha256>(), &h)?;
    Ok(sig)
}

/// Build a two-node lineage: node 0 (root) self-signed; node 1's signature
/// is made by node 0's key over node 1's signed_data. If `tamper` is true,
/// flip a byte in node 1's signature so verification fails.
fn build_two_node_lineage(
    tamper: bool,
) -> anyhow::Result<(Vec<u8>, /*node0_fp*/ String, /*node1_fp*/ String)> {
    let (sk0, cert0) = build_self_signed_with_key("droidsaw-rot-root")?;
    let (_sk1, cert1) = build_self_signed_with_key("droidsaw-rot-leaf")?;

    let sd0 = build_signed_data(&cert0, ALGO_RSA_PKCS1V15_SHA256);
    // Node 0 (root): signature is over its own signed_data per AOSP. In
    // practice the root's signature is typically self-signed but the
    // verifier doesn't check level 0 (there's no prior level). For the
    // fixture we sign with sk0 to keep the wire format honest.
    let sig0 = sign_pkcs1v15_sha256(&sk0, &sd0)?;
    let node0 = build_node(&sd0, ALGO_RSA_PKCS1V15_SHA256, &sig0);

    let sd1 = build_signed_data(&cert1, ALGO_RSA_PKCS1V15_SHA256);
    // Node 1's signature is computed by node 0's key over node 1's
    // signed_data — this is the rotation authorization.
    let mut sig1 = sign_pkcs1v15_sha256(&sk0, &sd1)?;
    if tamper {
        // RSA-2048 signature is 256 bytes; flipping a byte deep in the
        // middle invalidates verification cleanly.
        let n = sig1.len();
        sig1[n - 32] ^= 0xFF;
    }
    let node1 = build_node(&sd1, ALGO_RSA_PKCS1V15_SHA256, &sig1);

    let value = build_lineage_value(&[node0, node1]);
    let fp0: String = Sha256::digest(&cert0)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":");
    let fp1: String = Sha256::digest(&cert1)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":");
    Ok((value, fp0, fp1))
}

// ---------------------------------------------------------------------------
// AOSP v3 signed_data wrapper for parse_v2v3_signers ingestion.
// ---------------------------------------------------------------------------

fn build_v3_signed_data_with_rotation_attr(rotation_attr_value: &[u8]) -> Vec<u8> {
    // signed_data := LP(digests_seq) || LP(certs_seq) || LP(attrs_seq)
    // attrs_seq := LP(attr_0) || ...
    // attr      := id(u32) || value(LP) — wait, brief says id + LP(value).
    // Looking at parse_v2v3_signers in signing.rs:
    //   attrs_seq := LP-sequence of attrs
    //   attr      := id(u32) || value(... — actually reading the code, the
    //   attr_entry is everything inside one LP wrapper, and its first 4
    //   bytes are the id, then the remaining bytes are the value (raw,
    //   not LP-wrapped).
    let mut attr_entry = 0x3ba06f8c_u32.to_le_bytes().to_vec();
    attr_entry.extend_from_slice(rotation_attr_value);

    let mut attrs_seq = Vec::new();
    attrs_seq.extend(lp(&attr_entry));

    let mut sd = Vec::new();
    // digests_seq: empty
    sd.extend_from_slice(&0u32.to_le_bytes());
    // certs_seq: empty
    sd.extend_from_slice(&0u32.to_le_bytes());
    // v3 has min_sdk/max_sdk (u32 each) BEFORE attrs_seq.
    sd.extend_from_slice(&0u32.to_le_bytes()); // min_sdk
    sd.extend_from_slice(&0u32.to_le_bytes()); // max_sdk
    // attrs_seq
    sd.extend_from_slice(&(attrs_seq.len() as u32).to_le_bytes());
    sd.extend_from_slice(&attrs_seq);
    sd
}

fn build_v3_signer(signed_data: &[u8]) -> Vec<u8> {
    let mut signer = Vec::new();
    signer.extend(lp(signed_data));
    // For v3, signatures sequence sits AFTER min_sdk/max_sdk extra fields.
    // Those extras are inside signed_data; the outer signer layout is:
    //   signer := LP(signed_data) || LP(signatures) || LP(public_key)
    signer.extend_from_slice(&0u32.to_le_bytes()); // signatures: empty
    signer.extend_from_slice(&0u32.to_le_bytes()); // public_key: empty
    signer
}

fn build_v3_signers_seq(signer: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(lp(signer));
    out
}

fn parse_via_public_api(rotation_attr_value: &[u8]) -> Option<RotationLineageVerification> {
    let signed_data = build_v3_signed_data_with_rotation_attr(rotation_attr_value);
    let signer = build_v3_signer(&signed_data);
    let signers_seq = build_v3_signers_seq(&signer);
    let mut wrapped = Vec::new();
    wrapped.extend(lp(&signers_seq));
    let signers = droidsaw_apk::signing::__fuzz_parse_v2v3_signers_v3(&wrapped);
    signers.into_iter().next()?.rotation_lineage_verification
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn intact_two_node_lineage_verifies() -> anyhow::Result<()> {
    let (value, _fp0, _fp1) = build_two_node_lineage(/* tamper */ false)?;
    match parse_via_public_api(&value) {
        Some(RotationLineageVerification::Verified(verified)) => {
            let claims = verified.get();
            assert_eq!(claims.node_count, 2);
        }
        other => panic!("expected Verified, got {other:?}"),
    }
    Ok(())
}

#[test]
fn tampered_two_node_lineage_breaks_at_level_1() -> anyhow::Result<()> {
    let (value, _fp0, _fp1) = build_two_node_lineage(/* tamper */ true)?;
    match parse_via_public_api(&value) {
        Some(RotationLineageVerification::Broken {
            at_level,
            reason,
            node_count,
        }) => {
            assert_eq!(at_level, 1);
            assert_eq!(node_count, 2);
            assert!(
                matches!(reason, InvalidReason::VerificationFailed),
                "expected VerificationFailed, got {reason:?}"
            );
        }
        other => panic!("expected Broken at level 1, got {other:?}"),
    }
    Ok(())
}

#[test]
fn broken_rotation_emits_critical_finding_via_security_findings() -> anyhow::Result<()> {
    let (value, _fp0, _fp1) = build_two_node_lineage(/* tamper */ true)?;
    let signed_data = build_v3_signed_data_with_rotation_attr(&value);
    let signer = build_v3_signer(&signed_data);
    let signers_seq = build_v3_signers_seq(&signer);
    let mut wrapped = Vec::new();
    wrapped.extend(lp(&signers_seq));
    let signers = droidsaw_apk::signing::__fuzz_parse_v2v3_signers_v3(&wrapped);
    assert_eq!(signers.len(), 1);

    let mut info = SigningInfo::default();
    info.signers = signers;
    info.v3_present = true;

    let findings = info.security_findings();
    let broken: Vec<_> = findings
        .iter()
        .filter(|f| f.id == "V3_ROTATION_HOP_BROKEN")
        .collect();
    assert_eq!(
        broken.len(),
        1,
        "expected exactly one V3_ROTATION_HOP_BROKEN, got findings={:?}",
        findings.iter().map(|f| f.id.as_str()).collect::<Vec<_>>()
    );
    let f = broken[0];
    assert_eq!(f.severity, droidsaw_apk::manifest::Severity::Critical);
    assert_eq!(f.cwe, Some(347));
    Ok(())
}
