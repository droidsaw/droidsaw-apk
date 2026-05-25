//! v2/v3 APK Signature Block certificates-sequence chain verification per
//! RFC 5280 §4.1.1.3.
//!
//! The v2/v3 `certificates` field is a length-prefixed SEQUENCE-OF
//! certificate DERs. Previously droidsaw computed only the SHA-256
//! fingerprint of the FIRST cert and silently dropped any trailing certs;
//! this gate walks the full sequence and verifies each parent → child hop's
//! signature under the parent's public key. Single-cert chains are the
//! common case (APK signing has no PKI root — fingerprint pin is the
//! anchor) and emit no chain-related finding.
//!
//! These tests exercise the walker primitive directly (without going
//! through the APK pipeline) so we can isolate chain-verify correctness
//! from the surrounding signer / digest / source-stamp logic.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    clippy::cast_possible_wrap,
    reason = "Test fixture synthesis: byte-encoding hand-rolled wire structures from small literal sizes; truncation/sign are deliberately bounded by the test author's chosen constants."
)]

use base64::Engine as _;
use droidsaw_apk::signing::{CertChainVerification, InvalidReason, MAX_CERT_CHAIN_LEN};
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
// Helpers: build a chain of N RSA-2048 certs where cert[i+1] is signed
// by cert[i]'s key (so the chain is cryptographically valid).
// ---------------------------------------------------------------------------

fn _b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// Builder profile that lets us pick subject AND issuer DNs separately.
/// For a self-signed leaf the two are equal; for an intermediate signed
/// by a parent, the subject is the cert holder's DN and the issuer is
/// the parent's subject DN.
struct ChainNodeProfile {
    subject: Name,
    issuer: Name,
}

impl BuilderProfile for ChainNodeProfile {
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

/// Build a single RSA-2048 self-signed cert with the given CN.
fn build_self_signed(cn: &str) -> anyhow::Result<(rsa::RsaPrivateKey, Vec<u8>)> {
    use der::Encode;
    use rsa::RsaPrivateKey;
    use rsa::pkcs1v15::SigningKey;
    use rsa::signature::Keypair;
    use sha2::Sha256;

    let mut rng = rand::rng();
    let sk = RsaPrivateKey::new(&mut rng, 2048)?;
    let signing_key: SigningKey<Sha256> = SigningKey::new(sk.clone());
    let spki = SubjectPublicKeyInfo::from_key(&signing_key.verifying_key())?;
    let name = Name::from_str(&format!("CN={cn}"))?;
    let profile = ChainNodeProfile {
        subject: name.clone(),
        issuer: name,
    };
    let serial = SerialNumber::from(1u32);
    let validity = Validity::from_now(Duration::from_secs(7 * 365 * 24 * 3600))?;
    let builder = CertificateBuilder::new(profile, serial, validity, spki)?;
    let cert: Certificate = builder.build::<_, rsa::pkcs1v15::Signature>(&signing_key)?;
    Ok((sk, cert.to_der()?))
}

/// Build a child cert with the given subject CN whose signature is
/// produced by the parent's signing key. Returns the child's own private
/// key and DER. Issuer DN is set to `parent_cn` to mirror how a real
/// CA-signed cert advertises its issuer.
fn build_child_signed_by(
    parent_sk: &rsa::RsaPrivateKey,
    parent_cn: &str,
    child_cn: &str,
) -> anyhow::Result<(rsa::RsaPrivateKey, Vec<u8>)> {
    use der::Encode;
    use rsa::RsaPrivateKey;
    use rsa::pkcs1v15::SigningKey;
    use rsa::signature::Keypair;
    use sha2::Sha256;

    let mut rng = rand::rng();
    let child_sk = RsaPrivateKey::new(&mut rng, 2048)?;
    let child_verifying: SigningKey<Sha256> = SigningKey::new(child_sk.clone());
    let child_spki = SubjectPublicKeyInfo::from_key(&child_verifying.verifying_key())?;
    let subject = Name::from_str(&format!("CN={child_cn}"))?;
    let issuer = Name::from_str(&format!("CN={parent_cn}"))?;
    let profile = ChainNodeProfile { subject, issuer };
    let serial = SerialNumber::from(2u32);
    let validity = Validity::from_now(Duration::from_secs(7 * 365 * 24 * 3600))?;
    // Use the PARENT's key to sign the child cert.
    let parent_signing: SigningKey<Sha256> = SigningKey::new(parent_sk.clone());
    let builder = CertificateBuilder::new(profile, serial, validity, child_spki)?;
    let cert: Certificate = builder.build::<_, rsa::pkcs1v15::Signature>(&parent_signing)?;
    Ok((child_sk, cert.to_der()?))
}

/// Encode `certs` as the AOSP v2/v3 `certificates` sequence body: each
/// cert DER wrapped in a u32-LE length prefix, concatenated. Returns the
/// raw body bytes (the caller's outer SEQUENCE wrapper is the caller's
/// responsibility — but the walker takes the body directly).
fn encode_lp_sequence(certs: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for cert in certs {
        let len = cert.len() as u32;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(cert);
    }
    out
}

// Exercise verify_v2v3_cert_chain via the public re-export. Since the
// walker function isn't part of the public API, route tests through
// __fuzz_parse_v2v3_signers or build the test via the full APK pipeline.
// However for unit testing the walker directly, we use a feature-gated
// re-export. Here we use a public helper alias.
//
// Approach: build a fake signed_data sequence that parse_v2v3_signers
// can decode, then read back the resulting SignerInfo.cert_chain_verification.

/// Wrap a length-prefixed `certs_seq_body` into a minimal v2 signed_data:
///   signed_data := LP(digests_seq) || LP(certs_seq) || LP(attrs_seq)
///   digests_seq, attrs_seq empty.
fn build_signed_data_with_certs(certs_seq_body: &[u8]) -> Vec<u8> {
    let mut sd = Vec::new();
    // digests_seq: empty (LP of 0)
    sd.extend_from_slice(&0u32.to_le_bytes());
    // certs_seq
    sd.extend_from_slice(&(certs_seq_body.len() as u32).to_le_bytes());
    sd.extend_from_slice(certs_seq_body);
    // attrs_seq: empty
    sd.extend_from_slice(&0u32.to_le_bytes());
    sd
}

/// Wrap a signed_data into a minimal v2 signer:
///   signer := LP(signed_data) || LP(signatures) || LP(public_key)
/// signatures, public_key empty.
fn build_signer(signed_data: &[u8]) -> Vec<u8> {
    let mut sig = Vec::new();
    sig.extend_from_slice(&(signed_data.len() as u32).to_le_bytes());
    sig.extend_from_slice(signed_data);
    // signatures: empty
    sig.extend_from_slice(&0u32.to_le_bytes());
    // public_key: empty
    sig.extend_from_slice(&0u32.to_le_bytes());
    sig
}

/// Wrap a signer into the top-level signers sequence body:
///   data := LP(signer)
fn build_signers_seq(signer: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(signer.len() as u32).to_le_bytes());
    out.extend_from_slice(signer);
    out
}

/// Run `__fuzz_parse_v2v3_signers` on a synthesized signers sequence and
/// return the first signer's cert_chain_verification.
fn chain_verdict(certs: &[&[u8]]) -> Option<CertChainVerification> {
    let certs_seq = encode_lp_sequence(certs);
    let signed_data = build_signed_data_with_certs(&certs_seq);
    let signer = build_signer(&signed_data);
    let signers_seq = build_signers_seq(&signer);
    // Outer LP wrap (parse_v2v3_signers expects LP-wrapped signers seq).
    let mut wrapped = Vec::new();
    wrapped.extend_from_slice(&(signers_seq.len() as u32).to_le_bytes());
    wrapped.extend_from_slice(&signers_seq);
    let signers = droidsaw_apk::signing::__fuzz_parse_v2v3_signers(&wrapped);
    signers.into_iter().next()?.cert_chain_verification
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn single_cert_chain_emits_single_cert_verdict() -> anyhow::Result<()> {
    let (_sk, cert_der) = build_self_signed("droidsaw-chain-leaf")?;
    let verdict = chain_verdict(&[cert_der.as_slice()]);
    assert_eq!(verdict, Some(CertChainVerification::SingleCert));
    Ok(())
}

#[test]
fn two_cert_intact_chain_verifies() -> anyhow::Result<()> {
    let (parent_sk, parent_der) = build_self_signed("droidsaw-chain-root")?;
    let (_child_sk, child_der) =
        build_child_signed_by(&parent_sk, "droidsaw-chain-root", "droidsaw-chain-leaf")?;
    let verdict = chain_verdict(&[parent_der.as_slice(), child_der.as_slice()]);
    match verdict {
        Some(CertChainVerification::Verified(verified)) => {
            assert_eq!(verified.get().chain_length, 2);
        }
        other => panic!("expected Verified(chain_length=2), got {other:?}"),
    }
    Ok(())
}

#[test]
fn two_cert_broken_chain_emits_chain_break_at_child_level() -> anyhow::Result<()> {
    let (parent_sk, parent_der) = build_self_signed("droidsaw-chain-root")?;
    let (_child_sk, mut child_der) =
        build_child_signed_by(&parent_sk, "droidsaw-chain-root", "droidsaw-chain-leaf")?;
    // Tamper a byte deep in the child cert's signature so it no longer
    // verifies under the parent's pubkey.
    let n = child_der.len();
    assert!(n >= 50);
    child_der[n - 50] ^= 0xFF;
    let verdict = chain_verdict(&[parent_der.as_slice(), child_der.as_slice()]);
    match verdict {
        Some(CertChainVerification::Broken {
            at_level,
            reason,
            chain_length,
        }) => {
            assert_eq!(at_level, 1, "child is at level 1");
            assert_eq!(chain_length, 2);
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
fn chain_break_emits_critical_finding_via_security_findings() -> anyhow::Result<()> {
    // End-to-end through security_findings to confirm Finding emit path.
    // Build a 2-cert chain with a broken child signature, route through
    // __fuzz_parse_v2v3_signers, construct a SigningInfo manually for
    // the Findings call.
    let (parent_sk, parent_der) = build_self_signed("droidsaw-chain-root")?;
    let (_child_sk, mut child_der) =
        build_child_signed_by(&parent_sk, "droidsaw-chain-root", "droidsaw-chain-leaf")?;
    let n = child_der.len();
    child_der[n - 50] ^= 0xFF;

    let certs_seq = encode_lp_sequence(&[parent_der.as_slice(), child_der.as_slice()]);
    let signed_data = build_signed_data_with_certs(&certs_seq);
    let signer = build_signer(&signed_data);
    let signers_seq = build_signers_seq(&signer);
    let mut wrapped = Vec::new();
    wrapped.extend_from_slice(&(signers_seq.len() as u32).to_le_bytes());
    wrapped.extend_from_slice(&signers_seq);
    let signers = droidsaw_apk::signing::__fuzz_parse_v2v3_signers(&wrapped);
    assert_eq!(signers.len(), 1);

    let mut info = droidsaw_apk::signing::SigningInfo::default();
    info.signers = signers;
    info.v2_present = true;

    let findings = info.security_findings();
    let cert_break: Vec<_> = findings
        .iter()
        .filter(|f| f.id == "CERT_CHAIN_BREAK")
        .collect();
    assert_eq!(
        cert_break.len(),
        1,
        "expected exactly one CERT_CHAIN_BREAK, got findings={:?}",
        findings.iter().map(|f| f.id.as_str()).collect::<Vec<_>>()
    );
    let f = cert_break[0];
    assert_eq!(f.severity, droidsaw_apk::manifest::Severity::Critical);
    assert_eq!(f.cwe, Some(347));
    Ok(())
}

#[test]
fn truncated_chain_at_max_len_emits_truncated_verdict() -> anyhow::Result<()> {
    // Build MAX_CERT_CHAIN_LEN + 1 synthetic certs. Each cert is a tiny
    // valid DER stub — we only care about depth-cap behavior, not
    // signature validity (the walker stops before verifying).
    //
    // Smallest valid Certificate DER recognized by Certificate::from_der
    // is non-trivial; instead we build CHAIN_LEN+1 copies of a real
    // self-signed cert and confirm the walker returns Truncated.
    let (_sk, cert_der) = build_self_signed("trunc")?;
    let cert_refs: Vec<&[u8]> = (0..=MAX_CERT_CHAIN_LEN).map(|_| cert_der.as_slice()).collect();
    let verdict = chain_verdict(&cert_refs);
    match verdict {
        Some(CertChainVerification::Truncated { observed }) => {
            assert_eq!(observed as usize, MAX_CERT_CHAIN_LEN);
        }
        other => panic!("expected Truncated at MAX_CERT_CHAIN_LEN, got {other:?}"),
    }
    Ok(())
}
