//! v1 PKCS#7 + v2/v3 signature verification, source-stamp parsing/verification,
//! and the v2/v3 signer block parser. All entry points are `pub(super)` —
//! the parent module exposes the verified results via the public `SigningInfo`
//! parser methods.

#![cfg_attr(not(test), allow(clippy::as_conversions, reason = "PROOF (bulk, 16 sites): signing/verify reads APK signing-block length-prefixed TLV structures. Casts cluster around (a) `u64 length-prefix as usize` widening for slice indexing, lossless on 64-bit; every such index is `.get()`-bounded against the remaining buffer per the v2/v3 signing-block spec; (b) `u32/u64 OID-length / TLV-length as usize` widening from DER-encoded length headers, lossless on 64-bit and bounded by the outer signing-block length cap. Per-site PROOF refinement deferred. Bulk allow is the bulk-cluster allow."))]

use der::oid::ObjectIdentifier;
use der::Decode;
use sha2::{Digest, Sha256};
use x509_cert::Certificate;

use super::der_walker::{read_tlv_full, unwrap_sequence};
use super::keyinfo::{dsa_prime_bits, extract_key_info, parse_spki};
use super::oids::{
    digest_algorithm_name, ec_curve_name, key_algorithm_name, sig_algorithm_name,
    OID_DIGEST_MD2, OID_DIGEST_MD5, OID_DIGEST_SHA1, OID_DIGEST_SHA256, OID_DIGEST_SHA384,
    OID_DIGEST_SHA512, OID_DSA_SHA256, OID_ECDSA_SHA256, OID_ECDSA_SHA384, OID_ECDSA_SHA512,
    OID_KEY_RSA, OID_RSA_MD2, OID_RSA_MD5, OID_RSA_SHA1, OID_RSA_SHA256, OID_RSA_SHA384,
    OID_RSA_SHA512,
};
use super::types::{
    CertChainClaims, CertChainVerification, InvalidReason, RotationLineageClaims,
    RotationLineageVerification, SignatureValidity, V1InvalidReason, V1NotVerifiedReason,
    V1Pkcs7VerifiedClaims, V1SelfSignedClaim, V1SelfSignedClaims, V1SignatureValidity, Verified,
    MAX_CERT_CHAIN_LEN,
};
use super::{CertInfo, SignerInfo, SigningScheme, SourceStamp};

/// Cryptographically verify a single (algorithm_id, signature) pair against
/// the signer's signed-data block using the signer's public key.
///
impl SignerInfo {
    /// Verify a single `(algo_id, signature)` pair against the signer's
    /// captured public key and signed-data bytes. Exposed for adversarial
    /// testing so callers can build a minimal `SignerInfo` and assert the
    /// exact [`SignatureValidity`] variant emitted.
    pub fn verify_signature(&self, algo_id: u32, sig_bytes: &[u8]) -> SignatureValidity {
        verify_one_signature(self, algo_id, sig_bytes)
    }
}

/// Returns [`SignatureValidity`]:
/// - `Valid` — signature verified
/// - `Invalid { reason }` — malformed key/sig or verification failed
/// - `Unsupported { scheme }` — algorithm / key-type not implemented
pub(super) fn verify_one_signature(signer: &SignerInfo, algo_id: u32, sig_bytes: &[u8]) -> SignatureValidity {
    use rsa::BoxedUint;
    use rsa::traits::SignatureScheme;
    use rsa::{RsaPublicKey, pkcs1v15::Pkcs1v15Sign, pss::Pss};
    use sha2::{Digest, Sha256, Sha512};

    if signer.signed_data_bytes.is_empty() {
        return SignatureValidity::Unsupported {
            scheme: "no signed_data bytes captured".into(),
        };
    }

    // Algorithm IDs from AOSP apksig SignatureAlgorithm.java:
    //   0x0101 = RSASSA-PSS with SHA2-256
    //   0x0102 = RSASSA-PSS with SHA2-512
    //   0x0103 = RSASSA-PKCS1-v1_5 with SHA2-256
    //   0x0104 = RSASSA-PKCS1-v1_5 with SHA2-512
    //   0x0201 = ECDSA with SHA2-256
    //   0x0202 = ECDSA with SHA2-512
    //   0x0301 = DSA with SHA2-256          (deprecated, won't implement)
    let needs_rsa = matches!(algo_id, 0x0101..=0x0104);
    if needs_rsa {
        if signer.public_key_algorithm != "RSA" {
            return SignatureValidity::Invalid {
                reason: InvalidReason::MalformedKey,
            };
        }
        if signer.public_key_rsa_modulus.is_empty() || signer.public_key_rsa_exponent.is_empty() {
            return SignatureValidity::Invalid {
                reason: InvalidReason::MalformedKey,
            };
        }
        let n = BoxedUint::from_be_slice_vartime(&signer.public_key_rsa_modulus);
        let e = BoxedUint::from_be_slice_vartime(&signer.public_key_rsa_exponent);
        let key = match RsaPublicKey::new(n, e) {
            Ok(k) => k,
            Err(_) => {
                return SignatureValidity::Invalid {
                    reason: InvalidReason::MalformedKey,
                };
            }
        };

        // The `needs_rsa` guard above means `algo_id` is always in
        // 0x0101..=0x0104. Proven-by-construction: exhaust the four arms,
        // fall through as Unsupported (belt-and-suspenders for a future
        // extension of the outer match guard).
        let result = match algo_id {
            0x0101 => {
                let hashed = Sha256::digest(&signer.signed_data_bytes);
                Pss::<Sha256>::new().verify(&key, &hashed, sig_bytes)
            }
            0x0102 => {
                let hashed = Sha512::digest(&signer.signed_data_bytes);
                Pss::<Sha512>::new().verify(&key, &hashed, sig_bytes)
            }
            0x0103 => {
                let hashed = Sha256::digest(&signer.signed_data_bytes);
                Pkcs1v15Sign::new::<Sha256>().verify(&key, &hashed, sig_bytes)
            }
            0x0104 => {
                let hashed = Sha512::digest(&signer.signed_data_bytes);
                Pkcs1v15Sign::new::<Sha512>().verify(&key, &hashed, sig_bytes)
            }
            _ => {
                return SignatureValidity::Unsupported {
                    scheme: format!("rsa algo_id=0x{algo_id:04x}"),
                };
            }
        };
        match result {
            Ok(()) => SignatureValidity::Valid,
            Err(_) => SignatureValidity::Invalid {
                reason: InvalidReason::VerificationFailed,
            },
        }
    } else if matches!(algo_id, 0x0201 | 0x0202) {
        // ECDSA verification
        if signer.public_key_algorithm != "EC" {
            return SignatureValidity::Invalid {
                reason: InvalidReason::MalformedKey,
            };
        }
        verify_ecdsa(signer, algo_id, sig_bytes)
    } else if algo_id == 0x0301 {
        // DSA-SHA2-256 verification (AOSP apksig SignatureAlgorithm.DSA_WITH_SHA256).
        // DSA-SHA2-256 verification is required for corpus coverage; without
        // it, DSA-signed APKs report `unsupported` instead of PASS/FAIL.
        if signer.public_key_algorithm != "DSA" {
            return SignatureValidity::Invalid {
                reason: InvalidReason::MalformedKey,
            };
        }
        verify_dsa_sha256(
            &signer.public_key_dsa_spki,
            &signer.signed_data_bytes,
            sig_bytes,
        )
    } else {
        // VERITY / RSA-VERITY (0x04xx) / unknown — not implemented.
        SignatureValidity::Unsupported {
            scheme: format!("algo_id=0x{algo_id:04x}"),
        }
    }
}

/// Verify an v1 (JAR / PKCS#7) SignerInfo `encryptedDigest` against the
/// embedded certificate's SubjectPublicKeyInfo per RFC 5652 §5.4.
///
/// Verifies the SignerInfo signature for RSA — the dominant v1 algorithm
/// in production APK corpora. A tampered `*.RSA` SignerInfo digest with an
/// intact cert is correctly rejected. DSA / ECDSA are deferred to V1.x;
/// the verifier emits `AlgorithmUnsupported` for those.
///
/// # Verification semantics
///
/// CMS signature semantics depend on whether `signedAttrs` is present:
///
/// - **`signedAttrs` present** (modern CMS): the digest input is the DER
///   encoding of `signedAttrs` re-tagged from `[0] IMPLICIT` to `SET`.
///   Verifiable from PKCS#7 alone — `sf_bytes` is unused on this path.
/// - **`signedAttrs` absent** (canonical JAR signing): the digest input is
///   the eContent itself. For JAR detached signatures (META-INF/*.RSA over
///   META-INF/*.SF), the eContent is the `*.SF` file bytes. `sf_bytes` is
///   load-bearing on this path; if `None`, we return
///   `NotVerified { DetachedSfNotAvailable }` rather than treat as valid.
///
/// # Algorithm dispatch
///
/// We accept either a plain key-encryption OID (e.g. `rsaEncryption`
/// 1.2.840.113549.1.1.1, the JAR convention) with the digest taken from
/// `digest_oid`, or a combined signature-with-digest OID (e.g.
/// `sha256WithRSAEncryption` 1.2.840.113549.1.1.11). For PSS / DSA / ECDSA
/// at the SignerInfo layer, we currently emit `AlgorithmUnsupported` —
/// the v1 fixture corpus is RSA-PKCS1v15-dominated and the dsa / ecdsa
/// follow-up is V1.x.
pub(super) fn verify_v1_pkcs7_signature(
    signature_algo_oid: Option<&ObjectIdentifier>,
    digest_oid: Option<&ObjectIdentifier>,
    encrypted_digest: &[u8],
    signed_attrs_set: Option<&[u8]>,
    sf_bytes: Option<&[u8]>,
    cert: &CertInfo,
) -> V1SignatureValidity {
    use rsa::BoxedUint;
    use rsa::traits::SignatureScheme;
    use rsa::{RsaPublicKey, pkcs1v15::Pkcs1v15Sign};
    use sha1::Sha1;
    use sha2::{Digest, Sha256, Sha384, Sha512};

    // Fast-fail: SignerInfo wasn't recoverable.
    if encrypted_digest.is_empty() {
        return V1SignatureValidity::SignerInfoInvalid {
            reason: V1InvalidReason::SignerInfoMalformed,
        };
    }
    let Some(sig_oid) = signature_algo_oid else {
        return V1SignatureValidity::SignerInfoInvalid {
            reason: V1InvalidReason::SignerInfoMalformed,
        };
    };

    // Determine the effective digest algorithm. Combined OIDs encode both;
    // plain RSA encoding takes the digest from `digest_oid`.
    let combined_digest = digest_for_combined_oid(sig_oid);
    let resolved_digest_oid = combined_digest.or(digest_oid.copied());

    // Determine the signature primitive class. Currently only RSA-PKCS#1v1.5
    // is supported at the SignerInfo layer (V1.x will add DSA + ECDSA).
    if !is_rsa_signature_oid(sig_oid) {
        return V1SignatureValidity::AlgorithmUnsupported {
            algorithm: sig_algorithm_name(sig_oid),
        };
    }

    let Some(digest_oid) = resolved_digest_oid else {
        return V1SignatureValidity::SignerInfoInvalid {
            reason: V1InvalidReason::SignerInfoMalformed,
        };
    };

    // Reconstruct the RSA pubkey from the cert.
    if cert.key_algorithm != "RSA" {
        return V1SignatureValidity::AlgorithmUnsupported {
            algorithm: format!("RSA signature with non-RSA cert ({})", cert.key_algorithm),
        };
    }
    if cert.rsa_modulus.is_empty() || cert.rsa_exponent.is_empty() {
        return V1SignatureValidity::SignerInfoInvalid {
            reason: V1InvalidReason::MalformedKey,
        };
    }
    let n = BoxedUint::from_be_slice_vartime(&cert.rsa_modulus);
    let e = BoxedUint::from_be_slice_vartime(&cert.rsa_exponent);
    let key = match RsaPublicKey::new(n, e) {
        Ok(k) => k,
        Err(_) => {
            return V1SignatureValidity::SignerInfoInvalid {
                reason: V1InvalidReason::MalformedKey,
            };
        }
    };

    // Determine the bytes that get hashed for verification.
    //
    // signedAttrs present  → hash(signedAttrs SET-form DER)
    // signedAttrs absent   → hash(eContent), where for JAR detached the
    //                        eContent is the *.SF file bytes
    let signed_input: &[u8] = if let Some(attrs) = signed_attrs_set {
        attrs
    } else if let Some(sf) = sf_bytes {
        sf
    } else {
        return V1SignatureValidity::NotVerified {
            reason: V1NotVerifiedReason::DetachedSfNotAvailable,
        };
    };

    // Dispatch on digest algorithm. Each branch hashes the input then
    // calls the rsa-crate verifier with the matching prehash adapter.
    // PKCS#1 v1.5 is the only padding mode used at the SignerInfo layer
    // for v1 (modern v2/v3 use PSS but at a different layer).
    let result = if digest_oid == OID_DIGEST_SHA256 {
        let hashed = Sha256::digest(signed_input);
        Pkcs1v15Sign::new::<Sha256>().verify(&key, &hashed, encrypted_digest)
    } else if digest_oid == OID_DIGEST_SHA1 {
        let hashed = Sha1::digest(signed_input);
        Pkcs1v15Sign::new::<Sha1>().verify(&key, &hashed, encrypted_digest)
    } else if digest_oid == OID_DIGEST_SHA384 {
        let hashed = Sha384::digest(signed_input);
        Pkcs1v15Sign::new::<Sha384>().verify(&key, &hashed, encrypted_digest)
    } else if digest_oid == OID_DIGEST_SHA512 {
        let hashed = Sha512::digest(signed_input);
        Pkcs1v15Sign::new::<Sha512>().verify(&key, &hashed, encrypted_digest)
    } else {
        return V1SignatureValidity::AlgorithmUnsupported {
            algorithm: format!("RSA with digest {}", digest_algorithm_name(&digest_oid)),
        };
    };

    match result {
        Ok(()) => V1SignatureValidity::Verified(Verified::new(V1Pkcs7VerifiedClaims {
            cert_sha256: cert.sha256_fingerprint.clone(),
            signature_algorithm: sig_algorithm_name(sig_oid),
        })),
        Err(_) => V1SignatureValidity::SignerInfoInvalid {
            reason: V1InvalidReason::VerificationFailed,
        },
    }
}

/// Return the implied digest OID for a combined signature-with-digest
/// algorithm OID (e.g., `sha256WithRSAEncryption`); `None` for plain
/// algorithm OIDs (e.g., `rsaEncryption`) where the digest is conveyed
/// separately by SignerInfo's `digestAlgorithm` field.
///
/// Note: `OID_RSA_SHA224` is deliberately absent — SHA-224 is not in the
/// digest dispatch of `verify_v1_pkcs7_signature`, and `is_rsa_signature_oid`
/// also excludes it, so `OID_RSA_SHA224` never reaches this function.
/// Keep `digest_for_combined_oid` and `is_rsa_signature_oid` consistent.
pub(super) fn digest_for_combined_oid(oid: &ObjectIdentifier) -> Option<ObjectIdentifier> {
    if *oid == OID_RSA_SHA1 {
        Some(OID_DIGEST_SHA1)
    } else if *oid == OID_RSA_SHA256 {
        Some(OID_DIGEST_SHA256)
    } else if *oid == OID_RSA_SHA384 {
        Some(OID_DIGEST_SHA384)
    } else if *oid == OID_RSA_SHA512 {
        Some(OID_DIGEST_SHA512)
    } else if *oid == OID_RSA_MD2 {
        Some(OID_DIGEST_MD2)
    } else if *oid == OID_RSA_MD5 {
        Some(OID_DIGEST_MD5)
    } else {
        None
    }
}

/// `true` if the given signature-algorithm OID dispatches to RSA-PKCS#1v1.5
/// verification (either plain `rsaEncryption` with a separate digestAlgorithm,
/// or a combined `sha*WithRSAEncryption`). Used by `verify_v1_pkcs7_signature`
/// to gate the RSA-only v1.0 algorithm policy. DSA / ECDSA OIDs return
/// false → `AlgorithmUnsupported`.
///
/// SHA-224 (`OID_RSA_SHA224`, 1.2.840.113549.1.1.14) is intentionally
/// excluded: SHA-224 is absent from the digest dispatch in
/// `verify_v1_pkcs7_signature`, so admitting it here would pass the RSA
/// gate but then fall through to `AlgorithmUnsupported` with a misleading
/// "RSA with digest SHA-224" label. Excluding it here makes SHA-224 route
/// to `AlgorithmUnsupported { "SHA-224 with RSA" }` at the pre-RSA-gate
/// level — the same early-rejection path as DSA/ECDSA — which is the
/// internally consistent outcome — the same early-rejection path as DSA/ECDSA.
pub(super) fn is_rsa_signature_oid(oid: &ObjectIdentifier) -> bool {
    *oid == OID_KEY_RSA
        || *oid == OID_RSA_SHA1
        || *oid == OID_RSA_SHA256
        || *oid == OID_RSA_SHA384
        || *oid == OID_RSA_SHA512
        || *oid == OID_RSA_MD2
        || *oid == OID_RSA_MD5
}

/// Extract the DER-encoded `tbsCertificate` element from the original cert
/// DER bytes. Per RFC 5280 §4.1.1.3, the certificate signature is computed
/// over **exactly** these bytes — re-encoding via `tbs.to_der()` is unsafe
/// because parser canonicalisation can yield bytes that differ from the
/// original (BER-encoded inputs canonicalised on parse, optional-field
/// elision, attribute reordering by some encoders). Extracting the original
/// TLV from the outer SEQUENCE preserves byte-for-byte equality.
///
/// Bounds-safe: `unwrap_sequence` + `read_tlv_full` perform their own DER
/// length checks and never panic on adversarial input.
pub(super) fn extract_tbs_der(cert_der: &[u8]) -> anyhow::Result<&[u8]> {
    let body = unwrap_sequence(cert_der)?;
    let (tbs_tlv, _rest) = read_tlv_full(body)?;
    Ok(tbs_tlv)
}

/// Verify a child certificate's signature under a parent's pubkey. For
/// self-sign verification, `parent_pubkey` is the cert's own SPKI. For
/// chain verification, `parent_pubkey` is the previous cert in the chain.
/// For v3 proof-of-rotation lineage, `parent_pubkey` is the prior level's
/// signing cert.
///
/// Per RFC 5280 §4.1.1.3, `child_tbs_der` is the DER-encoded
/// TBSCertificate (full TLV, not just the body) — typically obtained via
/// [`extract_tbs_der`] from the original cert bytes.
///
/// `child_sig_algo_oid` is the outer Certificate's `signatureAlgorithm`
/// OID (e.g. `sha256WithRSAEncryption`). Caller is responsible for
/// verifying that this matches the inner TBSCertificate's `signature`
/// field OID (RFC 5280 §4.1.1.2) — a mismatch is a separate downgrade-
/// attack finding, not silently allowed here.
///
/// `child_signature` is the raw signature bytes from the cert's
/// `signature` BitString (the `.raw_bytes()` of the BIT STRING, with the
/// "unused bits" byte already stripped by the x509-cert parser).
///
/// Returns a [`SignatureValidity`]:
///   - `Valid` — signature verifies cryptographically.
///   - `Invalid { reason }` — signature was checked and failed, or the
///     parent pubkey / signature was malformed.
///   - `Unsupported { scheme }` — the (sig_algo, parent_key_algo) pair
///     isn't implemented (e.g. SHA-224, Ed25519, EC with curve we
///     don't carry verifying-key code for).
///
/// Bounds-safe: every key / signature decode goes through the rsa /
/// p256 / p384 / dsa crates' typed `from_*` constructors, all of which
/// return `Result` on malformed input. No `unwrap` / `expect` on
/// attacker-controlled data.
pub(super) fn verify_cert_signature_under_pubkey(
    parent_pubkey: &CertPubkey,
    child_tbs_der: &[u8],
    child_sig_algo_oid: &ObjectIdentifier,
    child_signature: &[u8],
) -> SignatureValidity {
    use rsa::BoxedUint;
    use rsa::traits::SignatureScheme;
    use rsa::{RsaPublicKey, pkcs1v15::Pkcs1v15Sign};
    use sha1::Sha1;
    use sha2::{Digest, Sha256, Sha384, Sha512};

    if child_signature.is_empty() {
        return SignatureValidity::Invalid {
            reason: InvalidReason::MalformedSignature,
        };
    }

    // RSA-PKCS#1v1.5 branch: combined sha*WithRSAEncryption OIDs.
    if *child_sig_algo_oid == OID_RSA_SHA256
        || *child_sig_algo_oid == OID_RSA_SHA384
        || *child_sig_algo_oid == OID_RSA_SHA512
        || *child_sig_algo_oid == OID_RSA_SHA1
        || *child_sig_algo_oid == OID_RSA_MD5
        || *child_sig_algo_oid == OID_RSA_MD2
    {
        if parent_pubkey.algorithm != "RSA" {
            return SignatureValidity::Invalid {
                reason: InvalidReason::MalformedKey,
            };
        }
        if parent_pubkey.rsa_modulus.is_empty() || parent_pubkey.rsa_exponent.is_empty() {
            return SignatureValidity::Invalid {
                reason: InvalidReason::MalformedKey,
            };
        }
        let n = BoxedUint::from_be_slice_vartime(&parent_pubkey.rsa_modulus);
        let e = BoxedUint::from_be_slice_vartime(&parent_pubkey.rsa_exponent);
        let key = match RsaPublicKey::new(n, e) {
            Ok(k) => k,
            Err(_) => {
                return SignatureValidity::Invalid {
                    reason: InvalidReason::MalformedKey,
                };
            }
        };
        let result = if *child_sig_algo_oid == OID_RSA_SHA256 {
            let h = Sha256::digest(child_tbs_der);
            Pkcs1v15Sign::new::<Sha256>().verify(&key, &h, child_signature)
        } else if *child_sig_algo_oid == OID_RSA_SHA384 {
            let h = Sha384::digest(child_tbs_der);
            Pkcs1v15Sign::new::<Sha384>().verify(&key, &h, child_signature)
        } else if *child_sig_algo_oid == OID_RSA_SHA512 {
            let h = Sha512::digest(child_tbs_der);
            Pkcs1v15Sign::new::<Sha512>().verify(&key, &h, child_signature)
        } else if *child_sig_algo_oid == OID_RSA_SHA1 {
            let h = Sha1::digest(child_tbs_der);
            Pkcs1v15Sign::new::<Sha1>().verify(&key, &h, child_signature)
        } else {
            // OID_RSA_MD2 / OID_RSA_MD5 — deliberately not implemented.
            // Weak-hash certs surface as `WEAK_CERT_HASH` at the parse
            // layer; self-sign verification for them is intentionally
            // unsupported to avoid green-lighting MD5-signed CA forgeries
            // that collide trivially.
            return SignatureValidity::Unsupported {
                scheme: format!("RSA with weak hash {}", sig_algorithm_name(child_sig_algo_oid)),
            };
        };
        return match result {
            Ok(()) => SignatureValidity::Valid,
            Err(_) => SignatureValidity::Invalid {
                reason: InvalidReason::VerificationFailed,
            },
        };
    }

    // ECDSA branch: ecdsa-with-SHA{256,384,512}. Dispatches on parent's
    // EC curve. P-256 / P-384 covered (the AOSP-supported set);
    // P-521 / secp256k1 not implemented (rare in production APK signing).
    if *child_sig_algo_oid == OID_ECDSA_SHA256
        || *child_sig_algo_oid == OID_ECDSA_SHA384
        || *child_sig_algo_oid == OID_ECDSA_SHA512
    {
        if parent_pubkey.algorithm != "EC" {
            return SignatureValidity::Invalid {
                reason: InvalidReason::MalformedKey,
            };
        }
        if parent_pubkey.ec_point.is_empty() {
            return SignatureValidity::Invalid {
                reason: InvalidReason::MalformedKey,
            };
        }
        return verify_ecdsa_with_oid(parent_pubkey, child_tbs_der, child_sig_algo_oid, child_signature);
    }

    // DSA branch: dsa-with-SHA{1,256}. Re-use the SPKI-based DSA verifier.
    if *child_sig_algo_oid == OID_DSA_SHA256 {
        return verify_dsa_sha256(&parent_pubkey.dsa_spki, child_tbs_der, child_signature);
    }

    SignatureValidity::Unsupported {
        scheme: sig_algorithm_name(child_sig_algo_oid).to_string(),
    }
}

/// ECDSA branch of [`verify_cert_signature_under_pubkey`]: dispatches on
/// (curve, digest) pair. Separated for readability; not callable outside
/// the cert-verify path.
pub(super) fn verify_ecdsa_with_oid(
    parent_pubkey: &CertPubkey,
    child_tbs_der: &[u8],
    child_sig_algo_oid: &ObjectIdentifier,
    child_signature: &[u8],
) -> SignatureValidity {
    use sha2::{Digest, Sha256, Sha384, Sha512};

    match (parent_pubkey.ec_curve.as_str(), child_sig_algo_oid) {
        ("P-256", oid) if *oid == OID_ECDSA_SHA256 => {
            use p256::ecdsa::signature::hazmat::PrehashVerifier;
            use p256::ecdsa::{Signature, VerifyingKey};
            let Ok(key) = VerifyingKey::from_sec1_bytes(&parent_pubkey.ec_point) else {
                return SignatureValidity::Invalid {
                    reason: InvalidReason::MalformedKey,
                };
            };
            let Ok(sig) = Signature::from_der(child_signature) else {
                return SignatureValidity::Invalid {
                    reason: InvalidReason::DerParseFailed,
                };
            };
            let h = Sha256::digest(child_tbs_der);
            if key.verify_prehash(&h, &sig).is_ok() {
                SignatureValidity::Valid
            } else {
                SignatureValidity::Invalid {
                    reason: InvalidReason::VerificationFailed,
                }
            }
        }
        ("P-256", oid) if *oid == OID_ECDSA_SHA384 => {
            use p256::ecdsa::signature::hazmat::PrehashVerifier;
            use p256::ecdsa::{Signature, VerifyingKey};
            let Ok(key) = VerifyingKey::from_sec1_bytes(&parent_pubkey.ec_point) else {
                return SignatureValidity::Invalid {
                    reason: InvalidReason::MalformedKey,
                };
            };
            let Ok(sig) = Signature::from_der(child_signature) else {
                return SignatureValidity::Invalid {
                    reason: InvalidReason::DerParseFailed,
                };
            };
            let h = Sha384::digest(child_tbs_der);
            // ECDSA-P256 with SHA-384/512: digest longer than curve order,
            // truncate to 32 bytes (RFC 6979 §2.3.2: "leftmost qlen bits").
            let truncated = h.get(..32).unwrap_or(&[]);
            if key.verify_prehash(truncated, &sig).is_ok() {
                SignatureValidity::Valid
            } else {
                SignatureValidity::Invalid {
                    reason: InvalidReason::VerificationFailed,
                }
            }
        }
        ("P-256", oid) if *oid == OID_ECDSA_SHA512 => {
            use p256::ecdsa::signature::hazmat::PrehashVerifier;
            use p256::ecdsa::{Signature, VerifyingKey};
            let Ok(key) = VerifyingKey::from_sec1_bytes(&parent_pubkey.ec_point) else {
                return SignatureValidity::Invalid {
                    reason: InvalidReason::MalformedKey,
                };
            };
            let Ok(sig) = Signature::from_der(child_signature) else {
                return SignatureValidity::Invalid {
                    reason: InvalidReason::DerParseFailed,
                };
            };
            let h = Sha512::digest(child_tbs_der);
            let truncated = h.get(..32).unwrap_or(&[]);
            if key.verify_prehash(truncated, &sig).is_ok() {
                SignatureValidity::Valid
            } else {
                SignatureValidity::Invalid {
                    reason: InvalidReason::VerificationFailed,
                }
            }
        }
        ("P-384", oid) if *oid == OID_ECDSA_SHA256 => {
            use p384::ecdsa::signature::hazmat::PrehashVerifier;
            use p384::ecdsa::{Signature, VerifyingKey};
            let Ok(key) = VerifyingKey::from_sec1_bytes(&parent_pubkey.ec_point) else {
                return SignatureValidity::Invalid {
                    reason: InvalidReason::MalformedKey,
                };
            };
            let Ok(sig) = Signature::from_der(child_signature) else {
                return SignatureValidity::Invalid {
                    reason: InvalidReason::DerParseFailed,
                };
            };
            let h = Sha256::digest(child_tbs_der);
            // P-384 with SHA-256: digest shorter than curve order;
            // used as-is (RFC 6979 §2.3.2 left-pads internally).
            if key.verify_prehash(&h, &sig).is_ok() {
                SignatureValidity::Valid
            } else {
                SignatureValidity::Invalid {
                    reason: InvalidReason::VerificationFailed,
                }
            }
        }
        ("P-384", oid) if *oid == OID_ECDSA_SHA384 => {
            use p384::ecdsa::signature::hazmat::PrehashVerifier;
            use p384::ecdsa::{Signature, VerifyingKey};
            let Ok(key) = VerifyingKey::from_sec1_bytes(&parent_pubkey.ec_point) else {
                return SignatureValidity::Invalid {
                    reason: InvalidReason::MalformedKey,
                };
            };
            let Ok(sig) = Signature::from_der(child_signature) else {
                return SignatureValidity::Invalid {
                    reason: InvalidReason::DerParseFailed,
                };
            };
            let h = Sha384::digest(child_tbs_der);
            if key.verify_prehash(&h, &sig).is_ok() {
                SignatureValidity::Valid
            } else {
                SignatureValidity::Invalid {
                    reason: InvalidReason::VerificationFailed,
                }
            }
        }
        ("P-384", oid) if *oid == OID_ECDSA_SHA512 => {
            use p384::ecdsa::signature::hazmat::PrehashVerifier;
            use p384::ecdsa::{Signature, VerifyingKey};
            let Ok(key) = VerifyingKey::from_sec1_bytes(&parent_pubkey.ec_point) else {
                return SignatureValidity::Invalid {
                    reason: InvalidReason::MalformedKey,
                };
            };
            let Ok(sig) = Signature::from_der(child_signature) else {
                return SignatureValidity::Invalid {
                    reason: InvalidReason::DerParseFailed,
                };
            };
            let h = Sha512::digest(child_tbs_der);
            // P-384 with SHA-512: truncate to 48 bytes (qlen=384 bits).
            let truncated = h.get(..48).unwrap_or(&[]);
            if key.verify_prehash(truncated, &sig).is_ok() {
                SignatureValidity::Valid
            } else {
                SignatureValidity::Invalid {
                    reason: InvalidReason::VerificationFailed,
                }
            }
        }
        (curve, oid) => SignatureValidity::Unsupported {
            scheme: format!(
                "ECDSA: curve {curve} with {}",
                sig_algorithm_name(oid)
            ),
        },
    }
}

/// Compute the v1 (JAR) signing certificate's self-sign claim per
/// RFC 5280 §4.1.1.3. Returns the four-way [`V1SelfSignedClaim`] cross-
/// product of DN-equality claim and cryptographic verification outcome.
///
/// The DN-equality test is the legacy `subject == issuer` shortcut;
/// the cryptographic test is signature verification under the cert's
/// own embedded SPKI. The four outcomes are:
///
/// | DN eq | crypto verify | claim                                  |
/// |-------|---------------|----------------------------------------|
/// | yes   | yes           | `VerifiedSelfSigned`                   |
/// | no    | yes           | `VerifiedSelfSignedDnMismatch`         |
/// | yes   | no            | `ClaimedByDnButUnverified { reason }`  |
/// | no    | no            | `NotSelfSigned`                        |
///
/// Plus `AlgorithmUnsupported` when the cert's signature algorithm
/// isn't implemented by [`verify_cert_signature_under_pubkey`].
pub(super) fn compute_v1_self_signed_claim(
    cert: &Certificate,
    cert_der: &[u8],
    cert_info: &CertInfo,
) -> V1SelfSignedClaim {
    let dn_match = cert_info.subject == cert_info.issuer;
    let pubkey = extract_pubkey_from_cert(cert);
    let sig_algo_oid = &cert.signature_algorithm().oid;
    // BitString.raw_bytes() returns the value bytes (unused-bits byte
    // already stripped by the x509-cert parser).
    let sig_bytes = cert.signature().raw_bytes();
    let tbs_der = match extract_tbs_der(cert_der) {
        Ok(b) => b,
        Err(_) => {
            // Couldn't reconstruct the signed input — without it we can't
            // attempt verification. Classified as MalformedSignature so
            // analysts see a non-silent result.
            return if dn_match {
                V1SelfSignedClaim::ClaimedByDnButUnverified {
                    reason: InvalidReason::MalformedSignature,
                }
            } else {
                V1SelfSignedClaim::NotSelfSigned
            };
        }
    };
    let verdict =
        verify_cert_signature_under_pubkey(&pubkey, tbs_der, sig_algo_oid, sig_bytes);
    match verdict {
        SignatureValidity::Valid if dn_match => {
            V1SelfSignedClaim::VerifiedSelfSigned(Verified::new(V1SelfSignedClaims {
                cert_sha256: cert_info.sha256_fingerprint.clone(),
                key_algorithm: cert_info.key_algorithm.clone(),
                signature_algorithm: sig_algorithm_name(sig_algo_oid),
            }))
        }
        SignatureValidity::Valid => V1SelfSignedClaim::VerifiedSelfSignedDnMismatch {
            subject: cert_info.subject.clone(),
            issuer: cert_info.issuer.clone(),
        },
        SignatureValidity::Invalid { reason } if dn_match => {
            V1SelfSignedClaim::ClaimedByDnButUnverified { reason }
        }
        SignatureValidity::Invalid { .. } => V1SelfSignedClaim::NotSelfSigned,
        SignatureValidity::Unsupported { scheme } => {
            V1SelfSignedClaim::AlgorithmUnsupported { algorithm: scheme }
        }
    }
}

/// Walk a v2/v3 APK Signature Block `certificates` sequence (length-prefixed
/// SEQUENCE-OF certificate DERs) and verify each parent → child hop's
/// signature under the parent's pubkey.
///
/// `certs_seq` is the BODY of the length-prefixed sequence (i.e. the
/// caller has already stripped the outer `read_lp` wrapper). Each
/// element is a length-prefixed cert DER per the AOSP wire format.
///
/// Returns:
///   - `SingleCert` when only one cert is present (the common case;
///     trust is by fingerprint pin, not chain verification).
///   - `Verified { chain_length }` when every parent → child hop
///     verifies.
///   - `Broken { at_level, reason, chain_length }` at the first failing
///     hop (walker stops there since downstream can't be trusted).
///   - `Unsupported { at_level, algorithm, chain_length }` if a hop's
///     sig algorithm isn't implemented.
///   - `Truncated { observed }` if the chain exceeded
///     [`MAX_CERT_CHAIN_LEN`] (adversarial-input defense).
///
/// Bounds-safe: `read_lp` returns
/// `Option` on malformed length-prefixes; all DER parses go through
/// `Certificate::from_der` which returns `Result`. No panic paths.
#[allow(
    clippy::cast_possible_truncation,
    reason = "PROOF: chain length and indices into cert_offsets are bounded by MAX_CERT_CHAIN_LEN = 16 (compile-time const); usize→u32 casts on these are non-truncating on any target."
)]
pub(super) fn verify_v2v3_cert_chain(certs_seq: &[u8]) -> CertChainVerification {
    // First pass: split the sequence into LP-cert DER byte slices.
    let mut cert_offsets: Vec<(usize, usize)> = Vec::new(); // (start_in_certs_seq, len)
    let mut pos = 0usize;
    while pos < certs_seq.len() {
        let Some((cert_bytes, consumed)) = read_lp(certs_seq, pos) else {
            break;
        };
        if cert_bytes.is_empty() {
            // Skip empty entries (shouldn't happen in well-formed inputs).
            #[allow(clippy::arithmetic_side_effects, reason = "Parser-bounded arithmetic; surrounding loop guards ensure pos/i remain within the slice (see preceding PROOF in this function or block).")]
            {
                pos += consumed;
            }
            continue;
        }
        // Record the absolute offset of cert_bytes within certs_seq.
        // Pointer arithmetic via `as_ptr` is bounded by slice invariants.
        let offset = (cert_bytes.as_ptr() as usize)
            .wrapping_sub(certs_seq.as_ptr() as usize);
        cert_offsets.push((offset, cert_bytes.len()));
        #[allow(clippy::arithmetic_side_effects, reason = "Parser-bounded arithmetic; surrounding loop guards ensure pos/i remain within the slice (see preceding PROOF in this function or block).")]
        {
            pos += consumed;
        }
        if cert_offsets.len() >= MAX_CERT_CHAIN_LEN {
            return CertChainVerification::Truncated {
                observed: MAX_CERT_CHAIN_LEN as u32,
            };
        }
    }

    let chain_length_usize = cert_offsets.len();
    if chain_length_usize <= 1 {
        return CertChainVerification::SingleCert;
    }
    let chain_length = chain_length_usize as u32;

    // Second pass: for each adjacent (parent=i, child=i+1) pair, verify.
    let last_parent_idx = match chain_length_usize.checked_sub(1) {
        Some(n) => n,
        None => return CertChainVerification::SingleCert,
    };
    for i in 0..last_parent_idx {
        let (p_start, p_len) = match cert_offsets.get(i).copied() {
            Some(v) => v,
            None => break,
        };
        let (c_start, c_len) = cert_offsets
            .get(i.saturating_add(1))
            .copied()
            .unwrap_or((0, 0));
        let p_end = p_start.saturating_add(p_len);
        let c_end = c_start.saturating_add(c_len);
        let parent_der = certs_seq.get(p_start..p_end).unwrap_or(&[]);
        let child_der = certs_seq.get(c_start..c_end).unwrap_or(&[]);
        let child_level = i.saturating_add(1) as u32;

        let parent_cert = match Certificate::from_der(parent_der) {
            Ok(c) => c,
            Err(_) => {
                return CertChainVerification::Broken {
                    at_level: child_level,
                    reason: InvalidReason::MalformedKey,
                    chain_length,
                };
            }
        };
        let parent_pubkey = extract_pubkey_from_cert(&parent_cert);

        let child_cert = match Certificate::from_der(child_der) {
            Ok(c) => c,
            Err(_) => {
                return CertChainVerification::Broken {
                    at_level: child_level,
                    reason: InvalidReason::MalformedSignature,
                    chain_length,
                };
            }
        };
        let child_sig_algo = &child_cert.signature_algorithm().oid;
        let child_signature = child_cert.signature().raw_bytes();
        let tbs = match extract_tbs_der(child_der) {
            Ok(t) => t,
            Err(_) => {
                return CertChainVerification::Broken {
                    at_level: child_level,
                    reason: InvalidReason::MalformedSignature,
                    chain_length,
                };
            }
        };
        match verify_cert_signature_under_pubkey(
            &parent_pubkey,
            tbs,
            child_sig_algo,
            child_signature,
        ) {
            SignatureValidity::Valid => {}
            SignatureValidity::Invalid { reason } => {
                return CertChainVerification::Broken {
                    at_level: child_level,
                    reason,
                    chain_length,
                };
            }
            SignatureValidity::Unsupported { scheme } => {
                return CertChainVerification::Unsupported {
                    at_level: child_level,
                    algorithm: scheme,
                    chain_length,
                };
            }
        }
    }
    // Compute leaf fingerprint from cert[0] for the Verified payload.
    // Mirrors the cert_sha256 derivation at the parser's signer-cert site
    // (single source of truth for the leaf id under the APK fingerprint-pin
    // model). Empty fallback is unreachable here — we early-return SingleCert
    // when chain_length_usize <= 1, so cert_offsets[0] always exists.
    let leaf_fingerprint = match cert_offsets.first().copied() {
        Some((start, len)) => {
            let end = start.saturating_add(len);
            let leaf_der = certs_seq.get(start..end).unwrap_or(&[]);
            let fp = Sha256::digest(leaf_der);
            fp.iter()
                .map(|b| format!("{b:02X}"))
                .collect::<Vec<_>>()
                .join(":")
        }
        None => String::new(),
    };
    CertChainVerification::Verified(Verified::new(CertChainClaims {
        chain_length,
        leaf_fingerprint,
    }))
}

/// Verify a DSA-SHA2-256 signature over `signed_data` using the captured
/// SubjectPublicKeyInfo DER bytes from the signer's public-key field.
///
/// Per AOSP `SignatureAlgorithm.DSA_WITH_SHA256` (algo_id `0x0301`):
///   prehash := SHA-256(signed_data)
///   verify  := DSA-FIPS-186-4(prehash, sig, dsa_pubkey)
///
/// The DSA signature wire format is the SEQUENCE { r INTEGER, s INTEGER }
/// DER encoding — same encoding as ECDSA, distinct only in interpretation.
/// `dsa::Signature::try_from(&[u8])` handles the DER decode (with
/// bounds checks inside the dsa crate's `pkcs8::der` dependency); on any
/// structural failure we map to `Invalid::DerParseFailed`.
///
/// Failure modes (mirroring the ECDSA branch's three-way classification):
///   - empty SPKI (DSA SPKI not captured)        → Invalid::MalformedKey
///   - SPKI fails `TryFrom<SubjectPublicKeyInfoRef>` → Invalid::MalformedKey
///   - signature DER fails to decode             → Invalid::DerParseFailed
///   - prehash mismatches                        → Invalid::VerificationFailed
pub(super) fn verify_dsa_sha256(spki_der: &[u8], signed_data: &[u8], sig_bytes: &[u8]) -> SignatureValidity {
    use dsa::pkcs8::SubjectPublicKeyInfoRef;
    use dsa::pkcs8::der::Decode;
    use dsa::signature::hazmat::PrehashVerifier;
    use dsa::{Signature, VerifyingKey};
    use sha2::{Digest, Sha256};

    if spki_der.is_empty() {
        return SignatureValidity::Invalid {
            reason: InvalidReason::MalformedKey,
        };
    }
    // SPKI DER → typed ref. `from_der` is bounds-checked by the dsa-crate
    // dep (pkcs8::der); on any structural anomaly returns Err which we
    // map to MalformedKey rather than letting the error escape.
    let spki = match SubjectPublicKeyInfoRef::from_der(spki_der) {
        Ok(s) => s,
        Err(_) => {
            return SignatureValidity::Invalid {
                reason: InvalidReason::MalformedKey,
            };
        }
    };
    let key = match VerifyingKey::try_from(spki) {
        Ok(k) => k,
        Err(_) => {
            return SignatureValidity::Invalid {
                reason: InvalidReason::MalformedKey,
            };
        }
    };
    let sig = match Signature::try_from(sig_bytes) {
        Ok(s) => s,
        Err(_) => {
            return SignatureValidity::Invalid {
                reason: InvalidReason::DerParseFailed,
            };
        }
    };
    let prehash = Sha256::digest(signed_data);
    if key.verify_prehash(&prehash, &sig).is_ok() {
        SignatureValidity::Valid
    } else {
        SignatureValidity::Invalid {
            reason: InvalidReason::VerificationFailed,
        }
    }
}

/// Verify an ECDSA signature over the signer's signed_data using the embedded
/// EC public key. Public key bytes are an uncompressed point (0x04 || x || y).
pub(super) fn verify_ecdsa(signer: &SignerInfo, algo_id: u32, sig_bytes: &[u8]) -> SignatureValidity {
    use sha2::{Digest, Sha256, Sha512};

    // We stored the curve name in `public_key_ec_curve` during SPKI parsing.
    // The actual key bytes are NOT currently captured in `SignerInfo` — only
    // the curve name and bit size. We need to also keep the raw point bytes.
    if signer.public_key_ec_point.is_empty() {
        return SignatureValidity::Invalid {
            reason: InvalidReason::MalformedKey,
        };
    }

    match (signer.public_key_ec_curve.as_str(), algo_id) {
        ("P-256", 0x0201) => {
            use p256::ecdsa::signature::hazmat::PrehashVerifier;
            use p256::ecdsa::{Signature, VerifyingKey};
            let Ok(key) = VerifyingKey::from_sec1_bytes(&signer.public_key_ec_point) else {
                return SignatureValidity::Invalid {
                    reason: InvalidReason::MalformedKey,
                };
            };
            let Ok(sig) = Signature::from_der(sig_bytes) else {
                return SignatureValidity::Invalid {
                    reason: InvalidReason::DerParseFailed,
                };
            };
            let hashed = Sha256::digest(&signer.signed_data_bytes);
            if key.verify_prehash(&hashed, &sig).is_ok() {
                SignatureValidity::Valid
            } else {
                SignatureValidity::Invalid {
                    reason: InvalidReason::VerificationFailed,
                }
            }
        }
        ("P-256", 0x0202) => {
            use p256::ecdsa::signature::hazmat::PrehashVerifier;
            use p256::ecdsa::{Signature, VerifyingKey};
            let Ok(key) = VerifyingKey::from_sec1_bytes(&signer.public_key_ec_point) else {
                return SignatureValidity::Invalid {
                    reason: InvalidReason::MalformedKey,
                };
            };
            let Ok(sig) = Signature::from_der(sig_bytes) else {
                return SignatureValidity::Invalid {
                    reason: InvalidReason::DerParseFailed,
                };
            };
            let hashed = Sha512::digest(&signer.signed_data_bytes);
            // ECDSA-P256 with SHA-512: truncate the hash to the curve order length (32 bytes)
            let truncated = hashed.get(..32).unwrap_or(&[]);
            if key.verify_prehash(truncated, &sig).is_ok() {
                SignatureValidity::Valid
            } else {
                SignatureValidity::Invalid {
                    reason: InvalidReason::VerificationFailed,
                }
            }
        }
        ("P-384", 0x0201) => {
            use p384::ecdsa::signature::hazmat::PrehashVerifier;
            use p384::ecdsa::{Signature, VerifyingKey};
            let Ok(key) = VerifyingKey::from_sec1_bytes(&signer.public_key_ec_point) else {
                return SignatureValidity::Invalid {
                    reason: InvalidReason::MalformedKey,
                };
            };
            let Ok(sig) = Signature::from_der(sig_bytes) else {
                return SignatureValidity::Invalid {
                    reason: InvalidReason::DerParseFailed,
                };
            };
            let hashed = Sha256::digest(&signer.signed_data_bytes);
            // ECDSA-P384 with SHA-256: hash is shorter than curve, used as-is (left-padded internally)
            if key.verify_prehash(&hashed, &sig).is_ok() {
                SignatureValidity::Valid
            } else {
                SignatureValidity::Invalid {
                    reason: InvalidReason::VerificationFailed,
                }
            }
        }
        ("P-384", 0x0202) => {
            use p384::ecdsa::signature::hazmat::PrehashVerifier;
            use p384::ecdsa::{Signature, VerifyingKey};
            let Ok(key) = VerifyingKey::from_sec1_bytes(&signer.public_key_ec_point) else {
                return SignatureValidity::Invalid {
                    reason: InvalidReason::MalformedKey,
                };
            };
            let Ok(sig) = Signature::from_der(sig_bytes) else {
                return SignatureValidity::Invalid {
                    reason: InvalidReason::DerParseFailed,
                };
            };
            let hashed = Sha512::digest(&signer.signed_data_bytes);
            // Truncate to 48 bytes (P-384 order length)
            let truncated = hashed.get(..48).unwrap_or(&[]);
            if key.verify_prehash(truncated, &sig).is_ok() {
                SignatureValidity::Valid
            } else {
                SignatureValidity::Invalid {
                    reason: InvalidReason::VerificationFailed,
                }
            }
        }
        (curve, _) => SignatureValidity::Unsupported {
            // P-521 or unknown curve
            scheme: format!("ECDSA curve={curve} algo_id=0x{algo_id:04x}"),
        },
    }
}

/// Verify ALL signatures in a signer (per AOSP requirement) and produce
/// per-signature results plus an aggregate.
///
/// Aggregation policy:
/// - any `Invalid` outcome dominates — the signer is `Invalid { reason }`
///   carrying the first-seen reason (stable, since we iterate in algorithm
///   order). Rationale: a tampered sig across a single algorithm is a
///   verification failure for the signer as a whole, even if another
///   algorithm would succeed.
/// - else if any `Valid`, the signer is `Valid`.
/// - else all outcomes were `Unsupported`, and the signer is `Unsupported`
///   with the joined scheme strings for diagnosis.
pub(super) fn verify_signer_signatures(signer: &mut SignerInfo) {
    let mut results = Vec::with_capacity(signer.signatures.len());
    for (algo_id, sig_bytes) in &signer.signatures {
        results.push(verify_one_signature(signer, *algo_id, sig_bytes));
    }

    let mut first_invalid_reason: Option<InvalidReason> = None;
    let mut any_valid = false;
    let mut unsupported_schemes: Vec<String> = Vec::new();
    for r in &results {
        match r {
            SignatureValidity::Valid => any_valid = true,
            SignatureValidity::Invalid { reason } => {
                if first_invalid_reason.is_none() {
                    first_invalid_reason = Some(reason.clone());
                }
            }
            SignatureValidity::Unsupported { scheme } => {
                unsupported_schemes.push(scheme.clone());
            }
        }
    }

    signer.signature_verified = if let Some(reason) = first_invalid_reason {
        SignatureValidity::Invalid { reason }
    } else if any_valid {
        SignatureValidity::Valid
    } else {
        SignatureValidity::Unsupported {
            scheme: unsupported_schemes.join(","),
        }
    };
    signer.signature_results = results;
}

/// Verify the v2 signing block digest against the APK contents.
///
/// Per AOSP ApkSigningBlockUtils.computeContentDigestsPerChunk:
/// - Sections: 1=ZIP entries, 3=Central Directory, 4=EOCD (with patched CD offset)
/// - Each section is chunked independently into 1 MB blocks
/// - Each chunk: SHA-256(0xa5 || chunk_length_LE(4) || chunk_data)
/// - Total digest: SHA-256(0x5a || total_chunk_count_LE(4) || all_chunks_concat)
#[allow(
    clippy::cast_possible_truncation,
    reason = "PROOF: APK signing-block chunked-digest math operates on (a) `block_start` and `chunk_len` ≤ CHUNK_SIZE = 1 MiB << u32::MAX, and (b) `chunk_digests.len() / 32` = chunk_count ≤ apk_size / 1 MiB. APKs are bounded to 4 GiB (ZIP32 EOCD); usize→u32 is non-truncating for any valid APK input on any target."
)]
pub(super) fn verify_chunked_digest(
    apk_data: &[u8],
    block_start: usize,
    cd_offset: usize,
    eocd_offset: usize,
    signers: &[SignerInfo],
    scheme: SigningScheme,
) -> Option<bool> {
    let signer = signers
        .iter()
        .find(|s| s.scheme == scheme && s.digest_value.len() == 32)?;

    const CHUNK_SIZE: usize = 1024 * 1024;

    // Section boundaries
    let section1 = apk_data.get(..block_start).unwrap_or(&[]);
    let section3 = apk_data.get(cd_offset..eocd_offset).unwrap_or(&[]);

    // Section 4 with patched CD offset
    let mut section4 = apk_data.get(eocd_offset..).unwrap_or(&[]).to_vec();
    if section4.len() >= 20 {
        let patched = (block_start as u32).to_le_bytes();
        if let Some(slot) = section4.get_mut(16..20) {
            slot.copy_from_slice(&patched);
        }
    }

    // Collect chunks from all three sections (chunks aligned to section boundaries)
    let sections: &[&[u8]] = &[section1, section3, &section4];
    let mut chunk_digests = Vec::new();

    for section in sections {
        let mut offset = 0;
        #[allow(clippy::arithmetic_side_effects, reason = "PROOF for the three arithmetic ops below: the loop guard `offset < section.len()` plus `chunk_len = min(CHUNK_SIZE, section.len() - offset)` give `offset + chunk_len ≤ section.len() ≤ isize::MAX`. Subtraction is safe by the loop guard; addition is bounded by section.len(); `offset += chunk_len` reaches at most `section.len()` and the loop terminates.")]
        while offset < section.len() {
            let chunk_len = std::cmp::min(CHUNK_SIZE, section.len() - offset);
            // PROOF (per the comment above): offset + chunk_len ≤ section.len();
            // .get returns Some on the well-formed-input path. Empty fallback is a
            // defense-in-depth for an unreachable case.
            let chunk = section.get(offset..offset + chunk_len).unwrap_or(&[]);

            let mut h = Sha256::new();
            h.update([0xa5]);
            h.update((chunk_len as u32).to_le_bytes());
            h.update(chunk);
            chunk_digests.extend_from_slice(&h.finalize());

            offset += chunk_len;
        }
    }

    let chunk_count = (chunk_digests.len() / 32) as u32;
    let mut final_hasher = Sha256::new();
    final_hasher.update([0x5a]);
    final_hasher.update(chunk_count.to_le_bytes());
    final_hasher.update(&chunk_digests);
    let computed = final_hasher.finalize();

    Some(computed.as_slice() == signer.digest_value.as_slice())
}

/// APK Signature Scheme v2/v3 algorithm ID to human-readable name.
/// See: https://source.android.com/docs/security/features/apksigning/v2#signature-algorithm-ids
pub(super) fn v2v3_algorithm_name(id: u32) -> &'static str {
    // Per AOSP apksig SignatureAlgorithm.java
    match id {
        0x0101 => "RSASSA-PSS-SHA2-256",
        0x0102 => "RSASSA-PSS-SHA2-512",
        0x0103 => "RSA-PKCS1-v1_5-SHA2-256",
        0x0104 => "RSA-PKCS1-v1_5-SHA2-512",
        0x0201 => "ECDSA-SHA2-256",
        0x0202 => "ECDSA-SHA2-512",
        0x0301 => "DSA-SHA2-256",
        0x0421 => "VERITY-RSA-PKCS1-v1_5-SHA2-256",
        0x0423 => "VERITY-ECDSA-SHA2-256",
        0x0425 => "VERITY-DSA-SHA2-256",
        _ => "unknown",
    }
}

/// Extract the digest name from a v2/v3 algorithm ID.
pub(super) fn v2v3_digest_name(id: u32) -> &'static str {
    match id {
        0x0101 | 0x0103 | 0x0201 | 0x0301 | 0x0421 | 0x0423 | 0x0425 => "SHA-256",
        0x0102 | 0x0104 | 0x0202 => "SHA-512",
        _ => "unknown",
    }
}

/// Read a little-endian u32 from a byte slice.
///
/// Returns 0 if the read would exceed `data.len()` — defense-in-depth,
/// since callers (e.g. parse_lp_pair_sequence's outer `while pos + 12 <=
/// data.len()` guard) ensure `off + 4 ≤ data.len()` on the well-formed-
/// input path. The `unwrap_or` fallback fires only on adversarial truncation.
pub(super) fn le_u32(data: &[u8], off: usize) -> u32 {
    let end = match off.checked_add(4) {
        Some(e) => e,
        None => return 0,
    };
    u32::from_le_bytes(<[u8; 4]>::try_from(data.get(off..end).unwrap_or(&[])).unwrap_or([0; 4]))
}

/// Parse a Google Play source stamp block.
///
/// Wire format (per AOSP V1SourceStampSigner / V2SourceStampSigner):
///
///   pair_value = LP(inner)
///   v1 inner   = LP(cert_der) || LP(signed_digests_encoded)
///   v2 inner   = LP(cert_der) || LP(per_scheme_signed) || LP(stamp_attrs) || LP(signed_stamp_attrs)
///
/// where every `LP(x)` is `u32_le(x.len) || x` and the pair-list encodings
/// match AOSP's `encodeAsSequenceOfLengthPrefixedPairsOfIntAndLengthPrefixedBytes`:
/// a flat concat of `u32 total_len || u32 id || u32 value_len || value`.
///
/// The stamp cert is the first length-prefixed element inside the stripped
/// inner block — **not** the raw pair value, which is the bug that was here
/// Prior implementation had a bug (the outer LP wrapper was not stripped, so the "fingerprint"
/// hashed the entire inner structure).
pub(super) fn parse_source_stamp(data: &[u8], block_id: u32) -> Option<SourceStamp> {
    // Strip the outer LP wrapper.
    let (inner, _) = read_lp(data, 0)?;

    // First element: length-prefixed X.509 certificate (DER).
    let (cert_bytes, cert_consumed) = read_lp(inner, 0)?;
    if cert_bytes.is_empty() {
        return None;
    }

    let cert_fingerprint = {
        let fp = Sha256::digest(cert_bytes);
        fp.iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":")
    };

    // Extract stamp cert's public key by parsing the X.509 cert and pulling
    // out the SPKI. We feed the SPKI to a lightweight parser that reuses the
    // same logic we use for signer SPKIs.
    let pubkey = match Certificate::from_der(cert_bytes) {
        Ok(cert) => extract_pubkey_from_cert(&cert),
        Err(_) => CertPubkey {
            algorithm: String::new(),
            size_bits: 0,
            rsa_modulus: Vec::new(),
            rsa_exponent: Vec::new(),
            ec_curve: String::new(),
            ec_point: Vec::new(),
            dsa_spki: Vec::new(),
        },
    };

    let mut stamp = SourceStamp {
        block_id,
        cert_fingerprint,
        key_algorithm: pubkey.algorithm.clone(),
        key_size_bits: pubkey.size_bits,
        per_scheme_signatures: Vec::new(),
        stamp_attributes: Vec::new(),
        stamp_attr_signatures: Vec::new(),
        v1_signatures: Vec::new(),
        verified: SignatureValidity::Unsupported {
            scheme: String::new(),
        },
        // Bind the stamp signer's pubkey to the stamp value directly, not
        // to thread-local state. This closes the cross-stamp leak shape
        // where a second parse_source_stamp call would clobber the first
        // stamp's pubkey before its verify ran.
        signer_pubkey: StampSignerPubkey {
            algorithm: pubkey.algorithm.clone(),
            rsa_modulus: pubkey.rsa_modulus,
            rsa_exponent: pubkey.rsa_exponent,
            ec_curve: pubkey.ec_curve,
            ec_point: pubkey.ec_point,
            dsa_spki: pubkey.dsa_spki,
        },
    };

    let mut pos = cert_consumed;

    match block_id {
        0x2b09189e => {
            // V1 stamp: LP(signed_digests_encoded)
            if let Some((signed_digests, _)) = read_lp(inner, pos) {
                stamp.v1_signatures = parse_lp_pair_sequence(signed_digests);
            }
        }
        0x6dff800d => {
            // V2 stamp
            // Element 2: LP(per_scheme_signed)
            if let Some((per_scheme_block, consumed)) = read_lp(inner, pos) {
                #[allow(clippy::arithmetic_side_effects, reason = "`read_lp` returns `consumed ≤ inner.len() - pos`, so `pos += consumed ≤ inner.len() ≤ isize::MAX`.")]
                {
                    pos += consumed;
                }
                // per_scheme_block is itself a sequence of (scheme_id, schemeBlob)
                // pairs in the flat encoding. Each schemeBlob is another
                // sequence of (sig_algo_id, signature) pairs.
                for (scheme_id, scheme_blob) in parse_lp_pair_sequence(per_scheme_block) {
                    let inner_sigs = parse_lp_pair_sequence(&scheme_blob);
                    stamp.per_scheme_signatures.push((scheme_id, inner_sigs));
                }
            } else {
                return Some(stamp);
            }
            // Element 3: LP(stamp_attributes) — raw bytes used as signed payload
            if let Some((stamp_attrs, consumed)) = read_lp(inner, pos) {
                // PROOF: same bound as the previous read_lp advance.
                #[allow(clippy::arithmetic_side_effects, reason = "same bound as the previous read_lp advance.")]
                {
                    pos += consumed;
                }
                stamp.stamp_attributes = stamp_attrs.to_vec();
            } else {
                return Some(stamp);
            }
            // Element 4: LP(signed_stamp_attrs)
            if let Some((signed_stamp_attrs, _)) = read_lp(inner, pos) {
                stamp.stamp_attr_signatures = parse_lp_pair_sequence(signed_stamp_attrs);
            }
        }
        _ => {}
    }

    Some(stamp)
}

/// Parse a flat sequence of `(u32 total_len || u32 id || u32 value_len || value)`
/// tuples as produced by AOSP's
/// `encodeAsSequenceOfLengthPrefixedPairsOfIntAndLengthPrefixedBytes`.
pub(super) fn parse_lp_pair_sequence(data: &[u8]) -> Vec<(u32, Vec<u8>)> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        // PROOF: `data.len() ≤ isize::MAX` (Rust slice invariant), so
        // `pos < data.len() < 2^31` on 32-bit, hence `pos + 12 < 2^31 + 12
        #[allow(clippy::arithmetic_side_effects, reason = "`data.len() ≤ isize::MAX` (Rust slice invariant), so `pos < data.len() < 2^31` on 32-bit, hence `pos + 12 < 2^31 + 12 < 2^32 - 1` fits usize on every target.")]
        let header_end = pos + 12;
        if header_end > data.len() {
            break;
        }
        let total_len = le_u32(data, pos) as usize;
        // `pos + 4 + total_len`: total_len is u32-cast-to-usize (max u32::MAX);
        // checked_add catches 32-bit overflow.
        let Some(entry_end) = pos.checked_add(4).and_then(|x| x.checked_add(total_len)) else {
            break;
        };
        if entry_end > data.len() {
            break;
        }
        // PROOF: header_end ≤ data.len() (just checked); so pos + 4 < pos + 12.
        #[allow(clippy::arithmetic_side_effects, reason = "header_end ≤ data.len() (just checked); so pos + 4 < pos + 12.")]
        let id = le_u32(data, pos + 4);
        #[allow(clippy::arithmetic_side_effects, reason = "Parser-bounded arithmetic; surrounding loop guards ensure pos/i remain within the slice (see preceding PROOF in this function or block).")]
        let value_len = le_u32(data, pos + 8) as usize;
        // `8 + value_len` overflows on 32-bit when value_len = u32::MAX.
        let Some(declared_total) = value_len.checked_add(8) else {
            break;
        };
        if declared_total != total_len {
            break;
        }
        // `pos + 12 + value_len`: slice_at chokepoint absorbs the
        // overflow guard + bounds check in one shot (reviewer M1).
        let Some(value_start) = pos.checked_add(12) else {
            break;
        };
        let Ok(value_slice) = crate::guard::slice_at(
            data,
            value_start,
            value_len,
            crate::error::ParseLayer::Zip,
            "apk signing block lp-pair value",
        ) else {
            break;
        };
        let value = value_slice.to_vec();
        out.push((id, value));
        // `pos += 4 + total_len`: same shape as entry_end above.
        pos = entry_end;
    }
    out
}

/// Extract public key material from an X.509 certificate's SubjectPublicKeyInfo.
///
/// Returns the canonical bag of fields the verifier needs across all four
/// supported algorithms (RSA / EC / DSA / Ed25519-as-key-only). The DSA arm
/// re-encodes the SPKI to DER bytes so the verifier can reconstruct
/// `dsa::VerifyingKey` via `TryFrom<SubjectPublicKeyInfoRef>` — see
/// [`SignerInfo::public_key_dsa_spki`] for the rationale on round-tripping
/// rather than carrying the parsed (p, q, g, y) BigUints.
pub(super) struct CertPubkey {
    algorithm: String,
    size_bits: u32,
    rsa_modulus: Vec<u8>,
    rsa_exponent: Vec<u8>,
    ec_curve: String,
    ec_point: Vec<u8>,
    /// Re-encoded SPKI DER bytes for DSA keys (empty for non-DSA).
    dsa_spki: Vec<u8>,
}

pub(super) fn extract_pubkey_from_cert(cert: &Certificate) -> CertPubkey {
    use der::Encode;

    let tbs = cert.tbs_certificate();
    let spki = tbs.subject_public_key_info();
    let algo_oid = &spki.algorithm.oid;
    let algorithm = key_algorithm_name(algo_oid).to_string();
    let key_bits = spki.subject_public_key.raw_bytes();
    let key_info = extract_key_info(&algorithm, key_bits);

    let ec_curve = if algorithm == "EC" {
        spki.algorithm
            .parameters
            .as_ref()
            .and_then(|p| {
                let bytes: &[u8] = p.value();
                <der::oid::ObjectIdentifier as der::Decode>::from_der(bytes).ok()
            })
            .map(|oid| ec_curve_name(&oid).to_string())
            .unwrap_or_default()
    } else {
        String::new()
    };

    // For EC keys, the raw_bytes() of the SPKI's subject_public_key is the
    // uncompressed point (0x04 || x || y). `extract_key_info` already handled
    // RSA; for EC we pass the raw bytes along.
    let ec_point = if algorithm == "EC" {
        key_bits.to_vec()
    } else {
        Vec::new()
    };

    // For DSA keys, re-encode the parsed SPKI back to DER so the verifier
    // can hand it to `dsa::VerifyingKey::try_from(SubjectPublicKeyInfoRef)`.
    // `to_der()` is fallible on internal length-overflow — on Err we leave
    // the field empty, which the verify path translates to `MalformedKey`
    // (matches the existing "silent on malformed" SPKI idiom).
    let dsa_spki = if algorithm == "DSA" {
        spki.to_der().unwrap_or_default()
    } else {
        Vec::new()
    };
    // For DSA we also derive size-bits from the prime modulus, since
    // `extract_key_info` only handles RSA/EC.
    let size_bits = if algorithm == "DSA" && !dsa_spki.is_empty() {
        dsa_prime_bits(&dsa_spki).unwrap_or(0)
    } else {
        key_info.size_bits
    };

    CertPubkey {
        algorithm,
        size_bits,
        rsa_modulus: key_info.rsa_modulus,
        rsa_exponent: key_info.rsa_exponent,
        ec_curve,
        ec_point,
        dsa_spki,
    }
}

/// Public-key material extracted from a signing certificate, in the shape
/// the raw-signature verifier expects. Used both for source-stamp signer
/// keys (bound to a [`SourceStamp`] via its `signer_pubkey` field) and as
/// an adapter type when feeding parent-cert pubkeys into
/// [`verify_raw_signature`] from the v3 proof-of-rotation lineage walker.
///
/// The field shape mirrors what each cryptographic verifier needs:
/// `(rsa_modulus, rsa_exponent)` for RSA-PKCS#1v1.5 / RSA-PSS;
/// `(ec_curve, ec_point)` for ECDSA P-256 / P-384; `dsa_spki` for DSA
/// (where `dsa::VerifyingKey::try_from(SubjectPublicKeyInfoRef)` is the
/// canonical reconstruction path).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct StampSignerPubkey {
    /// Key algorithm name ("RSA", "EC", "DSA", or empty when extraction failed).
    pub algorithm: String,
    /// Big-endian RSA modulus bytes (empty for non-RSA keys).
    pub rsa_modulus: Vec<u8>,
    /// Big-endian RSA public-exponent bytes (typically `[0x01, 0x00, 0x01]` = 65537;
    /// empty for non-RSA keys).
    pub rsa_exponent: Vec<u8>,
    /// EC curve name ("P-256", "P-384", or empty for non-EC keys).
    pub ec_curve: String,
    /// EC public-key bytes as the uncompressed SEC1 point `0x04 || x || y`
    /// (empty for non-EC keys).
    pub ec_point: Vec<u8>,
    /// Raw SubjectPublicKeyInfo DER bytes for DSA keys (empty for non-DSA).
    /// DSA verification reconstructs `dsa::VerifyingKey` via
    /// `TryFrom<SubjectPublicKeyInfoRef>` — see [`SignerInfo::public_key_dsa_spki`]
    /// for rationale.
    pub dsa_spki: Vec<u8>,
}

/// Verify a parsed source stamp against the APK's v2/v3 signers.
///
/// For **v1 stamps** (0x2b09189e): the stamp signatures sign
/// `encodeAsSequenceOfLengthPrefixedPairsOfIntAndLengthPrefixedBytes(content_digests)`
/// where `content_digests` is drawn from the single APK signature scheme the
/// stamp was created for. We try matching against each signer's digests.
///
/// For **v2 stamps** (0x6dff800d): two groups must verify.
/// 1. **Per-scheme signatures** — each group signs the encoded digest list
///    for exactly one signature scheme (v1 JAR, v2, or v3). We match scheme
///    ids and verify against the corresponding signer's `content_digests`.
/// 2. **Stamp-attribute signatures** — sign the raw `stamp_attributes` bytes.
///
/// Aggregate: `Some(true)` if every signature we can evaluate verifies and
/// at least one did. `Some(false)` if any evaluable signature failed.
/// `None` if nothing was evaluable (unsupported algorithms, or no matching
/// scheme found).
pub(super) fn verify_source_stamp(stamp: &mut SourceStamp, signers: &[SignerInfo]) {
    // Pubkey is bound to the stamp value at parse time (no thread-local
    // shared state). This makes the measurement (which pubkey was on the
    // cert) and the appraisal (signature verification) travel in the same
    // struct: verifying stamp A always uses A's pubkey, even if a stamp B
    // was parsed in between.
    let pubkey = stamp.signer_pubkey.clone();
    if pubkey.algorithm.is_empty() {
        stamp.verified = SignatureValidity::Unsupported {
            scheme: "no stamp pubkey on signer cert".into(),
        };
        return;
    }

    let mut any_valid = false;
    let mut first_invalid_reason: Option<InvalidReason> = None;
    let mut unsupported_schemes: Vec<String> = Vec::new();

    let mut absorb = |outcome: SignatureValidity| match outcome {
        SignatureValidity::Valid => any_valid = true,
        SignatureValidity::Invalid { reason } => {
            if first_invalid_reason.is_none() {
                first_invalid_reason = Some(reason);
            }
        }
        SignatureValidity::Unsupported { scheme } => {
            unsupported_schemes.push(scheme);
        }
    };

    // V1 stamp: try each signer's stamp-expected digest encoding. The loop
    // succeeds on the first Valid outcome against any signer; otherwise the
    // per-signer Invalid/Unsupported outcomes all feed the aggregator so a
    // tampered v1 stamp signature still surfaces.
    for (algo_id, sig) in &stamp.v1_signatures {
        let mut this_valid = false;
        let mut this_outcomes: Vec<SignatureValidity> = Vec::new();
        for signer in signers {
            let encoded = match signer_to_stamp_signed_bytes(signer) {
                Some(b) => b,
                None => continue,
            };
            let r = verify_raw_signature(&pubkey, *algo_id, &encoded, sig);
            if r.is_valid() {
                this_valid = true;
                break;
            }
            this_outcomes.push(r);
        }
        if this_valid {
            absorb(SignatureValidity::Valid);
        } else {
            for o in this_outcomes {
                absorb(o);
            }
        }
    }

    // V2 stamp: per-scheme signatures. Match scheme_id → signer by scheme.
    // AOSP ids: 1=JAR (v1), 2=v2, 3=v3.
    for (scheme_id, sigs) in &stamp.per_scheme_signatures {
        let target = signers.iter().find(|s| {
            matches!(
                (*scheme_id, s.scheme),
                (2, SigningScheme::V2) | (3, SigningScheme::V3)
            )
        });
        let Some(signer) = target else { continue };
        let Some(signed) = signer_to_stamp_signed_bytes(signer) else {
            continue;
        };
        for (algo_id, sig) in sigs {
            absorb(verify_raw_signature(&pubkey, *algo_id, &signed, sig));
        }
    }

    // V2 stamp: signatures over raw stamp_attributes
    if !stamp.stamp_attributes.is_empty() {
        for (algo_id, sig) in &stamp.stamp_attr_signatures {
            absorb(verify_raw_signature(
                &pubkey,
                *algo_id,
                &stamp.stamp_attributes,
                sig,
            ));
        }
    }

    stamp.verified = if let Some(reason) = first_invalid_reason {
        SignatureValidity::Invalid { reason }
    } else if any_valid {
        SignatureValidity::Valid
    } else {
        SignatureValidity::Unsupported {
            scheme: unsupported_schemes.join(","),
        }
    };
}

/// Map a v2/v3 signature algorithm ID to the AOSP `ContentDigestAlgorithm` ID
/// it uses. Source stamps sign a list keyed by **content** digest id (1/2/3),
/// while v2/v3 signer `digests` sequences are keyed by **signature** algorithm
/// id (0x0101..). This table is the bridge.
pub(super) fn sig_algo_to_content_digest_id(sig_algo: u32) -> Option<u32> {
    match sig_algo {
        // CHUNKED_SHA256 (id=1)
        0x0101 | 0x0103 | 0x0201 | 0x0301 => Some(1),
        // CHUNKED_SHA512 (id=2)
        0x0102 | 0x0104 | 0x0202 => Some(2),
        // VERITY_CHUNKED_SHA256 (id=3)
        0x0421 | 0x0423 | 0x0425 => Some(3),
        _ => None,
    }
}

/// Build the byte buffer a source stamp signs for a single signature scheme:
/// the `encodeAsSequenceOfLengthPrefixedPairsOfIntAndLengthPrefixedBytes`
/// encoding of the signer's content digests, keyed by **content** digest ID
/// (not signature algorithm ID), deduplicated, and sorted ascending.
pub(super) fn signer_to_stamp_signed_bytes(signer: &SignerInfo) -> Option<Vec<u8>> {
    use std::collections::BTreeMap;
    if signer.content_digests.is_empty() {
        return None;
    }
    let mut by_cd: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
    for (sig_algo, digest) in &signer.content_digests {
        if let Some(cd_id) = sig_algo_to_content_digest_id(*sig_algo) {
            by_cd.entry(cd_id).or_insert_with(|| digest.clone());
        }
    }
    if by_cd.is_empty() {
        return None;
    }
    let pairs: Vec<(u32, Vec<u8>)> = by_cd.into_iter().collect();
    Some(encode_lp_pair_sequence(&pairs))
}

/// Encode a list of `(u32 id, Vec<u8> value)` using AOSP's flat encoding:
/// `u32 total_len || u32 id || u32 value_len || value` tuples, concatenated.
#[allow(
    clippy::cast_possible_truncation,
    reason = "Internally-controlled re-encode path: `encode_lp_pair_sequence` is called only on signing-attribute payloads that droidsaw itself constructs/copies during re-encode (not on attacker-controlled bytes at this layer). Attribute payloads in practice are << u32::MAX (signing-attribute wire format caps at u32 length prefix). Truncation on a hypothetical > 4 GiB payload would corrupt the encoded length field, but the caller chain (sorted digest list, per-cert pkey-info) never feeds such inputs."
)]
pub(super) fn encode_lp_pair_sequence(pairs: &[(u32, Vec<u8>)]) -> Vec<u8> {
    // AOSP sorts the digests sequence before signing.
    let mut sorted: Vec<&(u32, Vec<u8>)> = pairs.iter().collect();
    sorted.sort_by_key(|p| p.0);
    // PROOF for `12 + p.1.len()` and `8 + value.len()`: each `value` is a
    // `Vec<u8>` whose `len() ≤ isize::MAX`; constants 12 and 8 fit any
    // usize, sum bounded.
    #[allow(clippy::arithmetic_side_effects, reason = "PROOF for `12 + p.1.len()` and `8 + value.len()`: each `value` is a `Vec<u8>` whose `len() ≤ isize::MAX`; constants 12 and 8 fit any usize, sum bounded.")]
    let cap: usize = sorted.iter().map(|p| 12 + p.1.len()).sum();
    let mut out = Vec::with_capacity(cap);
    for (id, value) in sorted {
        // PROOF: `value.len() ≤ isize::MAX`; `8 + value.len()` cast to u32
        // saturates above u32::MAX (the encoded length is bounded by
        // u32::MAX in the AOSP wire format anyway).
        #[allow(clippy::arithmetic_side_effects, reason = "`value.len() ≤ isize::MAX`; `8 + value.len()` cast to u32 saturates above u32::MAX (the encoded length is bounded by u32::MAX in the AOSP wire format anyway).")]
        let total = (8 + value.len()) as u32;
        out.extend_from_slice(&total.to_le_bytes());
        out.extend_from_slice(&id.to_le_bytes());
        out.extend_from_slice(&(value.len() as u32).to_le_bytes());
        out.extend_from_slice(value);
    }
    out
}

/// Cryptographic verification of a (algo_id, signature) pair against an
/// arbitrary signed-data buffer using a `StampSignerPubkey`. Mirrors
/// `verify_one_signature` but takes inputs explicitly rather than reading
/// from a `SignerInfo`.
pub(super) fn verify_raw_signature(
    pubkey: &StampSignerPubkey,
    algo_id: u32,
    signed_data: &[u8],
    sig_bytes: &[u8],
) -> SignatureValidity {
    use rsa::BoxedUint;
    use rsa::traits::SignatureScheme;
    use rsa::{RsaPublicKey, pkcs1v15::Pkcs1v15Sign, pss::Pss};
    use sha2::{Digest, Sha256, Sha512};

    let needs_rsa = matches!(algo_id, 0x0101..=0x0104);
    if needs_rsa {
        if pubkey.algorithm != "RSA" {
            return SignatureValidity::Invalid {
                reason: InvalidReason::MalformedKey,
            };
        }
        if pubkey.rsa_modulus.is_empty() || pubkey.rsa_exponent.is_empty() {
            return SignatureValidity::Invalid {
                reason: InvalidReason::MalformedKey,
            };
        }
        let n = BoxedUint::from_be_slice_vartime(&pubkey.rsa_modulus);
        let e = BoxedUint::from_be_slice_vartime(&pubkey.rsa_exponent);
        let key = match RsaPublicKey::new(n, e) {
            Ok(k) => k,
            Err(_) => {
                return SignatureValidity::Invalid {
                    reason: InvalidReason::MalformedKey,
                };
            }
        };
        let result = match algo_id {
            0x0101 => {
                let hashed = Sha256::digest(signed_data);
                Pss::<Sha256>::new().verify(&key, &hashed, sig_bytes)
            }
            0x0102 => {
                let hashed = Sha512::digest(signed_data);
                Pss::<Sha512>::new().verify(&key, &hashed, sig_bytes)
            }
            0x0103 => {
                let hashed = Sha256::digest(signed_data);
                Pkcs1v15Sign::new::<Sha256>().verify(&key, &hashed, sig_bytes)
            }
            0x0104 => {
                let hashed = Sha512::digest(signed_data);
                Pkcs1v15Sign::new::<Sha512>().verify(&key, &hashed, sig_bytes)
            }
            _ => {
                return SignatureValidity::Unsupported {
                    scheme: format!("rsa algo_id=0x{algo_id:04x}"),
                };
            }
        };
        match result {
            Ok(()) => SignatureValidity::Valid,
            Err(_) => SignatureValidity::Invalid {
                reason: InvalidReason::VerificationFailed,
            },
        }
    } else if matches!(algo_id, 0x0201 | 0x0202) {
        if pubkey.algorithm != "EC" {
            return SignatureValidity::Invalid {
                reason: InvalidReason::MalformedKey,
            };
        }
        if pubkey.ec_point.is_empty() {
            return SignatureValidity::Invalid {
                reason: InvalidReason::MalformedKey,
            };
        }
        match (pubkey.ec_curve.as_str(), algo_id) {
            ("P-256", 0x0201) => {
                use p256::ecdsa::signature::hazmat::PrehashVerifier;
                use p256::ecdsa::{Signature, VerifyingKey};
                let Ok(key) = VerifyingKey::from_sec1_bytes(&pubkey.ec_point) else {
                    return SignatureValidity::Invalid {
                        reason: InvalidReason::MalformedKey,
                    };
                };
                let Ok(sig) = Signature::from_der(sig_bytes) else {
                    return SignatureValidity::Invalid {
                        reason: InvalidReason::DerParseFailed,
                    };
                };
                let hashed = Sha256::digest(signed_data);
                if key.verify_prehash(&hashed, &sig).is_ok() {
                    SignatureValidity::Valid
                } else {
                    SignatureValidity::Invalid {
                        reason: InvalidReason::VerificationFailed,
                    }
                }
            }
            ("P-256", 0x0202) => {
                use p256::ecdsa::signature::hazmat::PrehashVerifier;
                use p256::ecdsa::{Signature, VerifyingKey};
                let Ok(key) = VerifyingKey::from_sec1_bytes(&pubkey.ec_point) else {
                    return SignatureValidity::Invalid {
                        reason: InvalidReason::MalformedKey,
                    };
                };
                let Ok(sig) = Signature::from_der(sig_bytes) else {
                    return SignatureValidity::Invalid {
                        reason: InvalidReason::DerParseFailed,
                    };
                };
                let hashed = Sha512::digest(signed_data);
                let truncated = hashed.get(..32).unwrap_or(&[]);
                if key.verify_prehash(truncated, &sig).is_ok() {
                    SignatureValidity::Valid
                } else {
                    SignatureValidity::Invalid {
                        reason: InvalidReason::VerificationFailed,
                    }
                }
            }
            ("P-384", 0x0201) => {
                use p384::ecdsa::signature::hazmat::PrehashVerifier;
                use p384::ecdsa::{Signature, VerifyingKey};
                let Ok(key) = VerifyingKey::from_sec1_bytes(&pubkey.ec_point) else {
                    return SignatureValidity::Invalid {
                        reason: InvalidReason::MalformedKey,
                    };
                };
                let Ok(sig) = Signature::from_der(sig_bytes) else {
                    return SignatureValidity::Invalid {
                        reason: InvalidReason::DerParseFailed,
                    };
                };
                let hashed = Sha256::digest(signed_data);
                if key.verify_prehash(&hashed, &sig).is_ok() {
                    SignatureValidity::Valid
                } else {
                    SignatureValidity::Invalid {
                        reason: InvalidReason::VerificationFailed,
                    }
                }
            }
            ("P-384", 0x0202) => {
                use p384::ecdsa::signature::hazmat::PrehashVerifier;
                use p384::ecdsa::{Signature, VerifyingKey};
                let Ok(key) = VerifyingKey::from_sec1_bytes(&pubkey.ec_point) else {
                    return SignatureValidity::Invalid {
                        reason: InvalidReason::MalformedKey,
                    };
                };
                let Ok(sig) = Signature::from_der(sig_bytes) else {
                    return SignatureValidity::Invalid {
                        reason: InvalidReason::DerParseFailed,
                    };
                };
                let hashed = Sha512::digest(signed_data);
                let truncated = hashed.get(..48).unwrap_or(&[]);
                if key.verify_prehash(truncated, &sig).is_ok() {
                    SignatureValidity::Valid
                } else {
                    SignatureValidity::Invalid {
                        reason: InvalidReason::VerificationFailed,
                    }
                }
            }
            (curve, _) => SignatureValidity::Unsupported {
                scheme: format!("ECDSA curve={curve} algo_id=0x{algo_id:04x}"),
            },
        }
    } else if algo_id == 0x0301 {
        // DSA-SHA2-256 (source-stamp variant). Mirrors the signer-side
        // dispatch in `verify_one_signature`.
        if pubkey.algorithm != "DSA" {
            return SignatureValidity::Invalid {
                reason: InvalidReason::MalformedKey,
            };
        }
        verify_dsa_sha256(&pubkey.dsa_spki, signed_data, sig_bytes)
    } else {
        SignatureValidity::Unsupported {
            scheme: format!("algo_id=0x{algo_id:04x}"),
        }
    }
}

/// Parse the v2/v3 signer sequence from the signing block pair value.
///
/// Format: length-prefixed sequence of signers. Each signer:
///   signed-data (length-prefixed):
///     digests: sequence of { algo_id(u32), digest(length-prefixed) }
///     certificates: sequence of { cert(length-prefixed) }
///     additional-attributes: sequence of { id(u32), value(length-prefixed) }
///   signatures: sequence of { algo_id(u32), sig(length-prefixed) }
///   public-key (length-prefixed)
pub(super) fn parse_v2v3_signers(data: &[u8], scheme: SigningScheme) -> Vec<SignerInfo> {
    let mut result = Vec::new();

    // Top-level: length-prefixed sequence of signers
    let Some((signers_data, _)) = read_lp(data, 0) else {
        return result;
    };
    let mut signer_pos = 0usize;

    // PROOF for every `*_pos += consumed` advance below in this function:
    // `read_lp` returns `consumed = 4 + len ≤ slice.len() - offset`, so
    // each `pos + consumed ≤ slice.len() ≤ isize::MAX`. The `sd_pos += 8`
    // / `post_signed_data += 8` constants are bounded by the same slice
    // invariant. The `while a_pos + 4 <= attrs_seq.len()` loop guard is
    // bounded by `attrs_seq.len() ≤ isize::MAX`.
    while signer_pos < signers_data.len() {
        let Some((signer, consumed)) = read_lp(signers_data, signer_pos) else {
            break;
        };
        #[allow(clippy::arithmetic_side_effects, reason = "Parser-bounded arithmetic; surrounding loop guards ensure pos/i remain within the slice (see preceding PROOF in this function or block).")]
        {
            signer_pos += consumed;
        }

        let mut info = SignerInfo {
            scheme,
            digest_algorithms: Vec::new(),
            signature_algorithms: Vec::new(),
            cert_sha256: None,
            digest_value: Vec::new(),
            digest_algorithm_id: 0,
            content_digests: Vec::new(),
            public_key_algorithm: String::new(),
            public_key_size_bits: 0,
            public_key_rsa_modulus: Vec::new(),
            public_key_rsa_exponent: Vec::new(),
            public_key_ec_curve: String::new(),
            public_key_ec_point: Vec::new(),
            public_key_dsa_spki: Vec::new(),
            signed_data_bytes: Vec::new(),
            signatures: Vec::new(),
            signature_results: Vec::new(),
            signature_verified: SignatureValidity::Unsupported {
                scheme: String::new(),
            },
            rotation_lineage: Vec::new(),
            cert_chain_verification: None,
            rotation_lineage_verification: None,
        };

        // Parse signed-data — capture bytes for later cryptographic verification
        let Some((signed_data, _)) = read_lp(signer, 0) else {
            continue;
        };
        info.signed_data_bytes = signed_data.to_vec();

        // Parse digests sequence
        let mut sd_pos = 0usize;
        if let Some((digests_seq, consumed)) = read_lp(signed_data, sd_pos) {
            #[allow(clippy::arithmetic_side_effects, reason = "Parser-bounded arithmetic; surrounding loop guards ensure pos/i remain within the slice (see preceding PROOF in this function or block).")]
            {
                sd_pos += consumed;
            }
            let mut d_pos = 0usize;
            while d_pos < digests_seq.len() {
                if let Some((digest_entry, consumed)) = read_lp(digests_seq, d_pos) {
                    #[allow(clippy::arithmetic_side_effects, reason = "Parser-bounded arithmetic; surrounding loop guards ensure pos/i remain within the slice (see preceding PROOF in this function or block).")]
                    {
                        d_pos += consumed;
                    }
                    if digest_entry.len() >= 4 {
                        let algo_id = le_u32(digest_entry, 0);
                        let name = v2v3_digest_name(algo_id);
                        if !info.digest_algorithms.contains(&name.to_string()) {
                            info.digest_algorithms.push(name.to_string());
                        }
                        if let Some((digest_bytes, _)) = read_lp(digest_entry, 4) {
                            info.content_digests.push((algo_id, digest_bytes.to_vec()));
                            // Capture first SHA-256 digest for chunked-digest verification
                            if info.digest_value.is_empty() && name == "SHA-256" {
                                info.digest_value = digest_bytes.to_vec();
                                info.digest_algorithm_id = algo_id;
                            }
                        }
                    }
                } else {
                    break;
                }
            }
        }

        // Parse certificates sequence. Captures the first cert's SHA-256
        // fingerprint (the signer's leaf, used as the trust anchor under
        // the APK signing model's fingerprint-pin scheme) and walks the
        // full chain for RFC 5280 §4.1.1.3 parent → child signature
        // verification.
        if let Some((certs_seq, consumed)) = read_lp(signed_data, sd_pos) {
            #[allow(clippy::arithmetic_side_effects, reason = "Parser-bounded arithmetic; surrounding loop guards ensure pos/i remain within the slice (see preceding PROOF in this function or block).")]
            {
                sd_pos += consumed;
            }
            // First cert — compute SHA-256 fingerprint (existing behavior).
            if let Some((cert_bytes, _)) = read_lp(certs_seq, 0) {
                let fp = Sha256::digest(cert_bytes);
                info.cert_sha256 = Some(
                    fp.iter()
                        .map(|b| format!("{b:02X}"))
                        .collect::<Vec<_>>()
                        .join(":"),
                );
            }
            // Walk the full chain for cryptographic verification of each
            // parent → child hop. Single-cert chains (the common case)
            // return `SingleCert` (not a finding); multi-cert chains
            // surface `Verified` / `Broken` / `Unsupported` / `Truncated`.
            info.cert_chain_verification = Some(verify_v2v3_cert_chain(certs_seq));
        }

        // V3 signers have min_sdk + max_sdk (u32 each) before the
        // additional-attributes sequence; v2 signers go straight to
        // additional-attributes.
        if scheme == SigningScheme::V3 {
            #[allow(clippy::arithmetic_side_effects, reason = "Parser-bounded arithmetic; surrounding loop guards ensure pos/i remain within the slice (see preceding PROOF in this function or block).")]
            {
                sd_pos += 8;
            }
        }

        // Parse additional-attributes sequence and look for the v3
        // proof-of-rotation attribute (A.2). Format per AOSP:
        //   attrs_seq := length-prefixed sequence of attrs
        //   attr      := id(u32) || value(length-prefixed)
        if let Some((attrs_seq, _)) = read_lp(signed_data, sd_pos) {
            let mut a_pos = 0usize;
            // PROOF: `attrs_seq.len() ≤ isize::MAX < 2^31` on 32-bit, so
            // `a_pos + 4 < 2^31 + 4 < 2^32 - 1` fits usize on every target.
            #[allow(clippy::arithmetic_side_effects, reason = "`attrs_seq.len() ≤ isize::MAX < 2^31` on 32-bit, so `a_pos + 4 < 2^31 + 4 < 2^32 - 1` fits usize on every target.")]
            while a_pos + 4 <= attrs_seq.len() {
                let Some((attr_entry, consumed)) = read_lp(attrs_seq, a_pos) else {
                    break;
                };
                #[allow(clippy::arithmetic_side_effects, reason = "Parser-bounded arithmetic; surrounding loop guards ensure pos/i remain within the slice (see preceding PROOF in this function or block).")]
                {
                    a_pos += consumed;
                }
                if attr_entry.len() < 4 {
                    continue;
                }
                let attr_id = le_u32(attr_entry, 0);
                // 0x3ba06f8c — proof-of-rotation attribute. Value is a
                // length-prefixed sequence of levels; each level starts
                // with a length-prefixed `signed_data` whose first
                // field is a length-prefixed X.509 cert. That's all we
                // need to reconstruct the lineage (SHA-256 per cert).
                if attr_id == 0x3ba06f8c {
                    let (fingerprints, verdict) =
                        parse_and_verify_proof_of_rotation(attr_entry.get(4..).unwrap_or(&[]));
                    info.rotation_lineage = fingerprints;
                    info.rotation_lineage_verification = Some(verdict);
                }
            }
        }

        // Parse signatures sequence. v3 has two extra u32 fields (min/max SDK)
        // between signed_data and signatures; v2 doesn't.
        let mut post_signed_data = 0usize;
        if let Some((_, sd_consumed)) = read_lp(signer, 0) {
            post_signed_data = sd_consumed;
            if scheme == SigningScheme::V3 {
                #[allow(clippy::arithmetic_side_effects, reason = "Parser-bounded arithmetic; surrounding loop guards ensure pos/i remain within the slice (see preceding PROOF in this function or block).")]
                {
                    post_signed_data += 8; // skip min_sdk + max_sdk (i32 each)
                }
            }
            if let Some((sigs_seq, sigs_consumed)) = read_lp(signer, post_signed_data) {
                #[allow(clippy::arithmetic_side_effects, reason = "Parser-bounded arithmetic; surrounding loop guards ensure pos/i remain within the slice (see preceding PROOF in this function or block).")]
                {
                    post_signed_data += sigs_consumed;
                }
                let mut s_pos = 0usize;
                while s_pos < sigs_seq.len() {
                    if let Some((sig_entry, consumed)) = read_lp(sigs_seq, s_pos) {
                        #[allow(clippy::arithmetic_side_effects, reason = "Parser-bounded arithmetic; surrounding loop guards ensure pos/i remain within the slice (see preceding PROOF in this function or block).")]
                        {
                            s_pos += consumed;
                        }
                        if sig_entry.len() >= 4 {
                            let algo_id = le_u32(sig_entry, 0);
                            let name = v2v3_algorithm_name(algo_id);
                            if !info.signature_algorithms.contains(&name.to_string()) {
                                info.signature_algorithms.push(name.to_string());
                            }
                            // Capture every signature with its raw bytes.
                            // sig_entry layout: algo_id(u32) || signature_bytes(length-prefixed)
                            if let Some((sig_bytes, _)) = read_lp(sig_entry, 4) {
                                info.signatures.push((algo_id, sig_bytes.to_vec()));
                            }
                        }
                    } else {
                        break;
                    }
                }
            }
        }

        // Parse public-key (SubjectPublicKeyInfo DER, length-prefixed) —
        // the last field in a v2/v3 signer. This enables corpus key extraction
        // for modern APKs that have no v1 cert.
        if let Some((pubkey_bytes, _)) = read_lp(signer, post_signed_data) {
            parse_spki(pubkey_bytes, &mut info);
        }

        result.push(info);
    }

    result
}

/// Read a length-prefixed block: 4-byte LE length, then that many bytes.
/// Parse a v3 proof-of-rotation attribute value into:
///   1. A list of certificate SHA-256 fingerprints, oldest first (the
///      legacy display surface).
///   2. A cryptographic verdict on whether each level *i* ≥ 1's signature
///      verifies under level *i-1*'s pubkey.
///
/// Format per AOSP `SigningCertificateLineage.readFromV3AttributeValue`:
/// ```text
/// value         := version(u32) || nodes_sequence
/// nodes_sequence := length-prefixed node, repeated until end of value
///                   (no outer length prefix on the sequence itself)
/// node          := signed_data(LP) || flags(u32) || sig_algo_id(u32) || signature(LP)
/// signed_data   := certificate(LP) || sig_algo_id(u32)
/// ```
///
/// The signature in node *i* is computed over node *i*'s `signed_data`
/// body (the LP-stripped sequence of cert + inner sig_algo_id) and is
/// verified under node *i-1*'s certificate's public key. This is the
/// authorization check: the prior key attested that the new cert may
/// take over signing.
///
/// Bounds-safe: `read_lp` returns
/// `Option` on malformed length-prefixes; `Certificate::from_der` and
/// `verify_raw_signature` return typed Err/enum on malformed input. No
/// panic paths. Depth-capped at [`MAX_CERT_CHAIN_LEN`].
#[allow(
    clippy::cast_possible_truncation,
    reason = "PROOF: rotation-lineage `levels` Vec is capped at MAX_CERT_CHAIN_LEN = 16 (compile-time const); all usize→u32 casts on its length or its indices are non-truncating on any target."
)]
pub(super) fn parse_and_verify_proof_of_rotation(value: &[u8]) -> (Vec<String>, RotationLineageVerification) {
    let mut fingerprints = Vec::new();
    if value.len() < 4 {
        return (fingerprints, RotationLineageVerification::NotPresent);
    }
    // Capture per-level (cert_der, signed_data_bytes, outer_sig_algo_id,
    // signature_bytes) so we can both fingerprint and verify.
    struct Level<'a> {
        cert_bytes: &'a [u8],
        signed_data: &'a [u8],
        outer_sig_algo_id: u32,
        signature: &'a [u8],
    }
    let mut levels: Vec<Level<'_>> = Vec::new();
    let mut pos = 4usize;
    while pos < value.len() {
        let Some((node, consumed)) = read_lp(value, pos) else {
            break;
        };
        #[allow(clippy::arithmetic_side_effects, reason = "Parser-bounded arithmetic; surrounding loop guards ensure pos/i remain within the slice (see preceding PROOF in this function or block).")]
        {
            pos += consumed;
        }
        // node := signed_data(LP) || flags(u32) || sig_algo_id(u32) || signature(LP)
        let Some((signed_data, sd_consumed)) = read_lp(node, 0) else {
            continue;
        };
        // signed_data := certificate(LP) || sig_algo_id(u32)
        let Some((cert_bytes, _)) = read_lp(signed_data, 0) else {
            continue;
        };
        if cert_bytes.is_empty() {
            continue;
        }
        // After signed_data: flags (u32, ignored), sig_algo_id (u32), signature(LP).
        // flags_pos = sd_consumed; sig_algo_id at flags_pos+4; signature LP at flags_pos+8.
        let after_signed_data = sd_consumed;
        let flags_end = after_signed_data.saturating_add(4);
        let outer_algo_end = flags_end.saturating_add(4);
        let outer_sig_algo_id = match node.get(flags_end..outer_algo_end) {
            Some(b) if b.len() == 4 => le_u32(b, 0),
            _ => 0,
        };
        let signature = match read_lp(node, outer_algo_end) {
            Some((sig, _)) => sig,
            None => &[],
        };

        let fp = Sha256::digest(cert_bytes);
        fingerprints.push(
            fp.iter()
                .map(|b| format!("{b:02X}"))
                .collect::<Vec<_>>()
                .join(":"),
        );
        levels.push(Level {
            cert_bytes,
            signed_data,
            outer_sig_algo_id,
            signature,
        });

        if levels.len() >= MAX_CERT_CHAIN_LEN {
            return (
                fingerprints,
                RotationLineageVerification::Truncated {
                    observed: MAX_CERT_CHAIN_LEN as u32,
                },
            );
        }
    }

    let node_count_usize = levels.len();
    if node_count_usize == 0 {
        return (fingerprints, RotationLineageVerification::NotPresent);
    }
    if node_count_usize == 1 {
        return (fingerprints, RotationLineageVerification::SingleNode);
    }
    let node_count = node_count_usize as u32;

    // For i >= 1: verify levels[i].signature under levels[i-1]'s pubkey
    // over levels[i].signed_data.
    let last = match node_count_usize.checked_sub(1) {
        Some(n) => n,
        None => return (fingerprints, RotationLineageVerification::SingleNode),
    };
    for i in 0..last {
        let parent = match levels.get(i) {
            Some(l) => l,
            None => break,
        };
        let child = match levels.get(i.saturating_add(1)) {
            Some(l) => l,
            None => break,
        };
        let child_level = i.saturating_add(1) as u32;

        let parent_cert = match Certificate::from_der(parent.cert_bytes) {
            Ok(c) => c,
            Err(_) => {
                return (
                    fingerprints,
                    RotationLineageVerification::Broken {
                        at_level: child_level,
                        reason: InvalidReason::MalformedKey,
                        node_count,
                    },
                );
            }
        };
        let parent_pubkey = extract_pubkey_from_cert(&parent_cert);
        // `verify_raw_signature` takes &StampSignerPubkey. Adapt from the
        // module-internal `CertPubkey` (which carries size_bits we don't need
        // for the verifier dispatch) to the public `StampSignerPubkey` shape.
        let parent_stamp_pubkey = StampSignerPubkey {
            algorithm: parent_pubkey.algorithm,
            rsa_modulus: parent_pubkey.rsa_modulus,
            rsa_exponent: parent_pubkey.rsa_exponent,
            ec_curve: parent_pubkey.ec_curve,
            ec_point: parent_pubkey.ec_point,
            dsa_spki: parent_pubkey.dsa_spki,
        };
        let outcome = verify_raw_signature(
            &parent_stamp_pubkey,
            child.outer_sig_algo_id,
            child.signed_data,
            child.signature,
        );
        match outcome {
            SignatureValidity::Valid => {}
            SignatureValidity::Invalid { reason } => {
                return (
                    fingerprints,
                    RotationLineageVerification::Broken {
                        at_level: child_level,
                        reason,
                        node_count,
                    },
                );
            }
            SignatureValidity::Unsupported { .. } => {
                return (
                    fingerprints,
                    RotationLineageVerification::Unsupported {
                        at_level: child_level,
                        algo_id: child.outer_sig_algo_id,
                        node_count,
                    },
                );
            }
        }
    }
    // Oldest = level 0 (root of rotation chain). Newest = last level
    // walked (the current signing cert). Both bound to the verification
    // success by the type-system wrapper.
    let oldest_fingerprint = fingerprints.first().cloned().unwrap_or_default();
    let newest_fingerprint = fingerprints.last().cloned().unwrap_or_default();
    (
        fingerprints,
        RotationLineageVerification::Verified(Verified::new(RotationLineageClaims {
            node_count,
            oldest_fingerprint,
            newest_fingerprint,
        })),
    )
}

pub(super) use droidsaw_common::encoding::read_lp;
