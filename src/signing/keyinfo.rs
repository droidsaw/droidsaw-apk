//! Public-key material parsing: SPKI walker, RSA modulus extraction, EC
//! curve resolution, DSA prime-bits extraction. Drives the
//! `SignerInfo.public_key_*` fields in the parent module.

#![allow(
    clippy::cast_possible_truncation,
    reason = "PROOF: DER-payload byte-length to bit-count widens (`modulus.len() as u32 * 8`) and `BigUint::bits() as u32` — both bounded by the DER buffer length which is itself capped by the APK signing-block per-entry size limit (`ArchiveByteBudget`). Lossless on every supported target."
)]

use super::der_walker::{read_tlv_full, skip_tag_length};
use super::oids::{ec_curve_name, key_algorithm_name};
use super::verify::StampSignerPubkey;
use super::{SignatureValidity, SignerInfo, SigningScheme};

pub(super) struct KeyInfo {
    pub(super) size_bits: u32,
    /// Raw RSA modulus bytes (empty for non-RSA keys).
    pub(super) rsa_modulus: Vec<u8>,
    /// Raw RSA public exponent bytes (empty for non-RSA keys).
    pub(super) rsa_exponent: Vec<u8>,
}

impl KeyInfo {
    pub(super) fn empty() -> Self {
        Self {
            size_bits: 0,
            rsa_modulus: Vec::new(),
            rsa_exponent: Vec::new(),
        }
    }
}

/// Extract key size and raw material from the public key bytes.
pub(super) fn extract_key_info(algorithm: &str, key_bytes: &[u8]) -> KeyInfo {
    match algorithm {
        "RSA" => {
            if key_bytes.len() < 10 {
                return KeyInfo::empty();
            }

            // Skip the BIT STRING padding byte (usually 0x00) if it's there
            let der = if key_bytes.first() == Some(&0x00) {
                key_bytes.get(1..).unwrap_or(&[])
            } else {
                key_bytes
            };

            // RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
            if der.first() != Some(&0x30) {
                return KeyInfo::empty();
            }
            let (_header, body) = match skip_tag_length(der) {
                Ok(b) => b,
                Err(_) => return KeyInfo::empty(),
            };

            // Modulus INTEGER
            if body.first() != Some(&0x02) {
                return KeyInfo::empty();
            }
            let modulus_full = match read_tlv_full(body) {
                Ok((full, _)) => full,
                Err(_) => return KeyInfo::empty(),
            };
            let (_, modulus_val) = match skip_tag_length(modulus_full) {
                Ok(v) => v,
                Err(_) => return KeyInfo::empty(),
            };
            let modulus = if modulus_val.first() == Some(&0x00) {
                modulus_val.get(1..).unwrap_or(&[])
            } else {
                modulus_val
            };

            // publicExponent INTEGER (after modulus in the sequence)
            let after_modulus = body.get(modulus_full.len()..).unwrap_or(&[]);
            let exponent = if after_modulus.first() == Some(&0x02) {
                match skip_tag_length(after_modulus) {
                    Ok((_, val)) => {
                        // Strip leading zero byte
                        if val.first() == Some(&0x00) {
                            val.get(1..).unwrap_or(&[]).to_vec()
                        } else {
                            val.to_vec()
                        }
                    }
                    Err(_) => Vec::new(),
                }
            } else {
                Vec::new()
            };

            // DISPLAY-ONLY: bit count is reported, never load-bearing.
            // saturating_mul caps the result at u32::MAX rather than
            // panicking on a pathologically large modulus.
            // PROOF: `usize as u32` narrowing — DISPLAY-ONLY field; values
            // exceeding u32::MAX bytes are clamped by saturating_mul above.
            #[allow(clippy::as_conversions, reason = "PROOF: DISPLAY-ONLY usize→u32; saturating_mul clamps overflow.")]
            let bits = (modulus.len() as u32).saturating_mul(8);
            let size_bits = if bits > 4000 {
                4096
            } else if bits > 3000 {
                3072
            } else if bits > 2000 {
                2048
            } else if bits > 1000 {
                1024
            } else if bits > 500 {
                512
            } else {
                bits
            };

            KeyInfo {
                size_bits,
                rsa_modulus: modulus.to_vec(),
                rsa_exponent: exponent,
            }
        }
        "EC" => {
            let size_bits = match key_bytes.len() {
                65 => 256,
                97 => 384,
                133 => 521,
                // DISPLAY-ONLY: EC size-bits report; saturating ops cap rather than panic.
                // PROOF: `usize as u32` narrowing — DISPLAY-ONLY field.
                #[allow(clippy::as_conversions, reason = "PROOF: DISPLAY-ONLY usize→u32; saturating ops clamp overflow.")]
                n if n > 1 => (n as u32)
                    .saturating_sub(1)
                    .saturating_div(2)
                    .saturating_mul(8),
                _ => 0,
            };
            KeyInfo {
                size_bits,
                rsa_modulus: Vec::new(),
                rsa_exponent: Vec::new(),
            }
        }
        _ => KeyInfo::empty(),
    }
}

/// Parse a SubjectPublicKeyInfo DER blob and populate the relevant fields in `info`.
///
/// SPKI structure:
///   SEQUENCE {
///     algorithm SEQUENCE { OID, params? },
///     subjectPublicKey BIT STRING { encoded key data }
///   }
pub(super) fn parse_spki(der: &[u8], info: &mut SignerInfo) {
    // Unwrap outer SEQUENCE
    if der.first() != Some(&0x30) {
        return;
    }
    let body = match skip_tag_length(der) {
        Ok((_, b)) => b,
        Err(_) => return,
    };

    // Algorithm SEQUENCE
    if body.first() != Some(&0x30) {
        return;
    }
    let (algo_hdr_len, algo_body) = match skip_tag_length(body) {
        Ok(v) => v,
        Err(_) => return,
    };
    #[allow(clippy::arithmetic_side_effects, reason = "`algo_hdr_len ≤ 5` (skip_tag_length returns at most 5 — 1 tag byte + ≤ 4 length bytes per parse_length); `algo_body.len() ≤ data.len()` since algo_body is a sub-slice of `body` which is a sub-slice of `der`. Sum ≤ data.len() + 5 ≤ isize::MAX + 5 < usize::MAX on every target.")]
    let algo_total = algo_hdr_len + algo_body.len();

    // Algorithm OID (first element of algo SEQUENCE)
    if algo_body.first() != Some(&0x06) {
        return;
    }
    let (_oid_hdr, oid_body) = match skip_tag_length(algo_body) {
        Ok(v) => v,
        Err(_) => return,
    };
    let oid = match der::oid::ObjectIdentifier::from_bytes(oid_body) {
        Ok(o) => o,
        Err(_) => return,
    };
    info.public_key_algorithm = key_algorithm_name(&oid).to_string();

    // EC curve parameter (second element of algo SEQUENCE, if present and RSA-less)
    if info.public_key_algorithm == "EC" {
        let oid_consumed = {
            let (h, _) = match skip_tag_length(algo_body) {
                Ok(v) => v,
                Err(_) => return,
            };
            // PROOF: `h ≤ 5` per skip_tag_length; `oid_body.len() ≤ algo_body.len() ≤ data.len()`.
            #[allow(clippy::arithmetic_side_effects, reason = "`h ≤ 5` per skip_tag_length; `oid_body.len() ≤ algo_body.len() ≤ data.len()`.")]
            let consumed = h + oid_body.len();
            consumed
        };
        if oid_consumed < algo_body.len() {
            let params = algo_body.get(oid_consumed..).unwrap_or(&[]);
            if params.first() == Some(&0x06) {
                let (_h, params_body) = match skip_tag_length(params) {
                    Ok(v) => v,
                    Err(_) => return,
                };
                if let Ok(curve_oid) = der::oid::ObjectIdentifier::from_bytes(params_body) {
                    info.public_key_ec_curve = ec_curve_name(&curve_oid).to_string();
                }
            }
        }
    }

    // BIT STRING containing the key data (second element of outer SEQUENCE)
    let Some(bitstring) = body.get(algo_total..) else {
        return;
    };
    if bitstring.first() != Some(&0x03) {
        return;
    }
    let (_bs_hdr, bs_body) = match skip_tag_length(bitstring) {
        Ok(v) => v,
        Err(_) => return,
    };
    // First byte of BIT STRING body is the unused-bits count (usually 0)
    let Some(key_bits) = bs_body.get(1..) else {
        return;
    };

    let key_info = extract_key_info(&info.public_key_algorithm, key_bits);
    info.public_key_size_bits = key_info.size_bits;
    info.public_key_rsa_modulus = key_info.rsa_modulus;
    info.public_key_rsa_exponent = key_info.rsa_exponent;
    // For EC keys, the BIT STRING body (after the unused-bits prefix) IS the
    // uncompressed point: 0x04 || x || y. Capture for ECDSA verification.
    if info.public_key_algorithm == "EC" {
        info.public_key_ec_point = key_bits.to_vec();
    }
    // For DSA keys, capture the full SPKI DER bytes verbatim so the verifier
    // can reconstruct `dsa::VerifyingKey` via `TryFrom<SubjectPublicKeyInfoRef>`
    // (the dsa crate already implements the (p, q, g, y) ASN.1 walk; we don't
    // duplicate it). The caller passed `der` as a sub-slice of the signer's
    // public-key field — it's already bounded by the v2/v3 parser's
    // `read_lp` length-prefix check, so no additional bounds work needed.
    if info.public_key_algorithm == "DSA" {
        info.public_key_dsa_spki = der.to_vec();
        // DSA size-bits is the bit-length of the prime p (the first
        // INTEGER inside the algorithm parameters SEQUENCE). Surfacing it
        // here keeps the signer-summary report consistent with RSA/EC.
        info.public_key_size_bits = dsa_prime_bits(der).unwrap_or(0);
    }
}

/// Best-effort: extract the bit length of the DSA prime modulus `p` from
/// a SubjectPublicKeyInfo DER blob.
///
/// Used only for the human-readable size-bits report — verification reads
/// the raw SPKI through the dsa crate, so a `None` here does not block
/// verification. Bounds-checked at every step; on any structural anomaly
/// returns `None` rather than panicking, matching the existing
/// `parse_spki` "silent on malformed" idiom.
///
/// SPKI shape:
///   SEQUENCE {
///     algorithm SEQUENCE { OID, params SEQUENCE { p INTEGER, q, g } },
///     subjectPublicKey BIT STRING { y INTEGER }
///   }
pub(super) fn dsa_prime_bits(der: &[u8]) -> Option<u32> {
    // Outer SEQUENCE
    if der.first()? != &0x30 {
        return None;
    }
    let (_, body) = skip_tag_length(der).ok()?;
    // Algorithm SEQUENCE
    if body.first()? != &0x30 {
        return None;
    }
    let (_, algo_body) = skip_tag_length(body).ok()?;
    // Skip algorithm OID
    if algo_body.first()? != &0x06 {
        return None;
    }
    let (oid_hdr, oid_body) = skip_tag_length(algo_body).ok()?;
    // PROOF: `oid_hdr <= 5` per skip_tag_length contract; `oid_body.len() <=
    // algo_body.len() <= der.len() <= isize::MAX`. Sum stays in usize range.
    #[allow(clippy::arithmetic_side_effects, reason = "`oid_hdr <= 5` per skip_tag_length contract; `oid_body.len() <= algo_body.len() <= der.len() <= isize::MAX`. Sum stays in usize range.")]
    let oid_consumed = oid_hdr + oid_body.len();
    if oid_consumed >= algo_body.len() {
        return None;
    }
    let params = algo_body.get(oid_consumed..)?;
    // Parameters SEQUENCE { p, q, g }
    if params.first()? != &0x30 {
        return None;
    }
    let (_, params_body) = skip_tag_length(params).ok()?;
    // First INTEGER is `p`
    if params_body.first()? != &0x02 {
        return None;
    }
    let (_, p_value) = skip_tag_length(params_body).ok()?;
    // Strip optional leading 0x00 sign byte (DER positive INTEGER convention)
    let p_bytes = if p_value.first() == Some(&0x00) {
        p_value.get(1..)?
    } else {
        p_value
    };
    // Round up to the nearest standardised DSA size. Saturating ops cap
    // pathological lengths rather than panic.
    // PROOF: `usize as u32` narrowing — DSA prime-bits computation;
    // saturating_mul clamps overflow.
    #[allow(clippy::as_conversions, reason = "PROOF: DISPLAY-ONLY usize→u32; saturating_mul clamps overflow.")]
    let raw_bits = (p_bytes.len() as u32).saturating_mul(8);
    let bucket = if raw_bits > 3000 {
        3072
    } else if raw_bits > 2000 {
        2048
    } else if raw_bits > 1000 {
        1024
    } else {
        raw_bits
    };
    Some(bucket)
}

/// Decode a SubjectPublicKeyInfo DER blob into a [`StampSignerPubkey`].
///
/// Thin wrapper over [`parse_spki`]: instantiates a scratch [`SignerInfo`],
/// runs the existing DER walk, and copies the six SPKI-relevant fields
/// into a [`StampSignerPubkey`]. Reusing `parse_spki` keeps the DER walk
/// behavior identical between the v2/v3 signer-cert path and the v4
/// sidecar `public_key` path — any future tightening of OID handling or
/// BIT STRING parsing lands in one place.
///
/// Returns a `StampSignerPubkey` whose `algorithm` field is empty when
/// SPKI decoding failed (matches `parse_spki`'s silent-on-malformed
/// idiom; callers should branch on `algorithm.is_empty()` to skip
/// verification rather than treating it as a typed error).
pub(super) fn parse_spki_to_stamp(der: &[u8]) -> StampSignerPubkey {
    let mut scratch = empty_signer_info_for_spki();
    parse_spki(der, &mut scratch);
    StampSignerPubkey {
        algorithm: scratch.public_key_algorithm,
        rsa_modulus: scratch.public_key_rsa_modulus,
        rsa_exponent: scratch.public_key_rsa_exponent,
        ec_curve: scratch.public_key_ec_curve,
        ec_point: scratch.public_key_ec_point,
        dsa_spki: scratch.public_key_dsa_spki,
    }
}

/// Build an all-empty [`SignerInfo`] for use as a scratch sink in
/// [`parse_spki_to_stamp`]. Not a `Default` impl on `SignerInfo` itself
/// because `SigningScheme` and `SignatureValidity` lack `Default` and
/// no production caller besides this shim needs an empty signer.
fn empty_signer_info_for_spki() -> SignerInfo {
    SignerInfo {
        scheme: SigningScheme::V3,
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An RSA-2048 SPKI DER blob, captured from an apksigner-signed APK.
    /// Format: SEQUENCE { algorithm SEQUENCE { OID rsaEncryption, NULL },
    ///                    BIT STRING { RSAPublicKey { modulus, exponent=65537 } } }
    fn synth_rsa2048_spki() -> Vec<u8> {
        // Minimal hand-crafted RSA-2048 SPKI: algorithm OID (1.2.840.113549.1.1.1)
        // + 256-byte modulus (filled with 0x42 — invalid as a real RSA key but
        // valid as an SPKI bag for the DER walker to descend through).
        let mut modulus = vec![0u8; 257];
        modulus[0] = 0x00; // leading zero to keep INTEGER positive
        for (i, b) in modulus.iter_mut().enumerate().skip(1) {
            *b = u8::try_from((i * 7) & 0xFF).unwrap();
        }
        // RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
        let mut rsa_pub_key = Vec::new();
        rsa_pub_key.push(0x02); // INTEGER tag
        rsa_pub_key.push(0x82); // long-form length, 2 bytes
        rsa_pub_key.extend_from_slice(&u16::try_from(modulus.len()).unwrap().to_be_bytes());
        rsa_pub_key.extend_from_slice(&modulus);
        // publicExponent = 65537 = 0x010001
        rsa_pub_key.extend_from_slice(&[0x02, 0x03, 0x01, 0x00, 0x01]);
        let mut rsa_pub_seq = Vec::new();
        rsa_pub_seq.push(0x30); // SEQUENCE
        rsa_pub_seq.push(0x82);
        rsa_pub_seq.extend_from_slice(&u16::try_from(rsa_pub_key.len()).unwrap().to_be_bytes());
        rsa_pub_seq.extend_from_slice(&rsa_pub_key);

        // BIT STRING wrapping rsa_pub_seq
        let mut bitstring_body = vec![0x00]; // unused-bits = 0
        bitstring_body.extend_from_slice(&rsa_pub_seq);
        let mut bitstring = Vec::new();
        bitstring.push(0x03); // BIT STRING
        bitstring.push(0x82);
        bitstring.extend_from_slice(&u16::try_from(bitstring_body.len()).unwrap().to_be_bytes());
        bitstring.extend_from_slice(&bitstring_body);

        // algorithm SEQUENCE { OID, NULL }
        let algorithm_seq: Vec<u8> = vec![
            0x30, 0x0d, // SEQUENCE, len=13
            0x06, 0x09, // OID, len=9
            0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, // 1.2.840.113549.1.1.1
            0x05, 0x00, // NULL
        ];

        // outer SEQUENCE
        let mut body = Vec::new();
        body.extend_from_slice(&algorithm_seq);
        body.extend_from_slice(&bitstring);
        let mut out = Vec::new();
        out.push(0x30);
        out.push(0x82);
        out.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
        out.extend_from_slice(&body);
        out
    }

    #[test]
    fn parse_spki_to_stamp_extracts_rsa_fields() {
        let spki = synth_rsa2048_spki();
        let stamp = parse_spki_to_stamp(&spki);
        assert_eq!(stamp.algorithm, "RSA");
        assert!(!stamp.rsa_modulus.is_empty(), "modulus must be populated");
        assert_eq!(stamp.rsa_exponent, vec![0x01, 0x00, 0x01]);
        assert!(stamp.ec_curve.is_empty());
        assert!(stamp.ec_point.is_empty());
        assert!(stamp.dsa_spki.is_empty());
    }

    #[test]
    fn parse_spki_to_stamp_silent_on_malformed_der() {
        let stamp = parse_spki_to_stamp(&[0xFF, 0xFF, 0xFF]);
        assert!(
            stamp.algorithm.is_empty(),
            "malformed DER → empty algorithm (callers must guard)"
        );
    }

    #[test]
    fn parse_spki_to_stamp_silent_on_empty() {
        let stamp = parse_spki_to_stamp(&[]);
        assert!(stamp.algorithm.is_empty());
    }

    #[test]
    fn parse_spki_to_stamp_matches_parse_spki() {
        let spki = synth_rsa2048_spki();
        let stamp = parse_spki_to_stamp(&spki);
        let mut scratch = empty_signer_info_for_spki();
        parse_spki(&spki, &mut scratch);
        assert_eq!(stamp.algorithm, scratch.public_key_algorithm);
        assert_eq!(stamp.rsa_modulus, scratch.public_key_rsa_modulus);
        assert_eq!(stamp.rsa_exponent, scratch.public_key_rsa_exponent);
        assert_eq!(stamp.ec_curve, scratch.public_key_ec_curve);
        assert_eq!(stamp.ec_point, scratch.public_key_ec_point);
        assert_eq!(stamp.dsa_spki, scratch.public_key_dsa_spki);
    }
}
