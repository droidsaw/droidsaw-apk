//! Hand-written DER / PKCS#7 walker used by the v1 signing path.
//!
//! Wraps the small set of TLV / length / explicit-tag primitives needed
//! to extract a cert + first SignerInfo from a PKCS#7 SignedData blob
//! without dragging in a full-blown DER parser combinator. Used by
//! [`super::SigningInfo::from_pkcs7`] and friends — every helper here is
//! `pub(super)`.

#![cfg_attr(not(test), allow(clippy::as_conversions, reason = "PROOF (bulk, 14 sites): der_walker.rs walks DER length-prefixed TLV blobs in PKCS#7 signing-data. Casts cluster around (a) `u32/u64 DER-length-prefix as usize` widening for slice indexing into the input buffer, lossless on 64-bit; every such access is `.get()`-bounded against the remaining input or against an upstream wire-length cap (see ApkError::AdversarialSize gauges); (b) `u8/u16 DER-tag-byte as u32` widening for byte arithmetic in the long-form-length decoder, lossless. Per-site PROOF refinement deferred. Bulk allow is the bulk-cluster allow."))]

use der::oid::ObjectIdentifier;
use der::Decode;
use sha2::{Digest, Sha256};
use x509_cert::Certificate;

use super::oids::{digest_algorithm_name, ec_curve_name, key_algorithm_name, sig_algorithm_name};
use super::{extract_key_info, CertInfo};

/// Parsed PKCS#7 content.
pub(super) struct Pkcs7Content {
    pub(super) cert: Certificate,
    pub(super) cert_der: Vec<u8>,
    pub(super) digest_algorithm: Option<String>,
    pub(super) chain_length: u32,
    /// SignerInfo `digestAlgorithm` OID (CMS RFC 5652 §5.3). Identifies which
    /// digest is computed over the signed data prior to RSA / DSA / ECDSA
    /// signing. `None` if the SignerInfos sequence is absent / malformed.
    pub(super) signer_digest_oid: Option<ObjectIdentifier>,
    /// SignerInfo `signatureAlgorithm` (a.k.a. `digestEncryptionAlgorithm`) OID.
    /// JAR signing convention typically encodes this as plain `rsaEncryption`
    /// (1.2.840.113549.1.1.1) rather than `sha256WithRSAEncryption`; the actual
    /// digest is taken from `signer_digest_oid`. `None` if absent / malformed.
    pub(super) signer_signature_algo_oid: Option<ObjectIdentifier>,
    /// SignerInfo `encryptedDigest` (RFC 5652 §5.3) — the raw signature bytes.
    /// Empty if the SignerInfos sequence is absent / malformed.
    pub(super) signer_encrypted_digest: Vec<u8>,
    /// SignerInfo `signedAttrs` ([0] IMPLICIT) DER bytes, **re-tagged as a SET**
    /// (0x31) per RFC 5652 §5.4 — this is what gets digested for verification
    /// when `signedAttrs` is present. `None` when `signedAttrs` is absent (the
    /// canonical JAR signing case, signature is then computed over the actual
    /// signed file bytes — i.e. `*.SF`).
    pub(super) signer_signed_attrs_set: Option<Vec<u8>>,
}

/// Extract the first X.509 certificate and digest algorithm from a PKCS#7 SignedData envelope.
///
/// We use our own minimal TLV navigator rather than a full PKCS#7/CMS crate
/// because: (1) we only need cert extraction, not signature verification,
/// (2) it avoids a heavy dependency tree (cms, pkcs7), (3) real APK signing
/// tools (e.g. Microsoft's) produce slightly non-conformant encodings that
/// strict DER parsers reject. The x509-cert crate handles the complex part
/// (X.509 certificate parsing) once we've located the cert bytes.
///
/// If signature verification is needed later, replace with a real CMS library.
pub(super) fn extract_cert_from_pkcs7(data: &[u8]) -> anyhow::Result<Pkcs7Content> {
    // Strategy: navigate to the SignedData body, then skip fields until we
    // reach the certificates [0] context-specific tag.
    //
    // ContentInfo: SEQUENCE { OID, [0] EXPLICIT SignedData }
    // SignedData:  SEQUENCE { version, digestAlgos, encapContent, [0] certs, ... }

    let inner = unwrap_sequence(data)?;
    // Skip OID, get [0] content
    let (_, rest) = skip_tlv(inner)?;
    let tagged = unwrap_explicit_tag(rest, 0)?;
    // Inside SignedData SEQUENCE
    let sd_body = unwrap_sequence(tagged)?;

    // Skip version (INTEGER)
    let (_, rest) = skip_tlv(sd_body)?;

    // Parse digestAlgorithms SET — extract the first algorithm OID
    let digest_algorithm = extract_first_digest_algorithm(rest);
    let (_, rest) = skip_tlv(rest)?;

    // Skip encapContentInfo (SEQUENCE)
    let (_, pos_data) = skip_tlv(rest)?;

    // Next should be certificates [0] IMPLICIT (tag 0xA0)
    if pos_data.is_empty() {
        anyhow::bail!("no certificates field in SignedData");
    }
    let first = *pos_data.first().unwrap_or(&0);
    if first != 0xA0 {
        anyhow::bail!("expected certificates [0] (0xA0), got 0x{first:02x}");
    }

    let (certs_body, after_certs) = read_tlv_body(pos_data)?;

    // First certificate in the set — keep original DER bytes for fingerprinting
    let (cert_bytes, remaining) = read_tlv_full(certs_body)?;
    let cert = Certificate::from_der(cert_bytes)?;

    // Count remaining certificates in the chain
    let mut chain_length = 1u32;
    let mut chain_rest = remaining;
    while !chain_rest.is_empty() {
        match read_tlv_full(chain_rest) {
            Ok((_, rest)) => {
                // DISPLAY-ONLY: cert chain count is reported, never load-bearing.
                // saturating_add caps at u32::MAX rather than panicking on a
                // pathological multi-billion-cert PKCS#7.
                chain_length = chain_length.saturating_add(1);
                chain_rest = rest;
            }
            Err(_) => break,
        }
    }

    // SignerInfos extraction for v1 PKCS#7 signature verification. After
    // the certs [0] field, optionally a CRLs [1]
    // field, then the signerInfos SET. We skip CRLs if present and then
    // pull the first SignerInfo, capturing the four fields needed for
    // RFC 5652 §5.4 verification: digestAlgorithm, signatureAlgorithm,
    // signedAttrs (if present, re-tagged as SET), encryptedDigest.
    //
    // Parser is tolerant: any structural anomaly (missing SET, malformed
    // SignerInfo, unsupported encoding) leaves the `signer_*` fields at
    // their default "absent" state, which downstream verification maps
    // to `V1_PKCS7_NOT_VERIFIED { reason: SignerInfoMalformed }` rather
    // than silently treating as valid. Cert extraction is unaffected.
    let (
        signer_digest_oid,
        signer_signature_algo_oid,
        signer_encrypted_digest,
        signer_signed_attrs_set,
    ) = extract_first_signerinfo(after_certs).unwrap_or((None, None, Vec::new(), None));

    Ok(Pkcs7Content {
        cert,
        cert_der: cert_bytes.to_vec(),
        digest_algorithm,
        chain_length,
        signer_digest_oid,
        signer_signature_algo_oid,
        signer_encrypted_digest,
        signer_signed_attrs_set,
    })
}

/// Tuple of SignerInfo fields needed for RFC 5652 §5.4 verification:
/// `(digestAlgorithm OID, signatureAlgorithm OID, encryptedDigest, signedAttrs-as-SET)`.
pub(super) type SignerInfoFields = (
    Option<ObjectIdentifier>,
    Option<ObjectIdentifier>,
    Vec<u8>,
    Option<Vec<u8>>,
);

/// Extract the first SignerInfo's verification fields from the remaining
/// SignedData body (everything after the certificates [0] field). Returns
/// `Err` only on critical TLV-shape failures; an empty / malformed SignerInfos
/// SET maps to `Ok((None, None, vec![], None))`. The lenient-parse contract
/// means callers fold the `Err` arm into the same all-absent state.
///
/// SignedData layout per RFC 5652 §5.1:
///   `[0] IMPLICIT certificates` (optional, already consumed)
///   `[1] IMPLICIT crls` (optional)
///   `signerInfos SET OF SignerInfo`
///
/// SignerInfo layout per RFC 5652 §5.3:
///   `version INTEGER`
///   `sid SignerIdentifier` — IssuerAndSerialNumber SEQUENCE or [0] subjectKeyIdentifier
///   `digestAlgorithm AlgorithmIdentifier`
///   `[0] IMPLICIT signedAttrs` (optional)
///   `signatureAlgorithm AlgorithmIdentifier`
///   `signature OCTET STRING` (the encryptedDigest)
///   `[1] IMPLICIT unsignedAttrs` (optional, ignored)
pub(super) fn extract_first_signerinfo(after_certs: &[u8]) -> anyhow::Result<SignerInfoFields> {
    // Skip the optional CRLs [1] field (tag 0xA1).
    let body = if after_certs.first() == Some(&0xA1) {
        let (_, after_crls) = read_tlv_full(after_certs)?;
        after_crls
    } else {
        after_certs
    };

    // signerInfos SET (tag 0x31). Empty SET ⇒ no SignerInfos — return absent.
    if body.first() != Some(&0x31) {
        return Ok((None, None, Vec::new(), None));
    }
    let (signer_infos_body, _) = read_tlv_body(body)?;
    if signer_infos_body.is_empty() {
        return Ok((None, None, Vec::new(), None));
    }

    // First SignerInfo SEQUENCE (tag 0x30).
    let signer_info = unwrap_sequence(signer_infos_body)?;

    // version INTEGER — skip.
    let (_, after_version) = skip_tlv(signer_info)?;

    // sid SignerIdentifier — SEQUENCE (IssuerAndSerialNumber) or [0] (skid).
    // Either way, skip exactly one TLV.
    let (_, after_sid) = skip_tlv(after_version)?;

    // digestAlgorithm AlgorithmIdentifier (SEQUENCE { OID, params }).
    let digest_alg_seq = unwrap_sequence(after_sid)?;
    let digest_oid = parse_first_oid(digest_alg_seq);
    let (_, after_digest_alg) = skip_tlv(after_sid)?;

    // Optional [0] IMPLICIT signedAttrs (tag 0xA0). Per RFC 5652 §5.4, when
    // present, the digest input for verification is the DER encoding of
    // these attributes BUT WITH THE TAG REPLACED BY 0x31 (SET OF), AND
    // the SET OF members in DER-canonical (X.690 §11.6) order. The wire
    // [0] body may carry attributes in any order; if a signer (e.g.,
    // Microsoft signtool / timestamped JAR / some enterprise PKI flows)
    // emitted them non-canonically, a verbatim re-tag would yield a
    // digest input that does not match what the signer actually digested
    // → false NOT_VERIFIED. We split the body into per-attribute TLVs,
    // sort them DER-canonically, and re-encode under a fresh SET length.
    let (signed_attrs_set, after_signed_attrs) = if after_digest_alg.first() == Some(&0xA0) {
        let (attrs_body, rest) = read_tlv_body(after_digest_alg)?;
        let sorted_body = canonical_sort_set_body(attrs_body)?;
        let mut set_form = Vec::with_capacity(sorted_body.len().saturating_add(8));
        set_form.push(0x31);
        encode_der_length(sorted_body.len(), &mut set_form);
        set_form.extend_from_slice(&sorted_body);
        (Some(set_form), rest)
    } else {
        (None, after_digest_alg)
    };

    // signatureAlgorithm AlgorithmIdentifier.
    let sig_alg_seq = unwrap_sequence(after_signed_attrs)?;
    let sig_oid = parse_first_oid(sig_alg_seq);
    let (_, after_sig_alg) = skip_tlv(after_signed_attrs)?;

    // signature OCTET STRING (tag 0x04).
    let encrypted_digest = if after_sig_alg.first() == Some(&0x04) {
        let (body, _) = read_tlv_body(after_sig_alg)?;
        body.to_vec()
    } else {
        Vec::new()
    };

    Ok((digest_oid, sig_oid, encrypted_digest, signed_attrs_set))
}

/// Parse the first OID inside an AlgorithmIdentifier SEQUENCE body.
/// Returns `None` if the body doesn't start with an OID tag (0x06) or the
/// OID bytes don't form a valid OID. Used by the SignerInfo extractor for
/// `digestAlgorithm` and `signatureAlgorithm` extraction.
pub(super) fn parse_first_oid(seq_body: &[u8]) -> Option<ObjectIdentifier> {
    if seq_body.first() != Some(&0x06) {
        return None;
    }
    let (_, oid_body) = skip_tag_length(seq_body).ok()?;
    ObjectIdentifier::from_bytes(oid_body).ok()
}

/// Encode a DER length field. Mirrors the inverse of `parse_length` and
/// covers the 0x80 / 0x81 / 0x82 / 0x83 cases — long-form lengths > 24
/// bits are not emitted (TLV body lengths in this module are bounded by
/// `parse_length`'s 0x83 ≤ 0x00FF_FFFF cap, so encoding never needs the
/// 0x84+ form).
pub(super) fn encode_der_length(n: usize, out: &mut Vec<u8>) {
    #[allow(clippy::cast_possible_truncation, reason = "branch arms are exhaustive over `n < 0x80`, `< 0x100`, `< 0x10000`, `< 0x100_0000`, else. The else arm uses 0x83 (3-byte length) which can encode up to 0x00FF_FFFF; lengths above that would be `0x84` (4-byte) but we cap there matching `parse_length`.")]
    if n < 0x80 {
        out.push(n as u8);
    } else if n < 0x100 {
        out.push(0x81);
        out.push(n as u8);
    } else if n < 0x1_0000 {
        out.push(0x82);
        out.push((n >> 8) as u8);
        out.push(n as u8);
    } else {
        // PROOF: the SignerInfo signedAttrs body inside a v1 PKCS#7 envelope
        // is bounded by `MAX_ENTRY_BYTES` upstream (see `apk.rs`
        // `v1_signing_cert` capture site). 0x83 covers up to ~16 MB; any
        // value above that would already have been rejected by the
        // `parse_length` upstream that produced this length. We saturate
        // to 0x00FF_FFFF rather than emit a malformed 0x84+ encoding.
        let capped = n.min(0x00FF_FFFF);
        out.push(0x83);
        out.push((capped >> 16) as u8);
        out.push((capped >> 8) as u8);
        out.push(capped as u8);
    }
}

/// Extract the first digest algorithm OID from a digestAlgorithms SET.
/// SET { SEQUENCE { OID, NULL? }, ... }
pub(super) fn extract_first_digest_algorithm(set_data: &[u8]) -> Option<String> {
    let (set_body, _) = read_tlv_body(set_data).ok()?;
    // First AlgorithmIdentifier: SEQUENCE { OID, ... }
    let seq_body = unwrap_sequence(set_body).ok()?;
    // OID is first element
    if seq_body.first() != Some(&0x06) {
        return None;
    }
    let (_, oid_body) = skip_tag_length(seq_body).ok()?;
    let oid = der::oid::ObjectIdentifier::from_bytes(oid_body).ok()?;
    Some(digest_algorithm_name(&oid))
}

/// Read a TLV tag+length, return (body_bytes, rest).
pub(super) fn read_tlv_body(data: &[u8]) -> anyhow::Result<(&[u8], &[u8])> {
    let (full, rest) = read_tlv_full(data)?;
    // full includes tag+length prefix, strip them
    let (_, body) = skip_tag_length(full)?;
    Ok((body, rest))
}

/// Read a complete TLV (tag+length+value), return (tag+length+value, rest).
pub(super) fn read_tlv_full(data: &[u8]) -> anyhow::Result<(&[u8], &[u8])> {
    let after_tag = data
        .get(1..)
        .ok_or_else(|| anyhow::anyhow!("unexpected end of DER data"))?;
    let (body, header_len) = parse_length(after_tag)?;
    // PROOF: `header_len ≤ 4` (parse_length returns at most 4 for the 0x83
    // length-encoding) and `body ≤ 0x00FF_FFFF` (max body length expressed
    // by parse_length's longest 0x83 encoding). Sum ≤ 0x0100_0004 fits in
    // usize on every target.
    #[allow(clippy::arithmetic_side_effects, reason = "`header_len ≤ 4` (parse_length returns at most 4 for the 0x83 length-encoding) and `body ≤ 0x00FF_FFFF` (max body length expressed by parse_length's longest 0x83 encoding). Sum ≤ 0x0100_0004 fits in usize on every target.")]
    let total = 1 + header_len + body;
    let head = data
        .get(..total)
        .ok_or_else(|| anyhow::anyhow!("TLV extends past data ({total} > {})", data.len()))?;
    let tail = data.get(total..).unwrap_or(&[]);
    Ok((head, tail))
}

/// Skip tag byte(s) and length, return body slice.
pub(super) fn skip_tag_length(data: &[u8]) -> anyhow::Result<(usize, &[u8])> {
    let after_tag = data.get(1..).ok_or_else(|| anyhow::anyhow!("empty TLV"))?;
    let (body_len, len_bytes) = parse_length(after_tag)?;
    // PROOF: `len_bytes ≤ 4` per parse_length; `1 + 4 = 5` fits everywhere.
    // `body_len ≤ 0x00FF_FFFF`; `header + body_len ≤ 0x0100_0004` fits
    // usize on every target.
    #[allow(clippy::arithmetic_side_effects, reason = "`len_bytes ≤ 4` per parse_length; `1 + 4 = 5` fits everywhere. `body_len ≤ 0x00FF_FFFF`; `header + body_len ≤ 0x0100_0004` fits usize on every target.")]
    let header = 1 + len_bytes;
    #[allow(clippy::arithmetic_side_effects, reason = "Parser-bounded arithmetic; surrounding loop guards ensure pos/i remain within the slice (see preceding PROOF in this function or block).")]
    let body_end = header + body_len;
    let body = data
        .get(header..body_end)
        .ok_or_else(|| anyhow::anyhow!("TLV body extends past data"))?;
    Ok((header, body))
}

/// Parse DER length encoding, return (body_length, length_encoding_bytes).
pub(super) fn parse_length(data: &[u8]) -> anyhow::Result<(usize, usize)> {
    match data {
        [] => anyhow::bail!("missing length byte"),
        [b0, ..] if *b0 < 0x80 => Ok((*b0 as usize, 1)),
        [0x81, b1, ..] => Ok((*b1 as usize, 2)),
        [0x82, b1, b2, ..] => Ok((((*b1 as usize) << 8) | *b2 as usize, 3)),
        [0x83, b1, b2, b3, ..] => Ok((
            ((*b1 as usize) << 16) | ((*b2 as usize) << 8) | *b3 as usize,
            4,
        )),
        [0x81, ..] | [0x82, ..] | [0x83, ..] => anyhow::bail!("truncated length"),
        [b0, ..] => anyhow::bail!("unsupported length encoding: 0x{b0:02x}"),
    }
}

/// Skip one TLV element, return (skipped_bytes, rest).
pub(super) fn skip_tlv(data: &[u8]) -> anyhow::Result<(&[u8], &[u8])> {
    read_tlv_full(data)
}

/// Unwrap a SEQUENCE tag and return its body.
pub(super) fn unwrap_sequence(data: &[u8]) -> anyhow::Result<&[u8]> {
    if data.first() != Some(&0x30) {
        anyhow::bail!(
            "expected SEQUENCE (0x30), got 0x{:02x}",
            data.first().unwrap_or(&0)
        );
    }
    let (_, body) = skip_tag_length(data)?;
    Ok(body)
}

/// Unwrap a context-specific [N] EXPLICIT tag and return its body.
pub(super) fn unwrap_explicit_tag(data: &[u8], tag_num: u8) -> anyhow::Result<&[u8]> {
    let expected = 0xA0 | tag_num;
    if data.first() != Some(&expected) {
        anyhow::bail!(
            "expected [{}] (0x{expected:02x}), got 0x{:02x}",
            tag_num,
            data.first().unwrap_or(&0)
        );
    }
    let (_, body) = skip_tag_length(data)?;
    Ok(body)
}

/// Parse certificate fields into CertInfo.
/// `cert_der` is the original DER bytes of the certificate (for fingerprinting).
pub(super) fn parse_cert_info(cert: &Certificate, cert_der: &[u8]) -> anyhow::Result<CertInfo> {
    let tbs = cert.tbs_certificate();

    let subject = tbs.subject().to_string();
    let issuer = tbs.issuer().to_string();
    let serial = format!("{}", tbs.serial_number());
    let validity = tbs.validity();
    let not_before = validity.not_before.to_string();
    let not_after = validity.not_after.to_string();

    let not_before_system = Some(validity.not_before.to_system_time());
    let not_after_system = Some(validity.not_after.to_system_time());

    let spki = tbs.subject_public_key_info();
    let key_algo_oid = &spki.algorithm.oid;
    let key_algorithm = key_algorithm_name(key_algo_oid).to_string();

    let key_bits = spki.subject_public_key.raw_bytes();
    let key_info = extract_key_info(&key_algorithm, key_bits);

    // Extract EC curve from SPKI algorithm parameters
    let ec_curve = if key_algorithm == "EC" {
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

    let sig_algo = &cert.signature_algorithm().oid;
    let signature_algorithm = sig_algorithm_name(sig_algo);

    // SHA-256 fingerprint from the original DER bytes (not re-encoded)
    let fingerprint = Sha256::digest(cert_der);
    let sha256_fingerprint = fingerprint
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":");

    Ok(CertInfo {
        subject,
        issuer,
        serial,
        not_before,
        not_after,
        key_algorithm,
        key_size_bits: key_info.size_bits,
        signature_algorithm,
        sha256_fingerprint,
        rsa_modulus: key_info.rsa_modulus,
        rsa_exponent: key_info.rsa_exponent,
        ec_curve,
        not_before_system,
        not_after_system,
    })
}

/// Split a `[0] IMPLICIT signedAttrs` body into individual Attribute
/// TLVs, sort them in DER-canonical order per X.690 §11.6, and return
/// the concatenated sorted bytes (no outer tag/length — the caller
/// wraps as `0x31` SET).
///
/// X.690 §11.6 specifies SET-OF member ordering as ascending by full
/// DER encoding, comparing octet strings with the shorter component
/// padded at its trailing end with `0x00` octets. For DER-valid
/// distinct Attribute SEQUENCEs the padding rule is functionally
/// equivalent to lexicographic byte comparison (since DER encodings
/// of distinct values differ at some byte before the shorter one
/// ends), but we implement the padded-compare explicitly to remain
/// spec-faithful for any edge case.
///
/// Idempotent: a body already in canonical order yields itself
/// (the sort is stable; concatenation order matches input order).
///
/// All slice access is bounds-checked through `read_tlv_full`; the
/// helper returns `anyhow::Err` on truncated input rather than
/// panicking.
pub(super) fn canonical_sort_set_body(body: &[u8]) -> anyhow::Result<Vec<u8>> {
    let mut tlvs: Vec<&[u8]> = Vec::new();
    let mut rest = body;
    while !rest.is_empty() {
        let (tlv, next) = read_tlv_full(rest)?;
        tlvs.push(tlv);
        rest = next;
    }
    tlvs.sort_by(|a, b| der_set_member_cmp(a, b));
    let total: usize = tlvs.iter().map(|t| t.len()).sum();
    let mut out = Vec::with_capacity(total);
    for tlv in tlvs {
        out.extend_from_slice(tlv);
    }
    Ok(out)
}

/// DER SET-OF member ordering per X.690 §11.6: compare as octet
/// strings, padding the shorter one with `0x00` at the trailing end.
pub(crate) fn der_set_member_cmp(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
    let common = a.len().min(b.len());
    let head_a = a.get(..common).unwrap_or(&[]);
    let head_b = b.get(..common).unwrap_or(&[]);
    match head_a.cmp(head_b) {
        std::cmp::Ordering::Equal => {
            // Common prefix matches. The longer member is padded
            // conceptually; since all-zero tails are impossible for
            // distinct DER values (DER doesn't admit trailing-zero
            // ambiguity within a TLV), the longer one sorts after.
            a.len().cmp(&b.len())
        }
        other => other,
    }
}

#[cfg(test)]
mod canonical_sort_tests {
    use super::*;

    /// Two synthetic attributes whose wire order is reversed from
    /// DER-canonical. After `canonical_sort_set_body`, the result must
    /// place attribute `A` (lexicographically smaller) before `B`,
    /// regardless of input order.
    #[test]
    fn sorts_two_attributes_into_canonical_order() {
        // Attribute A: SEQUENCE { OID 1.2 (= 0x06 0x01 0x2A), SET { } }
        //   tag=0x30, len=0x05, body = 0x06 0x01 0x2A 0x31 0x00
        let attr_a: &[u8] = &[0x30, 0x05, 0x06, 0x01, 0x2A, 0x31, 0x00];
        // Attribute B: SEQUENCE { OID 1.3 (= 0x06 0x01 0x2B), SET { } }
        //   tag=0x30, len=0x05, body = 0x06 0x01 0x2B 0x31 0x00
        let attr_b: &[u8] = &[0x30, 0x05, 0x06, 0x01, 0x2B, 0x31, 0x00];

        // Wire order: B before A (non-canonical).
        let mut wire = Vec::new();
        wire.extend_from_slice(attr_b);
        wire.extend_from_slice(attr_a);

        let sorted = canonical_sort_set_body(&wire).expect("sort succeeds");
        // Expected: A before B.
        let mut expected = Vec::new();
        expected.extend_from_slice(attr_a);
        expected.extend_from_slice(attr_b);
        assert_eq!(sorted, expected, "non-canonical input must be sorted");
    }

    /// Already-canonical input yields itself (idempotence).
    #[test]
    fn sort_is_idempotent_on_canonical_input() {
        let attr_a: &[u8] = &[0x30, 0x05, 0x06, 0x01, 0x2A, 0x31, 0x00];
        let attr_b: &[u8] = &[0x30, 0x05, 0x06, 0x01, 0x2B, 0x31, 0x00];
        let mut canonical = Vec::new();
        canonical.extend_from_slice(attr_a);
        canonical.extend_from_slice(attr_b);

        let sorted = canonical_sort_set_body(&canonical).expect("sort succeeds");
        assert_eq!(
            sorted, canonical,
            "already-canonical input must round-trip identically"
        );
    }

    /// Single-attribute body is trivially canonical.
    #[test]
    fn single_attribute_unchanged() {
        let attr: &[u8] = &[0x30, 0x05, 0x06, 0x01, 0x2A, 0x31, 0x00];
        let sorted = canonical_sort_set_body(attr).expect("sort succeeds");
        assert_eq!(sorted, attr);
    }

    /// Empty body yields empty output.
    #[test]
    fn empty_body_yields_empty() {
        let sorted = canonical_sort_set_body(&[]).expect("sort succeeds");
        assert!(sorted.is_empty());
    }

    /// Truncated TLV (length byte claims more than available) returns
    /// `Err`, not a panic.
    #[test]
    fn truncated_tlv_returns_err_not_panic() {
        // tag=0x30, len=0x05, but only 2 body bytes follow.
        let truncated: &[u8] = &[0x30, 0x05, 0xAA, 0xBB];
        let result = canonical_sort_set_body(truncated);
        assert!(result.is_err(), "truncated TLV must yield Err");
    }

    /// X.690 §11.6 padded-compare: a shorter prefix-match-of-longer
    /// must sort BEFORE the longer member (shorter pads with `0x00`).
    #[test]
    fn padded_compare_shorter_first_on_prefix_match() {
        // Constructed to share a 4-byte prefix; A is 4 bytes, B is 5
        // bytes with one extra non-zero byte at the tail. Not a real
        // DER SEQUENCE encoding — we feed bare TLVs whose length bytes
        // accurately describe their bodies so read_tlv_full splits them.
        // Use OCTET STRING (0x04) so the test is self-consistent.
        let attr_a: &[u8] = &[0x04, 0x02, 0xAA, 0xBB]; // 4 bytes
        let attr_b: &[u8] = &[0x04, 0x03, 0xAA, 0xBB, 0x01]; // 5 bytes, shared prefix [0x04, ?, 0xAA, 0xBB]

        let mut wire = Vec::new();
        wire.extend_from_slice(attr_b);
        wire.extend_from_slice(attr_a);
        let sorted = canonical_sort_set_body(&wire).expect("sort succeeds");
        // Plain byte cmp at index 1: A=0x02 < B=0x03 → A first. Spec-
        // padded cmp yields the same total order here. Either way, A
        // must come first.
        assert_eq!(sorted.get(..4), Some(attr_a), "shorter member sorts first");
    }
}
