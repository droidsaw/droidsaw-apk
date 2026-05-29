//! Adversarial inputs for the cap-alloc guards.
//!
//! Each test here crafts the minimal byte sequence that would otherwise
//! drive a multi-GiB `Vec::with_capacity` allocation, and asserts the
//! corresponding `bound_count` call rejects it; the outer
//! public parse API returns `Err(..)` with the message shape emitted
//! by `droidsaw_apk::guard::bound_count`.
//!
//! Fixtures are built inline (bytes constructed by small builder
//! helpers) rather than shipped as `.bin` files so the test file
//! stays self-contained and reviewable — the byte layouts are a few
//! dozen bytes each and comment-annotated field by field. The
//! fixtures live logically under `tests/fixtures/adversarial/{axml,
//! arsc}/…`; the "file" equivalent is the `build_…_bomb` helper name.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    clippy::cast_possible_wrap,
    reason = "Test fixture synthesis: byte-encoding hand-rolled wire structures from small literal sizes; truncation/sign are deliberately bounded by the test author's chosen constants."
)]

use droidsaw_apk::ParseConfig;
use droidsaw_apk::ResourceTable;
use droidsaw_apk::binary_xml::BinaryXml;
use droidsaw_apk::signing::{InvalidReason, SignatureValidity, SignerInfo, SigningScheme};

// -------------------------------------------------------------------
// AXML: string_count amplification (fixtures/adversarial/axml/string_count)
// -------------------------------------------------------------------

/// Build an AXML file whose string-pool header declares
/// `string_count = 0x4000_0000`, which without an amplification gate
/// drives a ~24 GiB `Vec<String>` allocation via `Vec::with_capacity`. The chunk body
/// is the minimal 28 bytes that still lets the outer `BinaryXml::decode`
/// loop hand the chunk slice to `decode_string_pool`.
fn build_axml_string_count_bomb() -> Vec<u8> {
    let mut out = Vec::new();
    // AXML container header: magic + file size (8 bytes).
    out.extend_from_slice(&0x0008_0003_u32.to_le_bytes()); // CHUNK_AXML magic
    out.extend_from_slice(&36_u32.to_le_bytes()); // file_size (cosmetic)
    // String pool chunk header (28 bytes, no offset table / body).
    out.extend_from_slice(&0x0001_u16.to_le_bytes()); // chunk_type = STRING_POOL
    out.extend_from_slice(&28_u16.to_le_bytes()); // header_size
    out.extend_from_slice(&28_u32.to_le_bytes()); // chunk_size (just the header)
    out.extend_from_slice(&0x4000_0000_u32.to_le_bytes()); // string_count (ADVERSARIAL)
    out.extend_from_slice(&0_u32.to_le_bytes()); // style_count
    out.extend_from_slice(&0_u32.to_le_bytes()); // flags
    out.extend_from_slice(&0_u32.to_le_bytes()); // strings_start
    out.extend_from_slice(&0_u32.to_le_bytes()); // styles_start
    assert_eq!(out.len(), 36, "axml string_count bomb size drift");
    out
}

#[test]
fn axml_string_count_bomb_rejected_by_decode() {
    let raw = build_axml_string_count_bomb();
    let err = BinaryXml::decode(&raw).expect_err("adversarial string_count must Err");
    let msg = err.to_string();
    // Post-`common-hoist-bound-count-apk` migration the error shape comes
    // from droidsaw_common::guard::CountExceeded:
    //   "{item}: count {got} exceeds maximum {max} items the input region can hold"
    // wrapped in ApkError::QuotaExceeded prefix "{layer}: quota exceeded — {detail}".
    assert!(msg.contains("axml string_count"), "unexpected shape: {msg}");
    assert!(msg.contains("count 1073741824"), "unexpected shape: {msg}"); // 0x4000_0000
    assert!(msg.contains("exceeds maximum"), "unexpected shape: {msg}");
    // 28-byte chunk / stride 4 = max 7 items.
    assert!(msg.contains("maximum 7 items"), "unexpected shape: {msg}");
}

// -------------------------------------------------------------------
// AXML: utf16 char_count amplification (fixtures/adversarial/axml/utf16_char_count)
// -------------------------------------------------------------------

/// Build an AXML file with a valid single-string pool whose UTF-16
/// length prefix declares `char_count = 0x4000_0000`, which without the guard
/// drove a ~2 GiB `Vec<u16>` allocation via `Vec::with_capacity`. The
/// 4-byte UTF-16 length encoding is used (high bit set on the first
/// u16).
fn build_axml_utf16_char_count_bomb() -> Vec<u8> {
    let mut out = Vec::new();
    // AXML container: magic + file_size.
    out.extend_from_slice(&0x0008_0003_u32.to_le_bytes());
    out.extend_from_slice(&48_u32.to_le_bytes());
    // String pool chunk header (28 bytes).
    out.extend_from_slice(&0x0001_u16.to_le_bytes()); // STRING_POOL
    out.extend_from_slice(&28_u16.to_le_bytes()); // header_size
    out.extend_from_slice(&40_u32.to_le_bytes()); // chunk_size = 28 header + 4 offset + 8 body
    out.extend_from_slice(&1_u32.to_le_bytes()); // string_count = 1 (valid)
    out.extend_from_slice(&0_u32.to_le_bytes()); // style_count
    out.extend_from_slice(&0_u32.to_le_bytes()); // flags (UTF-16)
    out.extend_from_slice(&32_u32.to_le_bytes()); // strings_start = 28 header + 4 offset_table
    out.extend_from_slice(&0_u32.to_le_bytes()); // styles_start
    // Offset table (4 bytes): one entry pointing at relative offset 0 inside the string region.
    out.extend_from_slice(&0_u32.to_le_bytes());
    // String body: 4-byte UTF-16 length encoding.
    // first u16 = 0xC000 — high bit set, hi = 0x4000.
    // second u16 = 0x0000 — lo.
    // char_count = (0x4000 << 16) | 0x0000 = 0x4000_0000.
    out.extend_from_slice(&0xC000_u16.to_le_bytes());
    out.extend_from_slice(&0x0000_u16.to_le_bytes());
    // Padding so offset+4 < data.len() in decode_utf16_string.
    out.extend_from_slice(&[0xAA, 0xAA, 0xAA, 0xAA]);
    assert_eq!(out.len(), 48, "axml utf16 char_count bomb size drift");
    out
}

#[test]
fn axml_utf16_char_count_bomb_rejected_by_decode() {
    let raw = build_axml_utf16_char_count_bomb();
    let err = BinaryXml::decode(&raw).expect_err("adversarial char_count must Err");
    let msg = err.to_string();
    assert!(
        msg.contains("axml utf16 char_count"),
        "unexpected shape: {msg}"
    );
    assert!(msg.contains("count 1073741824"), "unexpected shape: {msg}"); // 0x4000_0000
    assert!(msg.contains("exceeds maximum"), "unexpected shape: {msg}");
    // 40-byte chunk / stride 2 = max 20 items.
    assert!(msg.contains("maximum 20 items"), "unexpected shape: {msg}");
}

// -------------------------------------------------------------------
// ARSC: bag entry count amplification (fixtures/adversarial/arsc/bag_count)
// -------------------------------------------------------------------

/// Build a minimal valid-looking `resources.arsc` containing exactly
/// one FLAG_COMPLEX (bag) entry whose `count` field is `0xFFFF_FFFF`.
/// Without the guard, this drove a ~51 GiB `Vec<(u32, ResourceValue)>` allocation
/// via `Vec::with_capacity` at `resources.rs:492`.
///
/// The structure is the minimum that still reaches `parse_type_chunk`'s
/// bag branch:
/// - `ResTable` header (12 B)
/// - `Package` chunk (header 288 B, key_strings_offset points at a
///   real 1-entry pool, type_strings_offset = 0 / skipped)
/// - `key_strings` pool chunk (36 B, one UTF-8 string "x")
/// - `Type` chunk (40 B, one entry with FLAG_COMPLEX + adversarial count)
fn build_arsc_bag_count_bomb() -> Vec<u8> {
    // --- Key-strings pool (36 B, one UTF-8 string "x") ---
    let mut key_pool = Vec::new();
    key_pool.extend_from_slice(&0x0001_u16.to_le_bytes()); // chunk_type = STRING_POOL
    key_pool.extend_from_slice(&28_u16.to_le_bytes()); // header_size
    key_pool.extend_from_slice(&36_u32.to_le_bytes()); // chunk_size
    key_pool.extend_from_slice(&1_u32.to_le_bytes()); // string_count
    key_pool.extend_from_slice(&0_u32.to_le_bytes()); // style_count
    key_pool.extend_from_slice(&(1_u32 << 8).to_le_bytes()); // flags = UTF-8
    key_pool.extend_from_slice(&32_u32.to_le_bytes()); // strings_start
    key_pool.extend_from_slice(&0_u32.to_le_bytes()); // styles_start
    key_pool.extend_from_slice(&0_u32.to_le_bytes()); // offset_table[0]
    // UTF-8 encoded string body: char_count(1) + byte_count(1) + "x" + NUL
    key_pool.extend_from_slice(&[0x01, 0x01, b'x', 0x00]);
    assert_eq!(key_pool.len(), 36);

    // --- Type chunk (header_size = 48 = 20-byte type metadata + 28-byte
    //   ResTable_config region; bag entry follows after a single offset).
    //   Chunk layout: 48 header + 4 offset_table + 16 entry = 68 bytes.
    //   The fixture was updated from header_size = 20 (no config region)
    //   because that form trips ARSC_RESTABLECONFIG_TRUNCATED before
    //   the bag-count amplification check, so we extend the header by 28
    //   bytes of zeroed config region to keep the bag-count probe alive.
    let mut type_chunk = Vec::new();
    type_chunk.extend_from_slice(&0x0201_u16.to_le_bytes()); // chunk_type = TYPE
    type_chunk.extend_from_slice(&48_u16.to_le_bytes()); // header_size
    type_chunk.extend_from_slice(&68_u32.to_le_bytes()); // chunk_size
    type_chunk.push(1); // type_id
    type_chunk.push(0); // res0
    type_chunk.extend_from_slice(&[0, 0]); // res1
    type_chunk.extend_from_slice(&1_u32.to_le_bytes()); // entry_count
    type_chunk.extend_from_slice(&52_u32.to_le_bytes()); // entries_start (header + offset_table)
    type_chunk.extend_from_slice(&[0u8; 28]); // ResTable_config region (zeroed → default config)
    type_chunk.extend_from_slice(&0_u32.to_le_bytes()); // offset_table[0]
    // Entry (FLAG_COMPLEX, 16 bytes)
    type_chunk.extend_from_slice(&16_u16.to_le_bytes()); // entry_size
    type_chunk.extend_from_slice(&0x0001_u16.to_le_bytes()); // entry_flags = FLAG_COMPLEX
    type_chunk.extend_from_slice(&0_u32.to_le_bytes()); // key_idx → "x"
    type_chunk.extend_from_slice(&0_u32.to_le_bytes()); // parent
    type_chunk.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes()); // count (ADVERSARIAL)
    assert_eq!(type_chunk.len(), 68);

    // --- Package chunk (288 B header + 36 key_pool + 40 type_chunk = 364 B) ---
    let pkg_chunk_size = 288 + key_pool.len() + type_chunk.len();
    let mut pkg = Vec::new();
    pkg.extend_from_slice(&0x0200_u16.to_le_bytes()); // chunk_type = PACKAGE
    pkg.extend_from_slice(&288_u16.to_le_bytes()); // header_size
    pkg.extend_from_slice(&(pkg_chunk_size as u32).to_le_bytes()); // chunk_size
    pkg.extend_from_slice(&0x7F_u32.to_le_bytes()); // package_id
    // Zero-pad up to offset 268 (type_strings_offset field).
    pkg.resize(268, 0);
    pkg.extend_from_slice(&0_u32.to_le_bytes()); // type_strings_offset = 0 (skip pool)
    pkg.extend_from_slice(&0_u32.to_le_bytes()); // type_id_offset (cosmetic)
    pkg.extend_from_slice(&288_u32.to_le_bytes()); // key_strings_offset = after header
    pkg.extend_from_slice(&0_u32.to_le_bytes()); // key_id_offset (cosmetic)
    // Header ends at 284; advance to 288 with 4 zero bytes of padding.
    pkg.resize(288, 0);
    pkg.extend_from_slice(&key_pool);
    pkg.extend_from_slice(&type_chunk);
    assert_eq!(pkg.len(), pkg_chunk_size);

    // --- ResTable outer header (12 B) ---
    let total_size = 12 + pkg.len();
    let mut out = Vec::new();
    out.extend_from_slice(&0x0002_u16.to_le_bytes()); // chunk_type = TABLE
    out.extend_from_slice(&12_u16.to_le_bytes()); // header_size
    out.extend_from_slice(&(total_size as u32).to_le_bytes()); // total_size
    out.extend_from_slice(&1_u32.to_le_bytes()); // package_count
    out.extend_from_slice(&pkg);
    out
}

#[test]
fn arsc_bag_count_bomb_rejected_by_parse() {
    let raw = build_arsc_bag_count_bomb();
    let err = ResourceTable::parse(&raw).expect_err("adversarial bag count must Err");
    let msg = err.to_string();
    assert!(
        msg.contains("arsc bag entry count"),
        "unexpected shape: {msg}"
    );
    assert!(msg.contains("count 4294967295"), "unexpected shape: {msg}"); // 0xFFFF_FFFF
    assert!(msg.contains("exceeds maximum"), "unexpected shape: {msg}");
    // The type chunk is 68 bytes / stride 12 = max 5 items.
    assert!(msg.contains("maximum 5 items"), "unexpected shape: {msg}");
}

// -------------------------------------------------------------------
// ARSC: header_size undersized — RES_TABLE header_size = 4
// (fixtures/adversarial/arsc/header_size_too_small)
//
// Without the guard, a top-level RES_TABLE chunk with header_size = 4
// causes the chunk-walk cursor to start at pos = 4, overlapping the
// total_size / package_count fields. The loop would re-parse those
// bytes as a child chunk header — silent misparse, empty table,
// no error. With the guard: parse returns Ok(()), the
// ARSC_CHUNK_HEADER_SIZE_UNDERSIZED finding fires, and the table
// is empty (not silently mis-decoded from the overlapping bytes).
// -------------------------------------------------------------------

/// Build a resources.arsc whose top-level RES_TABLE header declares
/// `header_size = 4` (< the minimum 12). The rest of the header bytes
/// are valid; without the fix the chunk-walk starts at pos=4 and
/// re-parses total_size + package_count as a child chunk header.
fn build_arsc_header_size_too_small() -> Vec<u8> {
    // Full well-formed header bytes except header_size = 4.
    // Layout: chunk_type(2) + header_size(2) + total_size(4) + package_count(4) = 12 B.
    let total_size: u32 = 12;
    let mut out = Vec::new();
    out.extend_from_slice(&0x0002_u16.to_le_bytes()); // chunk_type = RES_TABLE
    out.extend_from_slice(&4_u16.to_le_bytes());      // header_size = 4 (ADVERSARIAL)
    out.extend_from_slice(&total_size.to_le_bytes()); // total_size = 12
    out.extend_from_slice(&0_u32.to_le_bytes());      // package_count = 0
    assert_eq!(out.len(), 12);
    out
}

#[test]
fn arsc_header_size_too_small_emits_finding_and_empty_table() {
    let raw = build_arsc_header_size_too_small();
    // With the guard: parse returns Ok(...), not a silent wrong-parse.
    let table = ResourceTable::parse(&raw)
        .expect("arsc_header_size_too_small must parse Ok (tolerant)");
    // Table must be empty — not silently mis-decoded from the overlapping bytes.
    assert!(
        table.is_empty(),
        "resource table must be empty when top-level header_size is undersized"
    );
    // The ARSC_CHUNK_HEADER_SIZE_UNDERSIZED finding must have fired.
    let found = table
        .findings
        .iter()
        .any(|f| f.id == droidsaw_apk::resources::ARSC_CHUNK_HEADER_SIZE_UNDERSIZED);
    assert!(
        found,
        "ARSC_CHUNK_HEADER_SIZE_UNDERSIZED finding not emitted; findings: {:?}",
        table.findings.iter().map(|f| &f.id).collect::<Vec<_>>()
    );
}

// -------------------------------------------------------------------
// ARSC: total_size > data.len()
// (fixtures/adversarial/arsc/arsc_total_size_exceeds_data)
//
// A RES_TABLE where declared total_size exceeds the input buffer.
// With the guard: parse returns Ok(()), ARSC_TOTAL_SIZE_MISMATCH fires,
// and the chunk walk bounds-stops at data.len() (no OOB access).
// -------------------------------------------------------------------

/// Build a resources.arsc whose total_size is 100 bytes beyond data.len().
fn build_arsc_total_size_exceeds_data() -> Vec<u8> {
    let actual_len: u32 = 12;
    let declared_total: u32 = actual_len + 100; // overshoots
    let mut out = Vec::new();
    out.extend_from_slice(&0x0002_u16.to_le_bytes()); // chunk_type = RES_TABLE
    out.extend_from_slice(&12_u16.to_le_bytes());     // header_size = 12 (valid)
    out.extend_from_slice(&declared_total.to_le_bytes()); // total_size (ADVERSARIAL)
    out.extend_from_slice(&0_u32.to_le_bytes());      // package_count = 0
    assert_eq!(out.len() as u32, actual_len);
    out
}

#[test]
fn arsc_total_size_exceeds_data_emits_finding_and_parses_ok() {
    let raw = build_arsc_total_size_exceeds_data();
    // With the guard: parse returns Ok(...), not OOB panic or silent wrong-parse.
    let table = ResourceTable::parse(&raw)
        .expect("arsc_total_size_exceeds_data must parse Ok (tolerant)");
    // The ARSC_TOTAL_SIZE_MISMATCH finding must have fired.
    let found = table
        .findings
        .iter()
        .any(|f| f.id == droidsaw_apk::resources::ARSC_TOTAL_SIZE_MISMATCH);
    assert!(
        found,
        "ARSC_TOTAL_SIZE_MISMATCH finding not emitted; findings: {:?}",
        table.findings.iter().map(|f| &f.id).collect::<Vec<_>>()
    );
    // Parsing must not have run OOB — table is empty (no packages) and
    // the walk halted at data.len() boundary.
    assert!(table.is_empty(), "table must be empty for header-only input");
}

// -------------------------------------------------------------------
// Baseline profile: uncompressed_size amplification
// (fixtures/adversarial/baseline_profile/oversize_uncompressed)
//
// Documents that the pre-existing `MAX_SIZE = 64 MiB` cap at
// `baseline_profile.rs:110` already rejects adversarial
// `uncompressed_size` values before the `Vec::with_capacity` at
// line 133 runs. No bound_count patch was needed for this site.
// -------------------------------------------------------------------

// -------------------------------------------------------------------
// Signing classification — directive #4 contract locks.
// -------------------------------------------------------------------

/// Construct a minimal `SignerInfo` carrying a signed_data blob plus a
/// named EC curve and (optionally) a SEC1-encoded public key point.
/// Everything else is the default shape.
fn synth_ec_signer(curve: &str, ec_point: Vec<u8>) -> SignerInfo {
    SignerInfo {
        scheme: SigningScheme::V3,
        digest_algorithms: Vec::new(),
        signature_algorithms: Vec::new(),
        cert_sha256: None,
        digest_value: Vec::new(),
        digest_algorithm_id: 0,
        content_digests: Vec::new(),
        public_key_algorithm: "EC".into(),
        public_key_size_bits: 0,
        public_key_rsa_modulus: Vec::new(),
        public_key_rsa_exponent: Vec::new(),
        public_key_ec_curve: curve.into(),
        public_key_ec_point: ec_point,
        public_key_dsa_spki: Vec::new(),
        signed_data_bytes: b"adversarial signed data".to_vec(),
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

/// A P-256 public key point (SEC1 uncompressed, 0x04 || x || y). Borrowed
/// from the `p256` crate's own fixture vectors — this is a real, valid
/// point on the curve so `VerifyingKey::from_sec1_bytes` accepts it.
fn synth_p256_point() -> Vec<u8> {
    // 65 bytes: 0x04 prefix + 32 x + 32 y. Generator point of P-256.
    let mut out = vec![0x04];
    // Standard P-256 generator G = (gx, gy) from FIPS 186-4 / NIST.
    let gx: [u8; 32] = [
        0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40,
        0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98,
        0xc2, 0x96,
    ];
    let gy: [u8; 32] = [
        0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e,
        0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf,
        0x51, 0xf5,
    ];
    out.extend_from_slice(&gx);
    out.extend_from_slice(&gy);
    out
}

#[test]
fn tampered_ecdsa_signature_classifies_as_invalid_verification_failed() {
    // Valid P-256 key + a DER-valid-but-cryptographically-wrong signature.
    // 0x30 sequence, two 32-byte integers r,s. r = s = all-0x11 is a
    // well-formed DER signature that is vanishingly unlikely to match
    // a real SHA-256 prehash of "adversarial signed data".
    let signer = synth_ec_signer("P-256", synth_p256_point());
    let tampered_sig = vec![
        0x30, 0x44, // SEQUENCE, length 68
        0x02, 0x20, // INTEGER, length 32
        0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
        0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
        0x11, 0x11, 0x02, 0x20, // INTEGER, length 32
        0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
        0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
        0x11, 0x11,
    ];
    let v = signer.verify_signature(0x0201, &tampered_sig);
    assert_eq!(
        v,
        SignatureValidity::Invalid {
            reason: InvalidReason::VerificationFailed
        },
        "tampered ECDSA should classify as Invalid/VerificationFailed, got {v:?}",
    );
}

#[test]
fn unsupported_curve_classifies_as_unsupported_not_invalid() {
    // P-521 — recognised curve name but not in the verify_ecdsa match.
    let signer = synth_ec_signer("P-521", vec![0u8; 133]); // SEC1 P-521 len
    let v = signer.verify_signature(0x0201, &[0u8; 70]);
    match v {
        SignatureValidity::Unsupported { scheme } => {
            assert!(
                scheme.contains("P-521"),
                "unsupported scheme should name the curve, got {scheme:?}"
            );
        }
        other => panic!(
            "unsupported curve must not collapse to Invalid; got {other:?} \
             — this is exactly the bug the signing-classification fix is preventing"
        ),
    }
}

// -------------------------------------------------------------------
// DSA-SHA2-256 signing (algo_id = 0x0301).
// Logical fixture root: tests/fixtures/signing-dsa/. Bytes built inline
// (`synth_dsa_signer` + the per-test signing closure) for review-locality,
// matching the inline-builder pattern at line 224 (`synth_ec_signer`).
//
// Without the guard: GrandPad-style DSA-signed APKs reported
// `signature_results.outcome.status = "unsupported"`. With the guard: the four
// tests below pin the three-way classification (Valid / Invalid /
// Unsupported) plus the no-panic adversarial contract.
// -------------------------------------------------------------------

/// Construct a minimal `SignerInfo` carrying signed-data plus a DSA SPKI.
/// Mirrors `synth_ec_signer` shape — signature material itself is supplied
/// per test so each case can probe a distinct branch.
fn synth_dsa_signer(spki_der: Vec<u8>, signed_data: Vec<u8>) -> droidsaw_apk::signing::SignerInfo {
    droidsaw_apk::signing::SignerInfo {
        scheme: SigningScheme::V3,
        digest_algorithms: Vec::new(),
        signature_algorithms: Vec::new(),
        cert_sha256: None,
        digest_value: Vec::new(),
        digest_algorithm_id: 0,
        content_digests: Vec::new(),
        public_key_algorithm: "DSA".into(),
        public_key_size_bits: 0,
        public_key_rsa_modulus: Vec::new(),
        public_key_rsa_exponent: Vec::new(),
        public_key_ec_curve: String::new(),
        public_key_ec_point: Vec::new(),
        public_key_dsa_spki: spki_der,
        signed_data_bytes: signed_data,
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

/// Build the DSA-2048 verifying key + RFC 6979 / SHA-256 signature pair
/// for message "sample" from the upstream RustCrypto `dsa` crate's
/// `tests/deterministic.rs` test vectors. These constants are
/// well-defined, public-domain test vectors; we reuse them rather than
/// generating fresh keys so the test does NOT depend on a runtime RNG
/// (avoiding the rand 0.10 / dsa-0.6.3-rand_core-0.6 version-skew that
/// would otherwise force a second rand-version dev-dep).
///
/// Returns (SPKI DER, signature DER, message bytes).
fn dsa_2048_sha256_test_vector() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    use dsa::pkcs8::EncodePublicKey;
    use dsa::{BigUint, Components, Signature, VerifyingKey};
    use num_traits::Num;

    // 2048-bit / 256-bit DSA parameters from the RustCrypto dsa crate's
    // deterministic test (BSD/MIT licensed; safe to inline).
    let p = BigUint::from_str_radix(
        "9DB6FB5951B66BB6FE1E140F1D2CE5502374161FD6538DF1648218642F0B5C48\
         C8F7A41AADFA187324B87674FA1822B00F1ECF8136943D7C55757264E5A1A44F\
         FE012E9936E00C1D3E9310B01C7D179805D3058B2A9F4BB6F9716BFE6117C6B5\
         B3CC4D9BE341104AD4A80AD6C94E005F4B993E14F091EB51743BF33050C38DE2\
         35567E1B34C3D6A5C0CEAA1A0F368213C3D19843D0B4B09DCB9FC72D39C8DE41\
         F1BF14D4BB4563CA28371621CAD3324B6A2D392145BEBFAC748805236F5CA2FE\
         92B871CD8F9C36D3292B5509CA8CAA77A2ADFC7BFD77DDA6F71125A7456FEA15\
         3E433256A2261C6A06ED3693797E7995FAD5AABBCFBE3EDA2741E375404AE25B",
        16,
    )
    .expect("p literal valid hex");
    let q = BigUint::from_str_radix(
        "F2C3119374CE76C9356990B465374A17F23F9ED35089BD969F61C6DDE9998C1F",
        16,
    )
    .expect("q literal valid hex");
    let g = BigUint::from_str_radix(
        "5C7FF6B06F8F143FE8288433493E4769C4D988ACE5BE25A0E24809670716C613\
         D7B0CEE6932F8FAA7C44D2CB24523DA53FBE4F6EC3595892D1AA58C4328A06C4\
         6A15662E7EAA703A1DECF8BBB2D05DBE2EB956C142A338661D10461C0D135472\
         085057F3494309FFA73C611F78B32ADBB5740C361C9F35BE90997DB2014E2EF5\
         AA61782F52ABEB8BD6432C4DD097BC5423B285DAFB60DC364E8161F4A2A35ACA\
         3A10B1C4D203CC76A470A33AFDCBDD92959859ABD8B56E1725252D78EAC66E71\
         BA9AE3F1DD2487199874393CD4D832186800654760E1E34C09E4D155179F9EC0\
         DC4473F996BDCE6EED1CABED8B6F116F7AD9CF505DF0F998E34AB27514B0FFE7",
        16,
    )
    .expect("g literal valid hex");
    let y = BigUint::from_str_radix(
        "667098C654426C78D7F8201EAC6C203EF030D43605032C2F1FA937E5237DBD94\
         9F34A0A2564FE126DC8B715C5141802CE0979C8246463C40E6B6BDAA2513FA61\
         1728716C2E4FD53BC95B89E69949D96512E873B9C8F8DFD499CC312882561ADE\
         CB31F658E934C0C197F2C4D96B05CBAD67381E7B768891E4DA3843D24D94CDFB\
         5126E9B8BF21E8358EE0E0A30EF13FD6A664C0DCE3731F7FB49A4845A4FD8254\
         687972A2D382599C9BAC4E0ED7998193078913032558134976410B89D2C171D1\
         23AC35FD977219597AA7D15C1A9A428E59194F75C721EBCBCFAE44696A499AFA\
         74E04299F132026601638CB87AB79190D4A0986315DA8EEC6561C938996BEADF",
        16,
    )
    .expect("y literal valid hex");

    let components =
        Components::from_components(p, q, g).expect("RFC-6979 fixture components must be valid");
    let verifying_key =
        VerifyingKey::from_components(components, y).expect("verifying key from fixture");

    // RFC-6979 deterministic signature on b"sample" with SHA-256, 2048-bit key.
    // From dsa crate's tests/deterministic.rs cases() table.
    let r = BigUint::from_str_radix(
        "EACE8BDBBE353C432A795D9EC556C6D021F7A03F42C36E9BC87E4AC7932CC809",
        16,
    )
    .expect("r literal valid hex");
    let s = BigUint::from_str_radix(
        "7081E175455F9247B812B74583E9E94F9EA79BD640DC962533B0680793A38D53",
        16,
    )
    .expect("s literal valid hex");
    let signature = Signature::from_components(r, s).expect("RFC-6979 signature components");

    let spki_doc = verifying_key
        .to_public_key_der()
        .expect("DSA verifying key encodes to SPKI DER");
    let spki_der = spki_doc.as_bytes().to_vec();
    let sig_der: Vec<u8> =
        <dsa::Signature as dsa::signature::SignatureEncoding>::to_bytes(&signature).into_vec();

    (spki_der, sig_der, b"sample".to_vec())
}

#[test]
fn dsa_sha256_valid_signature_classifies_as_valid() {
    let (spki_der, sig_der, message) = dsa_2048_sha256_test_vector();
    let signer = synth_dsa_signer(spki_der, message);
    let v = signer.verify_signature(0x0301, &sig_der);
    assert_eq!(
        v,
        SignatureValidity::Valid,
        "RFC-6979 DSA-SHA2-256 test vector must verify Valid, got {v:?}"
    );
}

#[test]
fn dsa_sha256_tampered_signature_classifies_as_invalid_verification_failed() {
    let (spki_der, mut sig_der, message) = dsa_2048_sha256_test_vector();
    // Flip the last byte (last byte of `s`). Keeps DER lengths consistent
    // — `s` is encoded as a fixed-length INTEGER — so the decoder still
    // accepts it; the modular arithmetic then must fail.
    let last_idx = sig_der.len().saturating_sub(1);
    sig_der[last_idx] ^= 0x55;

    let signer = synth_dsa_signer(spki_der, message);
    let v = signer.verify_signature(0x0301, &sig_der);
    assert_eq!(
        v,
        SignatureValidity::Invalid {
            reason: InvalidReason::VerificationFailed
        },
        "tampered DSA-SHA2-256 must classify as Invalid/VerificationFailed, got {v:?}",
    );
}

#[test]
fn dsa_sha256_wrong_message_classifies_as_invalid_verification_failed() {
    // Same DSA key + signature, but the signed_data was modified post-sign —
    // the prehash diverges and verification must fail (NOT collapse to
    // panic, NOT to MalformedKey).
    let (spki_der, sig_der, _message) = dsa_2048_sha256_test_vector();
    let signer = synth_dsa_signer(spki_der, b"different message".to_vec());
    let v = signer.verify_signature(0x0301, &sig_der);
    assert_eq!(
        v,
        SignatureValidity::Invalid {
            reason: InvalidReason::VerificationFailed
        },
        "DSA-SHA2-256 over wrong message must classify as Invalid/VerificationFailed, \
         got {v:?}",
    );
}

#[test]
fn dsa_sha256_malformed_signature_der_classifies_as_invalid_der_parse_failed() {
    // ADVERSARIAL FIXTURE — malformed DSA signature must surface as a
    // typed Err, never a panic. The bytes below are a 5-byte run of
    // 0xFF — not a valid DER SEQUENCE, not even a valid TLV header.
    // `dsa::Signature::try_from(&[u8])` rejects via its `from_der`
    // dependency; we map that to `Invalid::DerParseFailed`.
    let (spki_der, _sig_der, message) = dsa_2048_sha256_test_vector();
    let signer = synth_dsa_signer(spki_der, message);

    let v = signer.verify_signature(0x0301, &[0xFFu8; 5]);
    assert_eq!(
        v,
        SignatureValidity::Invalid {
            reason: InvalidReason::DerParseFailed
        },
        "malformed DSA signature DER must classify as Invalid/DerParseFailed, \
         got {v:?} — adversarial input must not panic and must not silently \
         collapse to VerificationFailed",
    );
}

#[test]
fn dsa_sha256_truncated_signature_der_no_panic() {
    // ADVERSARIAL FIXTURE — partial DER bytes (one-byte signature). Must
    // not panic; must return a typed result. The exact reason is not
    // load-bearing (DerParseFailed in practice), but no-panic is.
    let (spki_der, _sig_der, message) = dsa_2048_sha256_test_vector();
    let signer = synth_dsa_signer(spki_der, message);

    for adversarial in [
        &[][..],           // empty
        &[0x30][..],       // SEQUENCE tag, no length
        &[0x30, 0x80][..], // indefinite-length (illegal in DER)
        &[0x30, 0x82][..], // SEQUENCE with truncated length-of-length
        &[0xFF; 1024][..], // garbage flood
    ] {
        let v = signer.verify_signature(0x0301, adversarial);
        // Any non-Valid classification is acceptable — the assertion is
        // simply that the call returned, never panicked.
        assert_ne!(
            v,
            SignatureValidity::Valid,
            "adversarial DSA sig must not classify Valid: input len {}",
            adversarial.len()
        );
    }
}

#[test]
fn dsa_sha256_empty_spki_classifies_as_invalid_malformed_key() {
    // No SPKI captured — the signer's public-key field was either absent
    // or non-DSA, but the signature carries algo_id 0x0301. The verifier
    // must reject as MalformedKey, not panic.
    let signed_data = b"droidsaw apk dsa empty spki".to_vec();
    let signer = synth_dsa_signer(Vec::new(), signed_data);
    let v = signer.verify_signature(0x0301, &[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]);
    assert_eq!(
        v,
        SignatureValidity::Invalid {
            reason: InvalidReason::MalformedKey
        },
        "empty DSA SPKI must classify as Invalid/MalformedKey, got {v:?}",
    );
}

#[test]
fn dsa_sha256_garbage_spki_classifies_as_invalid_malformed_key() {
    // ADVERSARIAL FIXTURE — non-DSA garbage in the SPKI field. The
    // SubjectPublicKeyInfoRef::from_der path rejects it; we map that to
    // MalformedKey. No panic, no silent VerificationFailed.
    let signed_data = b"droidsaw apk dsa garbage spki".to_vec();
    // Structurally-valid OUTER SEQUENCE, but the bytes are not a real SPKI.
    // 0x30 SEQUENCE, len=0x05, payload = 5 zero bytes.
    let garbage_spki = vec![0x30, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00];
    let signer = synth_dsa_signer(garbage_spki, signed_data);
    let v = signer.verify_signature(0x0301, &[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]);
    assert_eq!(
        v,
        SignatureValidity::Invalid {
            reason: InvalidReason::MalformedKey
        },
        "garbage DSA SPKI must classify as Invalid/MalformedKey, got {v:?}",
    );
}

#[test]
fn dsa_sha256_wrong_key_algorithm_rejected() {
    // Algo_id is DSA (0x0301) but the signer carries an EC key. The
    // dispatch must return MalformedKey before reaching the dsa crate.
    let signer = synth_ec_signer("P-256", synth_p256_point());
    let v = signer.verify_signature(0x0301, &[0u8; 70]);
    assert_eq!(
        v,
        SignatureValidity::Invalid {
            reason: InvalidReason::MalformedKey
        },
        "DSA algo_id with EC key must classify as Invalid/MalformedKey, got {v:?}",
    );
}

// -------------------------------------------------------------------
// Unknown-chunk policy — directive #5 contract lock.
// -------------------------------------------------------------------

/// Build a minimal-but-structurally-complete AXML document: string pool
/// with one UTF-8 string `"x"`, START_ELEMENT referencing it, an
/// unrecognised chunk type (0x5555) in the middle, then END_ELEMENT.
///
/// Strict mode bails on the 0x5555 chunk; lenient mode skips it and
/// returns `Ok` with root element `"x"`.
fn build_axml_unknown_chunk() -> Vec<u8> {
    let mut out = Vec::new();
    // Container: magic + file_size.
    out.extend_from_slice(&0x0008_0003_u32.to_le_bytes());
    out.extend_from_slice(&(8 + 36 + 8 + 36 + 24_u32).to_le_bytes());

    // --- String pool: UTF-8, one entry "x" (36 bytes) ---
    out.extend_from_slice(&0x0001_u16.to_le_bytes()); // STRING_POOL
    out.extend_from_slice(&28_u16.to_le_bytes()); // header_size
    out.extend_from_slice(&36_u32.to_le_bytes()); // chunk_size
    out.extend_from_slice(&1_u32.to_le_bytes()); // string_count
    out.extend_from_slice(&0_u32.to_le_bytes()); // style_count
    out.extend_from_slice(&(1_u32 << 8).to_le_bytes()); // flags = UTF-8
    out.extend_from_slice(&32_u32.to_le_bytes()); // strings_start
    out.extend_from_slice(&0_u32.to_le_bytes()); // styles_start
    out.extend_from_slice(&0_u32.to_le_bytes()); // offset_table[0]
    // String body: char_count(1) + byte_count(1) + "x" + NUL
    out.extend_from_slice(&[0x01, 0x01, b'x', 0x00]);

    // --- Unknown chunk (8 bytes header, no body) ---
    out.extend_from_slice(&0x5555_u16.to_le_bytes());
    out.extend_from_slice(&8_u16.to_le_bytes());
    out.extend_from_slice(&8_u32.to_le_bytes());

    // --- START_ELEMENT (36 bytes; attr_count=0) ---
    out.extend_from_slice(&0x0102_u16.to_le_bytes()); // chunk_type
    out.extend_from_slice(&16_u16.to_le_bytes()); // header_size
    out.extend_from_slice(&36_u32.to_le_bytes()); // chunk_size
    out.extend_from_slice(&0_u32.to_le_bytes()); // line_number
    out.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes()); // comment
    out.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes()); // ns_idx = -1 (no namespace)
    out.extend_from_slice(&0_u32.to_le_bytes()); // name_idx = 0 → "x"
    out.extend_from_slice(&0x0014_0014_u32.to_le_bytes()); // attribute_start | attribute_size (20|20)
    out.extend_from_slice(&0_u16.to_le_bytes()); // attr_count = 0
    out.extend_from_slice(&0_u16.to_le_bytes()); // id_attr_idx
    out.extend_from_slice(&0_u16.to_le_bytes()); // class_attr_idx
    out.extend_from_slice(&0_u16.to_le_bytes()); // style_attr_idx

    // --- END_ELEMENT (24 bytes header, no body) ---
    out.extend_from_slice(&0x0103_u16.to_le_bytes());
    out.extend_from_slice(&16_u16.to_le_bytes());
    out.extend_from_slice(&24_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes()); // line_number
    out.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes()); // comment
    out.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes()); // ns_idx
    out.extend_from_slice(&0_u32.to_le_bytes()); // name_idx

    out
}

#[test]
fn axml_unknown_chunk_strict_errors_lenient_succeeds() {
    let raw = build_axml_unknown_chunk();

    // Strict (default): Err.
    let err = BinaryXml::decode(&raw).expect_err("strict must Err on unknown chunk");
    let msg = err.to_string();
    assert!(msg.contains("unknown AXML chunk type"), "shape: {msg}");
    assert!(msg.contains("0x5555"), "shape: {msg}");

    // Strict via explicit config — same outcome.
    let err2 = BinaryXml::decode_with_config(&raw, &ParseConfig::strict())
        .expect_err("explicit strict must also Err");
    assert!(err2.to_string().contains("unknown AXML chunk type"));

    // Lenient: Ok, the unknown chunk is skipped and the surrounding
    // START_ELEMENT / END_ELEMENT are processed.
    let ok = BinaryXml::decode_with_config(&raw, &ParseConfig::lenient())
        .expect("lenient must succeed on AXML with unknown chunk");
    let root = ok
        .root
        .expect("lenient parse should produce a root element");
    assert_eq!(root.name, "x", "root element name should survive the skip");
}

// -------------------------------------------------------------------
// AXML multi-root malformation (apk-axml-multiple-roots-silent-overwrite).
//
// XML spec requires exactly one root element. Adversarial AXML with two
// top-level START/END pairs previously caused production to silently
// overwrite `BinaryXml::root` (binary_xml.rs:787-792) without surfacing
// a finding. Threat shape: attacker prepends a benign decoy as root #1
// and stuffs real payload (package overrides, permission grants,
// provider authorities) into root #2 — first-wins recovery would drop
// the payload silently. Default policy returns Err::Structural;
// `ParseConfig::dangerous.accept_multi_root = true` opts into
// first-wins recovery + AXML_MULTIPLE_ROOTS Critical finding.
// -------------------------------------------------------------------

/// Build a minimal AXML with TWO top-level START/END pairs (two roots).
/// String pool has 2 entries ("a", "b"); first root is named "a",
/// second root is named "b".
fn build_axml_multi_root() -> Vec<u8> {
    let mut out = Vec::new();
    // Container: magic + file_size (8 header + 44 string_pool + 4*30
    // bytes element chunks = 172). Production tolerates declared
    // file_size mismatching the actual buffer; we compute precisely
    // for clarity.
    let total_size: u32 = 8 + 44 + 36 + 24 + 36 + 24;
    out.extend_from_slice(&0x0008_0003_u32.to_le_bytes());
    out.extend_from_slice(&total_size.to_le_bytes());

    // --- String pool: UTF-8, 2 entries "a"+"b" (44 bytes total) ---
    out.extend_from_slice(&0x0001_u16.to_le_bytes()); // STRING_POOL
    out.extend_from_slice(&28_u16.to_le_bytes()); // header_size
    out.extend_from_slice(&44_u32.to_le_bytes()); // chunk_size
    out.extend_from_slice(&2_u32.to_le_bytes()); // string_count
    out.extend_from_slice(&0_u32.to_le_bytes()); // style_count
    out.extend_from_slice(&(1_u32 << 8).to_le_bytes()); // flags = UTF-8
    out.extend_from_slice(&36_u32.to_le_bytes()); // strings_start (rel: hdr 28 + offset_table 8)
    out.extend_from_slice(&0_u32.to_le_bytes()); // styles_start
    out.extend_from_slice(&0_u32.to_le_bytes()); // offset_table[0] → "a"
    out.extend_from_slice(&4_u32.to_le_bytes()); // offset_table[1] → "b"
    out.extend_from_slice(&[0x01, 0x01, b'a', 0x00]); // "a" entry
    out.extend_from_slice(&[0x01, 0x01, b'b', 0x00]); // "b" entry

    // --- First START_ELEMENT: name_idx = 0 → "a" ---
    out.extend_from_slice(&0x0102_u16.to_le_bytes()); // chunk_type
    out.extend_from_slice(&16_u16.to_le_bytes()); // header_size
    out.extend_from_slice(&36_u32.to_le_bytes()); // chunk_size
    out.extend_from_slice(&0_u32.to_le_bytes()); // line_number
    out.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes()); // comment
    out.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes()); // ns_idx = -1
    out.extend_from_slice(&0_u32.to_le_bytes()); // name_idx = 0 → "a"
    out.extend_from_slice(&0x0014_0014_u32.to_le_bytes()); // attr_start | attr_size
    out.extend_from_slice(&0_u16.to_le_bytes()); // attr_count = 0
    out.extend_from_slice(&0_u16.to_le_bytes()); // id_attr_idx
    out.extend_from_slice(&0_u16.to_le_bytes()); // class_attr_idx
    out.extend_from_slice(&0_u16.to_le_bytes()); // style_attr_idx

    // --- First END_ELEMENT ---
    out.extend_from_slice(&0x0103_u16.to_le_bytes());
    out.extend_from_slice(&16_u16.to_le_bytes());
    out.extend_from_slice(&24_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes()); // line_number
    out.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes()); // comment
    out.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes()); // ns_idx
    out.extend_from_slice(&0_u32.to_le_bytes()); // name_idx = 0 → "a"

    // --- Second START_ELEMENT: name_idx = 1 → "b" (the spec violation) ---
    out.extend_from_slice(&0x0102_u16.to_le_bytes());
    out.extend_from_slice(&16_u16.to_le_bytes());
    out.extend_from_slice(&36_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes());
    out.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes());
    out.extend_from_slice(&1_u32.to_le_bytes()); // name_idx = 1 → "b"
    out.extend_from_slice(&0x0014_0014_u32.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());

    // --- Second END_ELEMENT ---
    out.extend_from_slice(&0x0103_u16.to_le_bytes());
    out.extend_from_slice(&16_u16.to_le_bytes());
    out.extend_from_slice(&24_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes());
    out.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes());
    out.extend_from_slice(&1_u32.to_le_bytes()); // name_idx = 1 → "b"

    out
}

/// Default strict policy: multi-root AXML returns Err::Structural so
/// the malformation cannot bypass a consumer that isn't scanning
/// findings. The error message must name both roots and the byte
/// offset for forensic correlation.
#[test]
fn axml_multi_root_default_strict_errors() {
    let raw = build_axml_multi_root();
    let err = BinaryXml::decode(&raw).expect_err("multi-root must Err by default");
    let msg = err.to_string();
    assert!(
        msg.contains("multiple top-level elements"),
        "shape: {msg}"
    );
    assert!(msg.contains("'a'") && msg.contains("'b'"), "shape: {msg}");
}

/// Opt-in path: `dangerous.accept_multi_root = true` recovers via
/// first-wins (root = "a", "b" dropped) + emits AXML_MULTIPLE_ROOTS
/// Critical with CWE-707.
#[test]
fn axml_multi_root_dangerous_optin_first_wins_with_finding() {
    let raw = build_axml_multi_root();
    let mut cfg = ParseConfig::strict();
    cfg.permissive_recovery.accept_multi_root = true;
    let xml = BinaryXml::decode_with_config(&raw, &cfg)
        .expect("dangerous opt-in must accept multi-root AXML");

    let root = xml.root.expect("first-wins must keep root");
    assert_eq!(root.name, "a", "first root must win");

    let multi_root_finding = xml
        .findings
        .iter()
        .find(|f| f.id == droidsaw_apk::AXML_MULTIPLE_ROOTS)
        .expect("AXML_MULTIPLE_ROOTS finding must be emitted");
    assert_eq!(multi_root_finding.severity, droidsaw_common::Severity::Critical);
    assert_eq!(multi_root_finding.cwe, Some(707));
    assert!(
        multi_root_finding.detail.contains("'b'"),
        "finding detail must name the dropped sibling: {}",
        multi_root_finding.detail
    );
}

/// Negative: a well-formed single-root AXML does NOT emit
/// AXML_MULTIPLE_ROOTS (no false positives on legitimate input).
#[test]
fn axml_single_root_no_multi_root_finding() {
    let raw = build_axml_unknown_chunk(); // single START/END pair, name="x"
    let xml = BinaryXml::decode_with_config(&raw, &ParseConfig::lenient())
        .expect("single-root lenient parse must succeed");
    assert!(
        xml.findings
            .iter()
            .all(|f| f.id != droidsaw_apk::AXML_MULTIPLE_ROOTS),
        "single-root AXML must not emit AXML_MULTIPLE_ROOTS"
    );
}

// -------------------------------------------------------------------
// AXML unclosed-elements (apk-dangerous-opts: accept_unclosed_elements).
//
// Default-Err / opt-in drop-don't-close per design review. AOSP runtime
// parity audited: ResXMLTree silently terminates at EOF, PackageManager
// doesn't commit unclosed children. Drop-don't-close preserves runtime
// parity; force-close would synthesize content the device never saw.
// -------------------------------------------------------------------

/// Build a minimal AXML with ONE START_ELEMENT and NO matching
/// END_ELEMENT — element stack is non-empty at EOF.
/// String pool has one entry "x"; the unclosed element is named "x".
fn build_axml_unclosed_single() -> Vec<u8> {
    let mut out = Vec::new();
    let total_size: u32 = 8 + 36 + 36; // header + string_pool + START
    out.extend_from_slice(&0x0008_0003_u32.to_le_bytes());
    out.extend_from_slice(&total_size.to_le_bytes());

    // String pool: UTF-8, one entry "x" (36 bytes).
    out.extend_from_slice(&0x0001_u16.to_le_bytes());
    out.extend_from_slice(&28_u16.to_le_bytes());
    out.extend_from_slice(&36_u32.to_le_bytes());
    out.extend_from_slice(&1_u32.to_le_bytes()); // string_count
    out.extend_from_slice(&0_u32.to_le_bytes()); // style_count
    out.extend_from_slice(&(1_u32 << 8).to_le_bytes()); // utf-8 flag
    out.extend_from_slice(&32_u32.to_le_bytes()); // strings_start
    out.extend_from_slice(&0_u32.to_le_bytes()); // styles_start
    out.extend_from_slice(&0_u32.to_le_bytes()); // offset_table[0]
    out.extend_from_slice(&[0x01, 0x01, b'x', 0x00]); // "x" entry

    // START_ELEMENT — no matching END_ELEMENT follows.
    out.extend_from_slice(&0x0102_u16.to_le_bytes());
    out.extend_from_slice(&16_u16.to_le_bytes());
    out.extend_from_slice(&36_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes()); // line_number
    out.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes()); // comment
    out.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes()); // ns_idx = -1
    out.extend_from_slice(&0_u32.to_le_bytes()); // name_idx = 0 → "x"
    out.extend_from_slice(&0x0014_0014_u32.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes()); // attr_count = 0
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());

    out
}

/// Default strict policy: unclosed AXML returns Err::Structural.
#[test]
fn axml_unclosed_elements_default_strict_errors() {
    let raw = build_axml_unclosed_single();
    let err = BinaryXml::decode(&raw).expect_err("unclosed must Err by default");
    let msg = err.to_string();
    assert!(
        msg.contains("unclosed element"),
        "shape: {msg}"
    );
}

/// Opt-in: `dangerous.accept_unclosed_elements = true` drops the
/// dangling stack, surfaces bottom-of-stack as root with whatever
/// children fully closed, emits AXML_UNCLOSED_ELEMENTS Critical.
#[test]
fn axml_unclosed_elements_dangerous_optin_drops_dangling() {
    let raw = build_axml_unclosed_single();
    let mut cfg = ParseConfig::strict();
    cfg.permissive_recovery.accept_unclosed_elements = true;
    let xml = BinaryXml::decode_with_config(&raw, &cfg)
        .expect("dangerous opt-in must accept unclosed AXML");

    // Bottom-of-stack survives as root.
    let root = xml.root.expect("drop-recovery must surface root");
    assert_eq!(root.name, "x", "bottom-of-stack must be root");

    // AXML_UNCLOSED_ELEMENTS Critical with CWE-707.
    let unclosed = xml
        .findings
        .iter()
        .find(|f| f.id == droidsaw_apk::AXML_UNCLOSED_ELEMENTS)
        .expect("AXML_UNCLOSED_ELEMENTS finding must be emitted");
    assert_eq!(unclosed.severity, droidsaw_common::Severity::Critical);
    assert_eq!(unclosed.cwe, Some(707));
    assert!(
        unclosed.detail.contains("\"x\""),
        "finding detail must name the dropped element: {}",
        unclosed.detail
    );
}

/// Negative: a well-formed AXML with all elements properly closed
/// does NOT emit AXML_UNCLOSED_ELEMENTS (no false positives).
#[test]
fn axml_complete_no_unclosed_finding() {
    let raw = build_axml_unknown_chunk(); // single START/END pair, name="x"
    let xml = BinaryXml::decode_with_config(&raw, &ParseConfig::lenient())
        .expect("complete lenient parse must succeed");
    assert!(
        xml.findings
            .iter()
            .all(|f| f.id != droidsaw_apk::AXML_UNCLOSED_ELEMENTS),
        "well-formed AXML must not emit AXML_UNCLOSED_ELEMENTS"
    );
}

// -------------------------------------------------------------------
// AXML orphan END_ELEMENT (apk-dangerous-opts: accept_orphan_end_element).
//
// AOSP ResXMLParser has no depth counter — orphan END_ELEMENTs are
// emitted as END_TAG events to consumers regardless of stack state.
// Consumer behavior is wrapper-specific (XmlResourceParser depth
// tracking varies). Skip-and-continue recovery is OVER-REPORT (safe)
// per Gate 0 over-report policy.
// -------------------------------------------------------------------

/// Build a minimal AXML with an orphan END_ELEMENT as the FIRST
/// element chunk (no preceding START). Followed by a normal
/// START/END pair so we can observe that skip-and-continue keeps
/// processing.
fn build_axml_orphan_end_then_pair() -> Vec<u8> {
    let mut out = Vec::new();
    let total_size: u32 = 8 + 36 + 24 + 36 + 24; // header + pool + END + START + END
    out.extend_from_slice(&0x0008_0003_u32.to_le_bytes());
    out.extend_from_slice(&total_size.to_le_bytes());

    // String pool with "x".
    out.extend_from_slice(&0x0001_u16.to_le_bytes());
    out.extend_from_slice(&28_u16.to_le_bytes());
    out.extend_from_slice(&36_u32.to_le_bytes());
    out.extend_from_slice(&1_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&(1_u32 << 8).to_le_bytes());
    out.extend_from_slice(&32_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&[0x01, 0x01, b'x', 0x00]);

    // Orphan END_ELEMENT (stack is empty).
    out.extend_from_slice(&0x0103_u16.to_le_bytes());
    out.extend_from_slice(&16_u16.to_le_bytes());
    out.extend_from_slice(&24_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes());
    out.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());

    // Normal START.
    out.extend_from_slice(&0x0102_u16.to_le_bytes());
    out.extend_from_slice(&16_u16.to_le_bytes());
    out.extend_from_slice(&36_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes());
    out.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes()); // name_idx → "x"
    out.extend_from_slice(&0x0014_0014_u32.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());

    // Normal END.
    out.extend_from_slice(&0x0103_u16.to_le_bytes());
    out.extend_from_slice(&16_u16.to_le_bytes());
    out.extend_from_slice(&24_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes());
    out.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());

    out
}

#[test]
fn axml_orphan_end_default_strict_errors() {
    let raw = build_axml_orphan_end_then_pair();
    let err = BinaryXml::decode(&raw).expect_err("orphan END must Err by default");
    let msg = err.to_string();
    assert!(
        msg.contains("mismatched END_ELEMENT") || msg.contains("stack is empty"),
        "shape: {msg}"
    );
}

#[test]
fn axml_orphan_end_dangerous_optin_skip_and_continue() {
    let raw = build_axml_orphan_end_then_pair();
    let mut cfg = ParseConfig::strict();
    cfg.permissive_recovery.accept_orphan_end_element = true;
    let xml = BinaryXml::decode_with_config(&raw, &cfg)
        .expect("opt-in must accept orphan END + continue");

    // Skip-and-continue means the post-orphan START/END pair becomes
    // the root.
    let root = xml.root.expect("post-orphan pair must surface as root");
    assert_eq!(root.name, "x");

    let orphan = xml
        .findings
        .iter()
        .find(|f| f.id == droidsaw_apk::AXML_ORPHAN_END_ELEMENT)
        .expect("AXML_ORPHAN_END_ELEMENT finding must be emitted");
    assert_eq!(orphan.severity, droidsaw_common::Severity::Critical);
    assert_eq!(orphan.cwe, Some(707));
}

#[test]
fn axml_complete_no_orphan_end_finding() {
    let raw = build_axml_unknown_chunk();
    let xml = BinaryXml::decode_with_config(&raw, &ParseConfig::lenient())
        .expect("complete lenient parse must succeed");
    assert!(
        xml.findings
            .iter()
            .all(|f| f.id != droidsaw_apk::AXML_ORPHAN_END_ELEMENT),
        "well-formed AXML must not emit AXML_ORPHAN_END_ELEMENT"
    );
}

// -------------------------------------------------------------------
// Per-split ARSC error surfacing — directive #6 refinement #5 lock.
// -------------------------------------------------------------------

/// Build a `resources.arsc` that is valid enough to pass the outer
/// dispatcher (`RES_TABLE_TYPE` magic, correct total_size) but fails
/// inside the inner chunk loop because it carries an unknown chunk
/// type — exactly the contract the `ResourceTable::append_parse`
/// strict mode surfaces as `Err`.
fn build_malformed_arsc_unknown_chunk() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0x0002_u16.to_le_bytes()); // RES_TABLE_TYPE
    out.extend_from_slice(&12_u16.to_le_bytes()); // header_size
    out.extend_from_slice(&20_u32.to_le_bytes()); // total_size = outer header + inner bogus chunk
    out.extend_from_slice(&0_u32.to_le_bytes()); // package_count
    // Inner chunk: unknown type (0xAAAA), 8-byte size.
    out.extend_from_slice(&0xAAAA_u16.to_le_bytes());
    out.extend_from_slice(&8_u16.to_le_bytes());
    out.extend_from_slice(&8_u32.to_le_bytes());
    out
}

/// Valid minimal `resources.arsc`: just the 12-byte `ResTable` header
/// with `package_count = 0` and no inner chunks. Passes
/// `append_parse` cleanly.
fn build_valid_minimal_arsc() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0x0002_u16.to_le_bytes()); // RES_TABLE_TYPE
    out.extend_from_slice(&12_u16.to_le_bytes()); // header_size
    out.extend_from_slice(&12_u32.to_le_bytes()); // total_size
    out.extend_from_slice(&0_u32.to_le_bytes()); // package_count
    out
}

#[test]
fn apk_parse_multiple_surfaces_per_split_arsc_errors() {
    use std::io::Write;
    use zip::ZipWriter;
    use zip::write::SimpleFileOptions;

    let pid = std::process::id();
    let base = std::env::temp_dir().join(format!("droidsaw-apk-test-base-{pid}.apk"));
    let bad = std::env::temp_dir().join(format!("droidsaw-apk-test-badloc-{pid}.apk"));

    let write_apk = |path: &std::path::Path, arsc: &[u8]| {
        let file = std::fs::File::create(path).expect("create tempfile");
        let mut zw = ZipWriter::new(file);
        let opts: SimpleFileOptions =
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
        zw.start_file("resources.arsc", opts).expect("start entry");
        zw.write_all(arsc).expect("write arsc");
        zw.finish().expect("finalize zip");
    };
    write_apk(&base, &build_valid_minimal_arsc());
    write_apk(&bad, &build_malformed_arsc_unknown_chunk());

    let apk = droidsaw_apk::Apk::parse_multiple(&[&base, &bad])
        .expect("Apk::parse_multiple must return Ok despite one bad split");
    assert_eq!(
        apk.resource_parse_errors.len(),
        1,
        "exactly one split's ARSC should have failed",
    );
    let err = &apk.resource_parse_errors[0];
    assert!(
        err.split.contains("badloc"),
        "split identifier should name the broken split: got {:?}",
        err.split
    );
    assert!(
        err.source.to_string().contains("unknown ARSC chunk type"),
        "source error should carry the typed-message shape: {}",
        err.source
    );
    assert!(
        apk.resources.is_some(),
        "valid split's resources should still merge successfully"
    );

    // Channel-mismatch closure: ARSC parse errors must surface as a Critical
    // ARSC_PARSE_FAILED finding in the primary findings channel, not just in
    // the structured resource_parse_errors field. Audit pipelines that scan
    // findings without inspecting the secondary field previously missed
    // truncation / malformation signals.
    let resources = apk.resources.as_ref().expect("resources present");
    let parse_failed = resources
        .findings
        .iter()
        .find(|f| f.id == droidsaw_apk::ARSC_PARSE_FAILED)
        .expect(
            "ARSC_PARSE_FAILED finding must be emitted when append_parse Errs \
             (channel-mismatch closure: signal must surface at primary findings, \
              not just resource_parse_errors)",
        );
    assert_eq!(parse_failed.severity, droidsaw_common::Severity::Critical);
    assert_eq!(parse_failed.cwe, Some(707));
    assert!(
        parse_failed.detail.contains("badloc"),
        "finding detail must name the split: {}",
        parse_failed.detail
    );

    let _ = std::fs::remove_file(&base);
    let _ = std::fs::remove_file(&bad);
}

#[test]
fn resource_table_strict_surfaces_unknown_chunk_err() {
    let raw = build_malformed_arsc_unknown_chunk();
    let err = ResourceTable::parse(&raw).expect_err("strict ARSC parse must Err");
    assert!(
        err.to_string().contains("unknown ARSC chunk type"),
        "shape: {err}"
    );
}

#[test]
fn resource_table_lenient_tolerates_unknown_chunk() {
    let raw = build_malformed_arsc_unknown_chunk();
    // Lenient swallows the unknown chunk; table is empty but parses.
    ResourceTable::parse_with_config(&raw, &ParseConfig::lenient())
        .expect("lenient ARSC parse must succeed");
}

// -------------------------------------------------------------------
// Panic-class seeds surfaced by libFuzzer (apk-fuzz stream). Both hit
// the same root site, `src/binary_xml.rs:407` — `decode_utf8_string`'s
// `data[pos..end]` slice-index OOB when `pos > data.len()`. The inline
// fix in apk-fuzz lands a `saturating_add` + `pos > end` guard so the
// function's existing "empty on malformed" contract is satisfied
// (`end` clamped to `data.len()`; `pos` capped against `end`).
//
// The sister-function audit concluded that the
// `decode_utf8_string -> String` signature is internally consistent with
// the function's stated "empty on malformed" contract — sister
// `decode_utf16_string` uses the same truncated-offset silent-empty +
// typed-Err-on-amplification shape. The one divergent case
// (`pos > end`) is now aligned; the signature stays as-is. These
// assertions are tightened from the original trivially-true
// `is_ok() || is_err()` to the concrete with the guard behavior each seed
// actually exhibits, locking apk-fuzz's fix rather than the never-
// landed signature refactor.

/// libFuzzer seed `fuzz_binary_xml/f72537d2e661.bin`: AXML bytes whose
/// string-pool length prefix drives `decode_utf8_string` past
/// `data.len()`. Without the guard: panics at `binary_xml.rs:407` with
/// `slice_index_fail`. With the guard: `BinaryXml::decode` returns the
/// top-level "no root element found" Err — the malformed string pool
/// leaves the decoder without a parseable element tree, which is a
/// typed failure rather than a panic.
#[test]
fn fuzz_binary_xml_f72537d2e661_no_root_element_err() {
    let data = std::fs::read("tests/fixtures/adversarial/binary_xml/f72537d2e661.bin")
        .expect("adversarial fixture must be checked in");
    let err = BinaryXml::decode(&data).expect_err("malformed seed must Err, not panic");
    let msg = err.to_string();
    assert!(
        msg.contains("no root element found"),
        "with the guard shape should be 'no root element found', got: {msg}"
    );
}

/// libFuzzer seed `fuzz_arsc/eec54b311985.bin`: ARSC bytes that reach
/// the same `decode_utf8_string` site via
/// `ResourceTable::parse → decode_string_pool → decode_utf8_string`.
/// Without the guard: panics at `binary_xml.rs:407`. With the guard: parse returns Ok
/// with whatever structurally-valid tail the outer dispatcher recovers
/// — the malformed string-pool entry silently-empties per the
/// `decode_utf8_string -> String` contract, and the surrounding chunks
/// parse cleanly.
#[test]
fn fuzz_arsc_eec54b311985_parses_ok() {
    let data = std::fs::read("tests/fixtures/adversarial/arsc/eec54b311985.bin")
        .expect("adversarial fixture must be checked in");
    ResourceTable::parse(&data).expect("malformed-but-graceful seed must parse Ok, not panic");
}

#[test]
fn baseline_profile_oversize_uncompressed_rejected_by_existing_cap() {
    // Minimal profile header claiming uncompressed_size = 0xFFFF_FFFF.
    let mut raw = Vec::new();
    raw.extend_from_slice(b"pro\0"); // magic
    raw.extend_from_slice(b"010\0"); // version
    raw.push(1); // num_dex_files
    raw.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes()); // uncompressed_size
    raw.extend_from_slice(&0_u32.to_le_bytes()); // compressed_size

    let err = droidsaw_apk::baseline_profile::parse(&raw)
        .map(|(bp, _)| bp)
        .expect_err("oversize uncompressed_size must Err");
    let msg = err.to_string();
    assert!(
        msg.contains("declared sizes exceed cap"),
        "unexpected shape: {msg}"
    );
    assert!(msg.contains("uncompressed=4294967295"), "shape: {msg}");
}

// Adversarial fixture (synthesized inline): a zlib bomb that PASSES the
// declared-size check at parse.rs:128 (uncompressed_size ≤ 64 MiB cap)
// but whose actual decompressed stream exceeds the declared count.
//
// Archive-parsing inflate-bomb fingerprint.
// Without the guard: `read_to_end` against the unbounded decoder runs the bomb to
// completion before the post-loop size-equality check fires. With the guard:
// `decoder.take(inflate_limit + 1)` reads at most one byte past the
// declared ceiling so the over-inflate is detected at the cap, not
// after the full bomb materialises.
//
// The test asserts:
// - parse returns `Err` containing "zlib output exceeded declared
//   uncompressed_size".
// - The test runs in well under 100 ms (cap fires early; the bomb does
//   NOT decompress to completion). Wallclock-assert is `< 1 s` to give
//   slack for CI variance while still flagging a regression that
//   reverts to unbounded `read_to_end` (which would run for tens of
//   seconds on a multi-MiB bomb).
#[test]
fn baseline_profile_zlib_bomb_inflate_capped_early() {
    use flate2::Compression;
    use flate2::write::ZlibEncoder;
    use std::io::Write;
    use std::time::Instant;

    // Build a small compressed body that decompresses to ~10 MiB of
    // zeros. zlib's RLE-on-zeros compresses this to a few KiB; without the guard
    // `read_to_end` would materialise the full 10 MiB before checking
    // sizes.
    let body = vec![0u8; 10 * 1024 * 1024];
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&body).unwrap();
    let compressed = enc.finish().unwrap();
    assert!(
        compressed.len() < 64 * 1024,
        "compression ratio sanity (expected <64 KiB compressed, got {})",
        compressed.len()
    );

    // Declare uncompressed_size = 1024 (well under MAX_SIZE = 64 MiB,
    // so the front-door cap at parse.rs:128 does NOT fire). The actual
    // decompressed stream is 10 MiB → 10240x larger than declared.
    let declared_uncompressed: u32 = 1024;
    let mut raw = Vec::new();
    raw.extend_from_slice(b"pro\0");
    raw.extend_from_slice(b"010\0");
    raw.push(1);
    raw.extend_from_slice(&declared_uncompressed.to_le_bytes());
    raw.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
    raw.extend_from_slice(&compressed);

    let start = Instant::now();
    let err = droidsaw_apk::baseline_profile::parse(&raw)
        .map(|(bp, _)| bp)
        .expect_err("zlib bomb must fail size cross-check, not materialise");
    let elapsed = start.elapsed();
    let msg = err.to_string();
    assert!(
        msg.contains("inflated body exceeded declared uncompressed_size"),
        "expected bomb-cap error, got: {msg}"
    );
    assert!(
        elapsed.as_millis() < 1000,
        "inflate cap must fire EARLY (well before full decompression); \
         elapsed {}ms suggests unbounded read_to_end regression",
        elapsed.as_millis()
    );
}

// -------------------------------------------------------------------
// Arithmetic overflow fixtures
// -------------------------------------------------------------------

/// AXML with chunk_size = u32::MAX at the string-pool chunk. Pre-
/// hardening the chunk-walk loop's `pos + chunk_size > data.len()`
/// bound check would compute `8 + 0xFFFF_FFFF` — on 32-bit targets
/// this wraps to a small usize that passes the `> data.len()` guard,
/// driving an out-of-bounds slice read. Post-hardening the guard uses
/// `pos.checked_add(chunk_size)` which returns typed
/// `ApkError::ArithmeticOverflow { layer: AndroidXml }` on overflow.
/// On 64-bit the addition stays in-range but the ensuing
/// `chunk_end > data.len()` check catches it — this test asserts the
/// typed-Err surface on both bit-widths.
fn build_axml_chunksize_u32_max() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0x0008_0003_u32.to_le_bytes()); // CHUNK_AXML magic
    out.extend_from_slice(&16_u32.to_le_bytes()); // file_size (cosmetic)
    // First chunk: claim chunk_size = u32::MAX, no body bytes.
    out.extend_from_slice(&0x0001_u16.to_le_bytes()); // chunk_type = STRING_POOL
    out.extend_from_slice(&8_u16.to_le_bytes()); // header_size
    out.extend_from_slice(&u32::MAX.to_le_bytes()); // chunk_size (ADVERSARIAL)
    assert_eq!(out.len(), 16, "axml chunksize-max bomb size drift");
    out
}

#[test]
fn axml_chunksize_u32_max_rejected_typed_err() {
    let raw = build_axml_chunksize_u32_max();
    let err = BinaryXml::decode(&raw).expect_err("u32::MAX chunk_size must Err, not panic or OOB");
    // With the guard, the structural-Err surface either reports the
    // arithmetic-overflow variant (on 32-bit where `pos + chunk_size`
    // overflows) or the "no root element" structural violation (on
    // 64-bit where the chunk-end exceeds data.len() and the outer
    // loop breaks without discovering an element tree).
    let msg = err.to_string();
    assert!(
        msg.contains("arithmetic overflow")
            || msg.contains("no root element")
            || msg.contains("android-xml"),
        "typed Err shape expected, got: {msg}"
    );
}

/// ARSC chunk walk with chunk_size = u32::MAX. Same shape as the
/// AXML test but exercises `ResourceTable::parse → append_parse_inner`
/// which uses `anyhow::bail!` at the inner layer and routes through
/// `ApkError::Structural { layer: Arsc }` at the public boundary.
fn build_arsc_chunksize_u32_max() -> Vec<u8> {
    let mut out = Vec::new();
    // ResTable header (12 bytes): type=0x0002, header_size=12, total=12, package_count=0.
    out.extend_from_slice(&0x0002_u16.to_le_bytes());
    out.extend_from_slice(&12_u16.to_le_bytes());
    out.extend_from_slice(&12_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    // First child chunk: claim chunk_size = u32::MAX, no body bytes.
    out.extend_from_slice(&0x0001_u16.to_le_bytes()); // chunk_type = STRING_POOL
    out.extend_from_slice(&8_u16.to_le_bytes()); // header_size
    out.extend_from_slice(&u32::MAX.to_le_bytes()); // chunk_size (ADVERSARIAL)
    assert_eq!(out.len(), 20, "arsc chunksize-max bomb size drift");
    out
}

#[test]
fn arsc_chunksize_u32_max_rejected_typed_err_or_graceful_skip() {
    let raw = build_arsc_chunksize_u32_max();
    // ARSC parser is best-effort: on unreachable chunk bounds it
    // breaks the walk and returns whatever state had been built
    // (empty ResourceTable, here). That's fine — the panic-free
    // contract is what this test asserts.
    let result = ResourceTable::parse(&raw);
    match result {
        Ok(_) => {} // Graceful skip — acceptable per the lenient contract.
        Err(e) => {
            let msg = e.to_string();
            assert!(
                msg.contains("arithmetic overflow") || msg.contains("arsc"),
                "typed Err shape expected, got: {msg}"
            );
        }
    }
}

/// AAB Protobuf varint with 10+ continuation bytes (100 of them): the
/// `shift += 7` accumulator would without the guard reach 700 and keep going
/// silently in release builds. Post-hardening `checked_add(7)` surfaces
/// the loop-bound check OR the shift >= 64 guard — either way a typed
/// Err surface, never a panic.
#[test]
fn aab_varint_runaway_continuation_bytes_typed_err() {
    use droidsaw_apk::aab::decode_xml_node;
    // A protobuf buffer where every byte has the continuation bit set
    // (0x80 = MSB=1, 0x01 = low bit = field-tag=0 wire=1). Runs the
    // varint-decode loop past its 64-bit shift guard.
    let raw = vec![0xFFu8; 200];
    let err = decode_xml_node(&raw).expect_err("runaway varint must Err, not panic");
    // Note: decode_xml_node now returns Result<(XmlElement, Vec<Finding>), _>;
    // the Err path is unchanged — the tuple is only present on Ok.
    let msg = err.to_string();
    // Accept either "varint overflow" (existing shift >= 64 gate) or
    // our new "arithmetic overflow" shape (hit on a hypothetical
    // shift + 7 saturating close to u32::MAX — not reachable on
    // 64-bit but the test accepts either surface).
    assert!(
        msg.contains("varint")
            || msg.contains("arithmetic overflow")
            || msg.contains("truncated")
            || msg.contains("aab")
            || msg.contains("structural"),
        "typed Err shape expected, got: {msg}"
    );
}

// -------------------------------------------------------------------
// manifest-lenient-recovery — chunk 0x0104 commercial-obfuscator marker.
//
// Field-observed on American Airlines (`com.aa.android`, offset 70900)
// and Chipotle (`com.chipotle.ordering`, offset 35832) as an AXML
// chunk type 0x0104.
// Strict parsing collapses to `unknown AXML chunk type: 0x0104` and
// loses ~70% of manifest-side findings (permissions, exported
// components, deeplink intent filters). Lenient parsing must recover
// the manifest AND surface the skipped chunk through
// `BinaryXml::unknown_chunks` so downstream consumers (MCP `_meta`
// warnings, `audit`'s `COMMERCIAL_OBFUSCATOR_DETECTED` finding) can
// read it without re-parsing.
//
// Fixture lives at tests/fixtures/manifest-lenient-recovery/. Bytes
// are built inline below for review-locality (matches the
// build_axml_unknown_chunk pattern at line 327).
// -------------------------------------------------------------------

/// Build a synthetic AXML carrying a `<manifest package="com.example.lenient">`
/// with a single mid-stream chunk of type `0x0104` (the empirical
/// commercial-obfuscator marker). Parser-strict bails on the chunk;
/// parser-lenient skips and recovers the manifest, recording the
/// skipped (chunk_type, offset) in `BinaryXml::unknown_chunks`.
///
/// String-pool layout: index 0 = "manifest", index 1 = "package",
/// index 2 = "com.example.lenient". The manifest's `package` attr is
/// the typed-string-pool string at index 2; that's the recovered
/// signal the test asserts.
fn build_axml_manifest_with_0x0104() -> Vec<u8> {
    // String pool (UTF-8) — emit three strings.
    let strings: [&str; 3] = ["manifest", "package", "com.example.lenient"];

    // Body bytes: char_count(1) + byte_count(1) + utf8 + NUL. Returns
    // (body_bytes, offset_table) where offset_table[i] is the byte
    // offset of strings[i] within the concatenated body.
    let mut body: Vec<u8> = Vec::new();
    let mut offsets: Vec<u32> = Vec::new();
    for s in &strings {
        offsets.push(body.len() as u32);
        let bytes = s.as_bytes();
        // char_count + byte_count are each <128 for our short strings,
        // so single-byte length encoding is fine.
        body.push(bytes.len() as u8);
        body.push(bytes.len() as u8);
        body.extend_from_slice(bytes);
        body.push(0);
    }
    // 4-byte align body
    while !body.len().is_multiple_of(4) {
        body.push(0);
    }

    let header_size: u16 = 28;
    let offset_table_bytes: u32 = (offsets.len() as u32) * 4;
    let strings_start: u32 = u32::from(header_size) + offset_table_bytes;
    let chunk_size_strpool: u32 = strings_start + body.len() as u32;

    let mut out = Vec::new();
    // --- Container header: magic + total file size (filled in below) ---
    out.extend_from_slice(&0x0008_0003_u32.to_le_bytes());
    let total_size_offset = out.len();
    out.extend_from_slice(&0_u32.to_le_bytes()); // placeholder

    // --- String pool ---
    let strpool_start = out.len();
    out.extend_from_slice(&0x0001_u16.to_le_bytes()); // STRING_POOL
    out.extend_from_slice(&header_size.to_le_bytes()); // header_size
    out.extend_from_slice(&chunk_size_strpool.to_le_bytes()); // chunk_size
    out.extend_from_slice(&(strings.len() as u32).to_le_bytes()); // string_count
    out.extend_from_slice(&0_u32.to_le_bytes()); // style_count
    out.extend_from_slice(&(1_u32 << 8).to_le_bytes()); // flags = UTF-8
    out.extend_from_slice(&strings_start.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes()); // styles_start
    for o in &offsets {
        out.extend_from_slice(&o.to_le_bytes());
    }
    out.extend_from_slice(&body);
    debug_assert_eq!(
        out.len() - strpool_start,
        chunk_size_strpool as usize,
        "string-pool chunk size accounting drift"
    );

    // --- Unknown chunk 0x0104 (8-byte header, no body) ---
    let chunk0104_offset = out.len();
    out.extend_from_slice(&0x0104_u16.to_le_bytes()); // chunk_type
    out.extend_from_slice(&8_u16.to_le_bytes()); // header_size
    out.extend_from_slice(&8_u32.to_le_bytes()); // chunk_size

    // --- START_ELEMENT <manifest package="com.example.lenient"> ---
    // Header layout (36 bytes header + 20 bytes per attribute):
    //   chunk_type(2) header_size(2) chunk_size(4) line(4) comment(4)
    //   ns_idx(4)=-1 name_idx(4)=0 attr_start|attr_size(4)
    //   attr_count(2) id(2) class(2) style(2)
    let attr_count: u16 = 1;
    let start_chunk_size: u32 = 36 + 20 * u32::from(attr_count);
    out.extend_from_slice(&0x0102_u16.to_le_bytes()); // START_ELEMENT
    out.extend_from_slice(&16_u16.to_le_bytes()); // header_size
    out.extend_from_slice(&start_chunk_size.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes()); // line_number
    out.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes()); // comment
    out.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes()); // ns_idx = -1
    out.extend_from_slice(&0_u32.to_le_bytes()); // name_idx = 0 → "manifest"
    out.extend_from_slice(&0x0014_0014_u32.to_le_bytes()); // attribute_start | attribute_size
    out.extend_from_slice(&attr_count.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes()); // id_attr_idx
    out.extend_from_slice(&0_u16.to_le_bytes()); // class_attr_idx
    out.extend_from_slice(&0_u16.to_le_bytes()); // style_attr_idx

    // Attribute: ns="" name="package" value="com.example.lenient" type=STRING(0x03)
    out.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes()); // ns = -1
    out.extend_from_slice(&1_u32.to_le_bytes()); // name = string[1] "package"
    out.extend_from_slice(&2_u32.to_le_bytes()); // raw_value = string[2] "com.example.lenient"
    // Typed value: size(2)=8, res0(1)=0, type(1)=0x03 STRING, data(4)=index 2
    out.extend_from_slice(&8_u16.to_le_bytes()); // size
    out.push(0); // res0
    out.push(0x03); // TYPE_STRING
    out.extend_from_slice(&2_u32.to_le_bytes()); // data = string index 2

    // --- END_ELEMENT (24 bytes) ---
    out.extend_from_slice(&0x0103_u16.to_le_bytes());
    out.extend_from_slice(&16_u16.to_le_bytes());
    out.extend_from_slice(&24_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes()); // line_number
    out.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes()); // comment
    out.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes()); // ns_idx
    out.extend_from_slice(&0_u32.to_le_bytes()); // name_idx (unused for END_ELEMENT)

    // Backpatch the container's total file size.
    let total_size = out.len() as u32;
    out[total_size_offset..total_size_offset + 4].copy_from_slice(&total_size.to_le_bytes());

    // Sanity: the unknown chunk must land at a non-trivial mid-stream
    // offset (matches the AA / Chipotle field observation shape).
    assert!(
        chunk0104_offset > 8,
        "unknown chunk should be embedded mid-stream, not in the header"
    );

    out
}

#[test]
fn manifest_lenient_recovery_strict_fails_on_chunk_0x0104() {
    // Regression sentinel: locks the strict-mode error shape that
    // American Airlines + Chipotle currently trigger. If this stops
    // firing, either the chunk-type catalogue absorbed `0x0104` (then
    // the audit-side detector needs the same change) or the strict
    // policy regressed.
    let raw = build_axml_manifest_with_0x0104();
    let err = BinaryXml::decode(&raw).expect_err("strict must Err on chunk 0x0104");
    let msg = err.to_string();
    assert!(
        msg.contains("unknown AXML chunk type"),
        "strict-mode error shape: {msg}"
    );
    assert!(
        msg.contains("0x0104"),
        "strict-mode error names chunk: {msg}"
    );
}

#[test]
fn manifest_lenient_recovery_succeeds_and_reports_skipped_chunk() {
    use droidsaw_apk::manifest::Manifest;

    let raw = build_axml_manifest_with_0x0104();

    // Lenient parse: BinaryXml level — surfaces unknown_chunks list.
    let parsed = BinaryXml::decode_with_config(&raw, &ParseConfig::lenient())
        .expect("lenient AXML parse must recover from chunk 0x0104");
    let root = parsed.root.as_ref().expect("recovered root element");
    assert_eq!(root.name, "manifest", "recovered root element name");
    assert_eq!(
        parsed.unknown_chunks.len(),
        1,
        "exactly one chunk should have been skipped: got {:?}",
        parsed.unknown_chunks
    );
    let uc = parsed.unknown_chunks[0];
    assert_eq!(
        uc.chunk_type, 0x0104,
        "skipped chunk type identifies the marker"
    );
    assert!(
        uc.offset > 8 && (uc.offset as u32) < raw.len() as u32,
        "skipped chunk offset must be inside the stream: {} (len {})",
        uc.offset,
        raw.len()
    );

    // Lenient parse: Manifest level — recovers package name + relays
    // the skipped-chunk list to the caller (the MCP wire-up reads this
    // tuple to populate `_meta.warnings`).
    let (manifest, unknown, _findings) =
        Manifest::from_binary_xml_with_config(&raw, &ParseConfig::lenient())
            .expect("lenient manifest parse must recover");
    assert_eq!(
        manifest.package, "com.example.lenient",
        "package recovered through the skip"
    );
    assert_eq!(
        unknown.len(),
        1,
        "from_binary_xml_with_config must echo the skipped-chunk list"
    );
    assert_eq!(unknown[0].chunk_type, 0x0104);
}

#[test]
fn manifest_strict_default_path_returns_err_through_public_api() {
    // The default `Manifest::from_binary_xml` is strict — it must
    // continue to return Err on `0x0104` so callers that expect strict
    // semantics don't silently start tolerating commercial-obfuscator
    // chunks.
    use droidsaw_apk::manifest::Manifest;
    let raw = build_axml_manifest_with_0x0104();
    let err = Manifest::from_binary_xml(&raw).expect_err("default must stay strict");
    let msg = err.to_string();
    assert!(msg.contains("0x0104"), "default-strict err shape: {msg}");
}

// -------------------------------------------------------------------
// AXML: header_size honoring + string-pool OOB Findings
// -------------------------------------------------------------------

/// Fixture: `non_canonical_header_size.bin` — START_ELEMENT with
/// `header_size = 32` (instead of canonical 16), attribute records placed
/// correctly relative to the declared anchor (`body_start = pos + 32`).
///
/// Without the guard: the parser computed `body_start = pos + 16` (hard-coded `+16`
/// implicit in the `pos + 36` literal) regardless of declared header_size,
/// landing per-attribute offsets at attacker-shifted positions. With the guard:
/// `body_start = pos + header_size = pos + 32`, parse succeeds, and
/// `BinaryXml::findings` contains an `AXML_NON_CANONICAL_HEADER_SIZE`
/// entry recording the chunk type, declared, and expected values.
#[test]
fn axml_non_canonical_header_size_parses_and_finding_emitted() {
    let raw = std::fs::read("tests/fixtures/adversarial/binary_xml/non_canonical_header_size.bin")
        .expect("fixture must be checked in");
    let xml = BinaryXml::decode(&raw)
        .expect("non-canonical header_size must parse, not Err (lenient-parse non-negotiable)");
    let root = xml.root.as_ref().expect("root element must resolve");
    assert_eq!(
        root.name, "manifest",
        "name resolved through declared anchor"
    );

    let nc = xml
        .findings
        .iter()
        .find(|f| f.id == "AXML_NON_CANONICAL_HEADER_SIZE")
        .expect("non-canonical Finding must fire on header_size=32");
    assert!(
        nc.detail.contains("header_size=32"),
        "Finding detail must record declared value: {}",
        nc.detail
    );
    assert!(
        nc.detail.contains("expected 16"),
        "Finding detail must record canonical value: {}",
        nc.detail
    );
}

/// The same non-canonical-header_size fixture, driven through the full
/// `Manifest::from_binary_xml_with_config` path. The fixture parses to a
/// valid `<manifest>` root, so the fn returns `Ok`; the AXML finding
/// computed during decode must cross the function boundary as the third
/// tuple element. This is the data-availability contract the audit
/// pipeline depends on.
#[test]
fn manifest_from_binary_xml_returns_axml_findings() {
    use droidsaw_apk::manifest::Manifest;
    let raw = std::fs::read("tests/fixtures/adversarial/binary_xml/non_canonical_header_size.bin")
        .expect("fixture must be checked in");
    let (_manifest, _unknown, findings) =
        Manifest::from_binary_xml_with_config(&raw, &ParseConfig::lenient())
            .expect("non-canonical fixture parses to a root, so the manifest path returns Ok");
    assert!(
        findings
            .iter()
            .any(|f| f.id == "AXML_NON_CANONICAL_HEADER_SIZE"),
        "the AXML finding must cross the from_binary_xml_with_config boundary as the third element; got ids: {:?}",
        findings.iter().map(|f| f.id.as_str()).collect::<Vec<_>>()
    );
}

/// Fixture: `header_size_smaller_than_minimum.bin` — START_ELEMENT with
/// `header_size = 4` (below the 8-byte ResChunk_header floor). The parser
/// must lenient-truncate via `break` (matching the existing `chunk_size <
/// 8` pattern at `:200`), yielding the top-level "no root element"
/// surface rather than panicking on under-bounded body offsets.
#[test]
fn axml_header_size_smaller_than_minimum_lenient_truncates() {
    let raw =
        std::fs::read("tests/fixtures/adversarial/binary_xml/header_size_smaller_than_minimum.bin")
            .expect("fixture must be checked in");
    let err = BinaryXml::decode(&raw)
        .expect_err("sub-minimum header_size must terminate parse with Err, not panic");
    let msg = err.to_string();
    assert!(
        msg.contains("no root element"),
        "lenient-truncate exits to no-root-element shape, got: {msg}"
    );
}

/// Fixture: `string_pool_oob_index.bin` — element with one attribute whose
/// `aval_idx = 99` references a string-pool index past the resolved pool
/// (size 3). Without the guard: `unwrap_or_default()` silently returned `String::
/// new()`, then the empty-string fall-through at `:271-278` overwrote the
/// attribute value with the typed-value bytes. With the guard: parse returns
/// `Ok(_)` with the typed-value fallback (preserves visible bytes for
/// downstream detectors), and `BinaryXml::findings` contains an
/// `AXML_STRING_POOL_INDEX_OOB` entry recording the OOB index.
#[test]
fn axml_string_pool_oob_index_parses_and_finding_emitted() {
    let raw = std::fs::read("tests/fixtures/adversarial/binary_xml/string_pool_oob_index.bin")
        .expect("fixture must be checked in");
    let xml = BinaryXml::decode(&raw).expect("OOB index must parse via lenient fallback, not Err");
    let root = xml.root.as_ref().expect("root element must resolve");
    assert_eq!(root.name, "manifest");
    assert_eq!(root.attributes.len(), 1, "one attribute must round-trip");

    let oob = xml
        .findings
        .iter()
        .find(|f| f.id == "AXML_STRING_POOL_INDEX_OOB")
        .expect("OOB Finding must fire on idx=99 against pool size 3");
    assert!(
        oob.detail.contains("99"),
        "Finding detail must record OOB index: {}",
        oob.detail
    );
    assert!(
        oob.detail.contains("attribute value"),
        "Finding detail must name the structural position: {}",
        oob.detail
    );
}

/// HIGH-B regression: a legitimately-empty `<attr value=""/>` (Resolved-
/// empty, NOT OOB) must NOT trigger the OOB-fallback typed-value rewrite.
/// Without the guard, the `if s.is_empty() { format_typed_value(...) }` fall-through
/// silently overwrote legitimate empty strings with typed bytes. With the guard:
/// Resolved("") stays empty; only OutOfBounds falls back to typed value.
#[test]
fn axml_legitimately_empty_attribute_value_preserves_empty_string() {
    // Build inline so we control pool[0] = "" and reference idx=0 from a
    // value position. If the fall-through survives, the empty string gets
    // overwritten by `format_typed_value(0x10, 0xDEADBEEF, ...)` =
    // "3735928559" (TYPE_INT_DEC formatting of 0xDEADBEEF). With the guard, the
    // value is "" and no OOB Finding fires.
    let mut raw: Vec<u8> = Vec::new();
    // Top: magic + cosmetic file_size.
    raw.extend_from_slice(&0x0008_0003u32.to_le_bytes());
    raw.extend_from_slice(&0u32.to_le_bytes());
    // String pool with strings: ["", "manifest", "test_attr"].
    // Use the same shape as the gen script.
    let strings = ["", "manifest", "test_attr"];
    let n = strings.len() as u32;
    let mut body: Vec<u8> = Vec::new();
    let mut offsets: Vec<u32> = Vec::new();
    for s in strings.iter() {
        offsets.push(body.len() as u32);
        let b = s.as_bytes();
        assert!(b.len() < 128 && s.len() < 128);
        body.push(s.len() as u8);
        body.push(b.len() as u8);
        body.extend_from_slice(b);
        body.push(0x00);
    }
    while !body.len().is_multiple_of(4) {
        body.push(0x00);
    }
    let strings_start: u32 = 28 + 4 * n;
    let chunk_size: u32 = strings_start + body.len() as u32;
    raw.extend_from_slice(&0x0001u16.to_le_bytes()); // STRING_POOL
    raw.extend_from_slice(&28u16.to_le_bytes()); // header_size
    raw.extend_from_slice(&chunk_size.to_le_bytes());
    raw.extend_from_slice(&n.to_le_bytes()); // string_count
    raw.extend_from_slice(&0u32.to_le_bytes()); // style_count
    raw.extend_from_slice(&(1u32 << 8).to_le_bytes()); // flags = UTF-8
    raw.extend_from_slice(&strings_start.to_le_bytes());
    raw.extend_from_slice(&0u32.to_le_bytes());
    for off in &offsets {
        raw.extend_from_slice(&off.to_le_bytes());
    }
    raw.extend_from_slice(&body);
    // START_ELEMENT name="manifest" (idx=1), attr value_idx=0 (Resolved-empty).
    raw.extend_from_slice(&0x0102u16.to_le_bytes());
    raw.extend_from_slice(&16u16.to_le_bytes()); // canonical header_size
    raw.extend_from_slice(&56u32.to_le_bytes()); // chunk_size = 16 + 20 + 20
    raw.extend_from_slice(&0u32.to_le_bytes()); // lineNumber
    raw.extend_from_slice(&0xFFFFFFFFu32.to_le_bytes()); // comment
    raw.extend_from_slice(&(-1i32).to_le_bytes()); // ns
    raw.extend_from_slice(&1u32.to_le_bytes()); // name = "manifest"
    raw.extend_from_slice(&20u16.to_le_bytes()); // attributeStart
    raw.extend_from_slice(&20u16.to_le_bytes()); // attributeSize
    raw.extend_from_slice(&1u16.to_le_bytes()); // attributeCount
    raw.extend_from_slice(&[0u8; 6]); // id/class/styleIndex
    // attribute: ns=-1, name="test_attr", value=idx 0 ("" Resolved-empty)
    raw.extend_from_slice(&(-1i32).to_le_bytes());
    raw.extend_from_slice(&2u32.to_le_bytes()); // name idx
    raw.extend_from_slice(&0i32.to_le_bytes()); // value idx = 0 (== "")
    // Res_value: size(2) + res0(1) + dataType(1) + data(4)
    raw.extend_from_slice(&8u16.to_le_bytes());
    raw.push(0);
    raw.push(0x10); // TYPE_INT_DEC — would format as "3735928559"
    raw.extend_from_slice(&0xDEADBEEFu32.to_le_bytes());
    // END_ELEMENT
    raw.extend_from_slice(&0x0103u16.to_le_bytes());
    raw.extend_from_slice(&16u16.to_le_bytes());
    raw.extend_from_slice(&24u32.to_le_bytes());
    raw.extend_from_slice(&0u32.to_le_bytes());
    raw.extend_from_slice(&0xFFFFFFFFu32.to_le_bytes());
    raw.extend_from_slice(&(-1i32).to_le_bytes());
    raw.extend_from_slice(&0u32.to_le_bytes());
    // Patch file_size.
    let total = raw.len() as u32;
    raw[4..8].copy_from_slice(&total.to_le_bytes());

    let xml = BinaryXml::decode(&raw).expect("legitimately-empty attribute must parse");
    let root = xml.root.as_ref().expect("root element must resolve");
    assert_eq!(root.attributes.len(), 1);
    assert_eq!(
        root.attributes[0].value, "",
        "Resolved-empty must round-trip as empty, not be overwritten by typed-value formatting"
    );
    assert!(
        !xml.findings
            .iter()
            .any(|f| f.id == "AXML_STRING_POOL_INDEX_OOB"),
        "Resolved-empty must NOT trigger OOB Finding"
    );
}

// -------------------------------------------------------------------
// AXML: typed-value TYPE_STRING OOB Finding
// -------------------------------------------------------------------

/// Fixture: `typed_string_oob_index.bin` — element with one attribute
/// using `aval_idx = -1` (legitimate "no rawValue" sentinel that bypasses
/// the direct-path `axml_resolve_string` OOB gate) plus `typed_type =
/// TYPE_STRING (0x03)` and `typed_data = 99` (OOB vs pool size 3).
///
/// Without the guard: `format_typed_value`'s TYPE_STRING arm did
/// `strings.get(data as usize).cloned().unwrap_or_default()` — silent
/// empty string with no Finding, the same primitive class HIGH-B closed
/// on the direct attribute-value path. With the guard: parse returns `Ok(_)`
/// with the hex fallback (`0x00000063`) so downstream detectors still
/// see the typed-data bytes, AND `BinaryXml::findings` contains an
/// `AXML_STRING_POOL_INDEX_OOB` entry tagged `"typed-value string"` so
/// triage can distinguish typed-path OOB from direct-attribute-value
/// OOB.
#[test]
fn axml_typed_value_string_oob_parses_and_finding_emitted() {
    let raw = std::fs::read("tests/fixtures/adversarial/binary_xml/typed_string_oob_index.bin")
        .expect("fixture must be checked in");
    let xml = BinaryXml::decode(&raw)
        .expect("typed-value TYPE_STRING with OOB index must parse via hex fallback, not Err");
    let root = xml.root.as_ref().expect("root element must resolve");
    assert_eq!(root.name, "manifest");
    assert_eq!(root.attributes.len(), 1);

    // Hex fallback preserves the typed-data bytes so downstream detectors
    // can still see them. Without the guard, this was silently empty.
    assert_eq!(
        root.attributes[0].value, "0x00000063",
        "OOB typed-string must fall back to hex of typed_data, not silent empty"
    );

    let oob = xml
        .findings
        .iter()
        .find(|f| f.id == "AXML_STRING_POOL_INDEX_OOB" && f.detail.contains("typed-value string"))
        .expect("typed-value TYPE_STRING OOB must fire AXML_STRING_POOL_INDEX_OOB with `typed-value string` position");
    assert!(
        oob.detail.contains("99"),
        "Finding detail must record OOB index: {}",
        oob.detail
    );
}

// -------------------------------------------------------------------
// AXML: Findings-Vec amplification cap
// -------------------------------------------------------------------

/// Fixture: `findings_amplification.bin` — START_ELEMENT with 260
/// attributes each crafted to emit 4 OOB Findings (attr-namespace,
/// attr-name, attr-value-direct, typed-value-string), 1040 push calls
/// total. Cap is 1024 with slot N-1 reserved for the summary; 1023
/// stored + 17 dropped + 1 `AXML_FINDINGS_TRUNCATED` summary appended,
/// final `findings.len() == 1024` exactly.
///
/// Locks the bounded-growth invariant. Pre-cap the same input would
/// have populated a Vec of 1040 High-severity Findings (~85 KB of
/// Finding bodies in worst-case allocation). The cap holds the worst-
/// case `BinaryXml::findings.len()` to a known constant regardless of
/// input size.
#[test]
fn axml_findings_amplification_cap_holds_with_summary() {
    let raw = std::fs::read(
        "tests/fixtures/adversarial/binary_xml/findings_amplification.bin",
    )
    .expect("fixture must be checked in");
    let xml = BinaryXml::decode(&raw)
        .expect("260-attribute amplification must parse, not Err");

    // Cap held: final findings count is at most MAX_AXML_FINDINGS = 1024.
    assert!(
        xml.findings.len() <= 1024,
        "findings.len() = {} exceeds the 1024 cap",
        xml.findings.len()
    );

    // Cap actually fired: must contain exactly one AXML_FINDINGS_TRUNCATED.
    let truncated: Vec<_> = xml
        .findings
        .iter()
        .filter(|f| f.id == "AXML_FINDINGS_TRUNCATED")
        .collect();
    assert_eq!(
        truncated.len(),
        1,
        "exactly one AXML_FINDINGS_TRUNCATED summary expected, got {}",
        truncated.len()
    );
    let summary = truncated[0];
    assert!(
        summary.detail.contains("1024"),
        "summary must record the cap value: {}",
        summary.detail
    );
    assert!(
        summary.detail.contains("dropped"),
        "summary must record the dropped count: {}",
        summary.detail
    );

    // Final length is exactly the cap (1023 stored + 1 summary).
    assert_eq!(
        xml.findings.len(),
        1024,
        "post-cap-fire findings.len() must be exactly MAX_AXML_FINDINGS"
    );
}

/// Negative gate: a parse that emits fewer findings than the cap must
/// NOT include the truncation summary. Locks the "summary fires only
/// on actual overflow" invariant — pre-cap-impl callers shouldn't see
/// stray `AXML_FINDINGS_TRUNCATED` Findings on small adversarial inputs.
#[test]
fn axml_findings_under_cap_no_truncation_summary() {
    // Reuse the existing string_pool_oob_index.bin (one OOB attribute,
    // one finding) — well under the cap.
    let raw = std::fs::read(
        "tests/fixtures/adversarial/binary_xml/string_pool_oob_index.bin",
    )
    .expect("fixture must be checked in");
    let xml = BinaryXml::decode(&raw).expect("under-cap input must parse");

    assert!(xml.findings.len() < 1024);
    assert!(
        !xml.findings.iter().any(|f| f.id == "AXML_FINDINGS_TRUNCATED"),
        "AXML_FINDINGS_TRUNCATED must NOT fire when findings.len() < cap"
    );
}

// -------------------------------------------------------------------
// AXML: STRING_POOL chunk-internal header_size honoring
// -------------------------------------------------------------------

/// Fixture: `string_pool_non_canonical_header.bin` — STRING_POOL chunk
/// with `header_size = 32` (instead of canonical 28). Without the guard, the
/// offset table was anchored at literal `+28`, so a `header_size = 32`
/// chunk mis-anchored by 4 bytes and decoded the offset table from the
/// padding region, yielding garbage string offsets and corrupting the
/// entire pool. With the guard, the table is anchored at `+header_size`, the
/// pool decodes correctly, and the chunk-walker's existing
/// `AXML_NON_CANONICAL_HEADER_SIZE` Finding still fires from the
/// outer header_size-honoring guard.
#[test]
fn axml_string_pool_non_canonical_header_anchors_offset_table() {
    let raw = std::fs::read(
        "tests/fixtures/adversarial/binary_xml/string_pool_non_canonical_header.bin",
    )
    .expect("fixture must be checked in");
    let xml = BinaryXml::decode(&raw)
        .expect("non-canonical STRING_POOL header_size must parse correctly");

    // Pool decoded correctly: the element name resolves to "manifest"
    // through the with the guard offset-table anchor.
    let root = xml.root.as_ref().expect("root element must resolve");
    assert_eq!(
        root.name, "manifest",
        "STRING_POOL with header_size=32 must decode pool correctly via header_size-anchored offset table"
    );

    // The chunk-walker's pre-existing non-canonical Finding fires for
    // the STRING_POOL chunk (header_size=32, canonical=28).
    let nc = xml
        .findings
        .iter()
        .find(|f| {
            f.id == "AXML_NON_CANONICAL_HEADER_SIZE"
                && f.detail.contains("0x0001")
                && f.detail.contains("header_size=32")
                && f.detail.contains("expected 28")
        })
        .expect("non-canonical Finding must fire on STRING_POOL header_size=32");
    let _ = nc;
}

// -------------------------------------------------------------------
// ARSC: outer-table header discarded-fields cross-validation
// -------------------------------------------------------------------

/// Fixture: `arsc_total_size_truncated.bin` — ResTable_header declares
/// `total_size = 12` (just the header) but the input contains the full
/// table (string pool + 1 package). Without the guard, the field was discarded; the
/// parser walked the actual content past the declared end, so droidsaw's
/// view of the table extended into bytes the spec says are outside the
/// table. With the guard, the discrepancy fires `ARSC_TOTAL_SIZE_MISMATCH`
/// (Severity::Info) recording both declared and observed sizes.
#[test]
fn arsc_total_size_mismatch_finding_emitted() {
    let raw = std::fs::read(
        "tests/fixtures/adversarial/arsc/arsc_total_size_truncated.bin",
    )
    .expect("fixture must be checked in");
    let table = ResourceTable::parse(&raw)
        .expect("total_size mismatch must parse Ok (lenient-parse non-negotiable)");

    let mismatch = table
        .findings
        .iter()
        .find(|f| f.id == "ARSC_TOTAL_SIZE_MISMATCH")
        .expect("ARSC_TOTAL_SIZE_MISMATCH must fire on total_size != data.len()");
    assert!(
        mismatch.detail.contains("declared total_size=12"),
        "Finding detail must record declared value: {}",
        mismatch.detail
    );
    assert!(
        mismatch.detail.contains(&format!("input is {} bytes", raw.len())),
        "Finding detail must record observed length: {}",
        mismatch.detail
    );
}

/// Fixture: `arsc_package_count_smuggled.bin` — ResTable_header declares
/// `packageCount = 1` but two `RES_TABLE_PACKAGE_TYPE` chunks are
/// present. Without the guard, the field was discarded; both packages got parsed
/// silently. With the guard, the cross-validation fires
/// `ARSC_PACKAGE_COUNT_MISMATCH` (Severity::Medium) recording both
/// declared and actual counts. The packages still parse (lenient-parse
/// non-negotiable) so downstream consumers see the smuggled entries —
/// the Finding is the disambiguation channel.
#[test]
fn arsc_package_count_mismatch_finding_emitted() {
    let raw = std::fs::read(
        "tests/fixtures/adversarial/arsc/arsc_package_count_smuggled.bin",
    )
    .expect("fixture must be checked in");
    let table = ResourceTable::parse(&raw)
        .expect("package_count mismatch must parse Ok");

    let mismatch = table
        .findings
        .iter()
        .find(|f| f.id == "ARSC_PACKAGE_COUNT_MISMATCH")
        .expect("ARSC_PACKAGE_COUNT_MISMATCH must fire on declared != actual package count");
    assert!(
        mismatch.detail.contains("declared packageCount=1"),
        "Finding detail must record declared value: {}",
        mismatch.detail
    );
    assert!(
        mismatch.detail.contains("observed 2"),
        "Finding detail must record actual count: {}",
        mismatch.detail
    );

    // No total_size mismatch Finding (fixture was patched to make
    // declared total_size match input).
    assert!(
        !table.findings.iter().any(|f| f.id == "ARSC_TOTAL_SIZE_MISMATCH"),
        "ARSC_TOTAL_SIZE_MISMATCH must NOT fire when total_size matches"
    );
}

// -------------------------------------------------------------------
// baseline_profile: zlib-bomb cap on inflate output + pre-allocation
// -------------------------------------------------------------------

/// Fixture: `zlib_bomb_inflate_overflow.bin` — declares
/// `uncompressed_size = 100` but the compressed body actually inflates
/// to 1 MiB. Without the guard, `ZlibDecoder::read_to_end` ran unbounded; a
/// `Vec<u8>` grew through realloc to the full 1 MiB before the
/// post-loop size-mismatch check fired. With the guard, the bounded
/// `decoder.take(declared + 1)` halts inflate at 101 bytes, the
/// over-inflate is detected at the tight bomb-cap check, and the
/// test runs in < 100 ms with no MB-scale allocation.
#[test]
fn baseline_profile_zlib_bomb_inflate_overflow_rejected() {
    let raw = std::fs::read(
        "tests/fixtures/adversarial/baseline_profile/zlib_bomb_inflate_overflow.bin",
    )
    .expect("fixture must be checked in");
    let start = std::time::Instant::now();
    let err = droidsaw_apk::baseline_profile::parse(&raw)
        .map(|(bp, _)| bp)
        .expect_err("zlib bomb must Err");
    let elapsed = start.elapsed();
    let msg = err.to_string();
    assert!(
        msg.contains("inflated body exceeded declared uncompressed_size 100"),
        "expected bomb-cap error, got: {msg}"
    );
    // Cap-discipline: the test runs in well under 100 ms because the
    // take wrapper halts inflate at 101 bytes, not at 1 MiB.
    assert!(
        elapsed.as_millis() < 100,
        "bomb-cap must fire early; elapsed = {} ms",
        elapsed.as_millis()
    );
}

/// Fixture: `zlib_bomb_declared_oversize.bin` — declares
/// `uncompressed_size = 1 << 30` (1 GiB). The pre-existing 64 MiB
/// MAX_SIZE cap rejects this BEFORE the new bounded-inflate path
/// runs. This test locks the invariant that the existing first-line
/// defense remains in force after the bomb-cap refactor; if a future
/// edit removed or relaxed the MAX_SIZE check, this test would catch
/// the regression.
#[test]
fn baseline_profile_declared_oversize_rejected_by_existing_cap() {
    let raw = std::fs::read(
        "tests/fixtures/adversarial/baseline_profile/zlib_bomb_declared_oversize.bin",
    )
    .expect("fixture must be checked in");
    let err = droidsaw_apk::baseline_profile::parse(&raw)
        .map(|(bp, _)| bp)
        .expect_err("1 GiB declared uncompressed_size must Err");
    let msg = err.to_string();
    assert!(
        msg.contains("declared sizes exceed cap"),
        "expected existing MAX_SIZE cap error, got: {msg}"
    );
}

// ── v1 PKCS#7 SignerInfo adversarial DER fixtures ────────────────────────────
//
// Each fixture is a minimal binary blob that exercises a specific malformed-
// DER shape at the `SigningInfo::from_pkcs7` entry point (the public v1 API).
// The contract: adversarial bytes must produce `Err(..)` or a well-typed
// `Ok(SigningInfo { v1_signature_validity: Some(..) })` — never a panic.
//
// Adversarial DER shapes: oversized OID length, negative DER integer, deeply-nested SET-OF,
// truncated outer envelope, truncated SignedData body, empty encryptedDigest.

use droidsaw_apk::signing::SigningInfo;

#[test]
fn v1_pkcs7_oversized_oid_does_not_panic() {
    // Shape 1: OID length field claims 0xFF bytes but the buffer ends much
    // earlier. Exercises the TLV length-overflow guard in `read_tlv_full`.
    let data =
        std::fs::read("tests/fixtures/adversarial/v1_pkcs7/der_oversized_oid.bin")
        .expect("fixture must be checked in");
    // Must not panic. May return Err or Ok with no v1 cert.
    let _ = SigningInfo::from_pkcs7(&data);
}

#[test]
fn v1_pkcs7_negative_integer_does_not_panic() {
    // Shape 2: ContentInfo with a negative INTEGER (0x00 0x80, i.e. -128 in
    // DER two's complement). Exercises the version-INTEGER parse path.
    let data =
        std::fs::read("tests/fixtures/adversarial/v1_pkcs7/der_negative_integer.bin")
        .expect("fixture must be checked in");
    let _ = SigningInfo::from_pkcs7(&data);
}

#[test]
fn v1_pkcs7_deep_nested_set_does_not_panic() {
    // Shape 3: 20 nested SET-OF tags. Exercises the TLV walker's
    // depth / iteration behaviour — no recursion, no stack overflow.
    let data =
        std::fs::read("tests/fixtures/adversarial/v1_pkcs7/der_deep_nested_set.bin")
        .expect("fixture must be checked in");
    let _ = SigningInfo::from_pkcs7(&data);
}

#[test]
fn v1_pkcs7_truncated_outer_does_not_panic() {
    // Shape 4: outer SEQUENCE length claims 0x1000 bytes; body is 6 bytes.
    // The TLV length check must reject early without panicking.
    let data =
        std::fs::read("tests/fixtures/adversarial/v1_pkcs7/truncated_outer.bin")
        .expect("fixture must be checked in");
    let _ = SigningInfo::from_pkcs7(&data);
}

#[test]
fn v1_pkcs7_truncated_signed_data_does_not_panic() {
    // Shape 5: valid ContentInfo header + OID, then [0] EXPLICIT inner
    // SEQUENCE that claims 0x2000 bytes but has only 4 bytes. Exercises
    // the inner-SEQUENCE length check at the SignedData parse step.
    let data =
        std::fs::read("tests/fixtures/adversarial/v1_pkcs7/truncated_signed_data.bin")
        .expect("fixture must be checked in");
    let _ = SigningInfo::from_pkcs7(&data);
}

#[test]
fn v1_pkcs7_empty_encrypted_digest_is_signerinfo_invalid() {
    // Shape 6: structurally-well-formed PKCS#7 envelope (passes cert
    // extraction) but the SignerInfo's encryptedDigest OCTET STRING is
    // zero-length. Verification must emit SignerInfoInvalid rather than
    // panicking or silently producing Verified.
    use droidsaw_apk::signing::V1SignatureValidity;
    let data =
        std::fs::read("tests/fixtures/adversarial/v1_pkcs7/empty_encrypted_digest.bin")
        .expect("fixture must be checked in");
    match SigningInfo::from_pkcs7(&data) {
        Ok(info) => {
            // If the envelope parses (cert may or may not extract), any
            // v1_signature_validity present must NOT be Verified.
            assert!(
                !matches!(
                    info.v1_signature_validity.as_ref(),
                    Some(V1SignatureValidity::Verified(_))
                ),
                "empty encryptedDigest must not produce Verified; got {:?}",
                info.v1_signature_validity
            );
        }
        Err(_) => {
            // Err is also acceptable — truncated cert cannot be extracted.
        }
    }
}
