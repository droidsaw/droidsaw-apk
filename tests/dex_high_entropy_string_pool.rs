//! Calibration / PoC tests for the standalone
//! `DEX_HIGH_ENTROPY_STRING_POOL` finding emitted by `audit_security`.
//!
//! The finding surfaces the DEX string-pool entropy signal that
//! otherwise only feeds the `ObfuscatorBucket` composite. Firing
//! condition mirrors the bucket gate (`high_entropy_string_pct >
//! 0.10`); bimodality is reported in the detail (NOT gated) as a
//! full-vs-partial-encryption label.
//!
//! Four cases, each asserted:
//!
//!   (a) FULLY-encrypted pool — every string is uniform max-entropy
//!       bytes → pct=1.0, bimodality LOW. FIRES, detail labels "full
//!       encryption". This is the KEY PoC: a bimodality-AND-gate would
//!       FALSE-NEGATIVE this strongest-obfuscation case; the pct-primary
//!       gate catches it.
//!   (b) PARTIALLY-encrypted pool — a mix of plaintext + ciphertext →
//!       pct moderate (>0.10), bimodality >0.555. FIRES, detail labels
//!       "partial".
//!   (c) NORMAL/plaintext pool — readable ASCII identifiers → pct≈0.
//!       NO finding.
//!   (d) R8-minified pool — many short lowercase identifiers, low
//!       entropy → pct≈0. NO finding (minification != encryption).
//!
//! Synthesis: a real, parseable DEX is built from a hand-constructed
//! `DexFile` IR carrying only a controlled string pool, emitted via
//! `droidsaw_dex::emit_dex` (recomputes header/offsets/checksum), then
//! zipped as `classes.dex`. SYNTHETIC bytes only.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    reason = "Test fixture synthesis: byte-encoding hand-rolled wire structures from small literal sizes; truncation/sign are deliberately bounded by the test author's chosen constants."
)]

use std::io::Write;

use droidsaw_apk::Apk;
use droidsaw_dex::DexString;
use droidsaw_dex::header::DexHeader;
use droidsaw_dex::parser::DexFile;
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

const FINDING_ID: &str = "DEX_HIGH_ENTROPY_STRING_POOL";

// ---- cases ------------------------------------------------------------

#[test]
fn fires_on_fully_encrypted_uniform_pool_full_label() {
    // (a) THE KEY POC. 20 strings, each = the 256 byte values permuted,
    // so each string's Shannon entropy is identically 8.0 bits/byte. The
    // pool is unimodal-high: pct=1.0 (>0.10 → fires), bimodality low
    // (≤0.555 → "full encryption" label). A detector that AND-gated on
    // bimodality>0.555 would MISS this; the pct-primary gate must not.
    let mut strings = Vec::new();
    for k in 0..20u8 {
        strings.push(high_entropy_max(k));
    }
    let apk = parse_apk_with_string_pool(&strings, "full_encrypt");
    let f = find_one(&apk);
    assert!(
        f.detail.contains("full encryption"),
        "fully-encrypted uniform pool must be labeled \"full encryption\"; got: {}",
        f.detail
    );
    assert!(
        !f.detail.contains("partial"),
        "fully-encrypted pool must NOT be labeled partial; got: {}",
        f.detail
    );
    assert_eq!(f.layer, droidsaw_common::Layer::Dex, "layer must be Dex");
    assert_eq!(
        f.severity,
        droidsaw_apk::manifest::Severity::Info,
        "severity must be Info"
    );
}

#[test]
fn fires_on_partial_pool_partial_label() {
    // (b) 15 plaintext identifiers + 5 high-entropy 64-byte ciphertext
    // strings. pct ≈ 0.21 (>0.10 → fires); the two entropy clusters make
    // the distribution bimodal (>0.555 → "partial" label).
    let mut strings = Vec::new();
    for i in 0..15 {
        strings.push(plaintext(&format!("com/slot/normalString{i:02}/readableMethod")));
    }
    for k in 0..5u8 {
        strings.push(high_entropy_short(k));
    }
    let apk = parse_apk_with_string_pool(&strings, "partial_encrypt");
    let f = find_one(&apk);
    assert!(
        f.detail.contains("partial"),
        "partial mix must be labeled partial; got: {}",
        f.detail
    );
    assert!(
        !f.detail.contains("full encryption"),
        "partial mix must NOT be labeled full encryption; got: {}",
        f.detail
    );
    assert_eq!(f.layer, droidsaw_common::Layer::Dex);
    assert_eq!(f.severity, droidsaw_apk::manifest::Severity::Info);
}

#[test]
fn no_finding_on_normal_plaintext_pool() {
    // (c) 20 readable ASCII identifiers → pct ≈ 0 (≤0.10). No finding on
    // the easy case (no FP).
    let mut strings = Vec::new();
    for i in 0..20 {
        strings.push(plaintext(&format!("normal/readable/identifier/segment{i:02}")));
    }
    let apk = parse_apk_with_string_pool(&strings, "plaintext");
    assert!(
        findings_with_id(&apk).is_empty(),
        "plaintext pool must NOT fire DEX_HIGH_ENTROPY_STRING_POOL"
    );
}

#[test]
fn no_finding_on_r8_minified_pool() {
    // (d) Many short lowercase identifiers (the R8/ProGuard short-name
    // shape) → low per-string entropy → pct ≈ 0. Minification is not
    // encryption: the detector must not fire.
    let names = [
        "a", "b", "c", "d", "e", "ab", "ac", "ad", "ba", "bb", "f", "g", "h", "i", "j", "ca",
        "cb", "da", "db", "ea",
    ];
    let strings: Vec<DexString> = names.iter().map(|n| plaintext(n)).collect();
    let apk = parse_apk_with_string_pool(&strings, "r8_minified");
    assert!(
        findings_with_id(&apk).is_empty(),
        "R8-minified short-identifier pool must NOT fire (minification != encryption)"
    );
}

#[test]
fn no_finding_on_unparseable_dex() {
    // Adversarial safety: an APK whose classes.dex is not a parseable
    // DEX routes through `byte_level_fallback`, which zeroes the entropy
    // signals → the `> 0.10` gate produces NO finding (and no panic).
    let apk_bytes = synth_apk_with_dex(&[("classes.dex", b"dex\n035\0not a real dex body")]);
    let path = write_to_tmp("unparseable_dex.apk", &apk_bytes);
    let apk = Apk::parse(&path).expect("apk container parses");
    let findings = apk.audit_security();
    assert!(
        findings.iter().all(|f| f.id != FINDING_ID),
        "unparseable DEX must NOT fire DEX_HIGH_ENTROPY_STRING_POOL"
    );
}

// ---- finding lookup helpers -------------------------------------------

fn findings_with_id(apk: &Apk) -> Vec<droidsaw_apk::manifest::Finding> {
    apk.audit_security()
        .into_iter()
        .filter(|f| f.id == FINDING_ID)
        .collect()
}

fn find_one(apk: &Apk) -> droidsaw_apk::manifest::Finding {
    let mut hits = findings_with_id(apk);
    assert_eq!(
        hits.len(),
        1,
        "expected exactly one {FINDING_ID} finding, got {}",
        hits.len()
    );
    hits.remove(0)
}

// ---- DEX string-pool synthesis ----------------------------------------

/// 256-byte payload = each byte value 0..=255 exactly once, rotated by
/// `seed`. Every such permutation has IDENTICAL Shannon entropy of 8.0
/// bits/byte, so a pool of these is unimodal-high (low bimodality): the
/// "uniform full-encryption" shape.
fn high_entropy_max(seed: u8) -> DexString {
    let payload: Vec<u8> = (0u8..=255).map(|b| b.wrapping_add(seed)).collect();
    DexString::new_malformed_mutf8(
        payload,
        droidsaw_common::encoding::EncodingError::InvalidSequence { offset: 0 },
        0,
        true,
    )
}

/// 64-byte high-entropy payload with mild per-string entropy variation,
/// used in the partial-mix case so the ciphertext cluster sits apart
/// from the plaintext cluster (bimodal distribution).
fn high_entropy_short(seed: u8) -> DexString {
    let payload: Vec<u8> = (0u8..64).map(|i| i.wrapping_mul(7).wrapping_add(seed)).collect();
    DexString::new_malformed_mutf8(
        payload,
        droidsaw_common::encoding::EncodingError::InvalidSequence { offset: 0 },
        0,
        true,
    )
}

/// A readable plaintext string — low Shannon entropy.
fn plaintext(s: &str) -> DexString {
    DexString::from_decoded_str(s)
}

/// Build a `DexFile` IR carrying only a string pool (no types, methods,
/// or classes). Strings are sorted into canonical UTF-16 code-unit order
/// (the order `emit_dex` requires and verifies) before construction so
/// emit performs no implicit reorder. The header is left zeroed where
/// emit recomputes it (file_size, section offsets, checksum, signature).
fn dex_with_string_pool(mut strings: Vec<DexString>) -> DexFile {
    strings.sort_by_key(utf16_key);
    DexFile {
        string_data_offs: Vec::new(),
        header: minimal_header(),
        strings,
        type_descriptors: Vec::new(),
        protos: Vec::new(),
        fields: Vec::new(),
        methods: Vec::new(),
        class_defs: Vec::new(),
        annotations: std::collections::BTreeMap::new(),
        type_lists: std::collections::BTreeMap::new(),
        class_datas: std::collections::BTreeMap::new(),
        raw_class_data_bytes: std::collections::BTreeMap::new(),
        code_items: std::collections::BTreeMap::new(),
        annotation_sets: std::collections::BTreeMap::new(),
        annotation_set_ref_lists: std::collections::BTreeMap::new(),
        annotation_items: std::collections::BTreeMap::new(),
        annotation_item_widths: std::collections::BTreeMap::new(),
        encoded_arrays: std::collections::BTreeMap::new(),
        encoded_array_widths: std::collections::BTreeMap::new(),
        method_handles: Vec::new(),
        call_site_ids: Vec::new(),
        map_entries: Vec::new(),
        debug_infos: std::collections::BTreeMap::new(),
        debug_info_raw_bytes: std::collections::BTreeMap::new(),
        debug_info_section_layout: Vec::new(),
        annotation_set_section_layout: Vec::new(),
        input_checksums_canonical: true,
        parse_errors: Vec::new(),
        class_def_index: Vec::new(),
    }
}

/// UTF-16 code-unit sort key, matching `emit_dex::verify_utf16_sorted`'s
/// canonical order. For `Decoded` use the decoded `&str`; for raw bytes
/// walk them as CESU-8/MUTF-8 (best-effort) so high-entropy malformed
/// payloads still get a deterministic, total key.
fn utf16_key(s: &DexString) -> Vec<u16> {
    match s.decoded() {
        Ok(decoded) => decoded.encode_utf16().collect::<Vec<u16>>(),
        Err(_) => {
            // Mirror `push_cesu8_units` best-effort decode for the sort
            // key on malformed bytes.
            let bytes = s.raw_bytes();
            let mut out = Vec::with_capacity(bytes.len());
            let mut i = 0;
            while i < bytes.len() {
                let b0 = bytes[i];
                if b0 < 0x80 {
                    out.push(u16::from(b0));
                    i += 1;
                } else if b0 & 0xE0 == 0xC0 {
                    let b1 = bytes.get(i + 1).copied().unwrap_or(0);
                    out.push((u16::from(b0 & 0x1F) << 6) | u16::from(b1 & 0x3F));
                    i += 2;
                } else if b0 & 0xF0 == 0xE0 {
                    let b1 = bytes.get(i + 1).copied().unwrap_or(0);
                    let b2 = bytes.get(i + 2).copied().unwrap_or(0);
                    out.push(
                        (u16::from(b0 & 0x0F) << 12)
                            | (u16::from(b1 & 0x3F) << 6)
                            | u16::from(b2 & 0x3F),
                    );
                    i += 3;
                } else {
                    out.push(u16::from(b0));
                    i += 1;
                }
            }
            out
        }
    }
}

fn minimal_header() -> DexHeader {
    let mut magic = [0u8; 8];
    magic[..4].copy_from_slice(b"dex\n");
    magic[4..7].copy_from_slice(b"035");
    DexHeader {
        magic,
        checksum: 0,
        signature: [0u8; 20],
        file_size: 0,
        header_size: 112,
        endian_tag: 0x1234_5678,
        link_size: 0,
        link_off: 0,
        map_off: 0,
        string_ids_size: 0,
        string_ids_off: 0,
        type_ids_size: 0,
        type_ids_off: 0,
        proto_ids_size: 0,
        proto_ids_off: 0,
        field_ids_size: 0,
        field_ids_off: 0,
        method_ids_size: 0,
        method_ids_off: 0,
        class_defs_size: 0,
        class_defs_off: 0,
        data_size: 0,
        data_off: 0,
    }
}

/// Emit a parseable `classes.dex` from a controlled string pool, zip it
/// into an APK, parse, and return the `Apk`.
fn parse_apk_with_string_pool(strings: &[DexString], tag: &str) -> Apk {
    let dex = dex_with_string_pool(strings.to_vec());
    let dex_bytes = droidsaw_dex::emit_dex::emit_dex(&dex).expect("emit synthetic DEX");
    // Sanity: the emitted bytes must re-parse (the audit path re-parses).
    DexFile::parse(&dex_bytes, None).expect("emitted DEX re-parses");
    let apk_bytes = synth_apk_with_dex(&[("classes.dex", &dex_bytes)]);
    let path = write_to_tmp(&format!("{tag}.apk"), &apk_bytes);
    Apk::parse(&path).expect("apk parses")
}

// ---- ZIP / APK synthesis (mirrors low_string_ratio_r8_fp.rs) ----------

fn synth_apk_with_dex(dex_entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut buf: Vec<u8> = Vec::new();
    {
        let mut zw = ZipWriter::new(std::io::Cursor::new(&mut buf));
        let opts: SimpleFileOptions =
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
        for (name, bytes) in dex_entries {
            zw.start_file(*name, opts).expect("start_file");
            zw.write_all(bytes).expect("write_all");
        }
        zw.start_file("resources.arsc", opts)
            .expect("start_file resources.arsc");
        zw.write_all(&arsc_valid_empty()).expect("write_all arsc");
        zw.finish().expect("finish");
    }
    buf
}

fn arsc_valid_empty() -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&0x0002_u16.to_le_bytes()); // RES_TABLE_TYPE
    v.extend_from_slice(&12_u16.to_le_bytes()); // header_size
    v.extend_from_slice(&12_u32.to_le_bytes()); // total_size
    v.extend_from_slice(&0_u32.to_le_bytes()); // package_count
    v
}

fn write_to_tmp(name: &str, bytes: &[u8]) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join("droidsaw-apk-dex-high-entropy-string-pool-tests");
    std::fs::create_dir_all(&dir).expect("create_dir_all");
    let path = dir.join(name);
    std::fs::write(&path, bytes).expect("write");
    path
}
