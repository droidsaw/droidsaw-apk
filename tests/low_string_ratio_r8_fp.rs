//! Calibration tests for `audit_dex_ratios` → `DEX_LOW_STRING_RATIO`.
//!
//! Calibrated against the 21-app extended batch from the local corpus.
//!
//! Two acceptance shapes:
//!
//! 1. **Negative shape** (`flags_genuine_string_encryption_shape`) — a
//!    DEX whose strings/method ratio is well below the calibrated
//!    threshold still emits the finding. The heuristic must remain
//!    capable of catching genuinely-suspicious string-pool concealment.
//! 2. **Positive shape** (`does_not_flag_r8_shrunk_multidex_baseline`) —
//!    a DEX whose strings/method ratio is at the modern-Android baseline
//!    (R8 minified + multi-DEX + SDK string-concealment) does NOT emit
//!    the finding.
//!
//! Two boundary cases (typed-Err discipline):
//!
//! 3. **Below method-count floor** — DEX with method_ids_count <= 100
//!    emits no finding regardless of string ratio (hardcoded gate at
//!    `apk.rs:2827`).
//! 4. **Empty string pool** — DEX with string_ids_count == 0 emits no
//!    finding (`> 0` gate prevents division-by-zero edge case).

use std::io::Write;

use droidsaw_apk::Apk;
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

#[test]
fn flags_genuine_string_encryption_shape() {
    // 50 classes * ~20 methods = 1000 methods; 50 strings → ratio = 0.05.
    // This is the "string encryption" shape the heuristic was designed
    // for: method body present but the string pool is suspiciously thin.
    let dex = synth_dex_with_stats(50, 1000, 50);
    let apk_bytes = synth_apk_with_dex(&[("classes.dex", &dex)]);
    let path = write_to_tmp("flags_genuine.apk", &apk_bytes);
    let apk = Apk::parse(&path).expect("parse");
    let findings = apk.audit_dex_ratios();
    let low_string_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.id == "DEX_LOW_STRING_RATIO")
        .collect();
    assert_eq!(
        low_string_findings.len(),
        1,
        "expected DEX_LOW_STRING_RATIO to fire on ratio=0.05 (genuine \
         string encryption shape); got findings: {:?}",
        findings.iter().map(|f| &f.id).collect::<Vec<_>>(),
    );
}

#[test]
fn does_not_flag_r8_shrunk_multidex_baseline() {
    // R8-shrunk multi-DEX baseline: ~6500 classes per slice (well below
    // the 64K class limit), ~64K methods per slice (at the limit),
    // ~30K strings (rich enough to support normal program text but well
    // below 1.0 strings/method on R8-minified code, where a lot of
    // method names get rewritten to single-letter `a()`/`b()` pairs).
    //
    // Ratio: 30000 / 64000 ≈ 0.47 — well above the calibrated threshold
    // and below the legacy 0.5 threshold (the threshold this fix corrects).
    let dex = synth_dex_with_stats(6500, 64000, 30000);
    let apk_bytes = synth_apk_with_dex(&[
        ("classes.dex", &dex),
        ("classes2.dex", &dex),
        ("classes3.dex", &dex),
    ]);
    let path = write_to_tmp("r8_shrunk_baseline.apk", &apk_bytes);
    let apk = Apk::parse(&path).expect("parse");
    let findings = apk.audit_dex_ratios();
    let low_string_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.id == "DEX_LOW_STRING_RATIO")
        .collect();
    assert!(
        low_string_findings.is_empty(),
        "DEX_LOW_STRING_RATIO must NOT fire on R8-shrunk multi-DEX \
         baseline (ratio=0.47); got: {:?}",
        low_string_findings,
    );
}

#[test]
fn does_not_flag_below_method_count_floor() {
    // method_ids_count = 50: below the > 100 gate. Even at ratio = 0.0
    // (zero strings) the heuristic skips the DEX.
    let dex = synth_dex_with_stats(10, 50, 0);
    let apk_bytes = synth_apk_with_dex(&[("classes.dex", &dex)]);
    let path = write_to_tmp("below_method_floor.apk", &apk_bytes);
    let apk = Apk::parse(&path).expect("parse");
    let findings = apk.audit_dex_ratios();
    let low_string_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.id == "DEX_LOW_STRING_RATIO")
        .collect();
    assert!(
        low_string_findings.is_empty(),
        "DEX_LOW_STRING_RATIO must NOT fire when method_ids_count <= 100 \
         (ratio gate's preconditions); got: {:?}",
        low_string_findings,
    );
}

#[test]
fn does_not_flag_empty_string_pool() {
    // string_ids_count = 0: explicit `> 0` gate at apk.rs:2827.
    // Defends against the divide-by-zero shape (synthesizer or stripped
    // DEX with no string pool).
    let dex = synth_dex_with_stats(50, 1000, 0);
    let apk_bytes = synth_apk_with_dex(&[("classes.dex", &dex)]);
    let path = write_to_tmp("empty_string_pool.apk", &apk_bytes);
    let apk = Apk::parse(&path).expect("parse");
    let findings = apk.audit_dex_ratios();
    let low_string_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.id == "DEX_LOW_STRING_RATIO")
        .collect();
    assert!(
        low_string_findings.is_empty(),
        "DEX_LOW_STRING_RATIO must NOT fire when string_ids_count == 0 \
         (explicit > 0 gate); got: {:?}",
        low_string_findings,
    );
}

// ---- synthesis helpers ------------------------------------------------

/// Synthesize a DEX file with custom header stats. Layout matches the
/// fields read by `droidsaw_apk::dex::extract_stats`:
///   - magic at 0x00      `b"dex\n"`
///   - string_ids_size at 0x38 (little-endian u32)
///   - method_ids_size at 0x50 (little-endian u32)
///   - class_defs_size at 0x60 (little-endian u32)
///
/// Buffer is 0x70 (112) bytes — exactly the minimum `extract_stats`
/// requires; everything past 0x70 is unused by the stats extractor.
fn synth_dex_with_stats(
    class_defs_count: u32,
    method_ids_count: u32,
    string_ids_count: u32,
) -> Vec<u8> {
    let mut v = vec![0u8; 0x70];
    v[0..8].copy_from_slice(b"dex\n035\0");
    v[0x38..0x3c].copy_from_slice(&string_ids_count.to_le_bytes());
    v[0x50..0x54].copy_from_slice(&method_ids_count.to_le_bytes());
    v[0x60..0x64].copy_from_slice(&class_defs_count.to_le_bytes());
    v
}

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
    let dir = std::env::temp_dir().join("droidsaw-apk-low-string-ratio-tests");
    std::fs::create_dir_all(&dir).expect("create_dir_all");
    let path = dir.join(name);
    std::fs::write(&path, bytes).expect("write");
    path
}
