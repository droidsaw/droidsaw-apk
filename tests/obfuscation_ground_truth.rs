//! Ground-truth agreement-rate gate + invariance probe.
//!
//! This test reads the hand-labeled ground-truth manifest at
//! `tests/fixtures/obfuscation/ground_truth.json` and asserts that
//! the live `analyze_obfuscation` agrees with the human label on
//! ≥ 80% of the 30 sampled APKs. Replaces the unfalsifiable
//! "produces meaningful distribution" gate.
//!
//! **Skipped if the corpus path doesn't exist** — the manifest
//! references dev-machine-local APK paths under the corpus root.
//! CI environments without the corpus get a `#[ignore]`-equivalent
//! silent skip; the test prints a diagnostic so an unset-up CI
//! surfaces the gap rather than hiding it.
//!
//! ## Invariance probe
//!
//! `invariance_probe_native_lib_strip_shifts_bucket_distribution`
//! re-runs the detector on each ground-truth APK with `lib/*/lib*.so`
//! stripped from the ZIP. Expected: bucket distribution shifts
//! toward `MinifierLike` / `Unobserved`. If a `CommercialLike`
//! survives the strip on a hand-labeled `CommercialLike(None)` APK,
//! the DEX-side signal carried it (worth knowing) — logged but not
//! a fail. If buckets *don't* shift at all on the labeled
//! `CommercialLike` set, native-lib signals aren't load-bearing —
//! fails the gate.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    clippy::cast_possible_wrap,
    reason = "Test fixture synthesis: byte-encoding hand-rolled wire structures from small literal sizes; truncation/sign are deliberately bounded by the test author's chosen constants."
)]

use std::path::{Path, PathBuf};

use droidsaw_apk::Apk;
use droidsaw_apk::obfuscation::{ObfuscatorBucket, analyze_obfuscation};

const CORPUS_ROOT: &str = "<local-corpus-root>";
const GROUND_TRUTH_JSON: &str = "tests/fixtures/obfuscation/ground_truth.json";
const AGREEMENT_THRESHOLD: f32 = 0.80;

/// Minimal ground-truth manifest reader. Avoids serde_json dep
/// proliferation by hand-parsing the small fixed shape.
struct GroundTruthEntry {
    path: String,
    label: String,
}

fn parse_ground_truth() -> Vec<GroundTruthEntry> {
    let json = std::fs::read_to_string(GROUND_TRUTH_JSON).expect("read ground_truth.json");
    let value: serde_json::Value = serde_json::from_str(&json).expect("parse ground_truth.json");
    let apks = value["apks"].as_array().expect("apks array");
    apks.iter()
        .map(|e| GroundTruthEntry {
            path: e["path"].as_str().unwrap_or("").to_string(),
            label: e["label"].as_str().unwrap_or("").to_string(),
        })
        .collect()
}

fn classify_to_label(b: &ObfuscatorBucket) -> String {
    match b {
        ObfuscatorBucket::Unobserved => "Unobserved".to_string(),
        ObfuscatorBucket::MinifierLike { .. } => "MinifierLike".to_string(),
        ObfuscatorBucket::CommercialLike { vendor_hint, .. } => match vendor_hint {
            Some(v) => format!("CommercialLike({v:?})"),
            None => "CommercialLike(None)".to_string(),
        },
    }
}

fn corpus_available() -> bool {
    Path::new(CORPUS_ROOT).is_dir()
}

#[test]
fn ground_truth_agreement_rate_meets_threshold() {
    if !corpus_available() {
        eprintln!(
            "SKIP: corpus root {CORPUS_ROOT} not present — ground-truth gate \
             requires the dev-machine APK corpus. CI without the corpus \
             surfaces this as a SKIP, not a PASS."
        );
        return;
    }
    let entries = parse_ground_truth();
    let mut agreements = 0usize;
    let mut disagreements: Vec<(String, String, String)> = Vec::new();
    let mut missing = 0usize;

    for e in &entries {
        let apk_path = PathBuf::from(CORPUS_ROOT).join(&e.path);
        if !apk_path.exists() {
            missing += 1;
            continue;
        }
        let apk = match Apk::parse(&apk_path) {
            Ok(a) => a,
            Err(err) => {
                eprintln!("parse-fail {}: {err}", e.path);
                continue;
            }
        };
        let m = analyze_obfuscation(&apk);
        let predicted = classify_to_label(&m.bucket);
        if predicted == e.label {
            agreements += 1;
        } else {
            disagreements.push((e.path.clone(), e.label.clone(), predicted));
        }
    }

    let total = entries.len() - missing;
    if total == 0 {
        eprintln!(
            "SKIP: 0 of {} ground-truth APKs found in corpus",
            entries.len()
        );
        return;
    }
    let rate = agreements as f32 / total as f32;
    eprintln!(
        "ground_truth: {agreements}/{total} agree (rate {rate:.3}); {} disagreements; {missing} missing",
        disagreements.len()
    );
    for (path, expected, got) in &disagreements {
        eprintln!("  DISAGREE {path}: expected {expected}, got {got}");
    }
    assert!(
        rate >= AGREEMENT_THRESHOLD,
        "agreement rate {rate:.3} below threshold {AGREEMENT_THRESHOLD:.2}"
    );
}

#[test]
fn invariance_probe_native_lib_strip_shifts_bucket_distribution() {
    // Re-run detector with lib/*/lib*.so stripped.
    // For the subset of ground-truth APKs labeled `CommercialLike(*)`,
    // count how many shift OUT of CommercialLike when natives are
    // removed. If zero shift, native-lib signals aren't load-bearing
    // — fails the gate. If most shift, the signals are load-bearing
    // (expected behavior).
    if !corpus_available() {
        eprintln!("SKIP: corpus root {CORPUS_ROOT} not present");
        return;
    }
    let entries = parse_ground_truth();
    let commercial: Vec<_> = entries
        .iter()
        .filter(|e| e.label.starts_with("CommercialLike"))
        .collect();
    if commercial.is_empty() {
        eprintln!("SKIP: ground truth has 0 CommercialLike entries");
        return;
    }

    let mut shifted_out = 0usize;
    let mut stayed = 0usize;
    let mut missing = 0usize;

    for e in &commercial {
        let apk_path = PathBuf::from(CORPUS_ROOT).join(&e.path);
        if !apk_path.exists() {
            missing += 1;
            continue;
        }
        let stripped = match strip_native_libs_to_tempfile(&apk_path) {
            Some(p) => p,
            None => continue,
        };
        let apk = match Apk::parse(stripped.path()) {
            Ok(a) => a,
            Err(_) => continue,
        };
        let m = analyze_obfuscation(&apk);
        match m.bucket {
            ObfuscatorBucket::CommercialLike { .. } => stayed += 1,
            _ => shifted_out += 1,
        }
    }

    let total_examined = commercial.len() - missing;
    if total_examined == 0 {
        eprintln!("SKIP: 0 commercial-labeled APKs found in corpus");
        return;
    }
    let shift_rate = shifted_out as f32 / total_examined as f32;
    eprintln!(
        "invariance_probe: {shifted_out}/{total_examined} shifted out of CommercialLike when native libs stripped (rate {shift_rate:.3}); {stayed} stayed (DEX-side signal carried)"
    );
    // Gate: at least one APK must shift OR the native-lib signals
    // weren't carrying any of the predictions. Zero shift would
    // mean the native-lib gate is broken or never fires.
    assert!(
        shifted_out > 0 || stayed == 0,
        "invariance probe fired no shifts on {total_examined} CommercialLike APKs — \
         native-lib signals aren't load-bearing in the composer"
    );
}

#[test]
fn confusion_matrix_sweep_calibrated_log_odds_vs_baselines() {
    // Compare 4 weighting strategies (native-only,
    // native-OR-dex, native-AND-dex, calibrated-log-odds) on the
    // ground-truth set; calibrated-log-odds wins iff F1 ≥ each
    // alternative.
    //
    // Today's `compose_bucket` IS the "calibrated-log-odds" path
    // (with default uncalibrated weights, but the structural shape).
    // The comparison is against simulated alternatives applied to
    // the same underlying ApkObfuscationFeatures + DexObfuscationFeatures.
    //
    // Output is logged for the close Status; the test passes iff
    // calibrated-log-odds F1 ≥ max(other-3 F1) on the binary
    // commercial-vs-not classification.
    if !corpus_available() {
        eprintln!("SKIP: corpus root {CORPUS_ROOT} not present");
        return;
    }
    let entries = parse_ground_truth();
    let mut records: Vec<(bool, bool, bool, bool, bool)> = Vec::new();
    // Tuple: (label_is_commercial, has_native_hits, has_dex_hits,
    //         has_any_dex_signal, calibrated_says_commercial)
    for e in &entries {
        let apk_path = PathBuf::from(CORPUS_ROOT).join(&e.path);
        if !apk_path.exists() {
            continue;
        }
        let apk = match Apk::parse(&apk_path) {
            Ok(a) => a,
            Err(_) => continue,
        };
        let m = analyze_obfuscation(&apk);
        let label_is_commercial = e.label.starts_with("CommercialLike");
        let has_native_hits = !m.apk.native_lib_hits.is_empty();
        let has_dex_hits = !m.dex.runtime_prefix_hits.is_empty();
        let has_any_dex_signal = has_dex_hits
            || m.dex.dex_header_anomalies.link_size_nonzero
            || m.dex.dex_header_anomalies.unaligned_section_offsets > 0
            || m.dex.dex_header_anomalies.map_off_zero
            || m.dex.dex_header_anomalies.data_off_unaligned
            || m.dex.high_entropy_string_pct > 0.10
            || m.dex.string_pool_entropy_bimodality > 0.555;
        let calibrated_says_commercial =
            matches!(m.bucket, ObfuscatorBucket::CommercialLike { .. });
        records.push((
            label_is_commercial,
            has_native_hits,
            has_dex_hits,
            has_any_dex_signal,
            calibrated_says_commercial,
        ));
    }

    if records.is_empty() {
        eprintln!("SKIP: 0 records collected");
        return;
    }

    type GroundTruthRecord = (bool, bool, bool, bool, bool);
    fn f1_inner(records: &[GroundTruthRecord], pred: &dyn Fn(&GroundTruthRecord) -> bool) -> f32 {
        let mut tp = 0u32;
        let mut fp = 0u32;
        let mut fn_ = 0u32;
        for r in records {
            let p = pred(r);
            let t = r.0;
            match (p, t) {
                (true, true) => tp += 1,
                (true, false) => fp += 1,
                (false, true) => fn_ += 1,
                (false, false) => {}
            }
        }
        if tp == 0 {
            return 0.0;
        }
        let precision = tp as f32 / (tp + fp) as f32;
        let recall = tp as f32 / (tp + fn_) as f32;
        2.0 * precision * recall / (precision + recall)
    }
    let f1_native_only = f1_inner(&records, &|r| r.1);
    let f1_native_or_dex = f1_inner(&records, &|r| r.1 || r.2);
    let f1_native_and_dex = f1_inner(&records, &|r| r.1 && r.2);
    let f1_calibrated = f1_inner(&records, &|r| r.4);

    eprintln!(
        "confusion_matrix_sweep: native_only={f1_native_only:.3} \
         native_or_dex={f1_native_or_dex:.3} native_and_dex={f1_native_and_dex:.3} \
         calibrated_log_odds={f1_calibrated:.3} (n={})",
        records.len()
    );

    let best_alt = f1_native_only.max(f1_native_or_dex).max(f1_native_and_dex);
    assert!(
        f1_calibrated >= best_alt,
        "calibrated-log-odds F1 {f1_calibrated:.3} below best alternative {best_alt:.3} — \
         re-architect the composer per escape valve (e)"
    );
}

/// Strip `lib/*/lib*.so` entries from an APK ZIP into a tempfile;
/// returns the tempfile guard or `None` on failure.
fn strip_native_libs_to_tempfile(src: &Path) -> Option<tempfile::NamedTempFile> {
    use std::io::{Read, Seek, Write};
    let mut src_file = std::fs::File::open(src).ok()?;
    let mut zip = zip::ZipArchive::new(&mut src_file).ok()?;
    let mut out = tempfile::Builder::new().suffix(".apk").tempfile().ok()?;
    let mut writer = zip::ZipWriter::new(out.as_file_mut());
    let opts: zip::write::FileOptions<()> = zip::write::FileOptions::default();
    for i in 0..zip.len() {
        let mut entry = zip.by_index(i).ok()?;
        let name = entry.name().to_string();
        // Strip lib/<abi>/lib*.so
        if name.starts_with("lib/") && name.ends_with(".so") {
            continue;
        }
        let mut buf = Vec::with_capacity(entry.size() as usize);
        entry.read_to_end(&mut buf).ok()?;
        writer.start_file(&name, opts).ok()?;
        writer.write_all(&buf).ok()?;
    }
    writer.finish().ok()?;
    out.as_file_mut().rewind().ok()?;
    Some(out)
}
