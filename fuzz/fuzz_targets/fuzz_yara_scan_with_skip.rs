#![no_main]

// Invariant: `Apk::yara_scan_with_skip(rules, skip_asset_paths)` never panics
// on arbitrary (apk_bytes, skip_list) input.
//
// Adversarial corpus shapes targeted:
// - Empty skip list (regression for `yara_scan()` → `yara_scan_with_skip(rules, &[])`
//   delegate semantics).
// - Path containing embedded NUL byte (`assets/foo\x00bar`).
// - Very long path (>64 KB).
// - Non-UTF-8 bytes folded into a `String` via `from_utf8_lossy` (we accept
//   what zip-rs entries name; the skip-list compare is byte-equality on
//   `String == &str`).
// - Exact match of a known asset name (positive: skip fires).
// - Near-match (off-by-one byte) that should NOT skip.
//
// Wire format consumed by the fuzzer:
//   [2 bytes: u16 LE skip-list count, capped at 64]
//   for each entry:
//     [1 byte: name length (0..=255)]
//     [<name length> bytes: name]
//   [remainder: APK bytes]
//
// Cap on entry count + per-name length keeps the skip-list bounded so the
// fuzzer spends most of its mutation budget on the APK bytes (the
// interesting attack surface). A real adversarial caller passes a small
// skip list of HBC asset paths; this shape exercises the same code.

use std::io::Write;

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 2 {
        return;
    }
    let skip_count = u16::from_le_bytes([data[0], data[1]]) as usize;
    let mut cursor = 2usize;
    let skip_cap = skip_count.min(64);
    let mut skips: Vec<String> = Vec::with_capacity(skip_cap);
    for _ in 0..skip_cap {
        if cursor >= data.len() {
            break;
        }
        let len = data[cursor] as usize;
        cursor = cursor.saturating_add(1);
        if cursor >= data.len() {
            break;
        }
        let end = cursor.saturating_add(len).min(data.len());
        skips.push(String::from_utf8_lossy(&data[cursor..end]).into_owned());
        cursor = end;
    }
    let apk_bytes = &data[cursor..];

    let Ok(mut tmp) = tempfile::NamedTempFile::new() else {
        return;
    };
    if tmp.write_all(apk_bytes).is_err() {
        return;
    }
    if tmp.flush().is_err() {
        return;
    }
    let Ok(apk) = droidsaw_apk::Apk::parse(tmp.path()) else {
        return;
    };
    let Some(rules) = droidsaw_apk::yara_scan::bundled_credential_rules() else {
        return;
    };

    // Primary entry under test: yara_scan_with_skip with caller-supplied
    // skip list. Discards the (matches, finding) tuple — we're checking
    // panic-freedom, not output shape (output-shape invariants are
    // exercised by the apk-parse and lib-test suites).
    let _ = apk.yara_scan_with_skip(rules, &skips);

    // Regression: the empty-skip delegate path of yara_scan() must
    // produce the same shape every call on every input. If the
    // delegate diverged from `yara_scan_with_skip(rules, &[])` the
    // two would return different lengths on the same input.
    if skips.is_empty() {
        let (a_matches, _) = apk.yara_scan_with_skip(rules, &[]);
        let (b_matches, _) = apk.yara_scan(rules);
        assert_eq!(
            a_matches.len(),
            b_matches.len(),
            "yara_scan() must equal yara_scan_with_skip(rules, &[]) — \
             delegate semantics regression",
        );
    }
});
