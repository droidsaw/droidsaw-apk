#![no_main]

// Invariant 1 (panic-freedom): parsing an arbitrary byte slice through
// the apk-side minimal DEX extractor never panics. Covers
// `extract_stats`, `classes_with_natives`, `extract_class_names`,
// `extract_source_file_leaks`, `extract_native_methods`,
// `analyze_obfuscation`, `scan_strings`, `scan_strings_full`.
// Adversarial inputs include:
//   - Truncated headers (every prefix length ≤ 112 bytes).
//   - Header counts that exceed buffer (string_ids_size = u32::MAX, etc.).
//   - LEB128 strings with no terminator / lone surrogates / oversized.
//   - Off-by-one disagreements between header and string/type/class IDs.
//
// Adversarial inputs must return `Some/Empty/Err`, never panic.
//
// Invariant 2 (determinism): calling each extractor twice with
// identical bytes must produce results with the same shape
// discriminant (Some vs None, or `is_ok()`). Non-determinism
// (uninitialized memory, time-based logic, thread-local state)
// would surface as a discriminant mismatch.
//
// This target exercises the apk-side MINIMAL DEX header extractor,
// NOT the full `droidsaw-dex::DexFile::parse` pipeline. The apk-side
// helper extracts native-method declarations + class-name lists for
// the apk-level audit; it is a leaf consumer of apk inputs.
//

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Each extractor entry — run twice for determinism check via
    // shape discriminant.
    let r1_stats = droidsaw_apk::dex::extract_stats(data).is_some();
    let r2_stats = droidsaw_apk::dex::extract_stats(data).is_some();
    assert_eq!(r1_stats, r2_stats, "extract_stats non-deterministic");

    let r1_natives = droidsaw_apk::dex::classes_with_natives(data);
    let r2_natives = droidsaw_apk::dex::classes_with_natives(data);
    assert_eq!(r1_natives, r2_natives, "classes_with_natives non-deterministic");

    let r1_class_names = droidsaw_apk::dex::extract_class_names(data);
    let r2_class_names = droidsaw_apk::dex::extract_class_names(data);
    assert_eq!(r1_class_names, r2_class_names, "extract_class_names non-deterministic");

    let r1_src_leaks = droidsaw_apk::dex::extract_source_file_leaks(data);
    let r2_src_leaks = droidsaw_apk::dex::extract_source_file_leaks(data);
    assert_eq!(r1_src_leaks, r2_src_leaks, "extract_source_file_leaks non-deterministic");

    let r1_native_methods = droidsaw_apk::dex::extract_native_methods(data).is_ok();
    let r2_native_methods = droidsaw_apk::dex::extract_native_methods(data).is_ok();
    assert_eq!(r1_native_methods, r2_native_methods, "extract_native_methods non-deterministic");

    // analyze_obfuscation returns a metrics struct unconditionally;
    // determinism check via Debug equality.
    let r1_obfusc = format!("{:?}", droidsaw_apk::dex::analyze_obfuscation(data));
    let r2_obfusc = format!("{:?}", droidsaw_apk::dex::analyze_obfuscation(data));
    assert_eq!(r1_obfusc, r2_obfusc, "analyze_obfuscation non-deterministic");

    // scan_strings + scan_strings_full both return tuples / structs;
    // determinism check via Debug equality on the full result.
    let r1_scan = format!("{:?}", droidsaw_apk::dex::scan_strings(data));
    let r2_scan = format!("{:?}", droidsaw_apk::dex::scan_strings(data));
    assert_eq!(r1_scan, r2_scan, "scan_strings non-deterministic");

    let r1_scan_full = format!("{:?}", droidsaw_apk::dex::scan_strings_full(data));
    let r2_scan_full = format!("{:?}", droidsaw_apk::dex::scan_strings_full(data));
    assert_eq!(r1_scan_full, r2_scan_full, "scan_strings_full non-deterministic");

    // Invariant 1 holds by virtue of reaching this line — libfuzzer
    // surfaces panics during any of the calls above.
});
