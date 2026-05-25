#![no_main]

// Invariant 1 (panic-freedom): `BinaryXml::decode(bytes)` never panics on
// arbitrary input. Narrow AXML parser (AndroidManifest.xml, layout XML).
// Hardened by the cap-alloc guards (string_count + char_count bounded) +
// the hardening sweep (strict unknown-chunk policy via decode_with_config);
// this target locks that and searches for new patterns.
//
// Both strict and lenient parse modes are fuzzed on every input to cover the
// unknown-chunk path where `BinaryXml::unknown_chunks` allocations occur.
// Cost is 2x per iteration but cache effects amortize.
//
// Invariant 2 (structural — string pool size agreement): when both strict
// and lenient parse succeed, the `strings` pools must have the same length.
// An encoding path that produces different string counts from identical input
// is a logic bug — divergent pool sizes would produce mismatched attribute
// lookups downstream.
//
// Invariant 3 (structural — finding validity): every finding emitted by either
// parse path has a non-empty `id` and `detail` field.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let strict = droidsaw_apk::binary_xml::BinaryXml::decode(data);
    let lenient = droidsaw_apk::binary_xml::BinaryXml::decode_with_config(
        data,
        &droidsaw_apk::ParseConfig::lenient(),
    );

    // Invariant 2: same input → same string pool size across modes.
    if let (Ok(ref s), Ok(ref l)) = (&strict, &lenient) {
        assert_eq!(
            s.strings.len(),
            l.strings.len(),
            "BinaryXml strict/lenient string pool size mismatch on same input",
        );
    }

    // Invariant 3: findings are structurally valid.
    for parse_result in [&strict, &lenient] {
        if let Ok(ref xml) = parse_result {
            for finding in &xml.findings {
                assert!(!finding.id.is_empty(), "BinaryXml finding: id must be non-empty");
                assert!(!finding.detail.is_empty(), "BinaryXml finding: detail must be non-empty");
            }
        }
    }
});
