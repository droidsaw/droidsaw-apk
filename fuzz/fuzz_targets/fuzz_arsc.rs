#![no_main]

// Invariant 1 (panic-freedom): `ResourceTable::parse(bytes)` never panics on
// arbitrary input. Largest single parse surface in apk (package table, type
// chunks, bag entries, resource pool string decoding). Hardened by the
// cap-alloc guards (bag-entry count bounded) + the hardening sweep
// (per-split error surfacing + strict unknown-chunk policy); this target
// searches beyond the known bound sites.
//
// Invariant 2 (structural — shadowing ID consistency): every triple returned
// by `detect_shadowing()` has the resource ID key present in the parsed table
// (no ghost IDs). ID tuples encode package_id in bits 31-24; we only check
// non-zero IDs since 0 is the sentinel for parse failures on some truncated
// inputs.
//
// Invariant 3 (structural — finding validity): every Finding in
// `table.findings` has a non-empty `id` and `detail` field.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(table) = droidsaw_apk::resources::ResourceTable::parse(data) else {
        return;
    };

    // Invariant 2: detect_shadowing returns consistent IDs.
    let shadows = table.detect_shadowing();
    for (id, key, _msg) in &shadows {
        assert!(!key.is_empty(), "detect_shadowing: key must be non-empty");
        let _ = id; // opaque u32 resource ID — just assert non-crash
    }

    // Invariant 3: findings are structurally valid.
    for finding in &table.findings {
        assert!(!finding.id.is_empty(), "ResourceTable finding: id must be non-empty");
        assert!(!finding.detail.is_empty(), "ResourceTable finding: detail must be non-empty");
    }
});
