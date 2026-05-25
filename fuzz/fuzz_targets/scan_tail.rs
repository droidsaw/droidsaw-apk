#![no_main]

// Invariants exercised:
//
// 1. `scan_tail_bytes(buf, 0, buf.len() as u64)` never panics on
//    arbitrary input, never returns more than MAX_EOCD_OFFSETS (16)
//    offsets, and never reports an offset outside [0, buf.len()).
// 2. `parse_eocd_disk_fields(buf, rel)` never panics on arbitrary
//    input and arbitrary `rel`. Returns `Some` iff the 22-byte header
//    slice is fully in-bounds (the four `u16` fields all live within
//    `[rel, rel+22)`).
// 3. `eocd_disk_fields_anomalous(&fields)` never panics on arbitrary
//    `EocdDiskFields` values.
//
// Gating at the bytes layer avoids file-I/O overhead per fuzz
// iteration and focuses coverage on the structural-validation paths
// added by `apk-double-eocd-validate` and `apk-eocd-disk-number-
// anomaly`.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let file_size = data.len() as u64;
    let (count, offsets) = droidsaw_apk::apk::scan_tail_bytes(data, 0, file_size);
    // Bounded-allocation invariant (MAX_EOCD_OFFSETS = 16):
    assert!(offsets.len() <= 16);
    // Structural-gate post-condition: every returned offset points to a
    // 22-byte EOCD header whose declared comment_length plus the 22-byte
    // fixed header fits within the buffer. This is what
    // `eocd_header_is_coherent`'s second gate *claims*; the fuzz oracle
    // asserts the claim holds for every admitted candidate.
    for &o in &offsets {
        let rel = o as usize;
        assert!(rel + 22 <= data.len());
        let comment_len = u16::from_le_bytes(
            data[rel + 20..rel + 22].try_into().expect("slice is 2 bytes"),
        ) as usize;
        assert!(rel + 22 + comment_len <= data.len());
        // Disk-fields parse must succeed at every coherent-EOCD offset
        // (the structural gate already guaranteed 22 bytes of header
        // are in-bounds), and the anomalous-check must not panic.
        let fields = droidsaw_apk::apk::parse_eocd_disk_fields(data, rel)
            .expect("disk-fields parse succeeds at any coherent EOCD offset");
        let _ = droidsaw_apk::apk::eocd_disk_fields_anomalous(&fields);
    }
    // Cap truncates the vec but not the counter.
    assert!(count as usize >= offsets.len());

    // Disk-fields parser must not panic at arbitrary `rel`. The first
    // byte of `data` (when present) is used as a pseudo-random rel
    // selector so the fuzzer drives both in-bounds and out-of-bounds
    // cases through `parse_eocd_disk_fields`. Out-of-bounds returns
    // `None`; in-bounds returns `Some(fields)` and the anomaly-check
    // must not panic on the result.
    if let Some(&seed) = data.first() {
        let rel = (seed as usize).wrapping_mul(7) % data.len().max(1);
        if let Some(fields) = droidsaw_apk::apk::parse_eocd_disk_fields(data, rel) {
            let _ = droidsaw_apk::apk::eocd_disk_fields_anomalous(&fields);
        }
    }
});
