#![no_main]

// LFH-vs-central-directory differential — bytes-layer fuzz.
//
// Invariants exercised:
//
// 1. `parse_lfh_fixed_fields` / `parse_cd_fixed_fields` never panic on
//    arbitrary input. Each returns `Some` only when the fixed header
//    (30 bytes LFH / 46 bytes CD) is fully in-bounds with the correct
//    signature; bounds-checked `.get()` slicing guarantees no OOB.
// 2. `lfh_central_anomalies` never panics on any combination of
//    fixed-field values (incl. the data-descriptor / ZIP64-sentinel /
//    AES false-positive guards) and emits at most three anomalies —
//    encryption, method, size — per entry.
//
// Driving at the bytes/fields layer (rather than crafting a whole APK
// per iteration) keeps the fuzzer focused on the structural-validation
// and diff logic added by `apk-zip-local-central-differential`.

use libfuzzer_sys::fuzz_target;

use droidsaw_apk::apk::{
    lfh_central_anomalies, parse_cd_fixed_fields, parse_lfh_fixed_fields, ZipEntryFixedFields,
};

fuzz_target!(|data: &[u8]| {
    // 1. Raw header parsers must never panic on arbitrary bytes.
    let _ = parse_lfh_fixed_fields(data);
    let _ = parse_cd_fixed_fields(data);

    // 2. Drive the pure diff with two independently fuzzer-controlled
    //    field sets so every FP guard path is reachable.
    if let Some(chunk) = data.get(..24) {
        let g = |i: usize| u16::from_le_bytes([chunk[i], chunk[i + 1]]);
        let d = |i: usize| u32::from_le_bytes([chunk[i], chunk[i + 1], chunk[i + 2], chunk[i + 3]]);
        let lfh = ZipEntryFixedFields {
            gp_flags: g(0),
            method: g(2),
            compressed_size: d(4),
            uncompressed_size: d(8),
        };
        let cd = ZipEntryFixedFields {
            gp_flags: g(12),
            method: g(14),
            compressed_size: d(16),
            uncompressed_size: d(20),
        };
        let out = lfh_central_anomalies("classes.dex", &lfh, &cd);
        assert!(out.len() <= 3, "diff emits at most 3 anomalies, got {}", out.len());
    }

    // 3. Pipeline: overlay valid signatures onto the fuzz bytes so the
    //    parsers succeed, then feed their output through the diff —
    //    exercises the parse -> diff path end to end.
    if data.len() >= 46 {
        let mut lfh_buf = data[..30].to_vec();
        lfh_buf[0..4].copy_from_slice(&0x0403_4b50u32.to_le_bytes());
        let mut cd_buf = data[..46].to_vec();
        cd_buf[0..4].copy_from_slice(&0x0201_4b50u32.to_le_bytes());
        if let (Some(lfh), Some(cd)) =
            (parse_lfh_fixed_fields(&lfh_buf), parse_cd_fixed_fields(&cd_buf))
        {
            let out = lfh_central_anomalies("x", &lfh, &cd);
            assert!(out.len() <= 3);
        }
    }
});
