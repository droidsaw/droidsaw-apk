#![no_main]

// Invariant: `baseline_profile::parse(data)` never panics on arbitrary
// input. When parse succeeds, the returned `BaselineProfile` satisfies
// the header invariants:
//
//   1. magic is exactly one of `b"pro\0"` or `b"prm\0"` (the two valid
//      ART baseline profile magics — `pro` for the profile file,
//      `prm` for the metadata sidecar).
//   2. version is non-empty ASCII (the parser rejects empty version).
//   3. uncompressed_size and compressed_size are both within the
//      64 MiB MAX_SIZE cap declared inside parse().
//   4. inflated_body.len() == uncompressed_size as usize (the parser's
//      own post-loop equality check).
//   5. is_profile() returns true iff magic == b"pro\0".
//
// Seed corpus at `fuzz/corpus/fuzz_baseline_profile/` includes real
// `baseline.prof` + `baseline.profm` inputs plus a synthetic minimal header.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let parsed = droidsaw_apk::baseline_profile::parse(data);

    if let Ok((bp, _lossy_version)) = parsed {
        // Invariant 1: dual-magic constraint.
        assert!(
            &bp.magic == b"pro\0" || &bp.magic == b"prm\0",
            "parse() returned Ok with non-spec magic: {:02x?}",
            bp.magic,
        );

        // Invariant 2: version is non-empty (parser rejects empty).
        assert!(
            !bp.version.is_empty(),
            "parse() returned Ok with empty version",
        );

        // Invariant 3: declared sizes respect the 64 MiB cap.
        const MAX_SIZE: u32 = 64 * 1024 * 1024;
        assert!(
            bp.uncompressed_size <= MAX_SIZE,
            "uncompressed_size {} exceeds cap {}",
            bp.uncompressed_size,
            MAX_SIZE,
        );
        assert!(
            bp.compressed_size <= MAX_SIZE,
            "compressed_size {} exceeds cap {}",
            bp.compressed_size,
            MAX_SIZE,
        );

        // Invariant 4: inflated body matches declared uncompressed size.
        assert_eq!(
            bp.inflated_body.len(),
            bp.uncompressed_size as usize,
            "inflated_body.len() != uncompressed_size",
        );

        // Invariant 5: is_profile() and magic agree.
        assert_eq!(bp.is_profile(), &bp.magic == b"pro\0");

        // Defensive: version_label is non-empty when version is non-empty.
        assert!(
            !bp.version_label().is_empty(),
            "version_label is empty for version={:?}",
            bp.version,
        );
    }
    // Err paths: parse() must return an Err value, never panic. The
    // assertion-free Err branch is the structural invariant — any
    // panic on this branch trips libFuzzer's signal handler.
});
