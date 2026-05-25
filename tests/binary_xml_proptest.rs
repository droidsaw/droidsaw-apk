//! Proptest companion to `fuzz/fuzz_targets/fuzz_binary_xml.rs`.
//!
//! Mirrors the three invariants that fuzz target asserts:
//!   1. `BinaryXml::decode` and `BinaryXml::decode_with_config` never panic.
//!   2. When both strict and lenient parse succeed, the strings pool sizes
//!      match.
//!   3. Every finding has non-empty `id` and `detail`.
//!
//! libFuzzer's coverage-guided mutation reaches deeper through the AXML
//! chunk grammar than proptest's quasi-uniform sampling; this companion
//! runs as part of `cargo test` so the invariants regress at build time,
//! not only under a `cargo fuzz run` invocation. Cheap to run (cap input
//! length at 1024 bytes) — most generated inputs hit the truncated /
//! bad-magic Err-paths quickly.

use droidsaw_apk::binary_xml::BinaryXml;
use droidsaw_apk::ParseConfig;
use proptest::prelude::*;

proptest! {
    #[test]
    fn binary_xml_decode_no_panic_invariants(data in proptest::collection::vec(any::<u8>(), 0..=1024)) {
        let strict = BinaryXml::decode(&data);
        let lenient = BinaryXml::decode_with_config(&data, &ParseConfig::lenient());

        // Invariant 2: same input → same string pool size across modes.
        if let (Ok(s), Ok(l)) = (&strict, &lenient) {
            prop_assert_eq!(
                s.strings.len(),
                l.strings.len(),
                "strict/lenient string pool size mismatch",
            );
        }

        // Invariant 3: structural validity of findings.
        for xml in [&strict, &lenient].into_iter().flatten() {
            for finding in &xml.findings {
                prop_assert!(!finding.id.is_empty(), "finding id must be non-empty");
                prop_assert!(!finding.detail.is_empty(), "finding detail must be non-empty");
            }
        }
    }

    // Seed-prefixed variant: prepend the AXML magic (0x03, 0x00, 0x08, 0x00)
    // so generated inputs more often reach past the magic check into the
    // chunk-grammar path. Without this prefix proptest spends most cycles
    // in the BadMagic Err arm.
    #[test]
    fn binary_xml_with_axml_magic_prefix(tail in proptest::collection::vec(any::<u8>(), 0..=1020)) {
        let mut data = vec![0x03_u8, 0x00, 0x08, 0x00];
        data.extend(tail);
        let strict = BinaryXml::decode(&data);
        let lenient = BinaryXml::decode_with_config(&data, &ParseConfig::lenient());
        if let (Ok(s), Ok(l)) = (&strict, &lenient) {
            prop_assert_eq!(s.strings.len(), l.strings.len());
        }
        for xml in [&strict, &lenient].into_iter().flatten() {
            for finding in &xml.findings {
                prop_assert!(!finding.id.is_empty());
                prop_assert!(!finding.detail.is_empty());
            }
        }
    }
}
