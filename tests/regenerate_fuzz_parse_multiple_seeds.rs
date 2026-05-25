//! One-shot regenerator for `fuzz/seeds/fuzz_parse_multiple/*.bin`.
//!
//! The seeds are raw bytes in the hand-parsed wire format documented in
//! `fuzz/fuzz_targets/fuzz_parse_multiple.rs`:
//!
//! ```text
//!   u8: n_splits
//!   for each split:
//!     u16 LE: prefix_len
//!     prefix_len bytes: prefix
//!     u32 LE: data_len
//!     data_len bytes: data
//! ```
//!
//! Run with:
//!   cargo test --test regenerate_fuzz_parse_multiple_seeds -- --ignored regenerate
//!
//! The non-ignored `seeds_match_canonical` test pins on-disk seed bytes
//! against the canonical generator so accidental edits surface at test
//! time. The drift detector message names the regenerate command.

#![allow(
    clippy::cast_possible_truncation,
    reason = "Test fixture synthesis: data lengths bounded by literal `Vec::extend` sizes that fit u32 by construction."
)]

use std::io::Write as _;
use std::path::{Path, PathBuf};

/// Build a minimal STORED-method ZIP with one entry. The bytes start
/// with `PK\x03\x04` (local file header magic), pass `ZipArchive::new`,
/// and surface one entry to the central-directory walker so
/// `parse_multiple_inner` enters the per-entry dispatch loop rather
/// than bailing on "not a ZIP" at the open-archive call site.
/// Mirrors the shape of `src/apk/mod.rs::tests::raw_zip_with_duplicate_entries`
/// but kept local so the fuzz crate stays self-contained.
fn minimal_one_entry_zip(name: &str, content: &[u8]) -> Vec<u8> {
    const LFH_SIG: u32 = 0x0403_4b50;
    const CDH_SIG: u32 = 0x0201_4b50;
    const EOCD_SIG: u32 = 0x0605_4b50;
    let mut out: Vec<u8> = Vec::new();
    let name_bytes = name.as_bytes();
    let name_len = u16::try_from(name_bytes.len()).expect("name fits u16");
    let crc = {
        let mut crc = 0xFFFF_FFFFu32;
        for &b in content {
            crc ^= u32::from(b);
            for _ in 0..8 {
                crc = if crc & 1 != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
            }
        }
        !crc
    };
    let size = u32::try_from(content.len()).expect("content fits u32");
    let lfh_offset = 0u32;
    out.write_all(&LFH_SIG.to_le_bytes()).unwrap();
    out.write_all(&20_u16.to_le_bytes()).unwrap();
    out.write_all(&0_u16.to_le_bytes()).unwrap();
    out.write_all(&0_u16.to_le_bytes()).unwrap();
    out.write_all(&0_u16.to_le_bytes()).unwrap();
    out.write_all(&0x21_u16.to_le_bytes()).unwrap();
    out.write_all(&crc.to_le_bytes()).unwrap();
    out.write_all(&size.to_le_bytes()).unwrap();
    out.write_all(&size.to_le_bytes()).unwrap();
    out.write_all(&name_len.to_le_bytes()).unwrap();
    out.write_all(&0_u16.to_le_bytes()).unwrap();
    out.write_all(name_bytes).unwrap();
    out.write_all(content).unwrap();
    let cd_offset = u32::try_from(out.len()).expect("cd_offset fits u32");
    out.write_all(&CDH_SIG.to_le_bytes()).unwrap();
    out.write_all(&20_u16.to_le_bytes()).unwrap();
    out.write_all(&20_u16.to_le_bytes()).unwrap();
    out.write_all(&0_u16.to_le_bytes()).unwrap();
    out.write_all(&0_u16.to_le_bytes()).unwrap();
    out.write_all(&0_u16.to_le_bytes()).unwrap();
    out.write_all(&0x21_u16.to_le_bytes()).unwrap();
    out.write_all(&crc.to_le_bytes()).unwrap();
    out.write_all(&size.to_le_bytes()).unwrap();
    out.write_all(&size.to_le_bytes()).unwrap();
    out.write_all(&name_len.to_le_bytes()).unwrap();
    out.write_all(&0_u16.to_le_bytes()).unwrap();
    out.write_all(&0_u16.to_le_bytes()).unwrap();
    out.write_all(&0_u16.to_le_bytes()).unwrap();
    out.write_all(&0_u16.to_le_bytes()).unwrap();
    out.write_all(&0_u32.to_le_bytes()).unwrap();
    out.write_all(&lfh_offset.to_le_bytes()).unwrap();
    out.write_all(name_bytes).unwrap();
    let cd_size = u32::try_from(out.len()).expect("cd_size fits u32") - cd_offset;
    out.write_all(&EOCD_SIG.to_le_bytes()).unwrap();
    out.write_all(&0_u16.to_le_bytes()).unwrap();
    out.write_all(&0_u16.to_le_bytes()).unwrap();
    out.write_all(&1_u16.to_le_bytes()).unwrap();
    out.write_all(&1_u16.to_le_bytes()).unwrap();
    out.write_all(&cd_size.to_le_bytes()).unwrap();
    out.write_all(&cd_offset.to_le_bytes()).unwrap();
    out.write_all(&0_u16.to_le_bytes()).unwrap();
    out
}

/// Encode `Vec<(prefix, data)>` in the target's wire format.
fn encode_splits(splits: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(splits.len() as u8);
    for (prefix, data) in splits {
        let p_bytes = prefix.as_bytes();
        out.extend_from_slice(&(p_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(p_bytes);
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(data);
    }
    out
}

fn seeds() -> Vec<(&'static str, Vec<u8>)> {
    let manifest = b"AndroidManifestBytesNotRealAxml".as_slice();
    let zip = minimal_one_entry_zip("AndroidManifest.xml", manifest);
    let zip2 = minimal_one_entry_zip("AndroidManifest.xml", b"OTHER_MANIFEST");
    let zip_with_arsc = minimal_one_entry_zip("resources.arsc", &[0u8; 64]);
    vec![
        // 01: minimal — single empty-data split. Exercises the empty-bytes
        // → ZipArchive::Err idempotency branch.
        ("01_minimal.bin", encode_splits(&[("base", b"")])),
        // 02: two_split_overlap — both splits ship a valid 1-entry ZIP
        // with the same AndroidManifest.xml path; reaches the
        // manifest first-wins-across-splits gate AND the xml_blobs
        // population gate (when fuzzer mutates entry name to res/*.xml).
        (
            "02_two_split_overlap.bin",
            encode_splits(&[("base", &zip), ("split_config", &zip2)]),
        ),
        // 03: attacker_prefix_first — non-`base` first split exercises
        // BaseSplitNotFirst heuristic at src/apk/mod.rs:2050.
        (
            "03_attacker_prefix_first.bin",
            encode_splits(&[("zzz_attacker", &zip), ("base", &zip2)]),
        ),
        // 04: duplicate_prefix — two splits with identical prefix
        // post-sanitization. Reaches DuplicateSplitPrefix detector at
        // src/apk/mod.rs:1133.
        (
            "04_duplicate_prefix.bin",
            encode_splits(&[("base", &zip), ("base", &zip2)]),
        ),
        // 05: three_split_cert_mix — three splits with valid ZIP but
        // varied entry contents; bootstraps CrossSplitTrustMismatch
        // detector exploration (mutation will discover cert-bearing
        // entry name + PKCS#7 content shapes from this base).
        (
            "05_three_split_cert_mix.bin",
            encode_splits(&[
                ("base", &zip_with_arsc),
                ("config_arm64", &zip),
                ("config_xhdpi", &zip2),
            ]),
        ),
    ]
}

fn seed_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fuzz")
        .join("seeds")
        .join("fuzz_parse_multiple")
}

#[test]
#[ignore = "regen tool: run with --ignored to refresh seeds after intentional edit"]
fn regenerate() {
    let dir = seed_dir();
    std::fs::create_dir_all(&dir).expect("mkdir seed dir");
    for (name, bytes) in seeds() {
        let path = dir.join(name);
        std::fs::write(&path, &bytes).unwrap_or_else(|e| {
            panic!("write seed {}: {e}", path.display());
        });
    }
}

#[test]
fn seeds_match_canonical() {
    let dir = seed_dir();
    for (name, expected) in seeds() {
        let path = dir.join(name);
        let actual = std::fs::read(&path).unwrap_or_else(|e| {
            panic!(
                "seed {} missing or unreadable ({e}); run `cargo test --test regenerate_fuzz_parse_multiple_seeds -- --ignored regenerate` to refresh",
                path.display()
            );
        });
        assert_eq!(
            actual,
            expected,
            "seed drift on {}: on-disk bytes differ from canonical generator (run regenerate after intentional edit)",
            name
        );
    }
}
