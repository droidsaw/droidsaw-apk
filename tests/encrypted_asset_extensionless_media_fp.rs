//! Regression test for ENCRYPTED_ASSET on R8-minified media files.
//! Originally surfaced on Dunkin' `com.dunkinbrands.otgo` v11.21.0.381
//! → 247 ENCRYPTED_ASSET findings on `base:n`; RCA showed the 247
//! findings are 247 *distinct* R8-minified small media files, not a
//! dedup bug.
//!
//! Without the guard, R8's resource minifier strips file extensions on minified
//! resources (Dunkin' ships 1296 short-named files like `n`, `m`, `bD`
//! with no `.png` / `.webp` suffix), so the suffix-driven
//! `is_expected_high_entropy` allowlist could not recognize them as
//! already-compressed media. PNG/WebP/etc. payload bytes are uniform-
//! distributed by virtue of the container's own DEFLATE compression,
//! tripping the entropy 7.8 threshold and emitting High-severity
//! `ENCRYPTED_ASSET`.
//!
//! With the guard, a new `detect_known_high_entropy_format` magic-byte gate
//! parallel to `detect_compressor` inspects the asset's actual header
//! bytes and skips emit when the bytes match a known media / font /
//! container format magic.
//!
//! These tests synthesize APKs with extensionless entry names whose
//! content begins with each gated magic and assert
//! `audit_asset_entropy` emits zero `ENCRYPTED_ASSET` findings. The
//! negative cases pin specificity — uniform-random bytes under the same
//! extensionless name shape must still trip the heuristic.
//!
//! Reference idiom: `encrypted_asset_expo_fp.rs` integration-test
//! pattern (synthesize ZIP → `Apk::parse` → assert against
//! `apk.audit_asset_entropy()`).

use std::io::Write;
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

/// Build a high-entropy payload that reliably trips the entropy
/// heuristic (entropy > 7.8) at the minimum size the asset-entropy
/// collector recognizes (≥ 1024 bytes). Uses splitmix64 so the bytes
/// are uniformly distributed. Deterministic — seeded from `seed` so
/// test reproducibility is preserved.
fn high_entropy_payload(seed: u64, len: usize) -> Vec<u8> {
    let mut buf = Vec::with_capacity(len);
    let mut state = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
    while buf.len() < len {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        buf.extend_from_slice(&z.to_le_bytes());
    }
    buf.truncate(len);
    buf
}

/// Prefix a high-entropy payload with a known media-format magic.
/// The magic occupies the first `magic.len()` bytes; the remainder is
/// uniform-random so the overall entropy clears the 7.8 threshold even
/// after the leading magic dilutes the distribution.
fn payload_with_magic(magic: &[u8], seed: u64, total_len: usize) -> Vec<u8> {
    let mut buf = Vec::with_capacity(total_len);
    buf.extend_from_slice(magic);
    let tail = high_entropy_payload(seed, total_len.saturating_sub(magic.len()));
    buf.extend_from_slice(&tail);
    buf.truncate(total_len);
    buf
}

fn write_apk_with_entries(test_tag: &str, entries: &[(&str, Vec<u8>)]) -> std::path::PathBuf {
    // Disambiguate parallel tests that share entry names — pid + tag.
    let pid = std::process::id();
    let path = std::env::temp_dir().join(format!(
        "encrypted-asset-extensionless-media-{pid}-{test_tag}.apk"
    ));
    let file = std::fs::File::create(&path).expect("create tempfile");
    let mut zw = ZipWriter::new(file);
    let opts: SimpleFileOptions =
        SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    for (name, payload) in entries {
        zw.start_file(*name, opts).expect("start entry");
        zw.write_all(payload).expect("write payload");
    }
    zw.finish().expect("finalize zip");
    path
}

/// Helper: count findings of a given id in the audit emit.
fn count_findings_with_id(findings: &[droidsaw_apk::manifest::Finding], id: &str) -> usize {
    findings.iter().filter(|f| f.id == id).count()
}

/// Canonical magics, mirrored on the `detect_known_high_entropy_format`
/// gate. Each entry pairs the gate's expected return tag with a byte
/// header that satisfies the predicate.
fn canonical_media_magics() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        // PNG: full 8-byte signature.
        ("png", vec![0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
        // JPEG: SOI + first segment marker.
        ("jpeg", vec![0xff, 0xd8, 0xff, 0xe0]),
        // GIF: 89a version.
        ("gif", b"GIF89a".to_vec()),
        // WebP: RIFF + size placeholder + WEBP. The 4-byte size is
        // arbitrary here — the gate doesn't validate its contents,
        // only the `WEBP` anchor at offset 8.
        ("webp", b"RIFF\x00\x00\x10\x00WEBP".to_vec()),
        // OGG.
        ("ogg", b"OggS".to_vec()),
        // FLAC.
        ("flac", b"fLaC".to_vec()),
        // TTF: sfnt-version 1.0.
        ("ttf", vec![0x00, 0x01, 0x00, 0x00]),
        // OTF.
        ("otf", b"OTTO".to_vec()),
        // WOFF.
        ("woff", b"wOFF".to_vec()),
        // WOFF2.
        ("woff2", b"wOF2".to_vec()),
        // MP4: 4-byte size + ftyp + brand.
        ("mp4", b"\x00\x00\x00\x20ftypmp42".to_vec()),
    ]
}

#[test]
fn extensionless_media_files_suppress_encrypted_asset() {
    // The Dunkin' ground truth: 247 findings on extensionless short
    // names (`n`, `m`, `bD`, `cL`, ...). Synthesize that shape with one
    // file per gated magic and assert zero ENCRYPTED_ASSET emit.
    let names = ["n", "m", "bD", "cL", "x", "Z", "aB", "pp", "qq", "rs", "tT"];
    let magics = canonical_media_magics();
    assert_eq!(
        names.len(),
        magics.len(),
        "test setup: one entry name per magic ({})",
        magics.len(),
    );

    let entries: Vec<(&str, Vec<u8>)> = names
        .iter()
        .zip(magics.iter())
        .enumerate()
        .map(|(i, (name, (_tag, magic)))| {
            (
                *name,
                payload_with_magic(magic, 0xDEAD_BEEF + i as u64, 4096),
            )
        })
        .collect();

    let path = write_apk_with_entries("dunkin_shape", &entries);
    let apk = droidsaw_apk::Apk::parse(&path).expect("Apk::parse must succeed");
    let findings = apk.audit_asset_entropy();

    assert_eq!(
        count_findings_with_id(&findings, "ENCRYPTED_ASSET"),
        0,
        "extensionless media files must NOT emit ENCRYPTED_ASSET; got findings={findings:?}",
    );
    assert_eq!(
        count_findings_with_id(&findings, "PACKED_ASSET"),
        0,
        "extensionless media files must NOT emit PACKED_ASSET; got findings={findings:?}",
    );

    let _ = std::fs::remove_file(&path);
}

#[test]
fn extensionless_random_bytes_still_emit_encrypted_asset() {
    // Negative gate: a high-entropy asset under an extensionless name
    // with NO recognized magic must still emit ENCRYPTED_ASSET. Confirms
    // the suppression is magic-byte-specific and doesn't accidentally
    // widen to "any extensionless high-entropy file."
    let payload = high_entropy_payload(0xFEED_FACE, 4096);
    let path = write_apk_with_entries("non_magic_random", &[("n", payload)]);

    let apk = droidsaw_apk::Apk::parse(&path).expect("Apk::parse must succeed");
    let findings = apk.audit_asset_entropy();
    assert_eq!(
        count_findings_with_id(&findings, "ENCRYPTED_ASSET"),
        1,
        "non-magic high-entropy extensionless asset must still emit ENCRYPTED_ASSET; got findings={findings:?}",
    );

    let _ = std::fs::remove_file(&path);
}

#[test]
fn each_canonical_magic_individually_suppresses() {
    // Per-magic regression so a future drift in one entry of the gate
    // table fails its own test, not a bundled assertion. Each test
    // synthesizes one extensionless asset per magic and asserts
    // suppression.
    for (i, (tag, magic)) in canonical_media_magics().iter().enumerate() {
        let payload = payload_with_magic(magic, 0xCAFE_BABE + i as u64, 4096);
        let entry_name = format!("res/{}", tag);
        let path = write_apk_with_entries(
            &format!("per_magic_{tag}"),
            &[(entry_name.as_str(), payload)],
        );

        let apk = droidsaw_apk::Apk::parse(&path).expect("Apk::parse must succeed");
        let findings = apk.audit_asset_entropy();
        assert_eq!(
            count_findings_with_id(&findings, "ENCRYPTED_ASSET"),
            0,
            "magic '{tag}' must suppress ENCRYPTED_ASSET; got findings={findings:?}",
        );

        let _ = std::fs::remove_file(&path);
    }
}
