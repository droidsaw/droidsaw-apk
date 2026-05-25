//! Regression test for the Expo content-addressable encrypted-asset FP.
//!
//! Without the guard, Expo's content-addressable asset paths (`assets/<sha256>/<uuid>`)
//! tripped `ENCRYPTED_ASSET` because the asset-entropy heuristic saw
//! uniform high entropy and the path-suffix allowlist only covered known
//! file extensions. Expo bundles application content keyed by content
//! hash (sha256 hex prefix + per-instance UUID); the resulting paths are
//! intrinsically high-entropy *paths* over hash-keyed *content*, not
//! encrypted output.
//!
//! These tests synthesize minimal APKs with Expo-shaped path names and
//! assert the audit emits an Info-severity `EXPO_CONTENT_ADDRESSABLE_ASSET`
//! finding rather than a High-severity `ENCRYPTED_ASSET`. The negative
//! cases pin the predicate's specificity — adversarial paths that ALMOST
//! match the Expo shape (uppercase hex, wrong segment lengths, nested
//! subdirectories) must still trip the original `ENCRYPTED_ASSET` heuristic.
//!
//! Reference idiom: `loader_detection_symmetry.rs` integration-test
//! pattern (synthesize ZIP → `Apk::parse` → assert against
//! `apk.audit_asset_entropy()`).

use std::io::Write;
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

/// Build an asset payload that reliably trips the entropy heuristic
/// (entropy > 7.8) at the minimum size the asset-entropy collector
/// recognizes (≥ 1024 bytes). Uses a fast-cycling LCG so the bytes are
/// uniformly distributed and the entropy profile classifies as
/// `Encrypted`. Deterministic — seeded from `seed` so test reproducibility
/// is preserved.
fn high_entropy_payload(seed: u64, len: usize) -> Vec<u8> {
    let mut buf = Vec::with_capacity(len);
    let mut state = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
    while buf.len() < len {
        // splitmix64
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

fn write_apk_with_entry(test_tag: &str, name: &str, payload: &[u8]) -> std::path::PathBuf {
    // Disambiguate parallel tests that share entry names — pid + tag.
    let pid = std::process::id();
    let safe_name = name.replace('/', "_");
    let path = std::env::temp_dir().join(format!(
        "encrypted-asset-expo-{pid}-{test_tag}-{safe_name}.apk"
    ));
    let file = std::fs::File::create(&path).expect("create tempfile");
    let mut zw = ZipWriter::new(file);
    let opts: SimpleFileOptions =
        SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    zw.start_file(name, opts).expect("start entry");
    zw.write_all(payload).expect("write payload");
    zw.finish().expect("finalize zip");
    path
}

/// Helper: count findings of a given id in the audit emit.
fn count_findings_with_id(findings: &[droidsaw_apk::manifest::Finding], id: &str) -> usize {
    findings.iter().filter(|f| f.id == id).count()
}

#[test]
fn expo_content_addressable_path_suppresses_encrypted_asset() {
    // Path shape from the live 21-app batch: `assets/<sha256>/<uuid>`.
    // Without the guard this emitted High-severity `ENCRYPTED_ASSET`. With the guard it
    // emits Info-severity `EXPO_CONTENT_ADDRESSABLE_ASSET`.
    let payload = high_entropy_payload(0xDEAD_BEEF, 4096);
    let entry_name = "assets/2797639a44ed74089a1c5e3b6f8d2c0a1b9e7d4c6a5f3e2d1c0b9a8f7e6d5c4b/3930f676-7171-4d2c-8b5a-1f9e3d4c0b2a";
    let path = write_apk_with_entry("expo_canonical", entry_name, &payload);

    let apk = droidsaw_apk::Apk::parse(&path).expect("Apk::parse must succeed");
    let findings = apk.audit_asset_entropy();
    assert_eq!(
        count_findings_with_id(&findings, "ENCRYPTED_ASSET"),
        0,
        "Expo content-addressable path must NOT emit ENCRYPTED_ASSET; got findings={findings:?}",
    );
    assert_eq!(
        count_findings_with_id(&findings, "EXPO_CONTENT_ADDRESSABLE_ASSET"),
        1,
        "Expo content-addressable path must emit one EXPO_CONTENT_ADDRESSABLE_ASSET; got findings={findings:?}",
    );
    let f = findings
        .iter()
        .find(|f| f.id == "EXPO_CONTENT_ADDRESSABLE_ASSET")
        .expect("found above");
    assert!(
        matches!(f.severity, droidsaw_apk::manifest::Severity::Info),
        "EXPO_CONTENT_ADDRESSABLE_ASSET must be Info severity; got {:?}",
        f.severity,
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn expo_path_with_short_uuid_segment_still_recognized() {
    // Expo's UUID tail varies in length (with / without dashes; some
    // instances are full 36-char UUID-with-dashes, others are shorter
    // ids). The predicate accepts any non-empty hex+dash sequence.
    let payload = high_entropy_payload(0xCAFE_BABE, 2048);
    let entry_name =
        "assets/abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789/a1b2c3";
    let path = write_apk_with_entry("expo_short_uuid", entry_name, &payload);

    let apk = droidsaw_apk::Apk::parse(&path).expect("Apk::parse must succeed");
    let findings = apk.audit_asset_entropy();
    assert_eq!(
        count_findings_with_id(&findings, "ENCRYPTED_ASSET"),
        0,
        "short UUID tail must NOT emit ENCRYPTED_ASSET; got findings={findings:?}",
    );
    assert_eq!(
        count_findings_with_id(&findings, "EXPO_CONTENT_ADDRESSABLE_ASSET"),
        1,
        "short UUID tail must emit EXPO_CONTENT_ADDRESSABLE_ASSET; got findings={findings:?}",
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn non_expo_high_entropy_asset_still_emits_encrypted_asset() {
    // Negative gate: a high-entropy asset under a non-Expo path must
    // still emit ENCRYPTED_ASSET. Confirms the suppression is path-
    // shape-specific and doesn't accidentally widen.
    let payload = high_entropy_payload(0xFEED_FACE, 4096);
    // Use a path with no recognized extension so it isn't filtered by
    // the asset-collection extension allowlist (`.bin`, `.zip`, `.dat`,
    // etc. are skipped before entropy analysis).
    let entry_name = "assets/payload";
    let path = write_apk_with_entry("non_expo_payload", entry_name, &payload);

    let apk = droidsaw_apk::Apk::parse(&path).expect("Apk::parse must succeed");
    let findings = apk.audit_asset_entropy();
    assert_eq!(
        count_findings_with_id(&findings, "ENCRYPTED_ASSET"),
        1,
        "non-Expo high-entropy asset must still emit ENCRYPTED_ASSET; got findings={findings:?}",
    );
    assert_eq!(
        count_findings_with_id(&findings, "EXPO_CONTENT_ADDRESSABLE_ASSET"),
        0,
        "non-Expo path must not emit EXPO_CONTENT_ADDRESSABLE_ASSET; got findings={findings:?}",
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn uppercase_hex_in_hash_segment_does_not_match_expo_pattern() {
    // Adversarial: sha256 prefix with uppercase hex. Expo emits
    // lowercase; uppercase indicates either a hand-rolled blob or an
    // attacker probing the suppression. Predicate requires lowercase
    // hex strictly; uppercase falls through to ENCRYPTED_ASSET.
    let payload = high_entropy_payload(0xBAAD_F00D, 4096);
    let entry_name = "assets/2797639A44ED74089A1C5E3B6F8D2C0A1B9E7D4C6A5F3E2D1C0B9A8F7E6D5C4B/3930f676-7171-4d2c-8b5a-1f9e3d4c0b2a";
    let path = write_apk_with_entry("expo_uppercase_hash", entry_name, &payload);

    let apk = droidsaw_apk::Apk::parse(&path).expect("Apk::parse must succeed");
    let findings = apk.audit_asset_entropy();
    assert_eq!(
        count_findings_with_id(&findings, "EXPO_CONTENT_ADDRESSABLE_ASSET"),
        0,
        "uppercase-hex hash segment must NOT match Expo pattern; got findings={findings:?}",
    );
    assert_eq!(
        count_findings_with_id(&findings, "ENCRYPTED_ASSET"),
        1,
        "uppercase-hex hash segment must still emit ENCRYPTED_ASSET; got findings={findings:?}",
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn short_hash_segment_does_not_match_expo_pattern() {
    // Adversarial: hash segment shorter than 64 chars. Real sha256 is
    // exactly 64 hex chars; anything else is not Expo content-addressable.
    let payload = high_entropy_payload(0xABAD_CAFE, 4096);
    let entry_name = "assets/2797639a44ed74089a1c5e3b6f8d2c0a/3930f676-7171-4d2c-8b5a";
    let path = write_apk_with_entry("expo_short_hash", entry_name, &payload);

    let apk = droidsaw_apk::Apk::parse(&path).expect("Apk::parse must succeed");
    let findings = apk.audit_asset_entropy();
    assert_eq!(
        count_findings_with_id(&findings, "EXPO_CONTENT_ADDRESSABLE_ASSET"),
        0,
        "short hash segment must NOT match Expo pattern; got findings={findings:?}",
    );
    assert_eq!(
        count_findings_with_id(&findings, "ENCRYPTED_ASSET"),
        1,
        "short hash segment must still emit ENCRYPTED_ASSET; got findings={findings:?}",
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn nested_subdirectory_does_not_match_expo_pattern() {
    // Adversarial: extra path segment after the UUID. Expo's shape is
    // exactly two segments under `assets/`; a third segment indicates
    // a different bundling scheme.
    let payload = high_entropy_payload(0x1337_BEEF, 4096);
    let entry_name = "assets/2797639a44ed74089a1c5e3b6f8d2c0a1b9e7d4c6a5f3e2d1c0b9a8f7e6d5c4b/3930f676-7171/extra";
    let path = write_apk_with_entry("expo_nested", entry_name, &payload);

    let apk = droidsaw_apk::Apk::parse(&path).expect("Apk::parse must succeed");
    let findings = apk.audit_asset_entropy();
    assert_eq!(
        count_findings_with_id(&findings, "EXPO_CONTENT_ADDRESSABLE_ASSET"),
        0,
        "nested subdirectory must NOT match Expo pattern; got findings={findings:?}",
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn missing_assets_prefix_does_not_match_expo_pattern() {
    // Adversarial: same shape but rooted outside `assets/`. The Expo
    // bundler always anchors at `assets/`; any other root is not Expo.
    let payload = high_entropy_payload(0x5EED_5EED, 4096);
    let entry_name = "res/raw/2797639a44ed74089a1c5e3b6f8d2c0a1b9e7d4c6a5f3e2d1c0b9a8f7e6d5c4b/3930f676-7171-4d2c";
    let path = write_apk_with_entry("expo_no_assets_prefix", entry_name, &payload);

    let apk = droidsaw_apk::Apk::parse(&path).expect("Apk::parse must succeed");
    let findings = apk.audit_asset_entropy();
    assert_eq!(
        count_findings_with_id(&findings, "EXPO_CONTENT_ADDRESSABLE_ASSET"),
        0,
        "non-`assets/` root must NOT match Expo pattern; got findings={findings:?}",
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn single_hex_char_tail_matches_expo_pattern() {
    // Boundary case: single hex char as the tail segment. UUID lengths
    // vary in real Expo bundles (some are full 36-char UUID-with-dashes,
    // others are shorter ids), so the predicate accepts any non-empty
    // hex+dash sequence — including single chars.
    let payload = high_entropy_payload(0x0BAD_F00D, 4096);
    let entry_name = "assets/2797639a44ed74089a1c5e3b6f8d2c0a1b9e7d4c6a5f3e2d1c0b9a8f7e6d5c4b/f";
    let path = write_apk_with_entry("expo_single_hex_char_tail", entry_name, &payload);

    let apk = droidsaw_apk::Apk::parse(&path).expect("Apk::parse must succeed");
    let findings = apk.audit_asset_entropy();
    assert_eq!(
        count_findings_with_id(&findings, "EXPO_CONTENT_ADDRESSABLE_ASSET"),
        1,
        "single-char hex tail is a valid Expo UUID; got findings={findings:?}",
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn non_hex_tail_falls_through_to_encrypted_asset() {
    // Adversarial: tail with a non-hex char (`x`, `g`, etc.) doesn't
    // match the Expo pattern — the predicate falls through and the
    // original `ENCRYPTED_ASSET` heuristic still emits.
    let payload = high_entropy_payload(0x5BAD_F00D, 4096);
    // Tail with a non-hex char (`g`) — extension-free so it isn't
    // filtered out by the entropy-collector's known-suffix gate.
    let entry_name =
        "assets/2797639a44ed74089a1c5e3b6f8d2c0a1b9e7d4c6a5f3e2d1c0b9a8f7e6d5c4b/payloadg";
    let path = write_apk_with_entry("expo_non_hex_tail", entry_name, &payload);

    let apk = droidsaw_apk::Apk::parse(&path).expect("Apk::parse must succeed");
    let findings = apk.audit_asset_entropy();
    assert_eq!(
        count_findings_with_id(&findings, "EXPO_CONTENT_ADDRESSABLE_ASSET"),
        0,
        "non-hex tail must NOT match Expo pattern; got findings={findings:?}",
    );
    assert_eq!(
        count_findings_with_id(&findings, "ENCRYPTED_ASSET"),
        1,
        "non-hex tail must still emit ENCRYPTED_ASSET; got findings={findings:?}",
    );
    let _ = std::fs::remove_file(&path);
}
