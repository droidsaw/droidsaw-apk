//! `PACKED_ASSET` heuristic FP-suppression fixture corpus.
//!
//! Pins the `is_known_benign_packed_payload_shape` allowlist (apk.rs)
//! against the calibration corpus:
//!
//! - **Airbnb Lava** (`assets/animations/*.lava`) — animation format
//!   whose layout (low-entropy header, high-entropy payload) trips
//!   `EntropyPattern::PackedPayload` even though it is not packer
//!   output.
//! - **BouncyCastle Picnic** post-quantum test vectors at
//!   `org/bouncycastle/pqc/crypto/picnic/lowmcL{1,3,5}.bin.properties`
//!   shipped through the Cardinal Commerce 3DS SDK.
//!
//! For each FP shape the fixture synthesizes an APK whose target asset
//! has the precise byte layout that triggers `PackedPayload`
//! classification — 256 bytes of low-entropy header followed by
//! ≥256 bytes of high-entropy payload (per
//! `droidsaw_common::entropy::entropy_profile`'s `BLOCK_SIZE = 256` and
//! `find_transition` low/high thresholds 5.0 / 7.0). Then drives
//! `Apk::parse` + `audit_asset_entropy` and asserts:
//!
//!   1. The classifier saw the entry as `PackedPayload` (the
//!      pre-suppression invariant — without this, the test wouldn't be
//!      proving the suppression has any effect).
//!   2. The audit emits zero `PACKED_ASSET` findings on the suppressed
//!      paths.
//!
//! Negative-control fixture (`packer_shape_outside_allowlist`) confirms
//! the allowlist is not over-broad: a `.opaque` extension under
//! `assets/` with the same byte layout DOES surface a `PACKED_ASSET`
//! finding. This is the regression guard that catches an accidentally
//! widened allowlist swallowing real packer evidence.
//!
//! Fixtures are byte-built inline (not committed under tests/fixtures/)
//! per the `tests/adversarial.rs` precedent; the logical fixture identity is
//! the per-test build helper name + asset path.

use std::io::Write;

use droidsaw_apk::Apk;
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

// -------------------------------------------------------------------
// Byte-layout helpers
// -------------------------------------------------------------------

/// 1024 bytes structured to trip `EntropyPattern::PackedPayload`:
/// 256 bytes of zeros (entropy 0) followed by 768 bytes of a
/// deterministic high-entropy stream.
///
/// The high-entropy block uses a small linear-congruential mix over
/// the byte index so each 256-byte block hits Shannon entropy > 7.0
/// without depending on rand (test-time determinism + zero-dep).
fn build_packed_payload_blob() -> Vec<u8> {
    let mut buf = vec![0u8; 256];
    // 768 bytes pseudo-random. LCG step: x_{n+1} = x_n * 1103515245 + 12345.
    let mut state: u32 = 0x1234_5678;
    for _ in 0..768 {
        state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        // Take the high byte (lower bits in LCG are weakly random).
        buf.push((state >> 24) as u8);
    }
    debug_assert_eq!(buf.len(), 1024);
    buf
}

/// Synthesize a minimal valid APK (resources.arsc + AndroidManifest.xml)
/// with one extra entry at `asset_path` containing
/// `build_packed_payload_blob()` bytes. Returned bytes are ready for
/// `Apk::parse` via `tempfile`.
fn synth_apk_with_asset(asset_path: &str) -> Vec<u8> {
    let mut buf = Vec::new();
    {
        let cursor = std::io::Cursor::new(&mut buf);
        let mut zip = ZipWriter::new(cursor);
        let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);

        // Minimal resources.arsc — 12 bytes of zero-package data
        // (matches the `minimal_valid` fixture in apk_matrix).
        zip.start_file("resources.arsc", opts).unwrap();
        zip.write_all(&[0u8; 12]).unwrap();

        // Minimal AndroidManifest.xml — 8-byte AXML header so
        // Apk::parse stashes raw bytes (decode_manifest is not
        // exercised here; we only need the parser to enumerate
        // entries).
        zip.start_file("AndroidManifest.xml", opts).unwrap();
        zip.write_all(&[0x03, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00])
            .unwrap();

        // The target asset under test.
        zip.start_file(asset_path, opts).unwrap();
        zip.write_all(&build_packed_payload_blob()).unwrap();

        zip.finish().unwrap();
    }
    buf
}

/// Drive `Apk::parse` against synthesized bytes and return the parsed
/// Apk. Uses `tempfile` so the test never touches the working tree.
fn parse_synthesized_apk(bytes: &[u8]) -> Apk {
    let dir = tempfile::tempdir().unwrap();
    let apk_path = dir.path().join("input.apk");
    std::fs::write(&apk_path, bytes).unwrap();
    Apk::parse(&apk_path).unwrap()
}

/// Assert the parser classified `asset_path` as `PackedPayload` —
/// without this, the suppression assertion is vacuous (would also pass
/// if the entropy classifier silently changed shape).
fn assert_packed_payload_seen(apk: &Apk, asset_path: &str) {
    let pattern = apk
        .asset_entropy
        .iter()
        .find(|a| a.name.ends_with(asset_path))
        .map(|a| a.pattern);
    assert_eq!(
        pattern,
        Some(droidsaw_apk::EntropyPattern::PackedPayload),
        "fixture invariant failed: {asset_path} must classify as PackedPayload \
         (else the FP-suppression test is vacuous)"
    );
}

/// Count `PACKED_ASSET` findings emitted by `audit_asset_entropy`.
fn count_packed_asset_findings(apk: &Apk) -> usize {
    apk.audit_asset_entropy()
        .iter()
        .filter(|f| f.id == "PACKED_ASSET")
        .count()
}

// -------------------------------------------------------------------
// Allowlist matches — must yield zero PACKED_ASSET findings.
// -------------------------------------------------------------------

#[test]
fn airbnb_lava_animation_does_not_emit_packed_asset() {
    let asset = "assets/animations/welcome.lava";
    let apk = parse_synthesized_apk(&synth_apk_with_asset(asset));
    assert_packed_payload_seen(&apk, asset);
    assert_eq!(
        count_packed_asset_findings(&apk),
        0,
        "Airbnb Lava animation must be suppressed by \
         is_known_benign_packed_payload_shape"
    );
}

#[test]
fn bouncycastle_picnic_l1_does_not_emit_packed_asset() {
    let asset = "org/bouncycastle/pqc/crypto/picnic/lowmcL1.bin.properties";
    let apk = parse_synthesized_apk(&synth_apk_with_asset(asset));
    assert_packed_payload_seen(&apk, asset);
    assert_eq!(count_packed_asset_findings(&apk), 0);
}

#[test]
fn bouncycastle_picnic_l3_does_not_emit_packed_asset() {
    let asset = "org/bouncycastle/pqc/crypto/picnic/lowmcL3.bin.properties";
    let apk = parse_synthesized_apk(&synth_apk_with_asset(asset));
    assert_packed_payload_seen(&apk, asset);
    assert_eq!(count_packed_asset_findings(&apk), 0);
}

#[test]
fn bouncycastle_picnic_l5_does_not_emit_packed_asset() {
    let asset = "org/bouncycastle/pqc/crypto/picnic/lowmcL5.bin.properties";
    let apk = parse_synthesized_apk(&synth_apk_with_asset(asset));
    assert_packed_payload_seen(&apk, asset);
    assert_eq!(count_packed_asset_findings(&apk), 0);
}

// -------------------------------------------------------------------
// Negative control — non-allowlisted shape MUST still surface.
// -------------------------------------------------------------------

#[test]
fn packer_shape_outside_allowlist_still_emits_packed_asset() {
    // `.opaque` is not in `is_expected_high_entropy` nor in
    // `is_known_benign_packed_payload_shape`. With the same byte layout
    // as the suppressed fixtures, the audit must emit exactly one
    // PACKED_ASSET finding — this is the regression guard against the
    // allowlist accidentally widening to swallow real packer evidence.
    let asset = "assets/payload.opaque";
    let apk = parse_synthesized_apk(&synth_apk_with_asset(asset));
    assert_packed_payload_seen(&apk, asset);
    assert_eq!(
        count_packed_asset_findings(&apk),
        1,
        "non-allowlisted PackedPayload asset must still surface"
    );
}
