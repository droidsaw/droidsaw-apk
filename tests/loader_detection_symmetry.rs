//! Regression test for `mcp-loader-detection-symmetry`
//! (Hermes bundle path detection symmetry).
//!
//! Without the guard, `Apk::parse` only recognized `assets/index.android.bundle`
//! / `index.android.bundle` as Hermes bundle candidates. Apps shipping
//! HBC under non-canonical paths (e.g. `assets/index.bundle.hbc`) had
//! `apk.hbc = None` even though the audit-side asset scanner (via
//! `is_expected_high_entropy`'s `.bundle` / `.hbc` patterns) already
//! knew the broader naming.
//!
//! These tests synthesize minimal APKs with each naming variant and
//! assert `Apk::parse` populates `apk.hbc` whenever the entry carries
//! the Hermes magic — closing the load-vs-audit symmetry gap. Tests
//! are framed around path patterns, not specific apps observed in any
//! batch.

use std::io::Write;
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

const HERMES_MAGIC: [u8; 4] = [0xc6, 0x1f, 0xbc, 0x03];

/// Build a minimal Hermes-magic payload. The downstream parser would
/// reject this as truncated, but `Apk::parse` only sniffs the first
/// four bytes — that's what this regression pins.
fn hermes_magic_payload(extra_bytes: usize) -> Vec<u8> {
    let mut buf = Vec::with_capacity(4 + extra_bytes);
    buf.extend_from_slice(&HERMES_MAGIC);
    buf.extend(std::iter::repeat_n(0u8, extra_bytes));
    buf
}

fn write_apk_with_entry(test_tag: &str, name: &str, payload: &[u8]) -> std::path::PathBuf {
    // `test_tag` disambiguates tempfile paths across tests that share
    // the same in-zip entry name (e.g. canonical-with-magic vs
    // canonical-without-magic both write `assets/index.android.bundle`).
    // Without it, parallel test execution races on the same path.
    let pid = std::process::id();
    let safe_name = name.replace('/', "_");
    let path =
        std::env::temp_dir().join(format!("loader-symmetry-{pid}-{test_tag}-{safe_name}.apk"));
    let file = std::fs::File::create(&path).expect("create tempfile");
    let mut zw = ZipWriter::new(file);
    let opts: SimpleFileOptions =
        SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    zw.start_file(name, opts).expect("start entry");
    zw.write_all(payload).expect("write payload");
    zw.finish().expect("finalize zip");
    path
}

#[test]
fn dot_hbc_extension_under_assets_populates_apk_hbc() {
    // Path pattern: `assets/<file>.hbc`. Without the guard this returned
    // `apk.hbc = None` because the loader only matched the canonical
    // `index.android.bundle` name; with the guard the loader recognizes the
    // `.hbc` extension under `assets/` and magic-checks the payload.
    let payload = hermes_magic_payload(64);
    let path = write_apk_with_entry("dot_hbc_extension", "assets/index.bundle.hbc", &payload);

    let apk = droidsaw_apk::Apk::parse(&path).expect("Apk::parse must succeed");
    assert!(
        apk.hbc.is_some(),
        "loader must recognize `assets/<file>.hbc` paths as Hermes bundle when payload carries HERMES_MAGIC",
    );
    assert_eq!(
        apk.hbc.as_deref().map(|b| &b[0..4]),
        Some(&HERMES_MAGIC[..]),
        "stashed bytes must be the original magic-prefixed payload",
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn assets_dot_bundle_naming_populates_apk_hbc_when_hermes_magic_matches() {
    // Other Hermes-shaped naming under `assets/`: `assets/<file>.bundle`.
    let payload = hermes_magic_payload(32);
    let path = write_apk_with_entry("dot_bundle_magic", "assets/foo.bundle", &payload);

    let apk = droidsaw_apk::Apk::parse(&path).expect("Apk::parse must succeed");
    assert!(
        apk.hbc.is_some(),
        "loader must recognize `assets/<file>.bundle` as Hermes bundle when payload carries HERMES_MAGIC",
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn canonical_index_android_bundle_with_hermes_magic_still_populates_hbc() {
    // Baseline without the guard: canonical React Native naming
    // (`assets/index.android.bundle`). Confirm the canonical name path
    // is preserved by the widening — no regression on the existing
    // happy path.
    let payload = hermes_magic_payload(128);
    let path = write_apk_with_entry("canonical_magic", "assets/index.android.bundle", &payload);

    let apk = droidsaw_apk::Apk::parse(&path).expect("Apk::parse must succeed");
    assert!(
        apk.hbc.is_some(),
        "canonical RN bundle path must still populate apk.hbc"
    );
    assert!(
        apk.jsc_bundle.is_none(),
        "magic-matching payload must NOT be misclassified as JSC bundle"
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn canonical_name_without_hermes_magic_still_classifies_as_jsc_bundle() {
    // Baseline without the guard: canonical name + non-Hermes content =
    // `apk.jsc_bundle = Some(...)`. The widening must NOT change this.
    let mut payload = vec![
        b'/', b'/', b' ', b'J', b'S', b' ', b'b', b'u', b'n', b'd', b'l', b'e',
    ];
    payload.extend(std::iter::repeat_n(0u8, 64));
    let path = write_apk_with_entry(
        "canonical_no_magic",
        "assets/index.android.bundle",
        &payload,
    );

    let apk = droidsaw_apk::Apk::parse(&path).expect("Apk::parse must succeed");
    assert!(
        apk.hbc.is_none(),
        "non-magic content must not populate apk.hbc"
    );
    assert!(
        apk.jsc_bundle.is_some(),
        "canonical RN naming + non-magic content must classify as JSC bundle",
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn non_canonical_dot_bundle_without_hermes_magic_silently_skipped() {
    // Widening JSC-classification to any
    // `.bundle`/`.hbc` file would generate false RN findings on
    // non-RN content (e.g., random vendor blobs that happen to carry
    // a `.bundle` suffix). Such files must be silently skipped — not
    // stashed as `jsc_bundle`.
    let mut payload = vec![0u8; 128];
    payload[0..4].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    let path = write_apk_with_entry("vendor_no_magic", "assets/vendor.bundle", &payload);

    let apk = droidsaw_apk::Apk::parse(&path).expect("Apk::parse must succeed");
    assert!(
        apk.hbc.is_none(),
        "non-magic non-canonical content must not populate apk.hbc"
    );
    assert!(
        apk.jsc_bundle.is_none(),
        "non-canonical naming + non-magic content must NOT classify as JSC bundle (would generate false RN finding)",
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn cross_surface_symmetry_dot_hbc_asset_not_double_classified_as_high_entropy() {
    // Cross-surface symmetry gate (the bug report's reported asymmetry):
    // without the guard, `assets/<file>.hbc` with HERMES_MAGIC fell through the
    // Hermes-bundle block (only canonical name matched) → was scanned
    // by the entropy-finding code → audit emitted a "high-entropy
    // unidentified asset" finding while load reported `apk.hbc = None`.
    // The two surfaces disagreed on the same file.
    //
    // With the guard: the file is recognized as a Hermes bundle, stashed in
    // `apk.hbc`, and `continue`s out of the loop before reaching the
    // entropy-scan block. Both surfaces agree: load sees HBC; audit
    // doesn't double-classify it as a packed/encrypted asset.
    //
    // Padded to the entropy-scan threshold (≥ 1024 bytes) so the test
    // would distinguish "scanner skipped because too small" from
    // "scanner didn't see it because Hermes branch consumed it".
    let payload = hermes_magic_payload(2048);
    let path = write_apk_with_entry("cross_surface", "assets/index.bundle.hbc", &payload);

    let apk = droidsaw_apk::Apk::parse(&path).expect("Apk::parse must succeed");
    assert!(apk.hbc.is_some(), "load surface: apk.hbc must be Some");
    let asset_names: Vec<&str> = apk.asset_entropy.iter().map(|a| a.name.as_str()).collect();
    assert!(
        !asset_names
            .iter()
            .any(|n| n.ends_with("assets/index.bundle.hbc")),
        "audit surface: the same `.hbc` file must NOT be double-classified \
         as a high-entropy asset; got asset_entropy = {asset_names:?}",
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn nested_assets_subdirectory_dot_bundle_is_not_a_candidate() {
    // The widening is restricted to direct children of `assets/`; a
    // `.bundle` deeper in the tree (e.g. `assets/sub/blob.bundle`)
    // is not a React Native bundle candidate per the predicate.
    let payload = hermes_magic_payload(32);
    let path = write_apk_with_entry("nested", "assets/sub/blob.bundle", &payload);

    let apk = droidsaw_apk::Apk::parse(&path).expect("Apk::parse must succeed");
    assert!(
        apk.hbc.is_none(),
        "nested `assets/sub/<file>.bundle` must not populate apk.hbc — direct children only",
    );
    let _ = std::fs::remove_file(&path);
}
