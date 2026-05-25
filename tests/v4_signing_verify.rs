//! v4 `.idsig` sidecar full verification tests (Merkle root + signature).
//!
//! Gap-closure for the v4 path: droidsaw parsed the `.idsig` sidecar and
//! cross-checked `apk_digest` against the v3 signer's content digest, but
//! did NOT compute the fs-verity Merkle root over APK content and did NOT
//! verify the sidecar's own signature under its embedded pubkey. AOSP
//! mandates both for honest v4 verification.
//!
//! These tests synthesize a real v4-signed APK via the apksigner provisioned
//! on the dev box, then exercise four variants:
//!
//! - clean              → `V4_MERKLE_ROOT_VERIFIED` + `V4_SIGNATURE_VERIFIED` fire
//! - apk_digest tampered → `V4_APK_DIGEST_MISMATCH` fires (regression coverage)
//! - APK content tampered → `V4_MERKLE_ROOT_MISMATCH` fires (Merkle root validation)
//! - signature tampered  → `V4_SIGNATURE_INVALID` fires (signature validation)
//!
//! ## Skip discipline
//!
//! Tests are skipped (not failed) if `apksigner` or `keytool` is unavailable.
//! On the dev box both are at `/opt/homebrew/share/android-commandlinetools/...`
//! and `/usr/bin/keytool`; CI without an Android SDK is silently skipped.

#![allow(
    clippy::cast_possible_truncation,
    clippy::indexing_slicing,
    reason = "Test fixture synthesis + byte-patching against known-size apksigner output."
)]

use droidsaw_apk::apk::Apk;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

const APKSIGNER: &str =
    "/opt/homebrew/share/android-commandlinetools/build-tools/35.0.0/apksigner";
const KEYTOOL: &str = "/usr/bin/keytool";
const KEYSTORE_PASS: &str = "android";

/// Stable directory under `$CARGO_TARGET_TMPDIR` to cache the apksigner
/// keystore + base unsigned APK across test invocations. Cuts re-run time
/// from ~5s (keytool generation) to ~1s.
fn cache_dir() -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("v4-signing-verify-cache");
    std::fs::create_dir_all(&dir).expect("mkdir cache");
    dir
}

/// Per-test scratch directory; unique per test name so parallel runs don't
/// race on patch operations.
fn scratch_dir(test_name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("v4-signing-verify-scratch")
        .join(test_name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir scratch");
    dir
}

/// Skip-or-run guard: returns true if both `apksigner` and `keytool` are
/// available. Prints a skip line (visible under `cargo test -- --nocapture`)
/// when they aren't; the test then returns early without failing.
fn tools_available() -> bool {
    let apksigner_ok = Path::new(APKSIGNER).is_file();
    let keytool_ok = Path::new(KEYTOOL).is_file();
    if !apksigner_ok {
        eprintln!("v4-signing-verify: SKIP — apksigner not found at {APKSIGNER}");
    }
    if !keytool_ok {
        eprintln!("v4-signing-verify: SKIP — keytool not found at {KEYTOOL}");
    }
    apksigner_ok && keytool_ok
}

/// Minimal DEX header (matches `tests/fixture_ratchet.rs::dex_minimal_header`).
fn dex_minimal_header() -> Vec<u8> {
    let mut header = vec![0u8; 0x70];
    header[0..8].copy_from_slice(b"dex\n035\0");
    header
}

/// Build the minimal unsigned APK that apksigner will sign with v3 + v4.
/// One classes.dex entry; no AndroidManifest required (apksigner signs the
/// ZIP, doesn't validate Android-app structure).
fn build_unsigned_apk(path: &Path) {
    let file = std::fs::File::create(path).expect("create unsigned apk");
    let mut zw = ZipWriter::new(file);
    let opts: SimpleFileOptions =
        SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    zw.start_file("classes.dex", opts).expect("zip start");
    zw.write_all(&dex_minimal_header()).expect("zip write");
    zw.finish().expect("zip finish");
}

/// Generate the keystore via keytool. Idempotent (skips if cached file exists).
fn ensure_keystore(keystore: &Path) {
    if keystore.exists() {
        return;
    }
    let status = Command::new(KEYTOOL)
        .args([
            "-genkeypair",
            "-keystore",
        ])
        .arg(keystore)
        .args([
            "-alias",
            "v4test",
            "-keyalg",
            "RSA",
            "-keysize",
            "2048",
            "-validity",
            "1",
            "-dname",
            "CN=v4-merkle-test,OU=droidsaw,O=droidsaw,L=Test,S=Test,C=US",
            "-storepass",
            KEYSTORE_PASS,
            "-keypass",
            KEYSTORE_PASS,
        ])
        .status()
        .expect("run keytool");
    assert!(status.success(), "keytool genkeypair failed");
}

/// Sign `unsigned_apk` with apksigner; produces `signed_apk` + `signed_apk.idsig`.
fn sign_with_v4(keystore: &Path, unsigned_apk: &Path, signed_apk: &Path) {
    let status = Command::new(APKSIGNER)
        .arg("sign")
        .arg("--ks")
        .arg(keystore)
        .args([
            "--ks-pass",
            &format!("pass:{KEYSTORE_PASS}"),
            "--key-pass",
            &format!("pass:{KEYSTORE_PASS}"),
            "--ks-key-alias",
            "v4test",
            "--min-sdk-version",
            "30",
            "--v1-signing-enabled",
            "false",
            "--v2-signing-enabled",
            "false",
            "--v3-signing-enabled",
            "true",
            "--v4-signing-enabled",
            "true",
            "--out",
        ])
        .arg(signed_apk)
        .arg(unsigned_apk)
        .status()
        .expect("run apksigner");
    assert!(status.success(), "apksigner sign failed");
}

/// Build the clean v4-signed APK pair (apk + idsig) into `out_dir`. Returns
/// paths to (apk, idsig). The keystore + unsigned base are cached across
/// test runs; the apksigner pass runs once per (cache_dir + test_name) tuple.
fn build_clean_pair(test_name: &str) -> Option<(PathBuf, PathBuf)> {
    if !tools_available() {
        return None;
    }
    let cache = cache_dir();
    let keystore = cache.join("v4test.jks");
    ensure_keystore(&keystore);

    let scratch = scratch_dir(test_name);
    let unsigned = scratch.join("unsigned.apk");
    let signed = scratch.join("signed.apk");
    let idsig = scratch.join("signed.apk.idsig");
    build_unsigned_apk(&unsigned);
    sign_with_v4(&keystore, &unsigned, &signed);
    assert!(signed.is_file(), "apksigner produced signed.apk");
    assert!(idsig.is_file(), "apksigner produced signed.apk.idsig");
    Some((signed, idsig))
}

/// Collect finding IDs from the SigningInfo emitted by `apk_path`.
fn finding_ids(apk_path: &Path) -> Vec<String> {
    findings_for(apk_path).into_iter().map(|f| f.id).collect()
}

fn findings_for(apk_path: &Path) -> Vec<droidsaw_apk::Finding> {
    let apk = Apk::parse(apk_path).expect("Apk::parse");
    let info = apk.signing_info().expect("signing_info");
    info.security_findings_at(std::time::SystemTime::now())
}

/// Lowercase hex encoder mirroring `signing::hex_or_empty` (private to the
/// signing module). Used to compare against the `observed` / `expected`
/// fields the finding carries.
fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn clean_v4_signed_apk_fires_merkle_verified_and_signature_verified() {
    let Some((apk, _idsig)) = build_clean_pair("clean") else {
        return; // tools missing, skip
    };
    let ids = finding_ids(&apk);
    assert!(
        ids.contains(&"V4_SIDECAR_PRESENT".to_string()),
        "got: {ids:?}"
    );
    assert!(
        ids.contains(&"V4_APK_DIGEST_MATCHES_V3".to_string()),
        "got: {ids:?}"
    );
    assert!(
        ids.contains(&"V4_MERKLE_ROOT_VERIFIED".to_string()),
        "V4 Merkle root must verify for a clean apksigner-signed APK, got: {ids:?}"
    );
    assert!(
        ids.contains(&"V4_SIGNATURE_VERIFIED".to_string()),
        "V4 sidecar signature must verify for a clean apksigner-signed APK, got: {ids:?}"
    );
    assert!(!ids.contains(&"V4_MERKLE_ROOT_MISMATCH".to_string()));
    assert!(!ids.contains(&"V4_SIGNATURE_INVALID".to_string()));
    assert!(!ids.contains(&"V4_APK_DIGEST_MISMATCH".to_string()));
}

#[test]
fn tampered_apk_content_fires_merkle_root_mismatch() {
    let Some((apk, _idsig)) = build_clean_pair("content-tamper") else {
        return;
    };
    // Patch a single byte of APK content (well inside the compressed
    // classes.dex payload, past the ZIP local file header). This tampers
    // the fs-verity Merkle root but does NOT touch the signing block or
    // sidecar. The v3 signing block is also invalidated (surfaces as
    // V3_DIGEST_MISMATCH or similar), but this test locks down the
    // V4 Merkle root mismatch detection.
    let mut bytes = std::fs::read(&apk).expect("read apk");
    let patch_off = 64;
    assert!(patch_off < bytes.len(), "apk too small to patch");
    bytes[patch_off] ^= 0xFF;
    std::fs::write(&apk, &bytes).expect("write tampered apk");

    let findings = findings_for(&apk);
    let mismatch = findings
        .iter()
        .find(|f| f.id == "V4_MERKLE_ROOT_MISMATCH")
        .unwrap_or_else(|| panic!(
            "APK content tamper must surface V4_MERKLE_ROOT_MISMATCH, got: {:?}",
            findings.iter().map(|f| f.id.as_str()).collect::<Vec<_>>()
        ));
    assert!(!findings.iter().any(|f| f.id == "V4_MERKLE_ROOT_VERIFIED"));

    // Format-shape ratchet: observed / expected must be 64-char lowercase
    // hex strings (the SHA-256 output encoding the operator sees), and
    // they must differ (the tamper caused the mismatch).
    let observed = mismatch
        .observed
        .as_deref()
        .expect("V4_MERKLE_ROOT_MISMATCH must carry .observed");
    let expected_hex = mismatch
        .expected
        .as_deref()
        .expect("V4_MERKLE_ROOT_MISMATCH must carry .expected");
    assert_eq!(observed.len(), 64, "observed must be 64 hex chars (SHA-256)");
    assert_eq!(expected_hex.len(), 64, "expected must be 64 hex chars (SHA-256)");
    assert!(
        observed.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
        "observed must be lowercase hex"
    );
    assert!(
        expected_hex.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
        "expected must be lowercase hex"
    );
    assert_ne!(observed, expected_hex, "tamper must produce divergent roots");

    // Gauge anchor (independent re-verification REQUIRED): independently re-compute the
    // Merkle root over the patched APK bytes using the same fs-verity walker
    // the production attach path uses, and assert the finding's `observed`
    // matches byte-for-byte. This proves the walker actually walked the
    // patched bytes — a refactor that hardcoded any 64-char hex string in
    // `observed` would pass the format-shape check above but fail this
    // gauge-anchored check.
    //
    // Salt: apksigner-generated v4 sidecars use empty salt (`salt = null`
    // per AOSP spec; HashingInfo.salt = []). Block size: 4096 (the only
    // value AOSP v4 currently standardizes, gated by attach_v4_sidecar's
    // `log2_block_size == 12` check).
    let patched_bytes = std::fs::read(&apk).expect("re-read tampered apk");
    let independently_computed = droidsaw_apk::v4_merkle::compute_fsverity_merkle_root(
        std::io::Cursor::new(&patched_bytes),
        &[],
        4096,
    )
    .expect("independent Merkle compute over patched bytes");
    assert_eq!(
        observed,
        hex_lower(&independently_computed),
        "GAUGE ANCHOR: V4_MERKLE_ROOT_MISMATCH.observed must equal the Merkle root \
         independently computed over the patched APK bytes — proves the walker \
         actually walked the patched content"
    );
}

/// Locate the absolute byte offset of the `signature` payload inside the
/// .idsig sidecar. Computes from the on-disk layout (not from a parsed
/// struct's field copies). Returns `None` on layout anomaly.
///
/// Layout (all integers little-endian; per `src/v4_sidecar.rs`):
///
/// ```text
/// off 0..4   u32 version
/// off 4..8   u32 hashing_info_size = H
/// off 8..8+H hashing_info_body
/// off 8+H..12+H u32 signing_info_size = S
/// off 12+H..12+H+S signing_info_body:
///     LP(apk_digest), LP(certificate), LP(additional_data),
///     LP(public_key), u32 signature_algorithm_id, LP(signature)
/// off 12+H+S.. optional Merkle-tree tail (NOT signed)
/// ```
///
/// The `signature` payload sits at:
///   12 + H + (4+|apk_digest|) + (4+|cert|) + (4+|addl|) + (4+|pubkey|) + 4 + 4
fn locate_signature_payload_offset(idsig: &[u8]) -> Option<usize> {
    fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
        let slice = buf.get(off..off + 4)?;
        Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }
    let h = read_u32_le(idsig, 4)? as usize;
    let s_off = 8usize.checked_add(h)?;
    let _s = read_u32_le(idsig, s_off)?;
    let mut cursor = s_off.checked_add(4)?; // start of signing_info_body
    // Walk apk_digest, certificate, additional_data, public_key.
    for _ in 0..4 {
        let len = read_u32_le(idsig, cursor)? as usize;
        cursor = cursor.checked_add(4)?.checked_add(len)?;
    }
    // u32 signature_algorithm_id
    cursor = cursor.checked_add(4)?;
    // u32 signature_length (skip over the prefix to land on payload)
    cursor = cursor.checked_add(4)?;
    Some(cursor)
}

#[test]
fn tampered_sidecar_signature_fires_signature_invalid() {
    let Some((apk, idsig)) = build_clean_pair("sig-tamper") else {
        return;
    };
    let mut bytes = std::fs::read(&idsig).expect("read idsig");
    let sig_off = locate_signature_payload_offset(&bytes)
        .expect("signature offset computable from layout");
    // Patch a byte well inside the signature (offset +8 into payload). The
    // signature region is 256 bytes for RSA-2048; +8 is safely inside.
    let patch_off = sig_off
        .checked_add(8)
        .expect("patch offset");
    assert!(patch_off < bytes.len(), "idsig too small for signature region");
    bytes[patch_off] ^= 0xFF;
    std::fs::write(&idsig, &bytes).expect("write tampered idsig");

    let ids = finding_ids(&apk);
    // Accept INVALID or PUBKEY_UNDECODABLE — defensive: an off-by-one in
    // future apksigner layout changes might shift the patch into the
    // pubkey region.
    assert!(
        ids.contains(&"V4_SIGNATURE_INVALID".to_string())
            || ids.contains(&"V4_SIGNATURE_PUBKEY_UNDECODABLE".to_string()),
        "Sidecar signature tamper must surface V4_SIGNATURE_INVALID or PUBKEY_UNDECODABLE, got: {ids:?}"
    );
    assert!(!ids.contains(&"V4_SIGNATURE_VERIFIED".to_string()));
}

#[test]
fn tampered_sidecar_apk_digest_fires_digest_mismatch() {
    let Some((apk, idsig)) = build_clean_pair("digest-tamper") else {
        return;
    };
    // Patch the first byte of the apk_digest field. Layout inside
    // signing_info: LP(apk_digest) is the first LP field; its 4-byte
    // length prefix is at offset 0 of signing_info_body, then 32 bytes
    // of digest. signing_info_body begins at:
    //   4 (version) + 4 (hashing_info_size) + hashing_info_body_len
    //   + 4 (signing_info_size)
    // For apksigner-generated sidecars with SHA-256, salt=null:
    //   hashing_info_body = 4 (hash_algo) + 1 (log2) + 4 (salt_len=0)
    //                       + 4 (root_len=32) + 32 (root) = 45
    // So signing_info_body starts at 4 + 4 + 45 + 4 = 57, and the first
    // byte of the apk_digest payload is at 57 + 4 = 61.
    let mut bytes = std::fs::read(&idsig).expect("read idsig");
    let patch_off = 61;
    assert!(patch_off < bytes.len(), "idsig too small");
    bytes[patch_off] ^= 0xFF;
    std::fs::write(&idsig, &bytes).expect("write tampered idsig");

    let ids = finding_ids(&apk);
    assert!(
        ids.contains(&"V4_APK_DIGEST_MISMATCH".to_string()),
        "regression: apk_digest tamper must surface V4_APK_DIGEST_MISMATCH, got: {ids:?}"
    );
    assert!(!ids.contains(&"V4_APK_DIGEST_MATCHES_V3".to_string()));
}
