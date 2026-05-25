//! One-shot regenerator for `fuzz/corpus/fuzz_v4_sidecar/*.bin`.
//!
//! Runs the same apksigner workflow as `tests/v4_signing_verify.rs` to
//! produce 4 (sidecar, apk) artifact pairs covering the full v4 verify
//! pipeline's coverage branches:
//!
//! - `v4_clean.bin`           — every check verifies cleanly
//! - `v4_content_tamper.bin`  — `V4_MERKLE_ROOT_MISMATCH` path
//! - `v4_digest_tamper.bin`   — `V4_APK_DIGEST_MISMATCH` path
//! - `v4_signature_tamper.bin`— `V4_SIGNATURE_INVALID` path
//!
//! Each seed file is encoded as the `fuzz_v4_sidecar` harness expects:
//! `u16-LE-sidecar_len + sidecar_bytes + apk_bytes`.
//!
//! libFuzzer starts mutation-guided exploration from these structured
//! corners instead of from a cold near-empty corpus. Each seed
//! pre-exercises a distinct branch of the parse → walker →
//! build_signed_data → attach → findings emission pipeline.
//!
//! ## Run
//!
//! ```sh
//! cargo test --test regenerate_v4_fuzz_seeds -- --ignored regenerate
//! ```
//!
//! ## Non-determinism note
//!
//! apksigner output is not bit-exact across runs (the certificate
//! contains a notBefore timestamp drawn from the system clock; the
//! keystore caches across runs but the cert is regenerated each
//! keytool invocation). The seeds therefore are NOT byte-identical
//! across regenerator invocations and intentionally NOT committed
//! (the fuzz corpus dir tracks only `.gitkeep`, per the existing
//! convention for other targets). The regenerator is a "populate
//! the corpus once before fuzzing" tool, not a drift detector.
//!
//! Skipped silently if apksigner or keytool are not on the dev box
//! (matches the skip discipline in `tests/v4_signing_verify.rs`).

#![allow(
    clippy::cast_possible_truncation,
    reason = "Test fixture synthesis: sidecar lengths are bounded by AOSP MAX_SIGNING_INFOS_SIZE (7168 B), well under u16::MAX."
)]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

const APKSIGNER: &str =
    "/opt/homebrew/share/android-commandlinetools/build-tools/35.0.0/apksigner";
const KEYTOOL: &str = "/usr/bin/keytool";
const KEYSTORE_PASS: &str = "android";

fn tools_available() -> bool {
    Path::new(APKSIGNER).is_file() && Path::new(KEYTOOL).is_file()
}

fn cache_dir() -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("v4-fuzz-seed-cache");
    std::fs::create_dir_all(&dir).expect("mkdir cache");
    dir
}

fn corpus_dir() -> PathBuf {
    // CARGO_MANIFEST_DIR points at the crate root; fuzz/ is a sibling
    // of src/ within that dir.
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fuzz/corpus/fuzz_v4_sidecar")
}

fn dex_minimal_header() -> Vec<u8> {
    let mut header = vec![0u8; 0x70];
    header[0..8].copy_from_slice(b"dex\n035\0");
    header
}

fn build_unsigned_apk(path: &Path) {
    let file = std::fs::File::create(path).expect("create unsigned apk");
    let mut zw = ZipWriter::new(file);
    let opts: SimpleFileOptions =
        SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    zw.start_file("classes.dex", opts).expect("zip start");
    zw.write_all(&dex_minimal_header()).expect("zip write");
    zw.finish().expect("zip finish");
}

fn ensure_keystore(keystore: &Path) {
    if keystore.exists() {
        return;
    }
    let status = Command::new(KEYTOOL)
        .args(["-genkeypair", "-keystore"])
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

/// Build a fresh clean (apk, idsig) pair into `dir`. Returns the paths.
fn build_clean_pair(dir: &Path) -> (PathBuf, PathBuf) {
    let cache = cache_dir();
    let keystore = cache.join("v4test.jks");
    ensure_keystore(&keystore);

    std::fs::create_dir_all(dir).expect("mkdir variant dir");
    let unsigned = dir.join("unsigned.apk");
    let signed = dir.join("signed.apk");
    let idsig = dir.join("signed.apk.idsig");
    build_unsigned_apk(&unsigned);
    sign_with_v4(&keystore, &unsigned, &signed);
    assert!(signed.is_file());
    assert!(idsig.is_file());
    (signed, idsig)
}

/// Encode `(sidecar, apk)` as the `fuzz_v4_sidecar` harness input shape:
/// `u16 LE sidecar_len + sidecar + apk`.
fn encode_seed(sidecar: &[u8], apk: &[u8]) -> Vec<u8> {
    let len = u16::try_from(sidecar.len()).expect("sidecar fits in u16 (< 65536 bytes)");
    let mut out = Vec::with_capacity(2 + sidecar.len() + apk.len());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(sidecar);
    out.extend_from_slice(apk);
    out
}

/// Walk the on-disk .idsig layout to find the absolute byte offset of
/// the `signature` payload (for the signature-tamper variant). Mirrors
/// `tests/v4_signing_verify.rs::locate_signature_payload_offset`.
fn locate_signature_payload_offset(idsig: &[u8]) -> Option<usize> {
    fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
        let slice = buf.get(off..off + 4)?;
        Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }
    let h = read_u32_le(idsig, 4)? as usize;
    let s_off = 8usize.checked_add(h)?;
    let _s = read_u32_le(idsig, s_off)?;
    let mut cursor = s_off.checked_add(4)?;
    for _ in 0..4 {
        let len = read_u32_le(idsig, cursor)? as usize;
        cursor = cursor.checked_add(4)?.checked_add(len)?;
    }
    cursor = cursor.checked_add(4)?.checked_add(4)?;
    Some(cursor)
}

#[test]
#[ignore = "writes to fuzz/corpus/fuzz_v4_sidecar; run explicitly via `--ignored regenerate`"]
fn regenerate() {
    if !tools_available() {
        eprintln!(
            "regenerate_v4_fuzz_seeds: SKIP — apksigner or keytool not on dev box \
             ({APKSIGNER}, {KEYTOOL})"
        );
        return;
    }
    let scratch = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("v4-fuzz-seed-scratch");
    let _ = std::fs::remove_dir_all(&scratch);
    std::fs::create_dir_all(&scratch).expect("mkdir scratch");

    let dest = corpus_dir();
    std::fs::create_dir_all(&dest).expect("mkdir corpus");

    // Variant 1: clean — every check verifies. Drives the
    // V4_MERKLE_ROOT_VERIFIED + V4_SIGNATURE_VERIFIED happy paths.
    let clean_dir = scratch.join("clean");
    let (clean_apk, clean_idsig) = build_clean_pair(&clean_dir);
    let clean_apk_bytes = std::fs::read(&clean_apk).expect("read clean apk");
    let clean_idsig_bytes = std::fs::read(&clean_idsig).expect("read clean idsig");
    std::fs::write(
        dest.join("v4_clean.bin"),
        encode_seed(&clean_idsig_bytes, &clean_apk_bytes),
    )
    .expect("write clean seed");

    // Variant 2: APK content tamper — drives V4_MERKLE_ROOT_MISMATCH.
    // Patch a byte in the local file header region (well past the
    // ZIP signature, inside the compressed classes.dex payload).
    let content_dir = scratch.join("content-tamper");
    let (content_apk, content_idsig) = build_clean_pair(&content_dir);
    let mut content_apk_bytes = std::fs::read(&content_apk).expect("read content apk");
    content_apk_bytes[64] ^= 0xFF;
    let content_idsig_bytes = std::fs::read(&content_idsig).expect("read content idsig");
    std::fs::write(
        dest.join("v4_content_tamper.bin"),
        encode_seed(&content_idsig_bytes, &content_apk_bytes),
    )
    .expect("write content-tamper seed");

    // Variant 3: sidecar apk_digest tamper — drives V4_APK_DIGEST_MISMATCH.
    // Patch the first byte of the apk_digest field at offset 61 per the
    // synth_idsig layout (see tests/v4_signing_verify.rs for derivation).
    let digest_dir = scratch.join("digest-tamper");
    let (digest_apk, digest_idsig) = build_clean_pair(&digest_dir);
    let digest_apk_bytes = std::fs::read(&digest_apk).expect("read digest apk");
    let mut digest_idsig_bytes = std::fs::read(&digest_idsig).expect("read digest idsig");
    digest_idsig_bytes[61] ^= 0xFF;
    std::fs::write(
        dest.join("v4_digest_tamper.bin"),
        encode_seed(&digest_idsig_bytes, &digest_apk_bytes),
    )
    .expect("write digest-tamper seed");

    // Variant 4: sidecar signature tamper — drives V4_SIGNATURE_INVALID
    // (or V4_SIGNATURE_PUBKEY_UNDECODABLE if the patch lands in the
    // pubkey region). Locate the signature payload offset via the
    // on-disk LP layout, patch 8 bytes into the payload to stay safely
    // away from the LP prefix.
    let sig_dir = scratch.join("sig-tamper");
    let (sig_apk, sig_idsig) = build_clean_pair(&sig_dir);
    let sig_apk_bytes = std::fs::read(&sig_apk).expect("read sig apk");
    let mut sig_idsig_bytes = std::fs::read(&sig_idsig).expect("read sig idsig");
    let sig_payload_off = locate_signature_payload_offset(&sig_idsig_bytes)
        .expect("signature offset computable");
    let patch_off = sig_payload_off
        .checked_add(8)
        .expect("patch offset")
        .min(sig_idsig_bytes.len().saturating_sub(1));
    sig_idsig_bytes[patch_off] ^= 0xFF;
    std::fs::write(
        dest.join("v4_signature_tamper.bin"),
        encode_seed(&sig_idsig_bytes, &sig_apk_bytes),
    )
    .expect("write signature-tamper seed");

    println!(
        "wrote 4 v4_sidecar fuzz seeds to {} (clean + content-tamper + digest-tamper + signature-tamper)",
        dest.display()
    );
}
