#![no_main]

// Invariant 1 (panic-freedom): every entry point in the v4 verify pipeline
// — sidecar parser, Merkle-tree walker, signed_data reconstruction,
// attach + findings emission — must return typed errors or skip silently
// on arbitrary attacker-controlled input, never panic.
//
// Pipeline phases exercised:
//
//   V4Signature::parse(sidecar_bytes)            (existing)
//   V4Signature::build_signed_data(file_size)    (Phase 1.5b)
//   compute_fsverity_merkle_root(apk_content, salt, block_size) (Phase 1)
//   SigningInfo::attach_v4_sidecar(sidecar, apk) (Phase 2)
//   SigningInfo::security_findings_at(now)       (Phases 2b + 3 emit path)
//
// Adversarial inputs include: truncated headers, length prefixes that
// exceed remaining buffer, signing_info length-prefix overrun, hash
// algorithm / block size outside the AOSP-mandated values (1 / 12),
// pathological salt lengths, large file_size values.
//
// Invariant 2 (determinism): calling V4Signature::parse twice with
// identical bytes must produce the same is_ok discriminant.
//
// Input shape:
//   u16 LE sidecar_len; sidecar_bytes[sidecar_len]; apk_content[..]
// where `apk_content` is the remainder of the fuzzer-supplied buffer.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Phase A: parser-only coverage (preserved from the original target).
    let r1 = droidsaw_apk::v4_sidecar::V4Signature::parse(data);
    let r2 = droidsaw_apk::v4_sidecar::V4Signature::parse(data);
    assert_eq!(
        r1.is_ok(),
        r2.is_ok(),
        "V4Signature::parse is non-deterministic: r1.is_ok()={} r2.is_ok()={}",
        r1.is_ok(),
        r2.is_ok(),
    );

    // Phase B: full-pipeline coverage. Split the input into (sidecar, apk)
    // via a 2-byte LE length prefix; fall back to all-as-sidecar / empty-apk
    // when the input is too short to carry a meaningful split.
    let (sidecar, apk_content) = if data.len() >= 2 {
        let len = u16::from_le_bytes([data[0], data[1]]) as usize;
        let body = &data[2..];
        let sidecar_len = len.min(body.len());
        (&body[..sidecar_len], &body[sidecar_len..])
    } else {
        (data, &[][..])
    };

    // Direct walker probes — surface panics even when the sidecar parse fails.
    let _ = droidsaw_apk::v4_merkle::compute_fsverity_merkle_root(
        std::io::Cursor::new(apk_content),
        &[],
        4096,
    );
    // Exercise the salt-padding path with a non-empty salt drawn from the
    // first few bytes of the apk_content slice.
    let salt_len = (apk_content.len()).min(8);
    let _ = droidsaw_apk::v4_merkle::compute_fsverity_merkle_root(
        std::io::Cursor::new(apk_content),
        &apk_content[..salt_len],
        4096,
    );

    // Sidecar + full verify path through attach + findings emission.
    if let Ok(sig) = droidsaw_apk::v4_sidecar::V4Signature::parse(sidecar) {
        let _ = sig.build_signed_data(apk_content.len() as u64);
        let _ = sig.build_signed_data(0);
        let _ = sig.build_signed_data(u64::MAX);
    }

    let mut info = droidsaw_apk::signing::SigningInfo::default();
    let _ = info.attach_v4_sidecar(sidecar, apk_content);
    // Drive the findings pass — covers V4_MERKLE_ROOT_*, V4_SIGNATURE_*,
    // V4_APK_DIGEST_*, V4_UNSUPPORTED_BLOCK_SIZE, V4_WEAK_HASH_ALGO emit
    // paths. The clock value is fixed so the findings result stays
    // deterministic.
    let now = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1700000000);
    let _ = info.security_findings_at(now);
});
