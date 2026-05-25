#![no_main]

// Invariant 1 (panic-freedom): `SigningInfo::detect_signing_block` parses an
// arbitrary APK-shaped byte sequence (EOCD scan + ZIP central-directory offset
// math + APK Signing Block magic + v2/v3/v4 pair-walk + size-narrow via
// TryFrom) and never panics on adversarial input. Covers the hot-path
// arithmetic surface (EOCD-tail `eocd_offset + 20` overflow guard,
// signing-block size narrowing, pair-size walk u64→usize narrowing).
//
// Adversarial inputs must produce zero detection state mutation on rejection
// paths (no v2_present / v3_present / v4_present false-flag) or graceful
// detection on well-formed signing blocks — never panic.
//
// Invariant 2 (structural — no duplicate signing_block IDs): every ID
// recorded in `signing_block_ids` is unique. A duplicate indicates the
// pair-walk looped over the same block twice, which is a parser logic bug.
//
// Invariant 3 (structural — v4 implies v2 or v3): if `v4_present` is true,
// at least one of `v2_present` or `v3_present` must also be true. A v4 idsig
// without an inner v2/v3 block is an impossible APK state from the detect
// path (v4 is a sidecar attached via `attach_v4_sidecar`, not detected here).
// This invariant guards against detect path flag confusion.
//
// Invariant 4 (detector — Janus DEX-prefix detection): if the input begins
// with the DEX magic `dex\n`, `dex_prefix_detected` must be set. Ratchet for
// the JANUS_DEX_PREFIX (CVE-2017-13156) detector — a silent regression that
// shifts the comparison offset or skips the check would otherwise pass every
// other invariant here.
//
// Invariant 5 (head/tail size mismatch → walk aborted): a signing block whose
// head and tail `size_of_block` fields disagree is rejected by AOSP; droidsaw
// must not report `vN_present` on such a block. Ratchet against a regression
// that re-enables the pair walk on a malformed block layout.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut state = droidsaw_apk::signing::SigningInfo::default();
    state.detect_signing_block(data);

    // Invariant 2: no duplicate signing_block_ids.
    let ids = &state.signing_block_ids;
    let mut seen = std::collections::HashSet::new();
    for &id in ids {
        assert!(
            seen.insert(id),
            "detect_signing_block: duplicate signing_block_id {id:#010x}",
        );
    }

    // Invariant 3: v4_present → v2_present || v3_present.
    if state.v4_present {
        assert!(
            state.v2_present || state.v3_present,
            "detect_signing_block: v4_present=true but v2_present=false and v3_present=false",
        );
    }

    // Invariant 4: dex\n prefix → dex_prefix_detected.
    if data.get(..4) == Some(b"dex\n") {
        assert!(
            state.dex_prefix_detected,
            "detect_signing_block: dex\\n prefix at offset 0 must set dex_prefix_detected",
        );
    }

    // Invariant 5: head/tail size_of_block mismatch → no vN_present.
    if let (Some(head), Some(tail)) =
        (state.signing_block_size_head, state.signing_block_size_tail)
    {
        if head != tail {
            assert!(
                !state.v2_present && !state.v3_present,
                "detect_signing_block: vN_present after head/tail mismatch (head={head}, tail={tail})",
            );
        }
    }
});
