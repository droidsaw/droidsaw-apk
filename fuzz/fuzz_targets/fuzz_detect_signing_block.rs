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
// Invariant 2 (structural — walk-advance length bound): the pair-walk records
// at most one ID per 8 input bytes. Duplicate IDs in `signing_block_ids` are
// NOT a bug: the block is an ID→value store and a repeated ID is an
// AOSP-tolerated, first-wins state that droidsaw surfaces as
// DUPLICATE_SIGNING_BLOCK_ID. A re-read of the same block is structurally
// impossible — the walk advances `pos += 8 + pair_size` (monotone, step ≥ 8)
// and is ceiling-bounded by `pos + 12 ≤ size_offset`, so every push is at a
// strictly-increasing offset. What this bound DOES ratchet: every walked pair
// consumes ≥ 8 bytes of the block and the block ⊆ `data`, so a correct walk
// yields ≤ `data.len() / 8` ids. A wrong-small-advance regression (e.g.
// advancing by a constant < 8, or re-using `pair_data_start`) re-reads earlier
// bytes, pushes more ids than the bound permits, and does NOT manifest as a
// libFuzzer hang — this assert is the only fuzz-layer signal for that class.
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

    // Invariant 2: walk-advance length bound. Every walked pair consumes ≥ 8
    // bytes of the block (`pos += 8 + pair_size`, `pair_size ≥ 0`) and the block
    // is a sub-slice of `data`, so a correct walk pushes ≤ `data.len() / 8` ids.
    // Duplicates are legal (first-wins, flagged as DUPLICATE_SIGNING_BLOCK_ID);
    // this bound trips a wrong-small-advance re-read regression that would not
    // hang. `data.len() / 8` is the sound floor; the tighter
    // `size_offset / 8 ≤ data.len() / 8` is not exposed in detection state.
    assert!(
        state.signing_block_ids.len() <= data.len() / 8,
        "detect_signing_block: {} signing_block_ids exceeds the data.len()/8 = {} \
         walk-advance bound — wrong-small-advance re-read regression",
        state.signing_block_ids.len(),
        data.len() / 8,
    );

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
