#![no_main]

// Invariant 1 (panic-freedom): `Apk::parse(path)` never panics on arbitrary
// byte input. The top-level entry dispatches into the ZIP walk and from there
// into AXML / ARSC / signing / ELF / DEX / NSC / baseline-profile — so this
// target is the amplification-heavy cover for every sub-parser that
// `fuzz_binary_xml` / `fuzz_arsc` / `fuzz_signing_block` don't hit
// directly (ELF, NSC, baseline-profile, v4 sidecar, AAB, XAPK wrappers).
//
// `Apk::parse` takes a `&Path`, not `&[u8]`, so we stage the bytes in a
// `NamedTempFile` per iteration. The temp-file overhead is dwarfed by
// the downstream parse work for any non-trivial seed, and `tempfile`
// handles cleanup on drop (libFuzzer's in-process mode won't leak).
//
// Invariant 2 (structural — parallel ARSC arrays): `resources_arsc.len()`
// must equal `resources_arsc_origin.len()`. Both are populated in the same
// ZIP walk pass; a mismatch indicates a push skew bug that would cause
// mismatched origin attribution on the ARSC decode path.
//
// Invariant 3 (structural — dex bounded by entries): `dex.len()` is bounded
// by `entries.len()` because every DEX entry is first discovered as a ZIP
// entry. A dex count exceeding the entry count indicates double-counting.
//
// Invariant 4 (panic-freedom for audit classifier): `audit_asset_entropy()`
// consumes path strings from `asset_entropy`; must be panic-free on arbitrary
// ZIP entry names (covers `is_expo_content_addressable_asset` FP-suppression
// predicate — complaints #13 ENCRYPTED_ASSET).

use std::io::Write;

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(mut tmp) = tempfile::NamedTempFile::new() else {
        return;
    };
    if tmp.write_all(data).is_err() {
        return;
    }
    if tmp.flush().is_err() {
        return;
    }
    let Ok(apk) = droidsaw_apk::Apk::parse(tmp.path()) else {
        return;
    };

    // Invariant 2: parallel ARSC arrays.
    assert_eq!(
        apk.resources_arsc.len(),
        apk.resources_arsc_origin.len(),
        "Apk: resources_arsc.len() != resources_arsc_origin.len()",
    );

    // Invariant 3: dex count bounded by entries count.
    assert!(
        apk.dex.len() <= apk.entries.len(),
        "Apk: dex.len() ({}) > entries.len() ({})",
        apk.dex.len(),
        apk.entries.len(),
    );

    // Invariant 4: audit classifier panic-freedom.
    let _ = apk.audit_asset_entropy();
});
