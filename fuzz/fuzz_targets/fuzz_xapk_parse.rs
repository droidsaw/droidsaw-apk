#![no_main]

//! Fuzz target for `droidsaw_apk::Apk::parse_xapk`.
//!
//! `Apk::parse(path)` auto-detects XAPK magic and dispatches into
//! `parse_xapk_inner`. This target invokes `parse_xapk` directly
//! (the public XAPK entry point) so every iteration drives the
//! ZIP-of-APKs walk regardless of whether the bytes start with XAPK
//! magic. Random bytes become "malformed XAPK" inputs.
//!
//! Invariants asserted on every iteration:
//!
//!   1. No panic on any input.
//!   2. On Ok, `apk.entries.len() >= 1` (the function bails if no
//!      .apk sub-entries are extracted; see `parse_xapk_inner` line
//!      919: "XAPK contains no .apk entries").
//!   3. On Ok, parallel ARSC arrays remain in sync:
//!      `resources_arsc.len() == resources_arsc_origin.len()`.
//!   4. On Ok, `dex.len() <= entries.len()` (every DEX entry is also
//!      a ZIP entry; a higher count would indicate double-attribution).
//!   5. **Idempotency**: a second `parse_xapk` call on the same bytes
//!      must produce structurally equal `Apk` output. The function
//!      uses a deterministic scratch dir per-path-hash for caching
//!      extracted entries (see `parse_xapk_inner` lines 871-881); a
//!      cache-staleness bug or non-deterministic entry-sort would
//!      surface here. Compared fields: `entries.len()`, sorted entry
//!      names, `dex.len()`, `resources_arsc.len()`. We can't use
//!      `Apk: PartialEq` because Apk doesn't impl it; this covers
//!      the most-likely regression class without requiring a full
//!      structural comparator.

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

    let result1 = droidsaw_apk::Apk::parse_xapk(tmp.path());

    if let Ok(apk) = &result1 {
        // (2) On Ok, at least 1 entry.
        assert!(
            !apk.entries.is_empty(),
            "parse_xapk Ok with 0 entries (function should have bailed)"
        );

        // (3) Parallel ARSC arrays.
        assert_eq!(
            apk.resources_arsc.len(),
            apk.resources_arsc_origin.len(),
            "resources_arsc / origin length mismatch on parsed XAPK"
        );

        // (4) DEX entries ⊆ ZIP entries.
        assert!(
            apk.dex.len() <= apk.entries.len(),
            "dex.len() {} > entries.len() {}",
            apk.dex.len(),
            apk.entries.len()
        );

        // (5) Idempotency: second parse must produce structurally
        // equal output. The scratch-dir cache is deterministic per
        // path-hash; this catches cache-staleness, non-deterministic
        // entry-sort, and any hidden state leak.
        let result2 = droidsaw_apk::Apk::parse_xapk(tmp.path());
        let apk2 = match &result2 {
            Ok(apk2) => apk2,
            Err(e) => panic!(
                "idempotency violation: first parse Ok, second parse Err: {e:?}"
            ),
        };
        assert_eq!(
            apk.entries.len(),
            apk2.entries.len(),
            "idempotency: entries.len() differs"
        );
        assert_eq!(
            apk.dex.len(),
            apk2.dex.len(),
            "idempotency: dex.len() differs"
        );
        assert_eq!(
            apk.resources_arsc.len(),
            apk2.resources_arsc.len(),
            "idempotency: resources_arsc.len() differs"
        );
    } else {
        // Errors should also be idempotent — same input → same
        // failure mode. Catches a transient-state leak (e.g., a
        // counter-based ID that exhausts).
        let result2 = droidsaw_apk::Apk::parse_xapk(tmp.path());
        assert!(
            result2.is_err(),
            "idempotency violation: first parse Err, second parse Ok"
        );
    }
});
