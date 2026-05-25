#![no_main]

// SBOM Stream E — fuzz the obfuscation-fallback string-pool scan helpers
// (`find_version_near_anchor` + `extract_version`). These walk arbitrary
// DEX-string-derived byte data through ASCII-byte case-insensitive search
// + version-shape extraction; the surface is exactly the kind that hides
// alignment / boundary defects.
//
// Invariants:
//
// 1. **Panic-freedom.** For any (haystack, anchor) pair the helpers
//    return `None` or `Some(version)`; they never panic, never overflow
//    a slice, never index out of bounds.
//
// 2. **Verbatim-substring.** When `Some(version)` is returned, the
//    returned bytes appear verbatim somewhere inside `haystack` —
//    catches the case-fold-vs-byte-offset alignment hazard by
//    construction (a misaligned slice would invent bytes that aren't
//    in the source).
//
// 3. **Version-shape.** Returned versions match the `MAJOR.MINOR(.PATCH)`
//    grammar enforced by `is_version_shaped` — catches partial-walk
//    regressions where the digit walk terminates early.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Split fuzz input: first byte = anchor length (capped at 32),
    // followed by anchor bytes, then haystack bytes. Anchor must be
    // ASCII for the public API; we mask off the high bit on each
    // anchor byte to keep more of the input fuzz-corpus useful.
    let Some((&len_byte, rest)) = data.split_first() else {
        return;
    };
    let anchor_len = (len_byte as usize) & 0x1F; // cap at 31
    if rest.len() < anchor_len {
        return;
    }
    let (anchor_bytes, haystack_bytes) = rest.split_at(anchor_len);
    let ascii_anchor: Vec<u8> = anchor_bytes
        .iter()
        .map(|b| b & 0x7F)
        .filter(|b| b.is_ascii_graphic())
        .collect();
    let Ok(anchor) = std::str::from_utf8(&ascii_anchor) else {
        return;
    };
    let Ok(haystack) = std::str::from_utf8(haystack_bytes) else {
        return;
    };
    if anchor.is_empty() {
        return;
    }

    let result = droidsaw_apk::dex_sdk_versions::test_only_find_version_near_anchor(
        haystack, anchor,
    );

    if let Some(version) = result {
        assert!(
            haystack.contains(version.as_str()),
            "invariant 2 violated: returned version {version:?} not a verbatim \
             substring of haystack {haystack:?} (anchor {anchor:?}) \u{2014} \
             alignment defect",
        );
        let mut segments: u32 = 0;
        let mut i = 0;
        let bytes = version.as_bytes();
        loop {
            let start = i;
            while bytes.get(i).copied().is_some_and(|b| b.is_ascii_digit()) {
                i += 1;
            }
            assert!(i > start, "non-digit segment in returned version {version:?}");
            segments += 1;
            if bytes.get(i).copied() == Some(b'.') {
                i += 1;
                continue;
            }
            break;
        }
        assert!(
            segments >= 2,
            "invariant 3 violated: returned version {version:?} has fewer \
             than 2 numeric segments",
        );
    }
});
