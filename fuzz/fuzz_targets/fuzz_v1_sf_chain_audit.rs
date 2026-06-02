#![no_main]

// Detection-invariant target on the v1 `.SF` -> `MANIFEST.MF` chain audit
// at `droidsaw_apk::apk::__fuzz_audit_v1_sf_chain` (the same
// `audit_sf_chain` production path the `Apk` method delegates to).
//
// The existing `fuzz_signing_sf` target asserts PARSER invariants
// (panic-freedom, length-bound, range-bound, determinism) but never
// exercises the AUDIT's detection invariant. A refactor that silently
// inverts the chain-link-1 comparator (`!=` -> `==`) or flips the emitted
// severity would pass parser-only fuzzing while breaking the load-bearing
// crypto-bypass detection. This target closes that gap.
//
// Input format: split the libfuzzer corpus byte-stream across the
// MANIFEST.MF bytes and the .SF bytes via a 16-bit length prefix.
//   data[0..2]            = mf_len (u16, little-endian)
//   data[2..2+mf_len]     = MANIFEST.MF bytes
//   data[2+mf_len..]      = .SF bytes
//
// Invariant 1 (panic-freedom): the audit path returns on any input.
//
// Invariant 2 (detection): when the .SF declares a
// `SHA-256-Digest-Manifest` (chain link 1 is guarded by `if let Some`)
// and that declared digest does not equal `SHA-256(MANIFEST.MF)`, the
// audit MUST emit at least one Critical-severity Finding with id
// `V1_SF_MANIFEST_DIGEST_MISMATCH`. This is the comparator-inversion
// ratchet.
//
// Invariant 3 (no-false-positive on the link): when the declared digest
// equals `SHA-256(MANIFEST.MF)`, the audit MUST NOT emit
// `V1_SF_MANIFEST_DIGEST_MISMATCH` (the whole-MF link is intact). Other
// findings (per-stanza, missing-from-SF) may still fire — only the
// chain-link-1 mismatch id is constrained.

use droidsaw_apk::apk::__fuzz_audit_v1_sf_chain;
use droidsaw_apk::manifest::Severity;
use libfuzzer_sys::fuzz_target;
use sha2::{Digest, Sha256};

fuzz_target!(|data: &[u8]| {
    let (mf_bytes, sf_bytes) = if let Some(prefix) = data.get(..2) {
        let mf_len = u16::from_le_bytes([prefix[0], prefix[1]]) as usize;
        match data.get(2..2 + mf_len) {
            Some(mf) => {
                let sf = data.get(2 + mf_len..).unwrap_or(&[]);
                (mf, sf)
            }
            None => return,
        }
    } else {
        (data, &[][..])
    };

    // Invariant 1: never panics on arbitrary bytes.
    let findings = __fuzz_audit_v1_sf_chain(sf_bytes, mf_bytes);

    let mismatch_fired = findings
        .iter()
        .any(|f| f.id == "V1_SF_MANIFEST_DIGEST_MISMATCH");

    // Re-parse the .SF independently to learn whether chain link 1 is even
    // engaged (the audit guards the comparison on a declared digest).
    let (sf, _had_lossy) = droidsaw_apk::signing_sf::parse(sf_bytes);
    if let Some(declared) = sf.sha256_digest_manifest.as_ref() {
        let actual = Sha256::digest(mf_bytes);
        let links_match = actual.as_slice() == declared.as_slice();

        if links_match {
            // Invariant 3: intact link must not raise the mismatch.
            assert!(
                !mismatch_fired,
                "V1_SF_MANIFEST_DIGEST_MISMATCH fired despite SHA-256(MANIFEST.MF) == declared digest"
            );
        } else {
            // Invariant 2: broken link must raise a Critical mismatch.
            assert!(
                mismatch_fired,
                "declared SHA-256-Digest-Manifest != SHA-256(MANIFEST.MF) but no V1_SF_MANIFEST_DIGEST_MISMATCH emitted"
            );
            let f = findings
                .iter()
                .find(|f| f.id == "V1_SF_MANIFEST_DIGEST_MISMATCH")
                .expect("mismatch finding present");
            assert_eq!(
                f.severity,
                Severity::Critical,
                "V1_SF_MANIFEST_DIGEST_MISMATCH must be Critical severity"
            );
        }
    } else {
        // No declared digest: chain link 1 is not engaged, so the mismatch
        // id must never appear from this path.
        assert!(
            !mismatch_fired,
            "V1_SF_MANIFEST_DIGEST_MISMATCH fired with no declared SHA-256-Digest-Manifest"
        );
    }
});
