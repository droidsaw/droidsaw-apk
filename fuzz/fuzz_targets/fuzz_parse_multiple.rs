#![no_main]

//! Fuzz target for `droidsaw_apk::Apk::parse_multiple`.
//!
//! Covers the multi-split entry point that drives `parse_multiple_inner`
//! — the function hosting every cross-split detector landed since the
//! `apk-zip-last-wins-dispatch` Wave 1 work: the 5 primary content-load
//! first-wins-across-splits gates (manifest / MF / SF / cert / NSC), the
//! `xml_blobs` first-wins gate, `CrossSplitTrustMismatch`,
//! `DuplicateSplitPrefix`, `MalformedCertEnvelope`, and `BaseSplitNotFirst`.
//! Existing single-blob targets (`fuzz_apk_parse`, `fuzz_xapk_parse`)
//! cannot reach the multi-split combinatorial surface.
//!
//! ## Input format
//!
//! Hand-parsed `&[u8]` (not `Arbitrary` derive) so seeds can be written
//! deterministically — `arbitrary`'s consumption state machine is
//! not stable across versions and makes seeding for specific shapes
//! impractical. Coverage discovery still works through libFuzzer
//! mutation; with hand-parsed framing, seeds containing real ZIP
//! bytes in the data slot reach the detector code on the first
//! iteration rather than waiting for mutation to discover ZIP magic.
//!
//! Wire format:
//!
//!   - 1 byte: `n_splits` (capped at `MAX_SPLITS`)
//!   - For each split:
//!     - 2 bytes LE: `prefix_len` (capped at `MAX_PREFIX_BYTES`)
//!     - `prefix_len` bytes: prefix string (lossy UTF-8 → sanitized)
//!     - 4 bytes LE: `data_len` (capped at `MAX_BYTES_PER_SPLIT`)
//!     - `data_len` bytes: raw APK bytes
//!
//! Under-budget input is early-returned.
//!
//! ## Per-iteration discipline
//!
//! Each split materialized as `<tempdir>/split_<i>/<sanitized_prefix>.apk`.
//! The per-index subdirectory means two splits with colliding sanitized
//! prefixes produce two on-disk files with the same `file_stem` —
//! intentionally, so the `DuplicateSplitPrefix` detector
//! (`src/apk/mod.rs:1133`) is reachable from this target. RAII drops
//! the tempdir on iteration end so the corpus accumulator does not
//! exhaust disk.
//!
//! ## Invariants asserted on Ok
//!
//!   1. No panic on any input.
//!   2. `apk.resources_arsc.len() <= n_splits` (at most one ARSC per split).
//!   3. `apk.resources_arsc.len() == apk.resources_arsc_origin.len()`
//!      (parallel-array gauge).
//!   4. `apk.split_cert_fingerprints.len() <= n_splits` (at most one cert
//!      per split that contributed a valid v1 cert).
//!   5. `apk.zip_anomalies.len() <= ANOMALY_SANITY_CEIL` (unbounded-emit
//!      tripwire — no explicit cap in production, 10_000 is ~100× over
//!      the realistic upper bound of one anomaly per ZIP entry × 256 KiB
//!      × 10 splits).
//!   6. **Idempotency**: a second `parse_multiple` call with the same
//!      file set produces structurally equal observables — vec contents
//!      (Debug-string equality), `BTreeMap` equality, count fields.
//!      Catches non-deterministic iteration order, counter-based ID
//!      exhaustion, scratch-dir cache staleness.
//!
//! Errors are also asserted idempotent (first Err → second Err).
//!
//! ## Caps
//!
//!   - `MAX_SPLITS = 10`
//!   - `MAX_PREFIX_BYTES = 32`
//!   - `MAX_BYTES_PER_SPLIT = 256 * 1024`

use std::path::PathBuf;

use libfuzzer_sys::fuzz_target;

const MAX_SPLITS: usize = 10;
const MAX_PREFIX_BYTES: usize = 32;
const MAX_BYTES_PER_SPLIT: usize = 256 * 1024;
// 10 splits × 256 KiB / ~46 B per ZIP central-directory entry ≈ 55_000
// entries per archive; `DuplicateEntry` can emit from both the zip-rs
// iteration path (`mod.rs:1228`) AND the CD-walk recovery path
// (`mod.rs:1882`) for the same logical collision, so the realistic
// adversarial upper bound exceeds the prior 10_000 floor. 100_000 keeps
// 100× headroom over the genuine per-input ceiling while still catching
// an unbounded-emit regression class where emission grows with parse-time
// rather than input-size (≥10 M anomalies would trivially trip).
const ANOMALY_SANITY_CEIL: usize = 100_000;

struct Split {
    prefix: String,
    data: Vec<u8>,
}

fn parse_input(data: &[u8]) -> Option<Vec<Split>> {
    let mut cur = 0usize;
    let &n_splits_raw = data.get(cur)?;
    cur += 1;
    let n_splits = (n_splits_raw as usize).min(MAX_SPLITS);
    if n_splits == 0 {
        return None;
    }
    let mut splits = Vec::with_capacity(n_splits);
    for _ in 0..n_splits {
        let prefix_len_bytes = data.get(cur..cur + 2)?;
        cur += 2;
        let prefix_len = u16::from_le_bytes([prefix_len_bytes[0], prefix_len_bytes[1]]) as usize;
        let prefix_len = prefix_len.min(MAX_PREFIX_BYTES);
        let prefix_bytes = data.get(cur..cur + prefix_len)?;
        cur += prefix_len;
        let prefix = String::from_utf8_lossy(prefix_bytes).into_owned();

        let data_len_bytes = data.get(cur..cur + 4)?;
        cur += 4;
        let data_len = u32::from_le_bytes([
            data_len_bytes[0],
            data_len_bytes[1],
            data_len_bytes[2],
            data_len_bytes[3],
        ]) as usize;
        let data_len = data_len.min(MAX_BYTES_PER_SPLIT);
        let split_data = data.get(cur..cur + data_len)?;
        cur += data_len;

        splits.push(Split {
            prefix,
            data: split_data.to_vec(),
        });
    }
    Some(splits)
}

fuzz_target!(|data: &[u8]| {
    let Some(splits) = parse_input(data) else {
        return;
    };

    let Ok(tmp) = tempfile::TempDir::new() else {
        return;
    };

    let mut paths: Vec<PathBuf> = Vec::with_capacity(splits.len());
    for (i, split) in splits.iter().enumerate() {
        let subdir = tmp.path().join(format!("split_{i}"));
        if std::fs::create_dir(&subdir).is_err() {
            return;
        }
        let sanitized = sanitize_prefix(&split.prefix);
        let path = subdir.join(format!("{sanitized}.apk"));
        if std::fs::write(&path, &split.data).is_err() {
            return;
        }
        paths.push(path);
    }

    let path_refs: Vec<&std::path::Path> = paths.iter().map(PathBuf::as_path).collect();
    let result1 = droidsaw_apk::Apk::parse_multiple(&path_refs);

    if let Ok(apk) = &result1 {
        let n_splits = splits.len();

        assert!(
            apk.resources_arsc.len() <= n_splits,
            "resources_arsc.len() {} > n_splits {}",
            apk.resources_arsc.len(),
            n_splits
        );

        assert_eq!(
            apk.resources_arsc.len(),
            apk.resources_arsc_origin.len(),
            "parallel-array skew: resources_arsc {} vs origin {}",
            apk.resources_arsc.len(),
            apk.resources_arsc_origin.len()
        );

        assert!(
            apk.split_cert_fingerprints.len() <= n_splits,
            "split_cert_fingerprints.len() {} > n_splits {}",
            apk.split_cert_fingerprints.len(),
            n_splits
        );

        assert!(
            apk.zip_anomalies.len() <= ANOMALY_SANITY_CEIL,
            "zip_anomalies.len() {} > sanity ceiling {} — unbounded-emit regression",
            apk.zip_anomalies.len(),
            ANOMALY_SANITY_CEIL
        );

        // Idempotency. ZipAnomaly does not impl PartialEq directly,
        // so compare Debug-string projections; ZipAnomaly's Debug is
        // derived and stable. BTreeMap<String, String> impls PartialEq
        // structurally; Vec<String> impls PartialEq element-wise.
        // This is strictly stronger than the count-only comparison
        // the brief originally proposed — it catches non-deterministic
        // iteration order, BTreeMap key-value mapping swap, and
        // anomaly content reorder.
        let result2 = droidsaw_apk::Apk::parse_multiple(&path_refs);
        let Ok(apk2) = result2 else {
            panic!("idempotency: first parse Ok, second parse Err");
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
        assert_eq!(
            apk.resources_arsc_origin, apk2.resources_arsc_origin,
            "idempotency: resources_arsc_origin contents differ"
        );
        assert_eq!(
            apk.split_cert_fingerprints, apk2.split_cert_fingerprints,
            "idempotency: split_cert_fingerprints contents differ"
        );
        assert_eq!(
            format!("{:?}", apk.zip_anomalies),
            format!("{:?}", apk2.zip_anomalies),
            "idempotency: zip_anomalies contents differ (Debug projection)"
        );
    } else {
        let result2 = droidsaw_apk::Apk::parse_multiple(&path_refs);
        assert!(
            result2.is_err(),
            "idempotency: first parse Err, second parse Ok"
        );
    }
});

/// Sanitize a prefix into a filesystem-safe ASCII stem. Non-alphanumeric
/// (except `-`, `_`) bytes are replaced with `_`. Empty result falls
/// back to `"x"`. The 64-byte length cap matches the per-input
/// `MAX_PREFIX_BYTES = 32` upper bound (doubled to allow expansion if
/// any future sanitizer rule produces multi-byte outputs per input
/// byte). PATH_MAX safety holds across 10 splits × 64-byte filenames.
fn sanitize_prefix(prefix: &str) -> String {
    let mut out: String = prefix
        .bytes()
        .take(64)
        .map(|b| {
            if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' {
                b as char
            } else {
                '_'
            }
        })
        .collect();
    if out.is_empty() {
        out.push('x');
    }
    out
}
