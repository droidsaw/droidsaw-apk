// SPDX-License-Identifier: BSD-3-Clause

//! Split APK auto-discovery.
//!
//! When an analyst loads `base.apk`, the native libraries and ABI-specific
//! DEX classes may live in a co-located `split_config.arm64_v8a.apk` (or
//! a similar density / language split). This module scans the same
//! directory as the base APK for split files and returns their paths so
//! the caller can feed them to [`crate::apk::Apk::parse_multiple`].
//!
//! ## Security properties
//!
//! - **Strict glob.** Only files matching the literal
//!   `split_config.<qualifier>.apk` pattern are accepted as splits. A
//!   directory containing `base.apk` alongside unrelated APKs (a corpus
//!   directory; an attacker-controlled sibling drop) does **not** pull
//!   those unrelated APKs into the analysis context.
//! - **Bounded output.** At most `MAX_SPLITS` (64) paths are returned.
//!   A crafted directory with thousands of `split_config.*.apk` files is
//!   capped before any parse work is done.
//! - **No panics on bad input.** A base path whose parent is not a readable
//!   directory returns an empty `Vec`, not a panic or an `Err`. Filesystem
//!   errors on individual directory entries are silently skipped (one
//!   unreadable dirent should not block all others).
//! - **No `unwrap` / `expect`.** All fallible operations use `?` or
//!   explicit error mapping.

use std::path::{Path, PathBuf};

/// Maximum number of split APK paths returned by [`discover_splits`].
///
/// Adversarial: a crafted directory containing thousands of
/// `split_config.*.apk` files must not exhaust memory. 64 splits
/// exceeds any real-world bundle observed in the wild.
pub const MAX_SPLITS: usize = 64;

/// Per-call telemetry from [`discover_splits_with_stats`]. Carries the
/// accepted split paths plus the counts an analyst / data-scientist
/// pipeline cares about post-corpus-sweep:
///
/// - **`rejected_apk_siblings`** — count of `.apk` files in the parent
///   directory that did NOT match the split-config pattern (and were
///   therefore correctly excluded from the analysis context). On a
///   well-formed bundle directory this is usually 0; on a corpus
///   directory where the analyst points at one APK among many, it's
///   non-zero and indicates the pattern correctly isolated the target.
/// - **`truncated_at_cap`** — true when more than [`MAX_SPLITS`]
///   matching split files existed. The returned `accepted` slice is
///   bounded at [`MAX_SPLITS`]; analysts use this flag to detect when
///   they're looking at a truncated view.
#[derive(Debug, Default, Clone)]
pub struct DiscoverSplitsStats {
    /// Accepted split paths (length `<= MAX_SPLITS`).
    pub accepted: Vec<PathBuf>,
    /// Count of `.apk` files in the parent directory that did NOT match
    /// the split-config pattern. Excludes the base file itself.
    pub rejected_apk_siblings: usize,
    /// `true` when more than [`MAX_SPLITS`] matching split files
    /// existed; the returned `accepted` slice was truncated.
    pub truncated_at_cap: bool,
}

/// Discover co-located split APK files for `base`.
///
/// Scans `base.parent()` for files whose names match the literal
/// `split_config.<qualifier>.apk` pattern (ABI splits like
/// `split_config.arm64_v8a.apk`, density splits like
/// `split_config.xxhdpi.apk`, language splits like
/// `split_config.en.apk`).
///
/// Returns at most [`MAX_SPLITS`] paths, sorted for determinism.
/// Returns an empty `Vec` when:
/// - `base.parent()` is not a readable directory, or
/// - no co-located split files are found.
///
/// The returned paths do **not** include `base` itself — the caller
/// is expected to prepend it when building the slice for
/// [`crate::apk::Apk::parse_multiple`].
///
/// # Errors
///
/// Returns `Err` only on I/O errors that prevent reading the directory
/// itself (e.g. permission denied on `read_dir`). Missing or
/// unreadable individual entries are silently skipped.
pub fn discover_splits(base: &Path) -> crate::error::Result<Vec<PathBuf>> {
    discover_splits_with_stats(base).map(|s| s.accepted)
}

/// Stats-bearing variant of [`discover_splits`]. Returns the same
/// accepted-paths set plus the rejected-sibling count + truncation
/// flag. The audit envelope uses this so per-APK JSON carries the
/// stats analysts need to verify split attribution post-sweep.
///
/// # Errors
///
/// Same as [`discover_splits`]: only I/O errors that prevent reading
/// the parent directory propagate; per-entry errors are skipped.
pub fn discover_splits_with_stats(
    base: &Path,
) -> crate::error::Result<DiscoverSplitsStats> {
    // Extract the parent directory.  `base.parent()` returns `None` only
    // when `base` is a bare component like `/` or empty — in that case
    // treat as "no parent → no splits".
    let parent = match base.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        // Empty string ("") means the path has no directory component,
        // i.e. it's a bare filename.  Use the current working directory.
        Some(_) => Path::new("."),
        None => return Ok(DiscoverSplitsStats::default()),
    };

    // Derive the base file stem (e.g. "base" from "base.apk") so we can
    // exclude the base file itself from the results.
    let base_name = base
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();

    let dir_iter = match std::fs::read_dir(parent) {
        Ok(it) => it,
        // Unreadable parent: return empty without propagating the error.
        // The caller treats a missing split set the same as an empty one —
        // analysis still runs on the base APK alone.
        Err(_) => return Ok(DiscoverSplitsStats::default()),
    };

    let mut accepted: Vec<PathBuf> = Vec::new();
    let mut rejected_apk_siblings: usize = 0;
    let mut truncated_at_cap = false;

    for entry in dir_iter {
        // Silently skip individual unreadable entries.
        let entry = match entry {
            Ok(e) => e,
            Err(_) => continue,
        };

        let file_name = entry.file_name();
        let name = file_name.to_string_lossy();

        // Skip the base file itself.
        if name == base_name {
            continue;
        }

        // Only consider `.apk` files for the rejected-siblings counter
        // — non-APK siblings (`*.txt`, `*.json`, etc.) are not
        // analysis-relevant and don't represent a split-discovery risk.
        if !name.ends_with(".apk") {
            continue;
        }

        // Only queue regular files (not directories or symlinks to dirs).
        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(_) => continue,
        };
        if !meta.is_file() {
            continue;
        }

        // Strict match: literal `split_config.<qualifier>.apk`. Any other
        // `.apk` sibling is correctly excluded from the analysis context
        // (NOT a "potential split"). The rejected count is bookkeeping
        // for downstream telemetry.
        if !is_split_config_name(&name) {
            rejected_apk_siblings = rejected_apk_siblings.saturating_add(1);
            continue;
        }

        accepted.push(entry.path());

        // Cap before reading more dirents.
        if accepted.len() >= MAX_SPLITS {
            truncated_at_cap = true;
            // Emit a stderr notice so analysts see the truncation.
            // Using eprintln! directly: this is a parse-time diagnostic
            // emitted in library context where the diag channel has no
            // suitable Warning variant for a soft cap-fire (the diag
            // channel's Warning type covers internal parse errors, not
            // analyst-facing load-time notes).
            eprintln!(
                "droidsaw: discover_splits: cap of {MAX_SPLITS} reached; \
                 further split APKs in {:?} will not be loaded",
                parent
            );
            break;
        }
    }

    // Sort for determinism across OS-dependent readdir order.
    accepted.sort();
    Ok(DiscoverSplitsStats {
        accepted,
        rejected_apk_siblings,
        truncated_at_cap,
    })
}

/// Returns `true` iff `name` matches the literal split-config naming
/// convention: `split_config.<qualifier>.apk` where `<qualifier>` is a
/// non-empty run of characters drawn from AOSP's canonical qualifier
/// alphabet — ASCII alphanumerics + `_` (underscore) + `-` (hyphen).
/// AAB split qualifiers in practice use `[a-z0-9_]+` (lowercase only
/// per AOSP convention); allowing `-` matches some community-toolchain
/// variants without admitting `*` or path separators.
///
/// The two literal anchor segments (`split_config.` prefix + `.apk`
/// suffix) plus the alphabet restriction on `<qualifier>` together
/// reject every shape the audit context should NOT auto-merge into a
/// single analysis bundle:
///
/// - `not_a_split_config.apk` — wrong prefix
/// - `splittish.apk` / `splitconfig.en.apk` — missing literal `_config.`
/// - `split_config.en.APK` — case-sensitive suffix
/// - `split_config.en.apk.bak` — suffix lookalike (not exactly `.apk`)
/// - `split_config..apk` — empty qualifier
/// - `split_config.en/x.apk` — path separator in qualifier (filesystem
///   would already block this, but the alphabet gate makes it explicit)
fn is_split_config_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("split_config.") else {
        return false;
    };
    let Some(qualifier) = rest.strip_suffix(".apk") else {
        return false;
    };
    if qualifier.is_empty() {
        return false;
    }
    qualifier
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Extract a human-readable split name from a split APK path.
///
/// Strips the `.apk` extension and any leading path component to give
/// a short label suitable for the `info` output (e.g.
/// `split_config.arm64_v8a` from `/path/to/split_config.arm64_v8a.apk`).
pub fn split_name(path: &Path) -> String {
    path.file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn discover_splits_basic() {
        let dir = tempfile::tempdir().expect("tempdir");
        let base = dir.path().join("base.apk");
        let split1 = dir.path().join("split_config.arm64_v8a.apk");
        let split2 = dir.path().join("split_config.en.apk");
        let other = dir.path().join("not_an_apk.txt");

        fs::write(&base, b"PK").expect("write base");
        fs::write(&split1, b"PK").expect("write split1");
        fs::write(&split2, b"PK").expect("write split2");
        fs::write(&other, b"").expect("write other");

        let mut splits = discover_splits(&base).expect("discover");
        splits.sort();

        assert_eq!(splits.len(), 2, "should find 2 splits");
        assert!(splits.iter().any(|p| p == &split1));
        assert!(splits.iter().any(|p| p == &split2));
        // base itself must not appear
        assert!(!splits.iter().any(|p| p == &base));
    }

    #[test]
    fn discover_splits_cap_at_max() {
        let dir = tempfile::tempdir().expect("tempdir");
        let base = dir.path().join("base.apk");
        fs::write(&base, b"PK").expect("write base");

        // Create MAX_SPLITS + 5 split files.
        for i in 0..MAX_SPLITS.saturating_add(5) {
            let p = dir.path().join(format!("split_config.abi{i:04}.apk"));
            fs::write(&p, b"PK").expect("write split");
        }

        let stats = discover_splits_with_stats(&base).expect("discover");
        assert_eq!(stats.accepted.len(), MAX_SPLITS, "must cap at MAX_SPLITS");
        assert!(stats.truncated_at_cap, "truncation flag must fire");
        // Rejected-sibling counter is for non-matching APKs only; the
        // truncated splits are NOT counted as rejected (they matched
        // the pattern; they just exceeded the cap).
        assert_eq!(stats.rejected_apk_siblings, 0);
    }

    #[test]
    fn discover_splits_no_parent() {
        // A path with no parent component (bare filename at root).
        // On Unix, "/" has no parent — just use a path with empty parent.
        let path = Path::new("bare.apk");
        // Should not panic; returns empty vec (or whatever's in the
        // current working directory that happens to match).
        let splits = discover_splits(path).expect("no panic on bare path");
        // We can't assert 0 here because the cwd may contain .apk files,
        // but we CAN assert no panic and a bounded result.
        assert!(splits.len() <= MAX_SPLITS);
    }

    #[test]
    fn discover_splits_nonexistent_parent_returns_empty() {
        let path = Path::new("/nonexistent_droidsaw_test_dir_xyzzy/base.apk");
        let splits = discover_splits(path).expect("nonexistent parent is not an error");
        assert!(splits.is_empty());
    }

    #[test]
    fn split_name_extraction() {
        let p = Path::new("/tmp/splits/split_config.arm64_v8a.apk");
        assert_eq!(split_name(p), "split_config.arm64_v8a");

        let p2 = Path::new("com.example.feature.apk");
        assert_eq!(split_name(p2), "com.example.feature");
    }

    // ── Per-shape table for the tightened glob ──────────────────────────
    //
    // Drives the structural-correctness rationale documented in the
    // `is_split_config_name` doc-comment. Each row is one (name, expected)
    // pair; a regression in either direction (false-accept or false-
    // reject) fails this test loudly.

    #[test]
    fn is_split_config_name_per_shape_table() {
        // (name, expected_accepted)
        let cases: &[(&str, bool)] = &[
            // --- ACCEPT (real AAB split-config shapes) ---
            ("split_config.en.apk", true),
            ("split_config.armeabi_v7a.apk", true),
            ("split_config.arm64_v8a.apk", true),
            ("split_config.x86_64.apk", true),
            ("split_config.xxhdpi.apk", true),
            ("split_config.xxxhdpi.apk", true),
            ("split_config.ldpi.apk", true),
            ("split_config.nodpi.apk", true),
            ("split_config.zh_CN.apk", true),
            ("split_config.zh-CN.apk", true), // hyphen variant accepted
            ("split_config.a.apk", true),     // single-char qualifier OK
            ("split_config.0.apk", true),     // digit-only qualifier OK
            // --- REJECT (corpus-dir noise / lookalikes) ---
            ("not_a_split_config.apk", false),
            ("splittish.apk", false),
            ("splitconfig.en.apk", false),       // missing literal `_config.`
            ("split_config.en.APK", false),      // case-sensitive suffix
            ("split_config.en.apk.bak", false),  // suffix lookalike
            ("split_config..apk", false),        // empty qualifier
            ("split_config.apk", false),         // no qualifier at all
            ("split_config.en/x.apk", false),    // path separator in qualifier
            ("split_config.en x.apk", false),    // whitespace in qualifier
            ("split_config.en.apk.zip", false),
            ("Split_Config.en.apk", false),      // case-sensitive prefix
            ("split_config.en@us.apk", false),   // `@` not in alphabet
            ("base.apk", false),                 // base APK itself
            ("shopify-base.apk", false),         // production sibling APK
            ("airbnb.apk", false),               // unrelated corpus APK
            ("edge-base.apk", false),            // the case from the empirical bug
            ("com.example.feature.apk", false),  // AAB feature module — out of auto-discovery scope
            ("", false),                         // empty string
            (".apk", false),                     // bare extension
        ];
        for (name, expected) in cases {
            assert_eq!(
                is_split_config_name(name),
                *expected,
                "shape mismatch for {name:?}: expected accepted={expected}",
            );
        }
    }

    #[test]
    fn is_split_config_name_apk_as_qualifier_is_accepted() {
        // Edge case: `split_config.apk.apk` parses as
        // `split_config.<qualifier=apk>.apk`. Qualifier = "apk", non-empty,
        // alphanumeric. Per the literal-glob rule this is ACCEPTED.
        // Documenting via dedicated test rather than ambiguous table row.
        // Real AAB tooling never emits this, but the pattern doesn't
        // exclude it; gauge clarity matters more than a one-off corner.
        assert!(is_split_config_name("split_config.apk.apk"));
    }

    #[test]
    fn discover_splits_rejects_unrelated_corpus_apks() {
        // The empirical regression that motivated this tightening: in
        // a corpus directory the prior loose `*.apk` glob picked up
        // every neighbor APK as a "split", causing cross-bundle
        // contamination + budget overflow. Verify the tightened glob
        // correctly isolates the target.
        let dir = tempfile::tempdir().expect("tempdir");
        let base = dir.path().join("shopify-base.apk");
        let real_split = dir.path().join("split_config.arm64_v8a.apk");

        // Unrelated corpus siblings (test cases that should not be selected).
        let unrelated = [
            "airbnb.apk",
            "bumble.apk",
            "coinbase.apk",
            "datadog.apk",
            "discord.apk",
            "edge-base.apk",
            "com.example.feature.apk",
        ];

        fs::write(&base, b"PK").expect("write base");
        fs::write(&real_split, b"PK").expect("write split");
        for name in &unrelated {
            fs::write(dir.path().join(name), b"PK").expect("write unrelated");
        }

        let stats = discover_splits_with_stats(&base).expect("discover");
        assert_eq!(
            stats.accepted.len(),
            1,
            "should find 1 real split, not the unrelated APKs; got {:?}",
            stats.accepted,
        );
        assert_eq!(
            stats.accepted[0], real_split,
            "the accepted split must be the real split_config sibling",
        );
        assert_eq!(
            stats.rejected_apk_siblings,
            unrelated.len(),
            "rejected count must equal the unrelated-APK count: {}",
            unrelated.len(),
        );
        assert!(!stats.truncated_at_cap);
    }

    #[test]
    fn discover_splits_stats_clean_bundle_dir_has_zero_rejections() {
        // Negative control: a well-formed bundle directory (base.apk +
        // matching split_configs only) produces zero rejected siblings.
        let dir = tempfile::tempdir().expect("tempdir");
        let base = dir.path().join("base.apk");
        let split1 = dir.path().join("split_config.en.apk");
        let split2 = dir.path().join("split_config.arm64_v8a.apk");

        fs::write(&base, b"PK").expect("write base");
        fs::write(&split1, b"PK").expect("write split1");
        fs::write(&split2, b"PK").expect("write split2");

        let stats = discover_splits_with_stats(&base).expect("discover");
        assert_eq!(stats.accepted.len(), 2);
        assert_eq!(stats.rejected_apk_siblings, 0);
        assert!(!stats.truncated_at_cap);
    }

    /// Property-style test: arbitrary nasty strings that resemble the
    /// pattern in superficial ways but don't satisfy the full literal
    /// shape must be rejected. Catches alphabet-restriction failures
    /// against adversarial byte input.
    #[test]
    fn property_random_strings_not_matching_pattern_are_rejected() {
        let nasties: &[&str] = &[
            "\x00.apk",
            "Lsplit_config.en;.apk",
            "split_config.\x00.apk",
            "split_config\n.en.apk",
            "split_config.en.apk\n",
            "\u{202E}split_config.en.apk", // RTL override prefix
            "split_config.en.apk\u{202E}",
            "/etc/passwd.apk",
            "../../etc/passwd.apk",
            "split_config../etc/passwd.apk",
        ];
        for s in nasties {
            assert!(
                !is_split_config_name(s),
                "expected rejection for {s:?}",
            );
        }
    }
}
