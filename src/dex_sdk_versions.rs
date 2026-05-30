//! SBOM Stream E — DEX static-field VERSION-constant cataloger.
//!
//! Many DEX-only SDKs (OneSignal, Amplitude, Mixpanel, Branch, Segment,
//! Adjust) surface their version as `public static final String VERSION
//! = "5.1.6";` in a well-known class. The DEX file's `class_def` +
//! `class_data` + `encoded_array` tables make this extractable without
//! a full decompile pass. Output is a curated map from canonical SDK
//! name to the recovered version string + confidence + technique tag.
//!
//! Curated table lives here; the format-specific lookup primitive
//! lives in `droidsaw_dex::static_field_lookup`. The split keeps DEX
//! opcode + encoded-value knowledge in the bundle crate while the
//! Android-SDK encyclopedia lives next to the existing `sdk_inventory`
//! + `sdk_inventory_metadata` modules.
//!
//! Two recovery paths:
//!
//! 1. **Exact static-field match** (confidence 0.95). Curated
//!    `(class_descriptor, field_name)` resolves directly in the DEX.
//!    Produced as `DexSdkVersionTechnique::ExactStaticField`.
//!
//! 2. **R8-obfuscation fallback** (confidence 0.6). When the curated
//!    class descriptor is missing (because R8 renamed
//!    `Lcom/onesignal/OneSignal;` → `Lcom/onesignal/a;` or similar),
//!    scan the DEX string pool for an SDK-name-shaped substring close
//!    to a `MAJOR.MINOR(.PATCH)` version. Produced as
//!    `DexSdkVersionTechnique::ObfuscationFallback`.

use std::collections::BTreeMap;

use droidsaw_dex::DexFile;

/// Maximum byte distance between the SDK-name substring and the
/// version-shaped suffix in the obfuscation-fallback heuristic. Wider
/// than 16 starts matching unrelated strings ("OneSignal SDK error
/// 5.1.6 in component X"); narrower than 8 misses common shapes
/// ("onesignal-android-sdk@5.1.6"). 16 is the calibrated middle.
const FALLBACK_MAX_SEPARATOR_BYTES: usize = 16;

/// Maximum string-pool bytes scanned per DEX in the obfuscation-fallback
/// pass. Real DEXes can carry millions of strings — the per-DEX scan
/// stops past this byte budget to bound wall-time on large inputs.
const FALLBACK_MAX_STRING_BYTES: usize = 8 * 1024 * 1024;

/// How a `DexSdkVersion` was recovered. The tag is emitted as
/// `evidence.identity.methods[].technique` in the SBOM component.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DexSdkVersionTechnique {
    /// Curated `(class_descriptor, field_name)` matched in the DEX.
    /// Confidence 0.95. Emitted as `technique: "ast-fingerprint"`.
    ExactStaticField,
    /// SDK name + version-shaped suffix recovered from string-pool
    /// regex scan (R8-renamed app). Confidence 0.6. Emitted as
    /// `technique: "filename"` (per CycloneDX convention for
    /// string-pattern matches without structural verification).
    ObfuscationFallback,
}

/// One recovered DEX-only SDK version.
#[derive(Debug, Clone, PartialEq)]
pub struct DexSdkVersion {
    /// Canonical SDK identifier (table-keyed). Stable across DEXes.
    pub canonical_name: String,
    /// The recovered version string. Whatever the static field
    /// declared, verbatim (or whatever the fallback regex captured).
    pub version: String,
    /// `0.95` for `ExactStaticField`, `0.6` for `ObfuscationFallback`.
    pub confidence: f32,
    /// How this version was recovered.
    pub technique: DexSdkVersionTechnique,
    /// Opportunistic CPE `(vendor, product)` tuple per the curated
    /// table. `None` when ambiguous. Consumer appends version segments
    /// when emitting the `cpe:2.3:a:vendor:product:version:*:*:*:*:*:*:*`
    /// string into the SBOM component.
    pub cpe_vendor_product: Option<(&'static str, &'static str)>,
}

/// One row in the curated DEX-SDK lookup table.
#[derive(Debug, Clone, Copy)]
pub struct DexSdkVersionRule {
    /// Canonical SDK identifier. Lookup key in the result map.
    pub canonical_name: &'static str,
    /// DEX type descriptor of the class holding the version constant.
    /// Example: `"Lcom/onesignal/OneSignal;"`.
    pub class_descriptor: &'static str,
    /// Name of the `static final String` field that carries the version.
    /// Example: `"VERSION"`.
    pub field_name: &'static str,
    /// Optional CPE `(vendor, product)` for `cpe:2.3:a:` emission.
    pub cpe_vendor_product: Option<(&'static str, &'static str)>,
    /// Case-insensitive substring used as the anchor for the
    /// R8-obfuscation fallback. The fallback succeeds when this
    /// substring appears in the string pool within
    /// `FALLBACK_MAX_SEPARATOR_BYTES` of a `MAJOR.MINOR(.PATCH)`
    /// version. `None` disables fallback for SDKs whose name is too
    /// generic to disambiguate from analyst log strings.
    pub fallback_name_anchor: Option<&'static str>,
}

/// Curated DEX-only SDK rules. ≥6 entries per Stream E acceptance gate.
///
/// Adding rows: pick a class that the SDK's published source declares
/// publicly and that R8 cannot remove (e.g. an entrypoint used by every
/// SDK consumer). Verify on a real app that the static field carries a
/// `String` with the version. Do not add rows for SDKs whose version is
/// generated at build time by an annotation processor — those don't end
/// up as static-field initializers in the DEX.
pub const DEX_SDK_VERSION_RULES: &[DexSdkVersionRule] = &[
    DexSdkVersionRule {
        canonical_name: "onesignal-android-sdk",
        class_descriptor: "Lcom/onesignal/OneSignal;",
        field_name: "VERSION",
        cpe_vendor_product: Some(("onesignal", "onesignal_sdk")),
        fallback_name_anchor: Some("onesignal"),
    },
    DexSdkVersionRule {
        canonical_name: "amplitude-android-sdk",
        class_descriptor: "Lcom/amplitude/api/Constants;",
        field_name: "LIBRARY_VERSION",
        cpe_vendor_product: Some(("amplitude", "amplitude_android")),
        fallback_name_anchor: Some("amplitude"),
    },
    DexSdkVersionRule {
        canonical_name: "mixpanel-android-sdk",
        class_descriptor: "Lcom/mixpanel/android/mpmetrics/MPConfig;",
        field_name: "VERSION",
        cpe_vendor_product: Some(("mixpanel", "mixpanel_android")),
        fallback_name_anchor: Some("mixpanel"),
    },
    DexSdkVersionRule {
        canonical_name: "branch-android-sdk",
        class_descriptor: "Lio/branch/referral/BranchUtil;",
        field_name: "VERSION",
        cpe_vendor_product: Some(("branch", "branch_sdk")),
        fallback_name_anchor: Some("io.branch"),
    },
    DexSdkVersionRule {
        canonical_name: "segment-android-sdk",
        class_descriptor: "Lcom/segment/analytics/internal/Utils;",
        field_name: "LIBRARY_VERSION",
        cpe_vendor_product: Some(("segment", "analytics_android")),
        fallback_name_anchor: Some("com.segment.analytics"),
    },
    DexSdkVersionRule {
        canonical_name: "adjust-android-sdk",
        class_descriptor: "Lcom/adjust/sdk/Constants;",
        field_name: "CLIENT_SDK",
        cpe_vendor_product: Some(("adjust", "adjust_sdk")),
        fallback_name_anchor: Some("com.adjust.sdk"),
    },
];

/// Walk the curated table against `dex` and return the recovered SDK
/// versions. Each SDK appears at most once in the result.
///
/// Exact-match always preferred: if the curated `(class_descriptor,
/// field_name)` lookup hits, the fallback for that SDK is skipped. The
/// fallback only fires for SDKs whose curated class descriptor did not
/// resolve (R8-renamed apps).
pub fn match_against(dex: &DexFile) -> BTreeMap<String, DexSdkVersion> {
    let mut out: BTreeMap<String, DexSdkVersion> = BTreeMap::new();
    let mut fallback_pending: Vec<&DexSdkVersionRule> = Vec::new();

    for rule in DEX_SDK_VERSION_RULES {
        match droidsaw_dex::static_field_lookup::lookup_static_string(
            dex,
            rule.class_descriptor,
            rule.field_name,
        ) {
            Some(version) if is_version_shaped(version) => {
                out.insert(
                    rule.canonical_name.to_string(),
                    DexSdkVersion {
                        canonical_name: rule.canonical_name.to_string(),
                        version: version.to_string(),
                        confidence: 0.95,
                        technique: DexSdkVersionTechnique::ExactStaticField,
                        cpe_vendor_product: rule.cpe_vendor_product,
                    },
                );
            }
            _ => {
                if rule.fallback_name_anchor.is_some() {
                    fallback_pending.push(rule);
                }
            }
        }
    }

    if !fallback_pending.is_empty() {
        run_obfuscation_fallback(dex, &fallback_pending, &mut out);
    }

    out
}

/// Run the string-pool obfuscation fallback for SDKs whose curated
/// class descriptor did not resolve. Caps wall-time via
/// `FALLBACK_MAX_STRING_BYTES`.
fn run_obfuscation_fallback(
    dex: &DexFile,
    pending: &[&DexSdkVersionRule],
    out: &mut BTreeMap<String, DexSdkVersion>,
) {
    let mut bytes_scanned: usize = 0;
    for s in &dex.strings {
        let text = s.as_str_lossy();
        bytes_scanned = bytes_scanned.saturating_add(text.len());
        if bytes_scanned > FALLBACK_MAX_STRING_BYTES {
            break;
        }
        for rule in pending {
            let Some(anchor) = rule.fallback_name_anchor else {
                continue;
            };
            if out.contains_key(rule.canonical_name) {
                continue;
            }
            if let Some(version) = find_version_near_anchor(text, anchor) {
                out.insert(
                    rule.canonical_name.to_string(),
                    DexSdkVersion {
                        canonical_name: rule.canonical_name.to_string(),
                        version,
                        confidence: 0.6,
                        technique: DexSdkVersionTechnique::ObfuscationFallback,
                        cpe_vendor_product: rule.cpe_vendor_product,
                    },
                );
            }
        }
    }
}

/// Return `true` iff `s` looks like a `MAJOR.MINOR(.PATCH)(<suffix>)`
/// version string — the gauge that filters out non-version
/// `static final String` values (URLs, log tags, license blurbs) from
/// the exact-match path.
fn is_version_shaped(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    let mut i: usize = 0;
    let mut segments: u32 = 0;
    loop {
        let start = i;
        while bytes.get(i).copied().is_some_and(|b| b.is_ascii_digit()) {
            i = i.saturating_add(1);
        }
        if i == start {
            return false;
        }
        segments = segments.saturating_add(1);
        if bytes.get(i).copied() == Some(b'.') {
            i = i.saturating_add(1);
            continue;
        }
        break;
    }
    segments >= 2
}

/// Search for `anchor` (ASCII, case-insensitive) in `haystack`. If
/// found, look for a `MAJOR.MINOR(.PATCH)` version starting within
/// `FALLBACK_MAX_SEPARATOR_BYTES` after the anchor. The matched
/// version itself may extend past the separator cap — the cap bounds
/// where the version may BEGIN, not how long it may be.
///
/// **ASCII-only anchor invariant.** All curated rules carry ASCII
/// anchors; the byte-window scan operates on `haystack.as_bytes()`
/// directly, which sidesteps the codepoint-vs-byte alignment hazard
/// that arises when 1→N case-folding (Turkish `\u{0130}` →
/// `i\u{0307}`, German `\u{00DF}` → `ss`) makes a UTF-8-lowercased
/// string differ in byte length from its source.
fn find_version_near_anchor(haystack: &str, anchor: &str) -> Option<String> {
    if !anchor.is_ascii() {
        return None;
    }
    let bytes = haystack.as_bytes();
    let anchor_bytes = anchor.as_bytes();
    let anchor_len = anchor_bytes.len();
    if anchor_len == 0 || bytes.len() < anchor_len {
        return None;
    }
    let last_anchor_start = bytes.len().saturating_sub(anchor_len);
    let mut anchor_start = 0;
    while anchor_start <= last_anchor_start {
        let window = bytes.get(anchor_start..anchor_start.checked_add(anchor_len)?)?;
        if window.eq_ignore_ascii_case(anchor_bytes) {
            let after = anchor_start.checked_add(anchor_len)?;
            let separator_end = after
                .checked_add(FALLBACK_MAX_SEPARATOR_BYTES)?
                .min(bytes.len());
            let mut digit_start = after;
            while digit_start < separator_end {
                let b = bytes.get(digit_start).copied()?;
                if b.is_ascii_digit() {
                    let tail = haystack.get(digit_start..)?;
                    if let Some(v) = extract_version(tail) {
                        return Some(v);
                    }
                    break;
                }
                digit_start = digit_start.saturating_add(1);
            }
        }
        anchor_start = anchor_start.saturating_add(1);
    }
    None
}

/// Scan `s` for the first `MAJOR.MINOR(.PATCH)`-shaped substring and
/// return it. Walks byte-by-byte so the regex crate is not pulled in.
fn extract_version(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut i: usize = 0;
    while i < bytes.len() {
        let here = bytes.get(i).copied()?;
        if !here.is_ascii_digit() {
            i = i.saturating_add(1);
            continue;
        }
        let start = i;
        let mut segments: u32 = 0;
        let mut last_end = start;
        loop {
            let seg_start = i;
            while bytes.get(i).copied().is_some_and(|b| b.is_ascii_digit()) {
                i = i.saturating_add(1);
            }
            // A segment with no digits (e.g. a trailing '.') ends the match.
            // `last_end` only ever advances to a digit-run end, so a trailing
            // separator is never included in the returned slice.
            if i == seg_start {
                break;
            }
            segments = segments.saturating_add(1);
            last_end = i;
            if bytes.get(i).copied() == Some(b'.') {
                i = i.saturating_add(1);
                continue;
            }
            break;
        }
        if segments >= 2 {
            // Digits + '.' are ASCII so byte boundaries align with codepoints.
            let slice = bytes.get(start..last_end)?;
            return std::str::from_utf8(slice).ok().map(str::to_owned);
        }
    }
    None
}

/// Public test-only handle on the obfuscation-fallback string-pool
/// scanner. Exported so the fuzz harness under
/// `droidsaw-apk/fuzz/fuzz_targets/fuzz_dex_sdk_versions_fallback.rs`
/// can drive arbitrary byte input through it. Not part of the
/// supported API surface.
#[doc(hidden)]
pub fn test_only_find_version_near_anchor(haystack: &str, anchor: &str) -> Option<String> {
    find_version_near_anchor(haystack, anchor)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_version_shaped_accepts_semver_and_major_minor() {
        assert!(is_version_shaped("5.1.6"));
        assert!(is_version_shaped("12.0"));
        assert!(is_version_shaped("1.2.3.4"));
    }

    #[test]
    fn is_version_shaped_rejects_non_version_strings() {
        assert!(!is_version_shaped(""));
        assert!(!is_version_shaped("abc"));
        assert!(!is_version_shaped("5"));
        assert!(!is_version_shaped("https://example.com"));
        assert!(!is_version_shaped(&"5.1.".repeat(20)));
    }

    #[test]
    fn extract_version_finds_first_semver_substring() {
        assert_eq!(extract_version("foo 5.1.6 bar"), Some("5.1.6".to_string()));
        assert_eq!(extract_version("v2.3"), Some("2.3".to_string()));
        assert_eq!(extract_version("no version here"), None);
        assert_eq!(extract_version("just 5 a single number"), None);
    }

    #[test]
    fn extract_version_excludes_trailing_separator() {
        // A trailing '.' must not be swept into the returned slice
        // (regression: extract_version returned "6606." — a non-shaped
        // value that broke the MAJOR.MINOR(.PATCH) contract).
        assert_eq!(extract_version("6606."), None); // single segment, not a version
        assert_eq!(extract_version("1.2."), Some("1.2".to_string()));
        assert_eq!(extract_version("1.2.3."), Some("1.2.3".to_string()));
        assert_eq!(extract_version("v1.2.x"), Some("1.2".to_string()));
        // Whatever extract_version returns MUST satisfy is_version_shaped.
        for s in ["6606.", "1.2.", "1.2.3.", "foo 5.1.6 bar", "v2.3", "9.9.9.9."] {
            if let Some(v) = extract_version(s) {
                assert!(
                    is_version_shaped(&v),
                    "extract_version returned non-shaped value {v:?}"
                );
            }
        }
    }

    #[test]
    fn find_version_near_anchor_respects_separator_budget() {
        assert_eq!(
            find_version_near_anchor("onesignal v5.1.6", "onesignal"),
            Some("5.1.6".to_string())
        );
        assert_eq!(
            find_version_near_anchor("onesignal-android-sdk@5.1.6", "onesignal"),
            Some("5.1.6".to_string())
        );
        let far = format!("onesignal {} 5.1.6", "x".repeat(40));
        assert_eq!(find_version_near_anchor(&far, "onesignal"), None);
    }

    #[test]
    fn find_version_near_anchor_is_case_insensitive() {
        assert_eq!(
            find_version_near_anchor("OneSignal 5.1.6", "onesignal"),
            Some("5.1.6".to_string())
        );
    }

    #[test]
    fn find_version_near_anchor_handles_non_ascii_prefix_safely() {
        // Turkish dotted capital I (U+0130) — `to_lowercase` emits two
        // codepoints `i` + combining `\u{0307}` (3 bytes), which would
        // misalign a `lower_hay.find(...)` offset against
        // `haystack.as_bytes()` indexing. Pure ASCII-byte search
        // sidesteps the hazard; result must be deterministic.
        let v = find_version_near_anchor("\u{0130}onesignal 5.1.6", "onesignal");
        assert_eq!(v, Some("5.1.6".to_string()));

        // German sharp s — `\u{00DF}` lowercases to `ss` (1→2). Must
        // still return the right version, not a shifted offset.
        let v = find_version_near_anchor("stra\u{00DF}e onesignal 5.1.6", "onesignal");
        assert_eq!(v, Some("5.1.6".to_string()));
    }

    #[test]
    fn find_version_near_anchor_rejects_non_ascii_anchor() {
        // Non-ASCII anchors are out of scope (all curated rows are
        // ASCII); the function must refuse rather than misbehave.
        let v = find_version_near_anchor("\u{00DF}\u{00DF} 5.1.6", "\u{00DF}\u{00DF}");
        assert_eq!(v, None);
    }

    #[test]
    fn curated_table_covers_at_least_six_sdks() {
        let distinct: std::collections::BTreeSet<&str> = DEX_SDK_VERSION_RULES
            .iter()
            .map(|r| r.canonical_name)
            .collect();
        assert!(
            distinct.len() >= 6,
            "Stream E gate requires \u{2265}6 distinct SDKs; have {}",
            distinct.len()
        );
    }

    #[test]
    fn match_against_synthetic_onesignal_dex_recovers_version() {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../droidsaw-dex/tests/fixtures/sbom/dex_sdk_version/OneSignalVersion.dex");
        let alt = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(
            "../droidsaw-dex-wt-dex-version-constants/tests/fixtures/sbom/dex_sdk_version/OneSignalVersion.dex",
        );
        let fixture_path = if path.exists() { path } else { alt };
        let bytes = std::fs::read(&fixture_path)
            .unwrap_or_else(|e| panic!("read fixture {}: {e}", fixture_path.display()));
        let dex = DexFile::parse(&bytes, None).expect("fixture parses");
        let result = match_against(&dex);

        assert!(
            result.contains_key("onesignal-android-sdk"),
            "expected onesignal-android-sdk in {result:?}"
        );
        let entry = &result["onesignal-android-sdk"];
        assert_eq!(entry.version, "5.1.6");
        assert_eq!(entry.confidence, 0.95);
        assert_eq!(entry.technique, DexSdkVersionTechnique::ExactStaticField);
        assert_eq!(entry.cpe_vendor_product, Some(("onesignal", "onesignal_sdk")));
    }
}
