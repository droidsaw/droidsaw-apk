//! SBOM Stream D — Native binary version-string cataloger.
//!
//! Many embedded C/C++ libraries leave their release version as a
//! literal string in `.rodata`: OpenSSL's `"OpenSSL 3.0.10 1 Aug 2023"`
//! banner, libcurl's `"libcurl/7.84.0"`, libpng's `"libpng version
//! 1.6.37"`. Pair that with the DT_SONAME from `.dynamic`
//! ([`crate::elf::ElfInfo::soname`]) and we recover the SDK-equivalent
//! version data for native libraries — the surface where Grype's NVD
//! coverage is rich (OpenSSL alone has hundreds of CVE entries).
//!
//! Pure-Rust, no `regex` dependency: the version-shape parser is a
//! 30-line state machine over ASCII digits + dots + an optional
//! single-letter suffix (OpenSSL convention `1.1.1a`).
//!
//! Out of scope:
//! - Symbol-version inference (`OPENSSL_1_1_0` in `.dynsym`) — a
//!   `.dynsym` walk and prefix-stripping pass; follow-up stream.
//! - `.comment` toolchain extraction (`"GCC: (GNU) 9.3.0"`) —
//!   Stream H's JVM-side toolchain track is the matching surface.
//! - SQLite version extraction: the bare `"3.39.0"` form on stock
//!   SQLite builds is too generic to anchor against without high
//!   false-positive risk. Not yet implemented.
//!
//! Output: `(canonical_name, version)` per matching rule. The SBOM
//! emit code attaches version to the existing
//! `pkg:generic/<abi>/<lib>` component and surfaces canonical_name as
//! a `droidsaw:canonical-name` property so consumers can group
//! "libssl/libcrypto" pairs under one upstream identity.

use crate::elf::ElfString;

/// One curated rule for native-library version extraction.
#[derive(Debug, Clone, Copy)]
pub struct NativeLibRule {
    /// Substring match against the `.so` file name (e.g., `"libssl"`,
    /// `"libcrypto"`, `"libcurl"`). Case-sensitive.
    pub name_pattern: &'static str,
    /// Optional DT_SONAME substring match. When `Some`, this rule only
    /// fires if the parsed [`crate::elf::ElfInfo::soname`] contains the
    /// pattern. Used to distinguish multiple TLS implementations that
    /// share `libssl.so` as their on-disk name (OpenSSL vs BoringSSL vs
    /// LibreSSL).
    pub soname_pattern: Option<&'static str>,
    /// The version-string anchor in `.rodata`. The parser finds strings
    /// starting with this prefix, then extracts a leading
    /// digits-dots-letter token as the version. Example:
    /// `"OpenSSL "` matches `"OpenSSL 1.1.1a  20 Nov 2018"` and yields
    /// `"1.1.1a"`.
    pub rodata_prefix: &'static str,
    /// Canonical upstream name for SBOM emit. Multiple rules can share
    /// a canonical name (e.g., the `libssl` + `libcrypto` rules both
    /// resolve to `"openssl"` because the two `.so` files ship together
    /// and share a release cadence).
    pub canonical_name: &'static str,
    /// Opportunistic CPE 2.3 `(vendor, product)` tuple. The SBOM emit
    /// builds `cpe:2.3:a:<vendor>:<product>:<version>:*:*:*:*:*:*:*`
    /// from this — the CPE form Grype's NVD matcher requires to land
    /// CVE hits on native libraries (`pkg:generic` purls don't carry
    /// enough identity for the Java/Maven/npm-ecosystem matchers to
    /// route, so CPE is the load-bearing identifier for this class).
    /// `None` only when no NVD-indexed CPE exists for the upstream.
    /// Such rules cannot contribute VEX claims (the scanner has no CPE
    /// to match against), so use sparingly.
    pub cpe_vendor_product: Option<(&'static str, &'static str)>,
}

/// Curated table. Order matters: rules are tried top-to-bottom, first
/// match wins per `(name_pattern, soname_pattern)`-distinguished entry.
///
/// Coverage gauge: ≥10 entries per acceptance gate. Multiple rules per
/// canonical library are intentional (different `.so` files within the
/// same upstream project; BoringSSL/LibreSSL forks of `libssl`).
pub const NATIVE_LIB_RULES: &[NativeLibRule] = &[
    // ── OpenSSL family ──
    NativeLibRule {
        name_pattern: "libssl",
        soname_pattern: None,
        rodata_prefix: "OpenSSL ",
        canonical_name: "openssl",
        cpe_vendor_product: Some(("openssl", "openssl")),
    },
    NativeLibRule {
        name_pattern: "libcrypto",
        soname_pattern: None,
        rodata_prefix: "OpenSSL ",
        canonical_name: "openssl",
        cpe_vendor_product: Some(("openssl", "openssl")),
    },
    NativeLibRule {
        name_pattern: "libssl",
        soname_pattern: None,
        rodata_prefix: "LibreSSL ",
        canonical_name: "libressl",
        cpe_vendor_product: Some(("openbsd", "libressl")),
    },
    // ── HTTP / networking ──
    NativeLibRule {
        name_pattern: "libcurl",
        soname_pattern: None,
        rodata_prefix: "libcurl/",
        canonical_name: "libcurl",
        cpe_vendor_product: Some(("haxx", "libcurl")),
    },
    NativeLibRule {
        name_pattern: "libnghttp2",
        soname_pattern: None,
        rodata_prefix: "nghttp2/",
        canonical_name: "nghttp2",
        cpe_vendor_product: Some(("nghttp2", "nghttp2")),
    },
    // ── Image codecs ──
    NativeLibRule {
        name_pattern: "libpng",
        soname_pattern: None,
        rodata_prefix: "libpng version ",
        canonical_name: "libpng",
        cpe_vendor_product: Some(("libpng", "libpng")),
    },
    NativeLibRule {
        name_pattern: "libjpeg",
        soname_pattern: None,
        rodata_prefix: "libjpeg-turbo version ",
        canonical_name: "libjpeg-turbo",
        cpe_vendor_product: Some(("libjpeg-turbo", "libjpeg-turbo")),
    },
    NativeLibRule {
        name_pattern: "libwebp",
        soname_pattern: None,
        rodata_prefix: "WebP encoder version ",
        canonical_name: "libwebp",
        cpe_vendor_product: Some(("webmproject", "libwebp")),
    },
    NativeLibRule {
        name_pattern: "libwebp",
        soname_pattern: None,
        rodata_prefix: "WebP decoder version ",
        canonical_name: "libwebp",
        cpe_vendor_product: Some(("webmproject", "libwebp")),
    },
    // ── Internationalization ──
    NativeLibRule {
        name_pattern: "libicu",
        soname_pattern: None,
        rodata_prefix: "ICU version ",
        canonical_name: "icu",
        cpe_vendor_product: Some(("icu-project", "international_components_for_unicode")),
    },
    // ── Crypto / hashing ──
    NativeLibRule {
        name_pattern: "libsodium",
        soname_pattern: None,
        rodata_prefix: "libsodium ",
        canonical_name: "libsodium",
        cpe_vendor_product: Some(("libsodium_project", "libsodium")),
    },
    // ── Async I/O ──
    NativeLibRule {
        name_pattern: "libuv",
        soname_pattern: None,
        rodata_prefix: "libuv-",
        canonical_name: "libuv",
        cpe_vendor_product: Some(("libuv", "libuv")),
    },
    // ── XML ──
    NativeLibRule {
        name_pattern: "libxml2",
        soname_pattern: None,
        rodata_prefix: "libxml ",
        canonical_name: "libxml2",
        cpe_vendor_product: Some(("xmlsoft", "libxml2")),
    },
    // ── Compression ──
    //
    // zlib's version is embedded as the deflate/inflate copyright
    // strings (`" deflate 1.2.11 Copyright 1995-2017 Mark Adler "`).
    // Two rules: optimized builds sometimes keep only one of the two
    // copyright strings; first-match-wins on either suffices.
    //
    // `name_pattern: "libz"` over-matches `libzip`/`libzstd`/etc., but
    // the rodata-prefix filter is tight (those libs don't ship the
    // zlib copyright string unless they statically embed zlib — in
    // which case attributing zlib content to that .so is correct).
    NativeLibRule {
        name_pattern: "libz",
        soname_pattern: None,
        rodata_prefix: " deflate ",
        canonical_name: "zlib",
        cpe_vendor_product: Some(("zlib", "zlib")),
    },
    NativeLibRule {
        name_pattern: "libz",
        soname_pattern: None,
        rodata_prefix: " inflate ",
        canonical_name: "zlib",
        cpe_vendor_product: Some(("zlib", "zlib")),
    },
];

/// Resolution result: which curated rule fired + the extracted version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeLibVersion {
    /// Canonical upstream name (e.g., `"openssl"`). Multiple `.so`
    /// files in the same APK can share a canonical name; consumers
    /// dedupe by `(canonical_name, version)` if they care.
    pub canonical_name: String,
    /// Extracted dotted version (e.g., `"1.1.1a"`, `"7.84.0"`,
    /// `"1.6.37"`).
    pub version: String,
    /// The matched rodata string verbatim, kept as evidence for the
    /// SBOM `evidence.identity.methods[]` array.
    pub matched_string: String,
    /// CPE 2.3 `(vendor, product)` tuple from the matched rule. The
    /// SBOM emit appends `:<version>:*:*:*:*:*:*:*` to produce a full
    /// CPE 2.3 string. `None` when the upstream has no NVD-indexed
    /// CPE — rules without a CPE cannot contribute VEX claims (Grype's
    /// NVD matcher needs CPE to route a CVE), so such rules are
    /// audit-burdened: keep only if the canonical_name carries other
    /// downstream value.
    pub cpe_vendor_product: Option<(String, String)>,
}

/// Run the curated table against a single native lib's `.rodata`
/// strings + optional DT_SONAME. Returns the first matching rule's
/// `(canonical_name, version, matched_string)` or `None` when no rule
/// matches.
///
/// Honest absence: rules whose `rodata_prefix` is not found in any
/// extracted string produce no result. Never fabricate.
#[must_use]
pub fn extract_version(
    lib_name: &str,
    soname: Option<&str>,
    rodata_strings: &[ElfString],
) -> Option<NativeLibVersion> {
    for rule in NATIVE_LIB_RULES {
        if !lib_name.contains(rule.name_pattern) {
            continue;
        }
        if let Some(needle) = rule.soname_pattern {
            match soname {
                Some(s) if s.contains(needle) => {}
                _ => continue,
            }
        }
        for entry in rodata_strings {
            if let Some(version) = parse_version_after_prefix(&entry.value, rule.rodata_prefix)
            {
                return Some(NativeLibVersion {
                    canonical_name: rule.canonical_name.to_owned(),
                    version,
                    matched_string: entry.value.clone(),
                    cpe_vendor_product: rule
                        .cpe_vendor_product
                        .map(|(v, p)| (v.to_owned(), p.to_owned())),
                });
            }
        }
    }
    None
}

/// Parse a leading version token after a fixed prefix.
///
/// Accepts: `<digits>.<digits>.<digits>[a-z]?` where `[a-z]?` is the
/// OpenSSL letter-suffix convention (`1.1.1a`, `1.1.1z`). Up to 4
/// dotted components are accepted (`X.Y.Z.W` for libraries that ship
/// 4-segment versions). The token must contain at least 2 dots to
/// count as a version — `"1.5"` alone is not specific enough and is
/// rejected (saves false positives on date stamps + bare counters).
///
/// Returns the extracted version as a `String`, or `None` when the
/// prefix is absent or no semver-shaped token follows.
fn parse_version_after_prefix(s: &str, prefix: &str) -> Option<String> {
    let rest = s.strip_prefix(prefix)?;
    let mut version = String::new();
    let mut dots = 0usize;
    let mut last_was_digit = false;
    let mut saw_letter = false;
    for ch in rest.chars() {
        if ch.is_ascii_digit() {
            version.push(ch);
            last_was_digit = true;
        } else if ch == '.' && last_was_digit && dots < 4 {
            version.push('.');
            dots = dots.saturating_add(1);
            last_was_digit = false;
        } else if ch.is_ascii_alphabetic() && last_was_digit && dots >= 1 && !saw_letter {
            // OpenSSL-style letter suffix (`1.1.1a`). Single letter only.
            version.push(ch);
            saw_letter = true;
            break;
        } else {
            break;
        }
    }
    if dots >= 2 && (last_was_digit || saw_letter) {
        Some(version)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(section: &'static str, value: &str) -> ElfString {
        ElfString {
            section,
            offset: 0,
            value: value.to_owned(),
        }
    }

    // ── Version-token parser ──────────────────────────────────────────

    #[test]
    fn parse_extracts_openssl_canonical_banner() {
        assert_eq!(
            parse_version_after_prefix("OpenSSL 1.1.1a  20 Nov 2018", "OpenSSL ").as_deref(),
            Some("1.1.1a"),
        );
        assert_eq!(
            parse_version_after_prefix("OpenSSL 3.0.10 1 Aug 2023", "OpenSSL ").as_deref(),
            Some("3.0.10"),
        );
    }

    #[test]
    fn parse_extracts_libcurl_slash_form() {
        assert_eq!(
            parse_version_after_prefix("libcurl/7.84.0 OpenSSL/1.1.1q", "libcurl/").as_deref(),
            Some("7.84.0"),
        );
    }

    #[test]
    fn parse_rejects_short_form_with_only_one_dot() {
        // "1.5" is not specific enough to count as a version.
        assert_eq!(parse_version_after_prefix("foo 1.5", "foo "), None);
    }

    #[test]
    fn parse_returns_none_when_prefix_absent() {
        assert_eq!(parse_version_after_prefix("hello world", "OpenSSL "), None);
    }

    #[test]
    fn parse_handles_four_component_version() {
        assert_eq!(
            parse_version_after_prefix("X 1.2.3.4 trailing", "X ").as_deref(),
            Some("1.2.3.4"),
        );
    }

    #[test]
    fn parse_only_accepts_single_letter_suffix() {
        // "1.1.1ab" is malformed; we keep "1.1.1a" and stop at 'b'.
        assert_eq!(
            parse_version_after_prefix("X 1.1.1ab rest", "X ").as_deref(),
            Some("1.1.1a"),
        );
    }

    // ── Rule-driven extraction ─────────────────────────────────────────

    #[test]
    fn openssl_libssl_matches_rodata_banner() {
        let strings = vec![
            s(".rodata", "some unrelated string"),
            s(".rodata", "OpenSSL 1.1.1a  20 Nov 2018"),
        ];
        let v =
            extract_version("libssl.so", Some("libssl.so.1.1"), &strings).expect("matched");
        assert_eq!(v.canonical_name, "openssl");
        assert_eq!(v.version, "1.1.1a");
        assert!(v.matched_string.contains("20 Nov 2018"));
    }

    #[test]
    fn openssl_libcrypto_also_matches() {
        let strings = vec![s(".rodata", "OpenSSL 3.0.10 1 Aug 2023")];
        let v = extract_version("libcrypto.so", None, &strings).expect("matched");
        assert_eq!(v.canonical_name, "openssl");
        assert_eq!(v.version, "3.0.10");
    }

    #[test]
    fn libcurl_matches_slash_form() {
        let strings = vec![
            s(".rodata", "User-Agent: curl/7.84.0"),
            s(".rodata", "libcurl/7.84.0 OpenSSL/1.1.1q zlib/1.2.11"),
        ];
        let v = extract_version("libcurl.so", None, &strings).expect("matched");
        assert_eq!(v.canonical_name, "libcurl");
        assert_eq!(v.version, "7.84.0");
    }

    #[test]
    fn libpng_matches_version_form() {
        let strings = vec![s(".rodata", "libpng version 1.6.37 - April 14, 2019")];
        let v = extract_version("libpng16.so", None, &strings).expect("matched");
        assert_eq!(v.canonical_name, "libpng");
        assert_eq!(v.version, "1.6.37");
    }

    #[test]
    fn zlib_deflate_copyright_matches() {
        let strings = vec![s(
            ".rodata",
            " deflate 1.2.11 Copyright 1995-2017 Mark Adler ",
        )];
        let v = extract_version("libz.so", None, &strings).expect("matched");
        assert_eq!(v.canonical_name, "zlib");
        assert_eq!(v.version, "1.2.11");
    }

    #[test]
    fn zlib_inflate_copyright_matches_when_deflate_stripped() {
        let strings = vec![s(
            ".rodata",
            " inflate 1.2.13 Copyright 1995-2022 Mark Adler ",
        )];
        let v = extract_version("libz.so", None, &strings).expect("matched");
        assert_eq!(v.canonical_name, "zlib");
        assert_eq!(v.version, "1.2.13");
    }

    #[test]
    fn unknown_library_yields_none() {
        let strings = vec![s(".rodata", "some random string")];
        assert!(extract_version("libfoo.so", None, &strings).is_none());
    }

    #[test]
    fn matching_library_without_version_string_yields_none() {
        // libssl.so with no OpenSSL banner anywhere — honest absence.
        let strings = vec![s(".rodata", "OPENSSL_sk_new_null")];
        assert!(extract_version("libssl.so", None, &strings).is_none());
    }

    #[test]
    fn curated_table_has_at_least_ten_entries() {
        assert!(
            NATIVE_LIB_RULES.len() >= 10,
            "curated table must have ≥10 entries; got {}",
            NATIVE_LIB_RULES.len(),
        );
    }

    #[test]
    fn curated_table_covers_required_libraries() {
        let canonical: Vec<&str> = NATIVE_LIB_RULES
            .iter()
            .map(|r| r.canonical_name)
            .collect();
        for required in &[
            "openssl", "libressl", "libcurl", "libpng", "libjpeg-turbo", "libwebp", "icu",
            "libsodium", "libuv", "zlib",
        ] {
            assert!(
                canonical.contains(required),
                "curated table must cover {required}; got {canonical:?}",
            );
        }
    }
}
