//! Post-YARA second-pass verifier table.
//!
//! YARA runs first and emits the raw match list. This module provides
//! `apply_verifiers`, which walks that list and applies rule-specific
//! predicates that can downgrade (reduce severity) or dismiss a match
//! based on structural context available without decompilation.
//!
//! ## Design
//!
//! A [`VerifierTable`] maps YARA rule-identifier strings to [`VerifierFn`]
//! callbacks. Unregistered rules pass through unchanged. Verifiers that fire
//! annotate the match with a `verifier_reason` note in the [`YaraMatch`]
//! metadata so analysts can see *why* severity changed. The actual
//! Finding-level severity change happens in `match_to_finding_verified`
//! downstream — verifiers operate on `YaraMatch`, not `Finding`, to keep the
//! conversion path in one place.
//!
//! ## Verifier API
//!
//! Each [`VerifierFn`] receives a [`VerifierInput`] (match metadata + the
//! pre-computed library-namespace set for the containing DEX buffer + the
//! per-class cipher-loader relation). It returns a [`VerifierVerdict`]:
//!
//! - `Confirm` — no change; finding emits at the rule's declared severity.
//! - `Downgrade { reason, to, id }` — reduce severity; `reason` is appended to
//!   the `detail` field as `; verifier: <reason>`; when `id` is `Some`, the
//!   finding id is overridden (the per-class crypto locality downgrade sets
//!   `Some("LIBRARY_CRYPTO")`).
//! - `Dismiss { reason }` — suppress the finding entirely; `reason` is
//!   logged at trace level if the tracing feature is enabled.
//!
//! Verifiers only reduce severity; they never promote a finding higher than
//! YARA emitted.
//!
//! ## Crypto downgrade authority
//!
//! The crypto downgrade is decided per-class: `verify_crypto_locality`
//! resolves which classes load the cipher string (via the DEX `const-string`
//! xref relation in `VerifierInput.crypto_loaders`) and downgrades only when
//! every loader is library / framework / third-party code. Byte-presence of a
//! library type-descriptor marker anywhere in the buffer is NOT sufficient —
//! a dead marker string cannot move attribution.
//!
//! ## Documented verifiers
//!
//! | Rule | FP shape | Verifier logic |
//! |---|---|---|
//! | `aes_ecb_mode` | JCA registration string / library-only loaders | registration → per-class locality (`LIBRARY_CRYPTO` Info) → Confirm |
//! | `openai_api_key` | Hermes string-pool icon-name concatenation | target is `hermes:` or `hermes-string-table:` tagged → word-boundary gate |
//! | `aws_secret_access_key` | Asset binary blobs | target is a non-DEX asset with known binary magic extension → dismiss |
//! | `aws_secret_access_key` | Pre-signed S3 URL | matched bytes contain `X-Amz-Credential=` → downgrade to Low |
//! | `aws_secret_access_key` | AWS SDK namespace class body | DEX namespaces contain `AwsSdkJavaV2` or `AwsSdkJavaV1` → downgrade to Low (`top-yara-aws-secret-key-fp` S3 gate) |

#![allow(missing_docs, reason = "internal")]

use std::collections::HashMap;

use crate::yara_scan::{LibraryNamespace, YaraMatch};

// ── Public types ──────────────────────────────────────────────────────────────

/// Input context passed to each verifier callback.
///
/// Contains the YARA match (with `matched_strings`) and the pre-computed
/// library-namespace set for the DEX buffer this match originated from.
/// For non-DEX targets (assets, ELF, manifest) `namespaces` is empty.
pub struct VerifierInput<'a> {
    /// The YARA match to evaluate.
    pub m: &'a YaraMatch,
    /// Library namespaces detected in the containing DEX buffer, or empty for
    /// non-DEX targets. Computed by `detect_library_namespaces` before the
    /// scan pass.
    pub namespaces: &'a std::collections::BTreeSet<LibraryNamespace>,
    /// Cipher-bearing pool strings for the match's DEX target — the enclosing
    /// DEX string-pool entries that contain a crypto cipher substring. Empty
    /// for non-DEX targets and for DEX targets whose pool carries no
    /// cipher-bearing string. Re-derived per-target by the audit caller via a
    /// targeted DEX string-pool lookup, because a YARA match carries only the
    /// matched pattern bytes, not the enclosing pool string.
    pub crypto_strings: &'a [String],
    /// Cipher-string → loader class descriptors for the match's DEX target.
    /// Each key is a cipher-bearing pool string; each value is the set of DEX
    /// class descriptors whose methods load that string via `const-string`.
    /// Built from the DEX xref string→methods relation. Empty for non-DEX
    /// targets and for DEX targets whose xref build failed or produced no
    /// loaders. Used by `verify_crypto_locality` to separate a provider's
    /// registry value from real app usage.
    pub crypto_loaders: &'a std::collections::BTreeMap<String, Vec<String>>,
    /// The application package id from the manifest, or `None` when the
    /// manifest is absent or failed to parse. `None` makes the locality
    /// classifier keep the match (it cannot decide first-party without a
    /// package root).
    pub app_package: Option<&'a str>,
}

/// Verdict returned by a verifier callback.
#[derive(Debug, Clone)]
pub enum VerifierVerdict {
    /// No structural FP context detected; emit at declared severity.
    Confirm,
    /// FP context detected; reduce severity to `to` and annotate `detail`.
    Downgrade {
        /// Human-readable reason, appended to the finding detail string as
        /// `; verifier: <reason>`.
        reason: &'static str,
        /// New (lower) severity for the finding.
        to: droidsaw_common::Severity,
        /// Finding-id override. `None` keeps the match's category-derived id
        /// (e.g. `YARA_CRYPTO`); `Some(new_id)` replaces it. The per-class
        /// locality downgrade sets `Some("LIBRARY_CRYPTO")` so genuinely
        /// library-loaded crypto carries that id, decided per loading class.
        id: Option<&'static str>,
    },
    /// FP context is conclusive; suppress this finding entirely.
    Dismiss {
        /// Human-readable reason (logged at trace level; not surfaced to analyst).
        reason: &'static str,
    },
}

/// Type alias for a verifier callback.
///
/// Signature: `fn(input: &VerifierInput<'_>) -> VerifierVerdict`.
/// Must be `Send + Sync` so the table can live in a `static` or be shared
/// across threads.
pub type VerifierFn = fn(&VerifierInput<'_>) -> VerifierVerdict;

/// Registry of per-rule verifier callbacks.
///
/// Construct via [`VerifierTable::default`] (which pre-registers the
/// documented verifiers) or [`VerifierTable::empty`] (testing).
pub struct VerifierTable {
    /// Map from YARA rule identifier to verifier callback.
    table: HashMap<&'static str, VerifierFn>,
}

impl Default for VerifierTable {
    /// Returns a table with the documented verifiers pre-registered.
    fn default() -> Self {
        let mut t = Self::empty();
        t.register("aes_ecb_mode", verify_aes_ecb_mode);
        t.register("rsa_no_padding", verify_rsa_no_padding);
        t.register("rc4_rc2_weak_cipher", verify_rc4_rc2_weak_cipher);
        t.register("des_weak_cipher", verify_des_weak_cipher);
        t.register("pkcs1_v1_5_rsa", verify_pkcs1_v1_5_rsa);
        t.register("custom_prng", verify_custom_prng);
        t.register("blowfish_weak_cipher", verify_blowfish_weak_cipher);
        t.register("openai_api_key", verify_openai_api_key);
        t.register("aws_secret_access_key", verify_aws_secret_access_key);
        t
    }
}

impl VerifierTable {
    /// Returns an empty table (no verifiers registered).
    ///
    /// Useful for testing: register only the verifier under test.
    pub fn empty() -> Self {
        Self {
            table: HashMap::new(),
        }
    }

    /// Register a verifier for a YARA rule identifier.
    ///
    /// If a verifier is already registered for `rule_id`, it is replaced.
    pub fn register(&mut self, rule_id: &'static str, f: VerifierFn) {
        self.table.insert(rule_id, f);
    }

    /// Look up the verifier for a rule identifier. Returns `None` if no
    /// verifier is registered (pass-through).
    pub fn get(&self, rule_id: &str) -> Option<VerifierFn> {
        self.table.get(rule_id).copied()
    }
}

// ── apply_verifiers ───────────────────────────────────────────────────────────

/// Apply the verifier table to a list of YARA matches, returning the filtered
/// and annotated result.
///
/// For each match:
/// - If no verifier is registered for that rule, the match passes through
///   unchanged.
/// - If a verifier returns `Confirm`, the match passes through unchanged.
/// - If a verifier returns `Downgrade { reason, to }`, the match's metadata
///   is annotated with `("verifier_reason", reason)` and a
///   `("verifier_severity", <new_severity>)` entry. The `match_to_finding`
///   path reads these to emit at the downgraded severity.
/// - If a verifier returns `Dismiss { reason }`, the match is dropped.
///
/// The `namespaces_by_target` map provides the pre-computed library-namespace
/// set for each DEX target (keyed by `m.target`). Non-DEX targets are looked
/// up and return the empty set.
///
/// The `crypto_strings_by_target` map provides the cipher-bearing pool strings
/// for each DEX target (keyed by `m.target`). Targets with no entry — including
/// every non-DEX target — resolve to an empty slice.
///
/// The `crypto_loaders_by_target` map provides the per-DEX cipher-string →
/// loader-class-descriptor relation (keyed by `m.target`). Targets with no
/// entry — including every non-DEX target — resolve to an empty map. The
/// `app_package` is the manifest package id (or `None`), threaded into every
/// `VerifierInput` so the locality classifier can decide first-party.
pub fn apply_verifiers<'a>(
    matches: impl IntoIterator<Item = &'a YaraMatch>,
    table: &VerifierTable,
    namespaces_by_target: &std::collections::BTreeMap<
        String,
        std::collections::BTreeSet<LibraryNamespace>,
    >,
    crypto_strings_by_target: &std::collections::BTreeMap<String, Vec<String>>,
    crypto_loaders_by_target: &std::collections::BTreeMap<
        String,
        std::collections::BTreeMap<String, Vec<String>>,
    >,
    app_package: Option<&str>,
) -> Vec<AnnotatedMatch> {
    static EMPTY_NS: std::sync::OnceLock<std::collections::BTreeSet<LibraryNamespace>> =
        std::sync::OnceLock::new();
    let empty_ns = EMPTY_NS.get_or_init(std::collections::BTreeSet::new);
    static EMPTY_LOADERS: std::sync::OnceLock<std::collections::BTreeMap<String, Vec<String>>> =
        std::sync::OnceLock::new();
    let empty_loaders = EMPTY_LOADERS.get_or_init(std::collections::BTreeMap::new);

    let mut out = Vec::new();
    for m in matches {
        let Some(verifier) = table.get(&m.rule) else {
            out.push(AnnotatedMatch {
                m: m.clone(),
                verdict: VerifierVerdict::Confirm,
            });
            continue;
        };
        let namespaces = namespaces_by_target.get(&m.target).unwrap_or(empty_ns);
        let crypto_strings = crypto_strings_by_target
            .get(&m.target)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let crypto_loaders = crypto_loaders_by_target
            .get(&m.target)
            .unwrap_or(empty_loaders);
        let input = VerifierInput {
            m,
            namespaces,
            crypto_strings,
            crypto_loaders,
            app_package,
        };
        let verdict = verifier(&input);
        match &verdict {
            VerifierVerdict::Dismiss { .. } => {
                // drop — do not push
            }
            VerifierVerdict::Confirm | VerifierVerdict::Downgrade { .. } => {
                out.push(AnnotatedMatch {
                    m: m.clone(),
                    verdict,
                });
            }
        }
    }
    out
}

/// A YARA match paired with the verifier verdict.
///
/// Callers pass this to `match_to_finding_verified` (which replaces the
/// direct `match_to_finding` call in the audit pipeline) to emit the
/// finding at the correct post-verification severity.
#[derive(Debug)]
pub struct AnnotatedMatch {
    /// The original YARA match.
    pub m: YaraMatch,
    /// Verifier verdict. `Confirm` = pass-through; `Downgrade` = reduced
    /// severity + reason string; `Dismiss` never appears here (dropped by
    /// `apply_verifiers`).
    pub verdict: VerifierVerdict,
}

/// Convert an [`AnnotatedMatch`] into a [`droidsaw_common::Finding`], with
/// awareness of verifier verdicts.
///
/// - `Confirm` → delegates to `match_to_finding` unchanged.
/// - `Downgrade { to, reason, id }` → delegates, then overrides severity to
///   `to`, appends `; verifier: <reason>` to the detail string, and — when
///   `id` is `Some(new_id)` — replaces the finding id (the per-class locality
///   downgrade sets `Some("LIBRARY_CRYPTO")`; other downgrades keep `None`).
///
/// `Dismiss` does not appear here: `apply_verifiers` already dropped those
/// matches.
pub fn match_to_finding_verified(am: &AnnotatedMatch) -> droidsaw_common::Finding {
    let mut finding = crate::yara_scan::match_to_finding(&am.m);
    if let VerifierVerdict::Downgrade { to, reason, id } = &am.verdict {
        finding.severity = *to;
        finding.detail = format!("{}; verifier: {}", finding.detail, reason);
        if let Some(new_id) = id {
            finding.id = (*new_id).to_string();
        }
    }
    finding
}

// ── Crypto registration/denylist context ────────────────────────────────────

/// True when `s` is NOT a genuine `Cipher.getInstance()` transform — i.e. it is
/// a JCA provider-registration key, a fully-qualified class name, an
/// error/log message, a cipher-suite constant, or a regex-style denylist
/// pattern, rather than an algorithm transform string passed to
/// `Cipher.getInstance()`.
///
/// A genuine transform has the shape `ALGO[/MODE/PADDING]` and is restricted to
/// ASCII alphanumerics, `/`, and `-`. Such a string never contains a dot,
/// whitespace, `$`, or a regex metacharacter, so this predicate never reports a
/// genuine transform as downgradeable (it is biased toward keeping a match).
///
/// Kept (NOT downgradeable) when:
/// - `s` contains `getInstance(` (case-insensitive) — a stored cipher-construction
///   call literal is direct usage evidence, even though it also contains `(`.
///   This guard runs first so a literal such as `Cipher.getInstance("DESede")`
///   is kept rather than read as a registration string.
///
/// Downgradeable when ANY of:
/// - `s` contains ASCII whitespace (space, tab, newline) — an error/log message;
/// - `s` contains any of `.` `$` `|` `*` `[` `]` `(` `)` `\` `?` `^` — a JCA
///   property key, FQCN, Java inner-class name, or regex-style denylist entry;
/// - `s` starts with `TLS_` or `SSL_` (case-insensitive) — a cipher-suite
///   constant, typically an allow/deny list entry.
fn is_downgradeable_crypto_context(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    if lower.contains("getinstance(") {
        return false;
    }
    if lower.starts_with("tls_") || lower.starts_with("ssl_") {
        return true;
    }
    s.bytes().any(|b| {
        b == b' '
            || b == b'\t'
            || b == b'\n'
            || b == b'\r'
            || matches!(
                b,
                b'.' | b'$' | b'|' | b'*' | b'[' | b']' | b'(' | b')' | b'\\' | b'?' | b'^'
            )
    })
}

/// Shared core for the crypto-context verifiers. `patterns` are the cipher
/// substrings for one rule (case-insensitive). Returns:
/// - `None` when no pool string for this target contains any of `patterns` —
///   no pool evidence, so the caller keeps the match (bias-to-keep);
/// - `Some(Downgrade { to: Info, .. })` when every cipher-bearing pool string
///   is a registration/class-name/denylist string (not a `getInstance()`
///   transform);
/// - `None` when at least one cipher-bearing pool string is a genuine
///   transform — the match is kept.
fn verify_crypto_registration(
    input: &VerifierInput<'_>,
    patterns: &[&str],
) -> Option<VerifierVerdict> {
    let mut cipher_strings = input.crypto_strings.iter().filter(|s| {
        let lower = s.to_ascii_lowercase();
        patterns
            .iter()
            .any(|p| lower.contains(&p.to_ascii_lowercase()))
    });
    // Split head from tail: take the first cipher-bearing string, then let
    // `all()` short-circuit over the remainder. A single forward traversal;
    // `peek()` would yield `Option<&&String>` and need an extra deref here.
    let first = cipher_strings.next();
    let Some(first) = first else {
        // No cipher-bearing pool string for this target — no pool evidence.
        return None;
    };
    let all_registration = is_downgradeable_crypto_context(first)
        && cipher_strings.all(|s| is_downgradeable_crypto_context(s));
    if all_registration {
        Some(VerifierVerdict::Downgrade {
            reason: "all matched cipher strings are JCA provider-registration, class-name, or denylist strings, not getInstance() usage",
            to: droidsaw_common::Severity::Info,
            id: None,
        })
    } else {
        None
    }
}

// ── Per-class locality (first-party vs library/framework) ───────────────────

/// True when `class` (a DEX type descriptor such as `Lcom/foo/app/Crypto;`)
/// is rooted under the application package's first three path segments.
///
/// The package root is the manifest package id's first three dot-segments
/// joined with `/` (e.g. `com.foo.app.feature` → `com/foo/app`). A descriptor
/// is first-party when, after stripping a leading array marker `[`, it begins
/// with `L<root>/` — the trailing slash prevents a sibling package such as
/// `com.foo.appstore` from matching the `com.foo.app` root. An empty package
/// or empty root yields `false` (cannot classify).
fn class_is_first_party(class: &str, pkg: &str) -> bool {
    if pkg.is_empty() {
        return false;
    }
    let root = pkg.split('.').take(3).collect::<Vec<_>>().join("/");
    if root.is_empty() {
        return false;
    }
    class
        .trim_start_matches('[')
        .starts_with(&format!("L{root}/"))
}

/// True when `class` (a DEX type descriptor) has the shape an R8/ProGuard
/// repackage produces: a short package segment (≤2 chars) among the first two,
/// e.g. `La/b/C;`, `Lx/Y;`, or a `-repackageclasses 'com.x'` form `Lcom/x/A;`.
///
/// The leading `L` and any array `[` markers are stripped, the descriptor is
/// split on `/`, and the final segment (the class name) is separated from the
/// package segments. Returns true when:
/// - ANY of the first two package segments is non-empty and ≤2 chars — catches
///   `La/b/C;`, `Lx/Y;`, and the `-repackageclasses 'com.x'` form `Lcom/x/A;`
///   (real-length first segment, single renamed second segment); or
/// - the descriptor has NO package (a flat `-repackageclasses ''` shape) and a
///   short class name (≤3 chars), e.g. `Li5;` / `Lqk2;`.
///
/// Using ANY (not ALL) and covering the bare-class shape biases toward
/// classifying uncertain code as obfuscated, which KEEPS the match (it does not
/// suppress) — the safe direction for an attribution that cannot otherwise tell
/// repackaged app code from a third-party library.
fn class_is_obfuscated(class: &str) -> bool {
    let stripped = class.trim_start_matches(['[', 'L']);
    let segments: Vec<&str> = stripped.split('/').collect();
    let Some((class_name, pkg_segments)) = segments.split_last() else {
        return false;
    };
    if pkg_segments.is_empty() {
        // Bare class, no package (R8 `-repackageclasses ''` flat output). A short
        // name (≤3 chars, the R8 flat-rename range) is the repackage shape.
        let name = class_name.trim_end_matches(';');
        return !name.is_empty() && name.len() <= 3;
    }
    pkg_segments
        .iter()
        .take(2)
        .any(|seg| !seg.is_empty() && seg.len() <= 2)
}

/// Second crypto-downgrade path: per-class first-party-vs-library attribution.
///
/// `patterns` are the cipher substrings for one rule (case-insensitive).
/// Resolves which classes load the rule's cipher strings via the DEX xref
/// relation in `input.crypto_loaders`, then downgrades to Info only when every
/// loader is clearly library / framework / third-party code (non-first-party
/// AND non-obfuscated). Bias-to-keep on everything else:
///
/// - `app_package` absent or empty → `None` (cannot classify a first-party root
///   → keep; a blank manifest `package` attribute parses to an empty string);
/// - no loaders for any matching cipher string → `None` (no xref evidence → keep);
/// - any loader is first-party OR obfuscated-shaped → `None` (keep);
/// - otherwise (all loaders are non-first-party, non-obfuscated) →
///   `Some(Downgrade { to: Info })`.
///
/// The loader set comes from `const-string` xrefs only. App code that builds a
/// cipher name at runtime (e.g. `StringBuilder`) leaves no const-string load, so
/// its class may be absent from the loader set; if a co-located library also
/// loads the literal, the match can downgrade. The Info floor preserves it.
fn verify_crypto_locality(input: &VerifierInput<'_>, patterns: &[&str]) -> Option<VerifierVerdict> {
    let pkg = input.app_package?;
    if pkg.is_empty() {
        return None;
    }
    let mut loaders: Vec<&String> = Vec::new();
    for (s, classes) in input.crypto_loaders {
        let lower = s.to_ascii_lowercase();
        if patterns
            .iter()
            .any(|p| lower.contains(&p.to_ascii_lowercase()))
        {
            loaders.extend(classes.iter());
        }
    }
    if loaders.is_empty() {
        return None;
    }
    let keep = loaders
        .iter()
        .any(|c| class_is_first_party(c, pkg) || class_is_obfuscated(c));
    if keep {
        None
    } else {
        Some(VerifierVerdict::Downgrade {
            reason: "every class loading the cipher string is library / framework / third-party code, not app code",
            to: droidsaw_common::Severity::Info,
            id: Some("LIBRARY_CRYPTO"),
        })
    }
}

// ── Verifier implementations ──────────────────────────────────────────────────

/// Verifier for `aes_ecb_mode`.
///
/// FP shapes:
/// - JCA provider-registration / class-name / denylist strings rather than a
///   `Cipher.getInstance("AES/ECB/…")` transform (registration path).
/// - AES-ECB loaded only by library / framework / third-party classes, not by
///   app code (per-class locality path; downgrades to `LIBRARY_CRYPTO` Info).
///
/// Identical structure to the other three crypto verifiers: registration
/// evidence first, then per-class locality, else Confirm. Attribution is by
/// who loads the cipher (`crypto_loaders`), not by byte-presence of a library
/// marker anywhere in the buffer.
pub fn verify_aes_ecb_mode(input: &VerifierInput<'_>) -> VerifierVerdict {
    verify_crypto_registration(input, AES_ECB_PATTERNS)
        .or_else(|| verify_crypto_locality(input, AES_ECB_PATTERNS))
        .unwrap_or(VerifierVerdict::Confirm)
}

/// Cipher substrings for the `aes_ecb_mode` rule (mirror `rules/crypto.yar`).
///
/// Mirrors the rule's `$ecb1`/`$ecb2` literals only. The rule's third pattern,
/// `getInstance("AES")` (bare-`AES`, the default-ECB-provider case), is not
/// listed: its pool form does not contain `AES/ECB`, so a match that fired only
/// via that pattern collects no cipher-bearing string here and falls through to
/// Confirm (bias-to-keep). The one residual blind spot is a pool that holds a
/// bare-`getInstance("AES")` usage string AND a registration string containing
/// `AES/ECB` from a non-BouncyCastle provider: the registration string is the
/// only collected cipher-bearing string, so the match downgrades to Info even
/// though usage is present. String shape cannot resolve this; per-class
/// xref attribution, which sees the loading class, resolves it.
const AES_ECB_PATTERNS: &[&str] = &["AES/ECB", "AES_ECB"];
/// Cipher substrings for the `rsa_no_padding` rule (mirror `rules/crypto.yar`).
const RSA_NO_PADDING_PATTERNS: &[&str] = &["RSA/ECB/NoPadding", "RSA/NONE/NoPadding"];
/// Cipher substrings for the `rc4_rc2_weak_cipher` rule (mirror `rules/crypto.yar`).
const RC4_RC2_PATTERNS: &[&str] = &["RC4", "RC2", "ARCFOUR"];
/// Cipher substrings for the `des_weak_cipher` rule (mirror `rules/crypto.yar`).
const DES_PATTERNS: &[&str] = &["DES/ECB", "DES/CBC", "DESede"];
/// Cipher substrings for the `pkcs1_v1_5_rsa` rule (mirror `rules/crypto.yar`).
const PKCS1_PATTERNS: &[&str] = &["RSA/ECB/PKCS1Padding", "RSA/NONE/PKCS1Padding"];
/// Cipher substrings for the `custom_prng` rule (mirror `rules/crypto.yar`).
const SHA1PRNG_PATTERNS: &[&str] = &["SHA1PRNG"];
/// Cipher substrings for the `blowfish_weak_cipher` rule (mirror `rules/crypto.yar`).
const BLOWFISH_PATTERNS: &[&str] = &["Blowfish"];

/// Verifier for `rsa_no_padding`. Downgrades to Info when every cipher-bearing
/// pool string for the match's DEX target is a JCA registration/class-name/
/// denylist string rather than a `Cipher.getInstance()` transform.
pub fn verify_rsa_no_padding(input: &VerifierInput<'_>) -> VerifierVerdict {
    verify_crypto_registration(input, RSA_NO_PADDING_PATTERNS)
        .or_else(|| verify_crypto_locality(input, RSA_NO_PADDING_PATTERNS))
        .unwrap_or(VerifierVerdict::Confirm)
}

/// Verifier for `rc4_rc2_weak_cipher`. Downgrades to Info when every
/// cipher-bearing pool string for the match's DEX target is a JCA
/// registration/class-name/denylist string rather than a
/// `Cipher.getInstance()` transform.
pub fn verify_rc4_rc2_weak_cipher(input: &VerifierInput<'_>) -> VerifierVerdict {
    verify_crypto_registration(input, RC4_RC2_PATTERNS)
        .or_else(|| verify_crypto_locality(input, RC4_RC2_PATTERNS))
        .unwrap_or(VerifierVerdict::Confirm)
}

/// Verifier for `des_weak_cipher`. Downgrades to Info when every cipher-bearing
/// pool string for the match's DEX target is a JCA registration/class-name/
/// denylist string rather than a `Cipher.getInstance()` transform.
pub fn verify_des_weak_cipher(input: &VerifierInput<'_>) -> VerifierVerdict {
    verify_crypto_registration(input, DES_PATTERNS)
        .or_else(|| verify_crypto_locality(input, DES_PATTERNS))
        .unwrap_or(VerifierVerdict::Confirm)
}

/// Verifier for `pkcs1_v1_5_rsa`. Downgrades to Info (LIBRARY_CRYPTO when
/// library-loaded) when every cipher-bearing pool string for the match's DEX
/// target is a JCA registration/class-name/denylist string or is loaded only by
/// library/framework/third-party classes rather than app code.
pub fn verify_pkcs1_v1_5_rsa(input: &VerifierInput<'_>) -> VerifierVerdict {
    verify_crypto_registration(input, PKCS1_PATTERNS)
        .or_else(|| verify_crypto_locality(input, PKCS1_PATTERNS))
        .unwrap_or(VerifierVerdict::Confirm)
}

/// Verifier for `custom_prng` (SHA1PRNG). Downgrades to Info (LIBRARY_CRYPTO when
/// library-loaded) by the same registration → per-class locality path.
pub fn verify_custom_prng(input: &VerifierInput<'_>) -> VerifierVerdict {
    verify_crypto_registration(input, SHA1PRNG_PATTERNS)
        .or_else(|| verify_crypto_locality(input, SHA1PRNG_PATTERNS))
        .unwrap_or(VerifierVerdict::Confirm)
}

/// Verifier for `blowfish_weak_cipher`. Downgrades to Info (LIBRARY_CRYPTO when
/// library-loaded) by the same registration → per-class locality path.
pub fn verify_blowfish_weak_cipher(input: &VerifierInput<'_>) -> VerifierVerdict {
    verify_crypto_registration(input, BLOWFISH_PATTERNS)
        .or_else(|| verify_crypto_locality(input, BLOWFISH_PATTERNS))
        .unwrap_or(VerifierVerdict::Confirm)
}

/// Verifier for `openai_api_key`.
///
/// FP shape: Hermes HBC bundles pack JS identifier strings back-to-back in
/// a flat string table with no byte delimiters. The pattern `sk-[A-Za-z0-9]{48}`
/// matches cross-boundary runs like `flask-empty-off-outline` (from
/// `react-native-vector-icons`) → `sk-empty-minus-outline…` when the scanner
/// sees the packed blob. The matched value contains no word boundaries between
/// the `sk-` prefix and adjacent icon names.
///
/// Predicate (strictly more specific than the rule):
/// - Target starts with `hermes:`, `hermes-string-table:`,
///   `hermes-string:`, or `hermes-fallback-raw:`.
/// - AND the matched value contains a word-boundary violation: the character
///   immediately before `sk-` (if any captured in the match window) is
///   alphanumeric, or the character immediately after the 51-char (or longer)
///   match is alphanumeric — indicating cross-boundary concatenation.
///
/// Implementation note: because `MATCHED_STRING_CAP` is 1 KB and the `sk-`
/// pattern is short, the match window always starts at the `sk-` prefix. We
/// examine the byte *after* the match window to check for continuation, but
/// YARA only captures from the start of the pattern — we can't look behind.
/// For the Hermes FP shape, the defining signal is the `hermes:` target tag
/// combined with the presence of non-key characters (`-`) inside the 48-char
/// body: real OpenAI keys are base62 alphanumeric only (`[A-Za-z0-9]` no
/// hyphens), while Hermes string-pool concatenations include icon-name chars
/// like hyphens, underscores, and lowercase letters packed in patterns that
/// match the length window.
///
/// Real OpenAI key guard:
/// - A real `sk-XXXXXXXX…` (48 alphanumeric chars, no hyphens) in a non-Hermes
///   target → Confirm.
/// - A real key in a Hermes string table that is properly null-terminated
///   (implying it's a standalone string entry, not a cross-boundary
///   concatenation) would still pass — the downgrade fires only when target is
///   hermes-tagged AND the matched value body contains hyphen characters.
pub fn verify_openai_api_key(input: &VerifierInput<'_>) -> VerifierVerdict {
    // Only fire on Hermes-tagged targets. Four prefixes:
    // - `hermes:` and `hermes-string-table:` — legacy top-binary tags.
    // - `hermes-string:<asset>:<idx>` — per-string scan from
    //   `commands/mod.rs::scan_hbc_per_string`, now fed into the audit
    //   findings pipeline via `Apk::audit_security_with_yara_overrides`.
    // - `hermes-fallback-raw:` — same path's parse-failure fallback,
    //   raw-byte scan over the malformed bundle (cross-boundary FP class
    //   re-introduced for that one asset, so verifier downgrade matters).
    // All four shapes potentially carry the icon-name-fragment FP that
    // this verifier was designed to downgrade; missing the new two would
    // silently bypass the precision gate.
    let is_hermes_target = input.m.target.starts_with("hermes:")
        || input.m.target.starts_with("hermes-string-table:")
        || input.m.target.starts_with("hermes-string:")
        || input.m.target.starts_with("hermes-fallback-raw:");
    if !is_hermes_target {
        return VerifierVerdict::Confirm;
    }
    // Check the matched value body for cross-boundary concatenation signals.
    // Real OpenAI keys: sk-[A-Za-z0-9]{48} — the body is pure alphanumeric.
    // Hermes icon-name FPs: sk-empty-minus-outline… — body contains hyphens.
    for (_, bytes) in &input.m.matched_strings {
        // The matched string starts at the `sk-` prefix. Skip `sk-` (3 bytes)
        // and check if the body (the 48-char suffix) contains hyphens.
        // PROOF: get(3..) on a Vec<u8> returns None if len < 3 and Some(&[])
        // if len == 3; both cases fall through to Confirm (no body to check).
        let body = bytes.get(3..).unwrap_or(&[]);
        if body.contains(&b'-') {
            return VerifierVerdict::Downgrade {
                reason: "sk- pattern in Hermes string-table: cross-boundary icon-name concatenation (body contains hyphen — real OpenAI keys are alphanumeric only)",
                to: droidsaw_common::Severity::Info,
                id: None,
            };
        }
    }
    // Hermes target but no hyphen in body — could be a real key embedded
    // as a standalone Hermes string entry. Downgrade to Medium (not dismiss)
    // because a real key in a Hermes bundle is still a credential concern,
    // but the Hermes-specific FP context warrants reduced confidence.
    VerifierVerdict::Downgrade {
        reason: "sk- pattern in Hermes string-table target: reduced confidence due to string-pool packing (no hyphen in body — review manually)",
        to: droidsaw_common::Severity::Medium,
        id: None,
    }
}

/// Verifier for `aws_secret_access_key`.
///
/// Context: the YARA rule was already tightened in `detector-yara-aws-secret-
/// access-key-fp` (commit `a9e18e4`) to require an `AKIA`/`ASIA` co-anchor
/// within 256 bytes. That fix eliminated the dominant FP shape (AWS SDK class
/// literals without a real key ID). This verifier handles the residual FP
/// shapes that remain:
///
/// FP shape A: SQLite/binary asset files where a random 40-char base64-shaped
/// run happens to co-occur with a 20-char AKIA-prefix sequence in the binary
/// content (e.g. `android-devices.db`).
///
/// FP shape B: pre-signed S3 URL strings where `X-Amz-Credential=AKIA…/…`
/// contains both the key ID anchor and a 40-char string (the URL-encoded
/// signature), in a `lib/` or `dex:` target.
///
/// FP shape C (S3): AWS SDK namespace class bodies where AKIA test-vector or
/// example strings co-occur with `secretAccessKey` parameter names in SDK
/// source (`Lsoftware/amazon/awssdk/*`, `Lcom/amazonaws/*`). A genuine
/// hard-coded secret inside an SDK-namespace class is theoretically possible
/// but vanishingly rare — downgrade to Low rather than dismiss so analyst
/// visibility is preserved.
///
/// Detector-local false-positive suppression for AWS secret key detection.
/// Future work may consolidate vendor-SDK false-positive handling across
/// multiple detectors; the infrastructure (`LibraryNamespace::AwsSdkJavaV2/V1`,
/// `VerifierInput.namespaces`) is in place to support that consolidation.
///
/// Predicate A (SQLite / binary-asset target):
/// - Target starts with `asset:` AND has a known binary-format extension.
/// - The AKIA anchor is required by the YARA rule; on a binary-format asset,
///   co-occurrence of AKIA + 40-char run is almost certainly structural noise.
///
/// Predicate B (pre-signed S3 URL):
/// - Matched strings contain `X-Amz-Credential=` (pre-signed URL format).
///
/// Predicate C (AWS SDK namespace):
/// - `VerifierInput.namespaces` contains `AwsSdkJavaV2` or `AwsSdkJavaV1`.
/// - Downgrade to Low (not Dismiss) — preserve Low-confidence analyst
///   visibility for the rare case of a genuine key in SDK class body.
pub fn verify_aws_secret_access_key(input: &VerifierInput<'_>) -> VerifierVerdict {
    // Predicate A: binary-asset target with known binary-format extension.
    if let Some(path) = input.m.target.strip_prefix("asset:") {
        let ext = path
            .rfind('.')
            .and_then(|i| path.get(i..))
            .map(str::to_ascii_lowercase);
        if let Some(ext) = ext {
            const BINARY_EXTS: &[&str] = &[".db", ".sqlite", ".realm", ".bin", ".so", ".jar"];
            if BINARY_EXTS.contains(&ext.as_str()) {
                return VerifierVerdict::Dismiss {
                    reason: "aws_secret_access_key on binary-format asset — AKIA co-occurrence is structural noise in binary files",
                };
            }
        }
    }
    // Predicate B: pre-signed S3 URL format.
    for (_, bytes) in &input.m.matched_strings {
        if bytes
            .windows(b"X-Amz-Credential=".len())
            .any(|w| w == b"X-Amz-Credential=")
        {
            return VerifierVerdict::Downgrade {
                reason: "aws_secret_access_key match contains X-Amz-Credential= — pre-signed S3 URL parameter, not a raw secret key",
                to: droidsaw_common::Severity::Low,
                id: None,
            };
        }
    }
    // Predicate C (S3): AWS SDK namespace gate.
    // The matched buffer's DEX type-descriptor pool contains markers for
    // `software.amazon.awssdk.*` (v2) or `com.amazonaws.*` (v1) — meaning the
    // match originated in AWS SDK source, not app code. AKIA+secret pairs in
    // SDK class bodies are test-vectors or example strings, not live keys.
    // Downgrade to Low rather than Dismiss so the analyst can review the rare
    // genuine-key case; this applies the detector-local AWS SDK namespace suppression.
    if input.namespaces.contains(&LibraryNamespace::AwsSdkJavaV2)
        || input.namespaces.contains(&LibraryNamespace::AwsSdkJavaV1)
    {
        return VerifierVerdict::Downgrade {
            reason: "aws_secret_access_key in AWS SDK namespace (software.amazon.awssdk.* / com.amazonaws.*) — AKIA+secret pair is likely a test-vector or example string in SDK source, not a live credential",
            to: droidsaw_common::Severity::Low,
            id: None,
        };
    }
    VerifierVerdict::Confirm
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::yara_scan::YaraMatch;

    fn make_match(rule: &str, target: &str, matched_strings: Vec<(String, Vec<u8>)>) -> YaraMatch {
        YaraMatch {
            target: target.to_string(),
            rule: rule.to_string(),
            namespace: "test".to_string(),
            tags: vec![],
            metadata: vec![
                ("category".to_string(), "crypto".to_string()),
                ("severity".to_string(), "critical".to_string()),
            ],
            matched_strings,
        }
    }

    fn empty_ns() -> std::collections::BTreeSet<LibraryNamespace> {
        std::collections::BTreeSet::new()
    }

    fn empty_cs() -> std::collections::BTreeMap<String, Vec<String>> {
        std::collections::BTreeMap::new()
    }

    fn empty_loaders() -> std::collections::BTreeMap<String, Vec<String>> {
        std::collections::BTreeMap::new()
    }

    fn empty_loaders_map(
    ) -> std::collections::BTreeMap<String, std::collections::BTreeMap<String, Vec<String>>> {
        std::collections::BTreeMap::new()
    }

    /// Build a `VerifierInput` with the given crypto pool strings and no
    /// namespaces, for the crypto-context predicate/verifier tests.
    fn crypto_input<'a>(
        m: &'a YaraMatch,
        ns: &'a std::collections::BTreeSet<LibraryNamespace>,
        crypto_strings: &'a [String],
    ) -> VerifierInput<'a> {
        static EMPTY: std::sync::OnceLock<std::collections::BTreeMap<String, Vec<String>>> =
            std::sync::OnceLock::new();
        VerifierInput {
            m,
            namespaces: ns,
            crypto_strings,
            crypto_loaders: EMPTY.get_or_init(std::collections::BTreeMap::new),
            app_package: None,
        }
    }

    fn with_bc() -> std::collections::BTreeSet<LibraryNamespace> {
        let mut ns = std::collections::BTreeSet::new();
        ns.insert(LibraryNamespace::BouncyCastle);
        ns
    }

    // ── aes_ecb_mode ──────────────────────────────────────────────────────

    /// Library-only loaders for the AES/ECB cipher string → downgrade to Info
    /// with the `LIBRARY_CRYPTO` id (per-class attribution; the same path the
    /// other three crypto verifiers use).
    #[test]
    fn aes_ecb_mode_library_loaders_downgrade_to_library_crypto() {
        let m = make_match("aes_ecb_mode", "dex:classes.dex", vec![]);
        let ns = empty_ns();
        let mut loaders = empty_loaders();
        loaders.insert(
            "AES/ECB/PKCS5Padding".to_string(),
            vec!["Lorg/bouncycastle/crypto/engines/AESEngine;".to_string()],
        );
        let input = locality_input(&m, &ns, &loaders, Some("com.foo.app"));
        let verdict = verify_aes_ecb_mode(&input);
        assert!(matches!(
            verdict,
            VerifierVerdict::Downgrade {
                to: droidsaw_common::Severity::Info,
                id: Some("LIBRARY_CRYPTO"),
                ..
            }
        ));
    }

    /// No loaders / no registration evidence → Confirm (genuine app-code
    /// AES-ECB). A library type-descriptor marker in `namespaces` alone no
    /// longer downgrades — attribution is per-class.
    #[test]
    fn aes_ecb_mode_marker_namespace_alone_confirms() {
        let m = make_match("aes_ecb_mode", "dex:classes.dex", vec![]);
        // BouncyCastle namespace present (a marker byte-string in the buffer)
        // but no class actually loads the cipher → must NOT downgrade.
        let ns = with_bc();
        let loaders = empty_loaders();
        let input = VerifierInput {
            m: &m,
            namespaces: &ns,
            crypto_strings: &[],
            crypto_loaders: &loaders,
            app_package: Some("com.foo.app"),
        };
        let verdict = verify_aes_ecb_mode(&input);
        assert!(matches!(verdict, VerifierVerdict::Confirm));
    }

    // ── openai_api_key ────────────────────────────────────────────────────

    /// Positive: Hermes target + hyphen in matched body → downgrade.
    #[test]
    fn openai_api_key_hermes_with_hyphen_downgrades() {
        // Simulated cross-boundary: sk- + icon name fragment with hyphens
        let m = make_match(
            "openai_api_key",
            "hermes:assets/index.android.bundle",
            vec![(
                "$legacy".to_string(),
                b"sk-empty-minus-outlineflask-empty".to_vec(),
            )],
        );
        let ns = empty_ns();
        let loaders = empty_loaders();
        let input = VerifierInput {
            m: &m,
            namespaces: &ns,
            crypto_strings: &[],
            crypto_loaders: &loaders,
            app_package: None,
        };
        let verdict = verify_openai_api_key(&input);
        assert!(matches!(
            verdict,
            VerifierVerdict::Downgrade {
                to: droidsaw_common::Severity::Info,
                ..
            }
        ));
    }

    /// Positive: `hermes-string-table:` target + hyphen in body → downgrade.
    #[test]
    fn openai_api_key_hermes_string_table_tag_downgrades() {
        let m = make_match(
            "openai_api_key",
            "hermes-string-table:assets/index.android.bundle",
            vec![(
                "$legacy".to_string(),
                b"sk-Bold-password-input-icon-name".to_vec(),
            )],
        );
        let ns = empty_ns();
        let loaders = empty_loaders();
        let input = VerifierInput {
            m: &m,
            namespaces: &ns,
            crypto_strings: &[],
            crypto_loaders: &loaders,
            app_package: None,
        };
        let verdict = verify_openai_api_key(&input);
        assert!(matches!(
            verdict,
            VerifierVerdict::Downgrade {
                to: droidsaw_common::Severity::Info,
                ..
            }
        ));
    }

    /// Positive: `hermes-string:` target + hyphen in body → downgrade.
    /// Coverage for the per-string-scan injection path that
    /// `Apk::audit_security_with_yara_overrides` routes through.
    #[test]
    fn openai_api_key_hermes_string_per_entry_tag_downgrades() {
        let m = make_match(
            "openai_api_key",
            "hermes-string:assets/index.android.bundle:1234",
            vec![(
                "$legacy".to_string(),
                b"sk-color-picker-outline-fragment-icon".to_vec(),
            )],
        );
        let ns = empty_ns();
        let loaders = empty_loaders();
        let input = VerifierInput {
            m: &m,
            namespaces: &ns,
            crypto_strings: &[],
            crypto_loaders: &loaders,
            app_package: None,
        };
        let verdict = verify_openai_api_key(&input);
        assert!(matches!(
            verdict,
            VerifierVerdict::Downgrade {
                to: droidsaw_common::Severity::Info,
                ..
            }
        ));
    }

    /// Positive: `hermes-fallback-raw:` target (parse-failure branch) +
    /// hyphen in body → downgrade. Cross-boundary FP class is re-
    /// introduced on this branch so the verifier downgrade still matters.
    #[test]
    fn openai_api_key_hermes_fallback_raw_tag_downgrades() {
        let m = make_match(
            "openai_api_key",
            "hermes-fallback-raw:assets/malformed.bundle",
            vec![(
                "$legacy".to_string(),
                b"sk-flat-empty-icon-name-suffix".to_vec(),
            )],
        );
        let ns = empty_ns();
        let loaders = empty_loaders();
        let input = VerifierInput {
            m: &m,
            namespaces: &ns,
            crypto_strings: &[],
            crypto_loaders: &loaders,
            app_package: None,
        };
        let verdict = verify_openai_api_key(&input);
        assert!(matches!(
            verdict,
            VerifierVerdict::Downgrade {
                to: droidsaw_common::Severity::Info,
                ..
            }
        ));
    }

    /// Negative: non-Hermes target (plain DEX) → Confirm regardless of body.
    #[test]
    fn openai_api_key_non_hermes_target_confirms() {
        let m = make_match(
            "openai_api_key",
            "dex:classes.dex",
            vec![(
                "$legacy".to_string(),
                // Real key shape: sk- + 48 pure alphanumeric chars
                b"sk-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_vec(),
            )],
        );
        let ns = empty_ns();
        let loaders = empty_loaders();
        let input = VerifierInput {
            m: &m,
            namespaces: &ns,
            crypto_strings: &[],
            crypto_loaders: &loaders,
            app_package: None,
        };
        let verdict = verify_openai_api_key(&input);
        assert!(matches!(verdict, VerifierVerdict::Confirm));
    }

    // ── aws_secret_access_key ─────────────────────────────────────────────

    /// Positive: match on a `.db` binary asset → dismiss.
    #[test]
    fn aws_secret_access_key_db_asset_dismissed() {
        let m = make_match(
            "aws_secret_access_key",
            "asset:assets/android-devices.db",
            vec![],
        );
        let ns = empty_ns();
        let loaders = empty_loaders();
        let input = VerifierInput {
            m: &m,
            namespaces: &ns,
            crypto_strings: &[],
            crypto_loaders: &loaders,
            app_package: None,
        };
        let verdict = verify_aws_secret_access_key(&input);
        assert!(matches!(verdict, VerifierVerdict::Dismiss { .. }));
    }

    /// Positive: matched string contains `X-Amz-Credential=` → downgrade to Low.
    #[test]
    fn aws_secret_access_key_presigned_url_downgrades() {
        let m = make_match(
            "aws_secret_access_key",
            "dex:classes.dex",
            vec![(
                "$key".to_string(),
                b"X-Amz-Credential=AKIAIOSFODNN7EXAMPLE/20240101/us-east-1/s3/aws4_request".to_vec(),
            )],
        );
        let ns = empty_ns();
        let loaders = empty_loaders();
        let input = VerifierInput {
            m: &m,
            namespaces: &ns,
            crypto_strings: &[],
            crypto_loaders: &loaders,
            app_package: None,
        };
        let verdict = verify_aws_secret_access_key(&input);
        assert!(matches!(
            verdict,
            VerifierVerdict::Downgrade {
                to: droidsaw_common::Severity::Low,
                ..
            }
        ));
    }

    /// Negative: genuine AWS key pair (INI/JSON format) → Confirm.
    #[test]
    fn aws_secret_access_key_genuine_pair_confirms() {
        let m = make_match(
            "aws_secret_access_key",
            "dex:classes.dex",
            vec![(
                "$key".to_string(),
                // Real key shape without pre-signed URL markers.
                b"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_vec(),
            )],
        );
        let ns = empty_ns();
        let loaders = empty_loaders();
        let input = VerifierInput {
            m: &m,
            namespaces: &ns,
            crypto_strings: &[],
            crypto_loaders: &loaders,
            app_package: None,
        };
        let verdict = verify_aws_secret_access_key(&input);
        assert!(matches!(verdict, VerifierVerdict::Confirm));
    }

    // ── S3: AWS SDK namespace gate ────────────────────────────────────────

    /// Positive (S3): DEX buffer contains AWS SDK v2 namespace marker →
    /// downgrade to Low (not dismiss — analyst visibility preserved for the
    /// rare genuine-key case). Implements `top-yara-aws-secret-key-fp` S3 gate.
    #[test]
    fn aws_secret_access_key_sdk_v2_namespace_downgrades_to_low() {
        let m = make_match(
            "aws_secret_access_key",
            "dex:classes.dex",
            vec![(
                "$key".to_string(),
                b"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_vec(),
            )],
        );
        let mut ns = std::collections::BTreeSet::new();
        ns.insert(LibraryNamespace::AwsSdkJavaV2);
        let loaders = empty_loaders();
        let input = VerifierInput {
            m: &m,
            namespaces: &ns,
            crypto_strings: &[],
            crypto_loaders: &loaders,
            app_package: None,
        };
        let verdict = verify_aws_secret_access_key(&input);
        assert!(
            matches!(
                verdict,
                VerifierVerdict::Downgrade {
                    to: droidsaw_common::Severity::Low,
                    ..
                }
            ),
            "SDK v2 namespace should downgrade to Low; got {verdict:?}"
        );
    }

    /// Positive (S3): DEX buffer contains AWS SDK v1 namespace marker →
    /// downgrade to Low.
    #[test]
    fn aws_secret_access_key_sdk_v1_namespace_downgrades_to_low() {
        let m = make_match(
            "aws_secret_access_key",
            "dex:classes.dex",
            vec![(
                "$key".to_string(),
                b"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_vec(),
            )],
        );
        let mut ns = std::collections::BTreeSet::new();
        ns.insert(LibraryNamespace::AwsSdkJavaV1);
        let loaders = empty_loaders();
        let input = VerifierInput {
            m: &m,
            namespaces: &ns,
            crypto_strings: &[],
            crypto_loaders: &loaders,
            app_package: None,
        };
        let verdict = verify_aws_secret_access_key(&input);
        assert!(
            matches!(
                verdict,
                VerifierVerdict::Downgrade {
                    to: droidsaw_common::Severity::Low,
                    ..
                }
            ),
            "SDK v1 namespace should downgrade to Low; got {verdict:?}"
        );
    }

    /// Negative (S3): no AWS SDK namespace → Confirm (genuine app-code key).
    #[test]
    fn aws_secret_access_key_no_sdk_namespace_confirms() {
        let m = make_match(
            "aws_secret_access_key",
            "dex:classes.dex",
            vec![(
                "$key".to_string(),
                b"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_vec(),
            )],
        );
        // BouncyCastle namespace present but NOT AwsSdk — should not suppress.
        let ns = with_bc();
        let loaders = empty_loaders();
        let input = VerifierInput {
            m: &m,
            namespaces: &ns,
            crypto_strings: &[],
            crypto_loaders: &loaders,
            app_package: None,
        };
        let verdict = verify_aws_secret_access_key(&input);
        assert!(
            matches!(verdict, VerifierVerdict::Confirm),
            "Non-SDK namespace must not suppress aws_secret_access_key; got {verdict:?}"
        );
    }

    // ── apply_verifiers integration ───────────────────────────────────────

    /// Unregistered rule passes through as Confirm.
    #[test]
    fn apply_verifiers_unregistered_rule_passthrough() {
        let table = VerifierTable::empty();
        let m = make_match("some_other_rule", "dex:classes.dex", vec![]);
        let ns_map = std::collections::BTreeMap::new();
        let out = apply_verifiers(
            std::slice::from_ref(&m),
            &table,
            &ns_map,
            &empty_cs(),
            &empty_loaders_map(),
            None,
        );
        assert_eq!(out.len(), 1);
        assert!(matches!(out[0].verdict, VerifierVerdict::Confirm));
    }

    /// Dismissed match is dropped from output.
    #[test]
    fn apply_verifiers_dismiss_drops_match() {
        let mut table = VerifierTable::empty();
        table.register("aws_secret_access_key", verify_aws_secret_access_key);
        let m = make_match(
            "aws_secret_access_key",
            "asset:assets/data.bin",
            vec![("$key".to_string(), b"AKIAIOSFODNN7EXAMPLE".to_vec())],
        );
        let ns_map = std::collections::BTreeMap::new();
        let out = apply_verifiers(
            std::slice::from_ref(&m),
            &table,
            &ns_map,
            &empty_cs(),
            &empty_loaders_map(),
            None,
        );
        assert!(out.is_empty(), "dismissed match must be dropped");
    }

    /// Downgraded match appears in output with Downgrade verdict. The
    /// downgrade is driven by per-target crypto pool strings that are all
    /// JCA registration strings (the registration path), threaded through
    /// `crypto_strings_by_target`.
    #[test]
    fn apply_verifiers_downgrade_appears_in_output() {
        let mut table = VerifierTable::empty();
        table.register("aes_ecb_mode", verify_aes_ecb_mode);

        let m = make_match("aes_ecb_mode", "dex:classes.dex", vec![]);
        let ns_map: std::collections::BTreeMap<
            String,
            std::collections::BTreeSet<LibraryNamespace>,
        > = std::collections::BTreeMap::new();
        let mut cs_map: std::collections::BTreeMap<String, Vec<String>> =
            std::collections::BTreeMap::new();
        cs_map.insert(
            "dex:classes.dex".to_string(),
            vec!["Alg.Alias.Cipher.AES/ECB/PKCS7Padding".to_string()],
        );

        let out = apply_verifiers(
            std::slice::from_ref(&m),
            &table,
            &ns_map,
            &cs_map,
            &empty_loaders_map(),
            None,
        );
        assert_eq!(out.len(), 1);
        assert!(matches!(
            out[0].verdict,
            VerifierVerdict::Downgrade {
                to: droidsaw_common::Severity::Info,
                id: None,
                ..
            }
        ));
    }

    /// Default table has the documented verifiers registered, including all
    /// seven crypto-context verifiers.
    #[test]
    fn verifier_table_default_has_documented_verifiers() {
        let table = VerifierTable::default();
        assert!(table.get("aes_ecb_mode").is_some());
        assert!(table.get("rsa_no_padding").is_some());
        assert!(table.get("rc4_rc2_weak_cipher").is_some());
        assert!(table.get("des_weak_cipher").is_some());
        assert!(table.get("pkcs1_v1_5_rsa").is_some());
        assert!(table.get("custom_prng").is_some());
        assert!(table.get("blowfish_weak_cipher").is_some());
        assert!(table.get("openai_api_key").is_some());
        assert!(table.get("aws_secret_access_key").is_some());
        // Unregistered rules return None
        assert!(table.get("hardcoded_iv_zeros").is_none());
        assert!(table.get("jwt_token").is_none());
    }

    // ── is_downgradeable_crypto_context predicate ─────────────────────────

    /// KEEP set: genuine `Cipher.getInstance()` transforms are never
    /// reported downgradeable (predicate returns false).
    #[test]
    fn crypto_context_keeps_genuine_transforms() {
        let keep = [
            "AES/ECB/NoPadding",
            "AES/ECB/PKCS5Padding",
            "RSA/ECB/NoPadding",
            "DESede",
            "RC4",
            "RC2",
            "ARCFOUR",
            "DES/CBC/PKCS5Padding",
            "RSA/ECB/OAEPWithSHA-256AndMGF1Padding",
        ];
        for s in keep {
            assert!(
                !is_downgradeable_crypto_context(s),
                "genuine transform must be kept: {s:?}"
            );
        }
    }

    /// DOWNGRADE set: registration keys, FQCNs, inner-class names,
    /// error messages, regex denylists, and cipher-suite constants are all
    /// reported downgradeable (predicate returns true).
    #[test]
    fn crypto_context_downgrades_registration_strings() {
        let downgrade = [
            "Alg.Alias.Cipher.ARCFOUR",
            "AlgorithmParameterGenerator.DESEDE",
            "com.jcraft.jsch.jce.ARCFOUR",
            "SecretKey is not a parity-adjusted DESEDE key",
            ".*(_DES|DH_|DSS|EXPORT|MD5|NULL|RC4|TLS_FALLBACK_SCSV).*",
            "OpenSSLEvpCipherDESEDE$CBC$NoPadding",
            "TLS_RSA_WITH_RC4_128_SHA",
            "Cipher.AES/ECB/PKCS7Padding",
        ];
        for s in downgrade {
            assert!(
                is_downgradeable_crypto_context(s),
                "registration/denylist string must be downgradeable: {s:?}"
            );
        }
    }

    // ── crypto-registration verifiers ─────────────────────────────────────

    /// Mixed pool (one genuine transform + one registration string) for a
    /// rule keeps the match (Confirm).
    #[test]
    fn crypto_registration_mixed_pool_confirms() {
        let m = make_match("aes_ecb_mode", "dex:classes.dex", vec![]);
        let ns = empty_ns();
        let cs = vec![
            "AES/ECB/PKCS5Padding".to_string(),
            "Alg.Alias.Cipher.AES/ECB/NoPadding".to_string(),
        ];
        let input = crypto_input(&m, &ns, &cs);
        assert!(matches!(
            verify_aes_ecb_mode(&input),
            VerifierVerdict::Confirm
        ));
    }

    /// All-registration pool downgrades to Info.
    #[test]
    fn crypto_registration_all_registration_downgrades() {
        let m = make_match("des_weak_cipher", "dex:classes.dex", vec![]);
        let ns = empty_ns();
        let cs = vec![
            "AlgorithmParameterGenerator.DESEDE".to_string(),
            "OpenSSLEvpCipherDESEDE$CBC$NoPadding".to_string(),
        ];
        let input = crypto_input(&m, &ns, &cs);
        assert!(matches!(
            verify_des_weak_cipher(&input),
            VerifierVerdict::Downgrade {
                to: droidsaw_common::Severity::Info,
                ..
            }
        ));
    }

    /// Empty crypto_strings (no pool evidence) keeps the match (Confirm).
    #[test]
    fn crypto_registration_empty_pool_confirms() {
        let m = make_match("rc4_rc2_weak_cipher", "dex:classes.dex", vec![]);
        let ns = empty_ns();
        let input = crypto_input(&m, &ns, &[]);
        assert!(matches!(
            verify_rc4_rc2_weak_cipher(&input),
            VerifierVerdict::Confirm
        ));
    }

    /// A genuine transform alone keeps the match (Confirm); rsa rule.
    #[test]
    fn crypto_registration_genuine_transform_confirms() {
        let m = make_match("rsa_no_padding", "dex:classes.dex", vec![]);
        let ns = empty_ns();
        let cs = vec!["RSA/ECB/NoPadding".to_string()];
        let input = crypto_input(&m, &ns, &cs);
        assert!(matches!(
            verify_rsa_no_padding(&input),
            VerifierVerdict::Confirm
        ));
    }

    /// All-registration pool for rc4 downgrades to Info.
    #[test]
    fn crypto_registration_rc4_alias_downgrades() {
        let m = make_match("rc4_rc2_weak_cipher", "dex:classes.dex", vec![]);
        let ns = empty_ns();
        let cs = vec![
            "Alg.Alias.Cipher.ARCFOUR".to_string(),
            "com.jcraft.jsch.jce.ARCFOUR".to_string(),
        ];
        let input = crypto_input(&m, &ns, &cs);
        assert!(matches!(
            verify_rc4_rc2_weak_cipher(&input),
            VerifierVerdict::Downgrade {
                to: droidsaw_common::Severity::Info,
                ..
            }
        ));
    }

    /// aes verifier: a genuine transform in the pool keeps the match even when
    /// a BouncyCastle marker is present in `namespaces`. The byte-presence
    /// downgrade path is gone — only per-class attribution (no loaders here)
    /// could downgrade, and there are none → Confirm.
    #[test]
    fn crypto_registration_aes_genuine_transform_confirms_with_bc_marker() {
        let m = make_match("aes_ecb_mode", "dex:classes.dex", vec![]);
        let ns = with_bc();
        let cs = vec!["AES/ECB/PKCS5Padding".to_string()];
        let input = crypto_input(&m, &ns, &cs);
        assert!(matches!(
            verify_aes_ecb_mode(&input),
            VerifierVerdict::Confirm
        ));
    }

    /// A stored `Cipher.getInstance("…")` call literal is usage evidence: the
    /// predicate keeps it despite the parentheses, and a pool whose only
    /// cipher-bearing string is such a literal keeps the match.
    #[test]
    fn crypto_context_keeps_getinstance_call_literals() {
        assert!(!is_downgradeable_crypto_context("Cipher.getInstance(\"DESede\")"));
        assert!(!is_downgradeable_crypto_context("javax.crypto.Cipher.getInstance(\"RC4\")"));
        let m = make_match("des_weak_cipher", "dex:classes.dex", vec![]);
        let ns = empty_ns();
        let cs = vec!["Cipher.getInstance(\"DESede\")".to_string()];
        let input = crypto_input(&m, &ns, &cs);
        assert!(matches!(
            verify_des_weak_cipher(&input),
            VerifierVerdict::Confirm
        ));
    }

    /// `TLS_`/`SSL_` cipher-suite constants are downgradeable regardless of case.
    #[test]
    fn crypto_context_tls_suite_case_insensitive() {
        assert!(is_downgradeable_crypto_context("TLS_RSA_WITH_RC4_128_SHA"));
        assert!(is_downgradeable_crypto_context("tls_rsa_with_rc4_128_sha"));
        assert!(is_downgradeable_crypto_context("ssl_rsa_with_des_cbc_sha"));
    }

    /// Pins the documented `aes_ecb_mode` blind spot: a pool whose only
    /// `AES/ECB`-bearing string is a registration alias downgrades to Info even
    /// without a BouncyCastle namespace. A co-located bare-`getInstance("AES")`
    /// usage string is not collected by `AES_ECB_PATTERNS`, so string shape
    /// cannot keep it here — resolved by per-class xref attribution downstream.
    #[test]
    fn aes_ecb_registration_only_pool_downgrades() {
        let m = make_match("aes_ecb_mode", "dex:classes.dex", vec![]);
        let ns = empty_ns();
        let cs = vec!["Alg.Alias.Cipher.AES/ECB/PKCS7Padding".to_string()];
        let input = crypto_input(&m, &ns, &cs);
        assert!(matches!(
            verify_aes_ecb_mode(&input),
            VerifierVerdict::Downgrade {
                to: droidsaw_common::Severity::Info,
                ..
            }
        ));
    }

    // ── per-class locality predicates ─────────────────────────────────────

    /// A class rooted under the app package's first three segments is
    /// first-party; a sibling package sharing a prefix and a library package
    /// are not.
    #[test]
    fn class_is_first_party_root_and_sibling_guard() {
        assert!(class_is_first_party("Lcom/foo/app/Crypto;", "com.foo.app"));
        // Sibling package `com.foo.appstore` must not match the `com.foo.app`
        // root — the trailing-slash guard rejects it.
        assert!(!class_is_first_party("Lcom/foo/appstore/X;", "com.foo.app"));
        // A library namespace is never first-party.
        assert!(!class_is_first_party("Lorg/bouncycastle/X;", "com.foo.app"));
        // Empty package id cannot classify a root.
        assert!(!class_is_first_party("Lcom/foo/app/Crypto;", ""));
    }

    /// R8-repackaged short-segment descriptors are obfuscated; full library
    /// and app descriptors are not.
    #[test]
    fn class_is_obfuscated_short_segments() {
        assert!(class_is_obfuscated("La/b/C;"));
        assert!(class_is_obfuscated("Lx/Y;"));
        // `-repackageclasses 'com.x'` form: real-length first segment, renamed
        // single-char second segment — caught by the ANY rule.
        assert!(class_is_obfuscated("Lcom/x/A;"));
        // Bare flat-repackaged classes (no package, short name).
        assert!(class_is_obfuscated("Li5;"));
        assert!(class_is_obfuscated("Lqk2;"));
        assert!(!class_is_obfuscated("Lcom/foo/Bar;"));
        assert!(!class_is_obfuscated("Lorg/bouncycastle/crypto/X;"));
        // A bare class with a real (longer) name is not the repackage shape.
        assert!(!class_is_obfuscated("LCryptoUtil;"));
    }

    /// Build a `VerifierInput` whose locality fields carry the given loaders
    /// and package; no namespaces, no registration pool strings.
    fn locality_input<'a>(
        m: &'a YaraMatch,
        ns: &'a std::collections::BTreeSet<LibraryNamespace>,
        loaders: &'a std::collections::BTreeMap<String, Vec<String>>,
        pkg: Option<&'a str>,
    ) -> VerifierInput<'a> {
        VerifierInput {
            m,
            namespaces: ns,
            crypto_strings: &[],
            crypto_loaders: loaders,
            app_package: pkg,
        }
    }

    /// All loaders library/framework/third-party → Downgrade to Info with the
    /// `LIBRARY_CRYPTO` id override (genuinely library-loaded crypto carries
    /// that id, decided per loading class).
    #[test]
    fn verify_crypto_locality_all_library_downgrades() {
        let m = make_match("des_weak_cipher", "dex:classes.dex", vec![]);
        let ns = empty_ns();
        let mut loaders = empty_loaders();
        loaders.insert(
            "DESede".to_string(),
            vec!["Lorg/bouncycastle/crypto/engines/DESEngine;".to_string()],
        );
        let input = locality_input(&m, &ns, &loaders, Some("com.foo.app"));
        assert!(matches!(
            verify_crypto_locality(&input, DES_PATTERNS),
            Some(VerifierVerdict::Downgrade {
                to: droidsaw_common::Severity::Info,
                id: Some("LIBRARY_CRYPTO"),
                ..
            })
        ));
    }

    /// Any first-party loader → keep (None).
    #[test]
    fn verify_crypto_locality_first_party_loader_keeps() {
        let m = make_match("des_weak_cipher", "dex:classes.dex", vec![]);
        let ns = empty_ns();
        let mut loaders = empty_loaders();
        loaders.insert(
            "DESede".to_string(),
            vec![
                "Lorg/bouncycastle/crypto/engines/DESEngine;".to_string(),
                "Lcom/foo/app/Crypto;".to_string(),
            ],
        );
        let input = locality_input(&m, &ns, &loaders, Some("com.foo.app"));
        assert!(verify_crypto_locality(&input, DES_PATTERNS).is_none());
    }

    /// Any obfuscated loader → keep (None).
    #[test]
    fn verify_crypto_locality_obfuscated_loader_keeps() {
        let m = make_match("des_weak_cipher", "dex:classes.dex", vec![]);
        let ns = empty_ns();
        let mut loaders = empty_loaders();
        loaders.insert(
            "DESede".to_string(),
            vec![
                "Lorg/bouncycastle/crypto/engines/DESEngine;".to_string(),
                "La/b/c;".to_string(),
            ],
        );
        let input = locality_input(&m, &ns, &loaders, Some("com.foo.app"));
        assert!(verify_crypto_locality(&input, DES_PATTERNS).is_none());
    }

    /// No loaders for any matching cipher string → keep (None).
    #[test]
    fn verify_crypto_locality_empty_loaders_keeps() {
        let m = make_match("des_weak_cipher", "dex:classes.dex", vec![]);
        let ns = empty_ns();
        let loaders = empty_loaders();
        let input = locality_input(&m, &ns, &loaders, Some("com.foo.app"));
        assert!(verify_crypto_locality(&input, DES_PATTERNS).is_none());
    }

    /// Absent app package → keep (None); cannot classify a first-party root.
    #[test]
    fn verify_crypto_locality_no_package_keeps() {
        let m = make_match("des_weak_cipher", "dex:classes.dex", vec![]);
        let ns = empty_ns();
        let mut loaders = empty_loaders();
        loaders.insert(
            "DESede".to_string(),
            vec!["Lorg/bouncycastle/crypto/engines/DESEngine;".to_string()],
        );
        let input = locality_input(&m, &ns, &loaders, None);
        assert!(verify_crypto_locality(&input, DES_PATTERNS).is_none());
    }

    /// Blank app package (`Some("")`, from a manifest with no/empty `package`
    /// attribute) → keep (None); an empty root cannot classify first-party, so
    /// downgrading would hide a default-package app's own crypto.
    #[test]
    fn verify_crypto_locality_blank_package_keeps() {
        let m = make_match("des_weak_cipher", "dex:classes.dex", vec![]);
        let ns = empty_ns();
        let mut loaders = empty_loaders();
        loaders.insert(
            "DESede".to_string(),
            vec!["Lorg/bouncycastle/crypto/engines/DESEngine;".to_string()],
        );
        let input = locality_input(&m, &ns, &loaders, Some(""));
        assert!(
            verify_crypto_locality(&input, DES_PATTERNS).is_none(),
            "blank package cannot classify a first-party root; bias-to-keep must apply"
        );
    }

    // ── compose: locality path through the des verifier ───────────────────

    /// A des match whose loaders are all library code routes through the
    /// locality path (no registration pool strings) and downgrades to Info.
    #[test]
    fn verify_des_weak_cipher_locality_all_library_downgrades() {
        let m = make_match("des_weak_cipher", "dex:classes.dex", vec![]);
        let ns = empty_ns();
        let mut loaders = empty_loaders();
        loaders.insert(
            "DESede".to_string(),
            vec!["Lorg/bouncycastle/crypto/engines/DESEngine;".to_string()],
        );
        let input = locality_input(&m, &ns, &loaders, Some("com.foo.app"));
        assert!(matches!(
            verify_des_weak_cipher(&input),
            VerifierVerdict::Downgrade {
                to: droidsaw_common::Severity::Info,
                ..
            }
        ));
    }

    /// A des match whose loaders include first-party code is confirmed (the
    /// locality path keeps it, no registration evidence to downgrade).
    #[test]
    fn verify_des_weak_cipher_locality_first_party_confirms() {
        let m = make_match("des_weak_cipher", "dex:classes.dex", vec![]);
        let ns = empty_ns();
        let mut loaders = empty_loaders();
        loaders.insert(
            "DESede".to_string(),
            vec![
                "Lorg/bouncycastle/crypto/engines/DESEngine;".to_string(),
                "Lcom/foo/app/Crypto;".to_string(),
            ],
        );
        let input = locality_input(&m, &ns, &loaders, Some("com.foo.app"));
        assert!(matches!(
            verify_des_weak_cipher(&input),
            VerifierVerdict::Confirm
        ));
    }

    /// The three Medium crypto rules route through the same registration →
    /// per-class locality path: library-only loaders → Downgrade to Info with
    /// the LIBRARY_CRYPTO id; a first-party loader keeps the match.
    #[test]
    fn medium_rules_locality_library_downgrades_first_party_keeps() {
        let cases = [
            (
                "blowfish_weak_cipher",
                "Blowfish",
                "Lorg/bouncycastle/crypto/engines/BlowfishEngine;",
                verify_blowfish_weak_cipher as fn(&VerifierInput<'_>) -> VerifierVerdict,
            ),
            (
                "custom_prng",
                "SHA1PRNG",
                "Lorg/conscrypt/OpenSSLRandom;",
                verify_custom_prng as fn(&VerifierInput<'_>) -> VerifierVerdict,
            ),
            (
                "pkcs1_v1_5_rsa",
                "RSA/ECB/PKCS1Padding",
                "Lorg/bouncycastle/jcajce/provider/asymmetric/rsa/CipherSpi;",
                verify_pkcs1_v1_5_rsa as fn(&VerifierInput<'_>) -> VerifierVerdict,
            ),
        ];
        for (rule, cipher, lib_class, verify) in cases {
            let m = make_match(rule, "dex:classes.dex", vec![]);
            let ns = empty_ns();
            // library-only loader → Downgrade to LIBRARY_CRYPTO Info
            let mut lib = empty_loaders();
            lib.insert(cipher.to_string(), vec![lib_class.to_string()]);
            let input = locality_input(&m, &ns, &lib, Some("com.foo.app"));
            assert!(
                matches!(
                    verify(&input),
                    VerifierVerdict::Downgrade {
                        to: droidsaw_common::Severity::Info,
                        id: Some("LIBRARY_CRYPTO"),
                        ..
                    }
                ),
                "{rule}: library-only loader must downgrade to LIBRARY_CRYPTO Info"
            );
            // first-party loader → keep
            let mut fp = empty_loaders();
            fp.insert(
                cipher.to_string(),
                vec!["Lcom/foo/app/Crypto;".to_string()],
            );
            let input_fp = locality_input(&m, &ns, &fp, Some("com.foo.app"));
            assert!(
                matches!(verify(&input_fp), VerifierVerdict::Confirm),
                "{rule}: first-party loader must keep the match"
            );
        }
    }

    // ── match_to_finding_verified: id-override + severity application ──────

    /// A locality Downgrade whose loaders are all library code produces a
    /// Finding with `id == "LIBRARY_CRYPTO"` at `Info` (the per-class
    /// downgrade's `id: Some("LIBRARY_CRYPTO")` override applied through
    /// `match_to_finding_verified`).
    #[test]
    fn match_to_finding_verified_locality_downgrade_sets_library_crypto_id() {
        let m = make_match("aes_ecb_mode", "dex:classes.dex", vec![]);
        let ns = empty_ns();
        let mut loaders = empty_loaders();
        loaders.insert(
            "AES/ECB/PKCS5Padding".to_string(),
            vec!["Lorg/bouncycastle/crypto/engines/AESEngine;".to_string()],
        );
        let input = locality_input(&m, &ns, &loaders, Some("com.foo.app"));
        let verdict = verify_aes_ecb_mode(&input);
        let am = AnnotatedMatch {
            m: m.clone(),
            verdict,
        };
        let f = match_to_finding_verified(&am);
        assert_eq!(f.id, "LIBRARY_CRYPTO");
        assert_eq!(f.severity, droidsaw_common::Severity::Info);
        assert!(
            f.detail.contains("verifier:"),
            "detail must carry the verifier reason; got: {:?}",
            f.detail
        );
    }

    /// A first-party loader keeps the crypto match: the verifier Confirms, so
    /// `match_to_finding_verified` emits `YARA_CRYPTO` at the rule severity
    /// (Critical) with no id override.
    #[test]
    fn match_to_finding_verified_first_party_loader_keeps_yara_crypto() {
        let m = make_match("aes_ecb_mode", "dex:classes.dex", vec![]);
        let ns = empty_ns();
        let mut loaders = empty_loaders();
        loaders.insert(
            "AES/ECB/PKCS5Padding".to_string(),
            vec![
                "Lorg/bouncycastle/crypto/engines/AESEngine;".to_string(),
                "Lcom/foo/app/Crypto;".to_string(),
            ],
        );
        let input = locality_input(&m, &ns, &loaders, Some("com.foo.app"));
        let verdict = verify_aes_ecb_mode(&input);
        assert!(matches!(verdict, VerifierVerdict::Confirm));
        let am = AnnotatedMatch {
            m: m.clone(),
            verdict,
        };
        let f = match_to_finding_verified(&am);
        assert_eq!(f.id, "YARA_CRYPTO");
        assert_eq!(f.severity, droidsaw_common::Severity::Critical);
    }
}
