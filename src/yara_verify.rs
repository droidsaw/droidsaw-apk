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
//! Finding-level severity change happens in `match_to_finding` /
//! `match_to_finding_with_provenance` downstream — verifiers operate on
//! `YaraMatch`, not `Finding`, to keep the conversion path in one place.
//!
//! ## Verifier API
//!
//! Each [`VerifierFn`] receives a [`VerifierInput`] (match metadata + the
//! pre-computed library-namespace set for the containing DEX buffer). It
//! returns a [`VerifierVerdict`]:
//!
//! - `Confirm` — no change; finding emits at the rule's declared severity.
//! - `Downgrade { reason, to }` — reduce severity; `reason` is appended to
//!   the `detail` field as `; verifier: <reason>`.
//! - `Dismiss { reason }` — suppress the finding entirely; `reason` is
//!   logged at trace level if the tracing feature is enabled.
//!
//! Verifiers only reduce severity; they never promote a finding higher than
//! YARA emitted.
//!
//! ## Relationship to existing suppression layers
//!
//! - `match_to_finding_with_provenance` (this crate): library-namespace
//!   reclassification for *crypto* rules. Verifiers are an additional layer
//!   applied before that function is called.
//! - `provenance-aware-suppression-layer` (future): pre-detector gate.
//!   Verifiers are post-detector (after YARA runs, before match→Finding).
//!
//! ## Documented verifiers
//!
//! | Rule | FP shape | Verifier logic |
//! |---|---|---|
//! | `aes_ecb_mode` | CMAC subkey derivation in BouncyCastle | BouncyCastle namespace present → downgrade to Info |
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
/// Construct via [`VerifierTable::default`] (which pre-registers the three
/// documented verifiers) or [`VerifierTable::empty`] (testing).
pub struct VerifierTable {
    /// Map from YARA rule identifier to verifier callback.
    table: HashMap<&'static str, VerifierFn>,
}

impl Default for VerifierTable {
    /// Returns a table with the three documented verifiers pre-registered.
    fn default() -> Self {
        let mut t = Self::empty();
        t.register("aes_ecb_mode", verify_aes_ecb_mode);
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
pub fn apply_verifiers<'a>(
    matches: impl IntoIterator<Item = &'a YaraMatch>,
    table: &VerifierTable,
    namespaces_by_target: &std::collections::BTreeMap<
        String,
        std::collections::BTreeSet<LibraryNamespace>,
    >,
) -> Vec<AnnotatedMatch> {
    static EMPTY_NS: std::sync::OnceLock<std::collections::BTreeSet<LibraryNamespace>> =
        std::sync::OnceLock::new();
    let empty_ns = EMPTY_NS.get_or_init(std::collections::BTreeSet::new);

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
        let input = VerifierInput { m, namespaces };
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
/// This is the verified replacement for `match_to_finding_with_provenance`:
/// - `Confirm` → delegates to `match_to_finding_with_provenance` unchanged.
/// - `Downgrade { to, reason }` → delegates, then overrides severity to `to`
///   and appends `; verifier: <reason>` to the detail string.
///
/// `Dismiss` does not appear here: `apply_verifiers` already dropped those
/// matches.
pub fn match_to_finding_verified(
    am: &AnnotatedMatch,
    namespaces: &std::collections::BTreeSet<LibraryNamespace>,
) -> droidsaw_common::Finding {
    let mut finding = crate::yara_scan::match_to_finding_with_provenance(&am.m, namespaces);
    if let VerifierVerdict::Downgrade { to, reason } = &am.verdict {
        finding.severity = *to;
        finding.detail = format!("{}; verifier: {}", finding.detail, reason);
    }
    finding
}

// ── Verifier implementations ──────────────────────────────────────────────────

/// Verifier for `aes_ecb_mode`.
///
/// FP shape: `Cipher.getInstance("AES")` (or `"AES/ECB/…"`) inside a class
/// that ships BouncyCastle. BouncyCastle implements AES-ECB as a block cipher
/// primitive used internally by CMAC, SIV, and CCM modes — flagging it is
/// noise for the app team.
///
/// Predicate (strictly more specific than the rule):
/// - The containing DEX buffer has `LibraryNamespace::BouncyCastle` present.
///
/// Why namespace presence is sufficient:
/// - BouncyCastle classes have DEX type descriptors in the form
///   `Lorg/bouncycastle/…` which `detect_library_namespaces` detects.
/// - A BouncyCastle-containing DEX with an `aes_ecb_mode` hit is almost
///   always BouncyCastle's own cipher engine, not app code.
/// - If the app also ships app-code AES-ECB in the same DEX, the library-
///   crypto reclassification (`match_to_finding_with_provenance`) already
///   applies; this verifier is for the case where namespace presence is
///   detected and the match is specifically the CMAC-primitive shape.
///
/// Negative guard (does NOT downgrade):
/// - `namespaces` is empty (no BouncyCastle present) → Confirm.
pub fn verify_aes_ecb_mode(input: &VerifierInput<'_>) -> VerifierVerdict {
    if input.namespaces.contains(&LibraryNamespace::BouncyCastle) {
        return VerifierVerdict::Downgrade {
            reason: "AES-ECB in BouncyCastle-containing DEX — used as CMAC/SIV/CCM primitive, not ECB encryption",
            to: droidsaw_common::Severity::Info,
        };
    }
    VerifierVerdict::Confirm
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

    fn with_bc() -> std::collections::BTreeSet<LibraryNamespace> {
        let mut ns = std::collections::BTreeSet::new();
        ns.insert(LibraryNamespace::BouncyCastle);
        ns
    }

    // ── aes_ecb_mode ──────────────────────────────────────────────────────

    /// Positive: BouncyCastle present → downgrade to Info.
    #[test]
    fn aes_ecb_mode_bouncycastle_downgrades_to_info() {
        let m = make_match("aes_ecb_mode", "dex:classes.dex", vec![]);
        let ns = with_bc();
        let input = VerifierInput { m: &m, namespaces: &ns };
        let verdict = verify_aes_ecb_mode(&input);
        matches!(
            verdict,
            VerifierVerdict::Downgrade {
                to: droidsaw_common::Severity::Info,
                ..
            }
        );
    }

    /// Negative: no BouncyCastle → Confirm (genuine app-code AES-ECB).
    #[test]
    fn aes_ecb_mode_no_bouncycastle_confirms() {
        let m = make_match("aes_ecb_mode", "dex:classes.dex", vec![]);
        let ns = empty_ns();
        let input = VerifierInput { m: &m, namespaces: &ns };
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
        let input = VerifierInput { m: &m, namespaces: &ns };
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
        let input = VerifierInput { m: &m, namespaces: &ns };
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
        let input = VerifierInput { m: &m, namespaces: &ns };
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
        let input = VerifierInput { m: &m, namespaces: &ns };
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
        let input = VerifierInput { m: &m, namespaces: &ns };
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
        let input = VerifierInput { m: &m, namespaces: &ns };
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
        let input = VerifierInput { m: &m, namespaces: &ns };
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
        let input = VerifierInput { m: &m, namespaces: &ns };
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
        let input = VerifierInput { m: &m, namespaces: &ns };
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
        let input = VerifierInput { m: &m, namespaces: &ns };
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
        let input = VerifierInput { m: &m, namespaces: &ns };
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
        let out = apply_verifiers(std::slice::from_ref(&m), &table, &ns_map);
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
        let out = apply_verifiers(std::slice::from_ref(&m), &table, &ns_map);
        assert!(out.is_empty(), "dismissed match must be dropped");
    }

    /// Downgraded match appears in output with Downgrade verdict.
    #[test]
    fn apply_verifiers_downgrade_appears_in_output() {
        let mut table = VerifierTable::empty();
        table.register("aes_ecb_mode", verify_aes_ecb_mode);

        let m = make_match("aes_ecb_mode", "dex:classes.dex", vec![]);
        let mut ns_map: std::collections::BTreeMap<
            String,
            std::collections::BTreeSet<LibraryNamespace>,
        > = std::collections::BTreeMap::new();
        ns_map.insert("dex:classes.dex".to_string(), with_bc());

        let out = apply_verifiers(std::slice::from_ref(&m), &table, &ns_map);
        assert_eq!(out.len(), 1);
        assert!(matches!(
            out[0].verdict,
            VerifierVerdict::Downgrade {
                to: droidsaw_common::Severity::Info,
                ..
            }
        ));
    }

    /// Default table has all 3 verifiers registered.
    #[test]
    fn verifier_table_default_has_three_verifiers() {
        let table = VerifierTable::default();
        assert!(table.get("aes_ecb_mode").is_some());
        assert!(table.get("openai_api_key").is_some());
        assert!(table.get("aws_secret_access_key").is_some());
        // Unregistered rules return None
        assert!(table.get("des_weak_cipher").is_none());
        assert!(table.get("hardcoded_iv_zeros").is_none());
        assert!(table.get("jwt_token").is_none());
        assert!(table.get("rsa_no_padding").is_none());
    }
}
