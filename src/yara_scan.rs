//! YARA scanner infrastructure over APK artifacts.
//!
//! Uses `yara-x` (VirusTotal's pure-Rust YARA rewrite) as the engine. The
//! rules themselves are not bundled — consumers load rules from a directory
//! via [`load_rules_from_dir`] or build them inline with [`compile_rules_str`].
//!
//! ## Scope
//!
//! This scanner is **not** a general-purpose malware scanner. It exists for
//! APK-specific structural analysis: packer/protector fingerprinting,
//! credential scanning, compiler and toolchain attribution, and the
//! occasional well-understood malware family signal where we have a clean
//! reference sample. For general "is this file malicious?", shell out to a
//! full-capability scanner like `malcontent` in parallel.
//!
//! ## Scan targets
//!
//! [`crate::apk::Apk::yara_scan`] runs rules against every chunk of bytes that can
//! legitimately carry a matchable signature:
//!
//! - DEX header blobs (we hand the raw `.dex` bytes to the scanner)
//! - ELF `.so` library contents (raw bytes)
//! - Raw `AndroidManifest.xml` binary XML
//! - Raw `resources.arsc`
//! - Non-standard asset bytes tracked in [`crate::apk::AssetEntropy`]
//!
//! Each matched rule produces a [`YaraMatch`] with the target filename,
//! rule identifier, rule metadata, and the byte ranges that matched.
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "PROOF: YARA-X rule-source metadata formatting. `ts as u64` cast: rule timestamps are range-checked unix epoch seconds (post-2000, pre-2200), well within u64 — sign loss only narrows from an i64 view of a known-positive value. `m as u8 / d as u8` casts: month and day-of-month from civil-conversion are bounded ≤ 12 and ≤ 31 by Hinnant `civil_from_days` invariant; usize→u8 narrowing is unreachable."
)]

#![allow(missing_docs, reason = "internal")]

use std::path::Path;
use std::sync::OnceLock;

use yara_x::Compiler;
pub use yara_x::{Rules, Scanner};

/// Compile-time embedded rule sources — one entry per file, (namespace, source).
const BUNDLED_RULE_SOURCES: &[(&str, &str)] = &[
    ("credential", include_str!("../rules/credential.yar")),
    ("packer", include_str!("../rules/packer.yar")),
    ("crypto", include_str!("../rules/crypto.yar")),
    ("antianalysis", include_str!("../rules/antianalysis.yar")),
];

/// Lazily compile and return the full bundled YARA rule set.
///
/// Covers:
/// - **credential**: AWS key ID + secret, Google API key, Firebase, Stripe,
///   Slack, GitHub PAT, SendGrid, Twilio, Mailgun, JWT, OpenAI, Anthropic,
///   HuggingFace, Mapbox, npm, payment processors, CDN providers, chat
///   platform APIs, Square, Braintree, Plaid.
/// - **packer**: ProGuard/R8, Bangcle/SecShell, Qihoo 360 Jiagu, Tencent Legu,
///   NetEase Jiagu, NQ Shield, Ijiami, DexGuard, Arxan/Digital.ai, Kiwi,
///   Alibaba Walle, Promon SHIELD, AppSealing, LIAPP, V-Key, GuardSquare
///   Mobile Protect, Verimatrix, Irdeto.
/// - **crypto**: ECB mode, RSA NoPadding, RC4/RC2, PKCS1v1.5, SHA1PRNG.
/// - **antianalysis**: Xposed/LSPosed, root detection (Magisk/SuperSU),
///   debugger detection.
///
/// Compiled once and cached in a `OnceLock`. Returns `None` if any source
/// fails to compile — lets callers degrade gracefully rather than panic.
pub fn bundled_rules() -> Option<&'static Rules> {
    static CACHE: OnceLock<Option<Rules>> = OnceLock::new();
    CACHE
        .get_or_init(|| compile_rules_str(BUNDLED_RULE_SOURCES).ok())
        .as_ref()
}

/// Compatibility alias — returns the full bundled rule set (credential + packer).
#[inline]
pub fn bundled_credential_rules() -> Option<&'static Rules> {
    bundled_rules()
}

/// A single YARA rule match, tagged with which APK artifact it hit.
#[derive(Debug, Clone)]
pub struct YaraMatch {
    /// Target this match came from (e.g. `"dex:classes.dex"`,
    /// `"so:lib/arm64-v8a/libfoo.so"`, `"asset:..."`, `"resources.arsc:N"`).
    pub target: String,
    /// The YARA rule identifier that matched.
    pub rule: String,
    /// The `namespace` the rule was compiled into (useful when multiple rule
    /// files are loaded with different prefixes).
    pub namespace: String,
    /// Tags attached to the rule, if any.
    pub tags: Vec<String>,
    /// Metadata key/value pairs from the rule.
    pub metadata: Vec<(String, String)>,
    /// The first match bytes per pattern identifier for this rule, capped at
    /// `MATCHED_STRING_CAP` bytes each. Empty if yara-x returned no pattern
    /// match data (e.g. condition-only rules). Populated by
    /// [`scan_bytes_with_scanner`]; used by `match_to_finding` for JWT
    /// auto-decode and similar post-processing that needs the matched value.
    pub matched_strings: Vec<(String, Vec<u8>)>,
}

/// Per-pattern match data is capped at this many bytes to keep `YaraMatch`
/// bounded even when an adversarial input causes the YARA regex to land on a
/// very large segment. A JWT header + payload is at most ~8 KB in practice;
/// 1 KB captures the first segment with room to spare.
const MATCHED_STRING_CAP: usize = 1024;

/// Cumulative cap on `matched_strings` payload bytes across all YARA matches
/// produced by a single `Apk::yara_scan` call. The per-match
/// `MATCHED_STRING_CAP` bounds each `YaraMatch` to ~1 KiB, but a rule-flood
/// input can amplify cumulatively into tens of MiB; 16 MiB is a defense-in-depth
/// ceiling well above any production scan (real APK scans surface < 1 MiB of
/// match data combined). On cap-hit, further matches still produce
/// `YaraMatch` shells (target / rule / namespace / tags / metadata stay
/// populated) but their `matched_strings: Vec<(String, Vec<u8>)>` is empty
/// so post-processing (JWT auto-decode etc.) is skipped. One
/// [`YARA_CUMULATIVE_MATCH_OVERFLOW`] Finding is emitted by `Apk::yara_scan`
/// to surface the truncation count to consumers.
pub const MAX_YARA_CUMULATIVE_MATCH_BYTES: usize = 16 * 1024 * 1024;

/// String-id of the Medium-severity Finding emitted once per
/// `Apk::yara_scan` call when cumulative `matched_strings` bytes hit
/// [`MAX_YARA_CUMULATIVE_MATCH_BYTES`]. Carries `matches_truncated` (count
/// of `YaraMatch`es that had their `matched_strings` dropped) and the cap
/// in `extra` for triage.
pub const YARA_CUMULATIVE_MATCH_OVERFLOW: &str = "YARA_CUMULATIVE_MATCH_OVERFLOW";

/// Numeric ceiling on `yara_extra_matches` list length consumed by
/// `crate::apk::Apk::audit_bundled_yara`.
///
/// `audit_bundled_yara` accepts a caller-supplied `&[YaraMatch]` of
/// "extras" — typically per-string Hermes matches the top binary's
/// `scan_hbc_per_string` produced and is handing upstream for the
/// verifier + coalesce pipeline. The cumulative match-data budget
/// ([`MAX_YARA_CUMULATIVE_MATCH_BYTES`]) bounds PAYLOAD bytes inside
/// the apk-side raw scan but does NOT apply to the extras: the caller
/// built those `YaraMatch` rows separately. Without this row-count
/// cap, a future caller that bypasses H1's 128 MiB per-entry read cap
/// (e.g. non-zip source, or multiple HBC assets fanning into one
/// extras Vec) could balloon `all_matches` unbounded before the
/// verifier pass.
///
/// 100_000 was sized to the real-corpus 99th-percentile + ~4 orders
/// of magnitude of headroom — Exodus W1 base.apk produces ≈218
/// per-string matches today; the cap doesn't fire on real input.
pub const MAX_INJECTED_YARA_MATCHES: usize = 100_000;

/// String-id of the Info-severity Finding emitted by
/// `crate::apk::Apk::audit_bundled_yara` when the caller-supplied
/// extras list exceeds [`MAX_INJECTED_YARA_MATCHES`]. The cap-hit
/// path truncates the extras to the first `MAX_INJECTED_YARA_MATCHES`
/// rows (preserving stable ordering) before the verifier pass, and
/// surfaces a single Finding whose `extra` carries the dropped count.
/// Severity is Info, not Medium: the truncation is a downstream
/// caller-fed amplification guard, not evidence the audit subject is
/// adversarial.
pub const YARA_INJECTED_MATCHES_TRUNCATED: &str = "YARA_INJECTED_MATCHES_TRUNCATED";

/// Running cumulative-byte budget for `matched_strings` payload across a
/// multi-target YARA scan. Threaded through
/// [`scan_bytes_with_scanner_budgeted`] so each scan call consults +
/// updates the same counter. On cap-hit the budget reports `should_drop_data
/// = true`; the caller responds by emitting a `YaraMatch` with empty
/// `matched_strings` and incrementing `matches_truncated`.
#[derive(Debug, Default)]
pub struct YaraMatchBudget {
    consumed: usize,
    /// Number of `YaraMatch`es whose `matched_strings` were dropped on
    /// cap-hit. Surfaced via [`Self::into_overflow_finding`].
    pub matches_truncated: usize,
}

impl YaraMatchBudget {
    /// Build an empty budget.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Try to consume `bytes` of `matched_strings` payload. Returns `true`
    /// iff the consumption stayed under [`MAX_YARA_CUMULATIVE_MATCH_BYTES`].
    /// On return `false`, the caller MUST emit a `YaraMatch` with empty
    /// `matched_strings` and call [`Self::record_truncation`] to bump the
    /// counter.
    pub fn try_consume(&mut self, bytes: usize) -> bool {
        let new_total = self.consumed.saturating_add(bytes);
        if new_total > MAX_YARA_CUMULATIVE_MATCH_BYTES {
            return false;
        }
        self.consumed = new_total;
        true
    }

    /// Record that a `YaraMatch` was emitted with empty `matched_strings`
    /// because the budget was exhausted.
    pub fn record_truncation(&mut self) {
        self.matches_truncated = self.matches_truncated.saturating_add(1);
    }

    /// Materialise the cumulative-overflow Finding when the budget fired
    /// at least once; otherwise return `None`.
    #[must_use]
    pub fn into_overflow_finding(self) -> Option<droidsaw_common::Finding> {
        if self.matches_truncated == 0 {
            return None;
        }
        Some(
            droidsaw_common::Finding::new(
                YARA_CUMULATIVE_MATCH_OVERFLOW,
                droidsaw_common::Layer::Apk,
                droidsaw_common::Severity::Medium,
                format!(
                    "YARA scan truncated `matched_strings` on {} match(es) after the cumulative {MAX_YARA_CUMULATIVE_MATCH_BYTES}-byte cap fired (resource-amplification guard)",
                    self.matches_truncated
                ),
            )
            .with_extra(format!(
                "matches_truncated={};byte_cap={MAX_YARA_CUMULATIVE_MATCH_BYTES}",
                self.matches_truncated
            )),
        )
    }
}

/// Compile a set of rule source strings into a reusable [`Rules`] handle.
///
/// Each entry is `(namespace, source)` so callers can group rules under
/// logical names (`"packer"`, `"credential"`, `"obfuscator"`, …). Returns
/// an error if any source fails to compile.
///
/// **Trust level**: trusted/static sources only (bundled rules, operator CLI
/// `--rules` files). Does NOT disable `include` or restrict `import`.
/// For caller-supplied rules from the MCP surface, use
/// [`compile_rules_str_restricted`] instead.
pub fn compile_rules_str(sources: &[(&str, &str)]) -> crate::error::Result<Rules> {
    let mut compiler = Compiler::new();
    for (namespace, src) in sources {
        compiler.new_namespace(namespace);
        compiler
            .add_source(*src)
            .map_err(|e| crate::error::ApkError::Yara {
                namespace: (*namespace).to_string(),
                detail: e.to_string(),
            })?;
    }
    Ok(compiler.build())
}

/// Module allowlist for caller-supplied YARA rules at the MCP boundary.
///
/// These are pure in-memory yara-x builtin modules that do not read the
/// filesystem. Any other module name in an `import` statement is rejected
/// with [`crate::error::ApkError::YaraRuleSourceRestricted`].
///
/// The list covers the standard YARA analysis modules a legitimate analyst
/// rule would need:
/// - `pe` — PE format fields and characteristics
/// - `elf` — ELF format fields and characteristics
/// - `math` — mathematical functions (entropy, mean, …)
/// - `hash` — hash functions (md5, sha1, sha256, …)
/// - `cuckoo` — dynamic analysis report fields
/// - `string` — string utility functions
/// - `time` — time utility functions
/// - `console` — debug output (write-only, no filesystem read)
///
/// **Why not `dex`, `macho`, `lnk`, `dotnet`, `crx`, `magic`, `vt`?**
/// These are format-specific or external-service modules that are not needed
/// for APK-oriented YARA rules and whose inclusion would widen the attack
/// surface for future yara-x versions. The list can be extended with explicit
/// review.
pub const MCP_ALLOWED_YARA_MODULES: &[&str] =
    &["pe", "elf", "math", "hash", "cuckoo", "string", "time", "console"];

/// Compile caller-supplied YARA rule source with security restrictions.
///
/// **Security boundary.** This function is the MCP-path compiler entry point.
/// It differs from [`compile_rules_str`] in two ways:
///
/// 1. **`include` is disabled.** Before compilation, the source text is
///    scanned for `include` directives. If any are found, the function returns
///    [`crate::error::ApkError::YaraRuleSourceRestricted`] immediately, before
///    the YARA compiler is invoked. The compiler is also configured with
///    `enable_includes(false)` as defense-in-depth: even if the pre-scan
///    misses an edge case, the compiler will reject the directive.
///
/// 2. **`import` is restricted to the [`MCP_ALLOWED_YARA_MODULES`] allowlist.**
///    Modules not on the allowlist are banned via `ban_module`. Unknown module
///    names already fail with `UnknownModule` (yara-x's default behavior);
///    banning adds a typed, caller-visible rejection for any named non-allowlisted
///    builtin.
///
/// ## Attack path blocked
///
/// Without this restriction, an MCP caller can submit:
/// ```yara
/// rule steal_passwd {
///     include "/etc/passwd"
///     condition: false
/// }
/// ```
/// yara-x would read `/etc/passwd` as YARA source during compilation, and
/// the compiler's error message for parsing the file contents as YARA would
/// leak filesystem layout (file presence, partial content in diagnostics).
///
/// With `enable_includes(false)`, the compiler rejects the directive before
/// opening any file. The pre-scan produces the typed `YaraRuleSourceRestricted`
/// error before even reaching the compiler.
///
/// ## `import` attack surface
///
/// `import "module"` in yara-x only looks up builtin (linked-in) modules —
/// it never reads the filesystem. Unknown module names fail with `UnknownModule`
/// by default. The allowlist restriction is defense-in-depth: it ensures that
/// future yara-x versions which might add filesystem-reading modules (e.g. a
/// hypothetical `files` module) are blocked at the MCP boundary without a
/// droidsaw code change.
pub fn compile_rules_str_restricted(sources: &[(&str, &str)]) -> crate::error::Result<Rules> {
    // Phase 1: pre-scan for restricted directives. This produces the typed
    // error with the path/module value before the compiler is invoked.
    for (_namespace, src) in sources {
        check_no_restricted_directives(src)?;
    }

    // Phase 2: build the compiler with security restrictions. Defense-in-depth
    // even if the pre-scan misses an edge case.
    let mut compiler = Compiler::new();
    // Disable `include` at the compiler level. Any `include` directive that
    // survived the pre-scan (theoretically possible with novel YARA syntax
    // extensions in future yara-x versions) will now fail at compile time.
    compiler.enable_includes(false);
    // Ban all non-allowlisted builtin modules.
    for module in BANNED_YARA_MODULES {
        compiler.ban_module(
            *module,
            "module not permitted",
            format!(
                "module `{module}` is not permitted in caller-supplied YARA rules; \
                 allowed modules: {}",
                MCP_ALLOWED_YARA_MODULES.join(", ")
            ),
        );
    }
    for (namespace, src) in sources {
        compiler.new_namespace(namespace);
        compiler
            .add_source(*src)
            .map_err(|e| crate::error::ApkError::Yara {
                namespace: (*namespace).to_string(),
                detail: e.to_string(),
            })?;
    }
    Ok(compiler.build())
}

/// Builtin yara-x modules that are NOT on the MCP allowlist.
///
/// Derived from `yara-x`'s `add_modules.rs` (generated at build time from
/// `build.rs`). The list is the complement of [`MCP_ALLOWED_YARA_MODULES`]
/// within the known builtin set. Feature-gated modules that are not compiled
/// in are harmless to ban — `ban_module` is a no-op for unknown names.
///
/// Updated when the yara-x version is bumped: check `add_modules.rs` in the
/// new version's source for any new module names.
const BANNED_YARA_MODULES: &[&str] = &[
    "crx", "dex", "dotnet", "lnk", "macho", "magic", "vt",
    // test-only modules that should never appear in production rules.
    "test_proto2", "test_proto3",
];

/// Public entry-point for directive-policy checking: validate that a
/// caller-supplied YARA rule source does not contain any restricted
/// directives (`include` or non-allowlisted `import`).
///
/// This function is the validation path that MCP handlers call BEFORE
/// dispatching into `compile_rules_str_restricted`. Calling it separately
/// lets the MCP layer produce a typed `invalid_params` rejection (not a
/// generic `internal_error`) when the policy is violated.
///
/// Semantics are identical to the private `check_no_restricted_directives`
/// — this is a public alias with a stable, call-site-visible name.
pub fn check_directive_policy(src: &str) -> crate::error::Result<()> {
    check_no_restricted_directives(src)
}

/// Pre-scan YARA rule source for `include` and non-allowlisted `import`
/// directives.
///
/// Returns `Ok(())` if the source is clean. Returns
/// [`crate::error::ApkError::YaraRuleSourceRestricted`] on the first
/// restricted directive found, with `directive` = `"include"` or
/// `"import"` and `detail` = the quoted path/module value.
///
/// ## Scanning approach
///
/// The scanner operates at the character level with comment-awareness:
/// - `//` line comments are skipped to end-of-line.
/// - `/* … */` block comments are skipped.
/// - Quoted strings (double-quoted) are skipped.
///
/// A token is collected as a maximal sequence of ASCII word characters
/// (`[A-Za-z0-9_]`). When a token equals `include` or `import`, the
/// scanner skips whitespace and then reads the next double-quoted string
/// as the directive value.
///
/// This approach is conservative — false negatives (failing to detect a
/// directive) are impossible for well-formed YARA source because `include`
/// and `import` are top-level statement keywords that must be followed by
/// a quoted string. False positives (blocking a rule that merely uses the
/// word "include" inside a string literal or comment) are prevented by the
/// comment/string-skip logic.
///
/// Defense-in-depth note: the YARA compiler (`enable_includes(false)`)
/// is the authoritative gate. This pre-scan exists solely to produce the
/// typed `YaraRuleSourceRestricted` error with the path value.
fn check_no_restricted_directives(src: &str) -> crate::error::Result<()> {
    use crate::error::ApkError;

    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    while i < len {
        let ch = match bytes.get(i).copied() {
            Some(c) => c,
            None => break,
        };

        // Skip `//` line comment.
        if ch == b'/' && bytes.get(i.saturating_add(1)).copied() == Some(b'/') {
            while i < len && bytes.get(i).copied() != Some(b'\n') {
                i = i.saturating_add(1);
            }
            continue;
        }
        // Skip `/* … */` block comment.
        if ch == b'/' && bytes.get(i.saturating_add(1)).copied() == Some(b'*') {
            i = i.saturating_add(2);
            while i < len {
                if bytes.get(i).copied() == Some(b'*')
                    && bytes.get(i.saturating_add(1)).copied() == Some(b'/')
                {
                    i = i.saturating_add(2);
                    break;
                }
                i = i.saturating_add(1);
            }
            continue;
        }
        // Skip double-quoted string literal.
        if ch == b'"' {
            i = i.saturating_add(1);
            while i < len {
                match bytes.get(i).copied() {
                    Some(b'\\') => {
                        // Skip escaped character.
                        i = i.saturating_add(2);
                    }
                    Some(b'"') => {
                        i = i.saturating_add(1);
                        break;
                    }
                    Some(_) => {
                        i = i.saturating_add(1);
                    }
                    None => break,
                }
            }
            continue;
        }
        // Collect identifier token.
        if ch.is_ascii_alphabetic() || ch == b'_' {
            let start = i;
            while i < len
                && bytes
                    .get(i)
                    .copied()
                    .map(|c| c.is_ascii_alphanumeric() || c == b'_')
                    .unwrap_or(false)
            {
                i = i.saturating_add(1);
            }
            let token = src.get(start..i).unwrap_or("");
            if token == "include" || token == "import" {
                // Skip horizontal whitespace after the keyword.
                while i < len
                    && bytes
                        .get(i)
                        .copied()
                        .map(|c| c == b' ' || c == b'\t')
                        .unwrap_or(false)
                {
                    i = i.saturating_add(1);
                }
                // Read the quoted value if the next char is `"`.
                if bytes.get(i).copied() == Some(b'"') {
                    let val_start = i.saturating_add(1);
                    let mut j = val_start;
                    while j < len {
                        match bytes.get(j).copied() {
                            Some(b'"') | Some(b'\n') | None => break,
                            Some(_) => {
                                j = j.saturating_add(1);
                            }
                        }
                    }
                    let value = src.get(val_start..j).unwrap_or("?").to_string();

                    if token == "include" {
                        return Err(ApkError::YaraRuleSourceRestricted {
                            directive: "include".to_string(),
                            detail: value,
                        });
                    }
                    // token == "import": check allowlist.
                    if !MCP_ALLOWED_YARA_MODULES.contains(&value.as_str()) {
                        return Err(ApkError::YaraRuleSourceRestricted {
                            directive: "import".to_string(),
                            detail: value,
                        });
                    }
                    // Allowlisted module: continue scanning.
                }
            }
            continue;
        }
        // Any other character — advance.
        i = i.saturating_add(1);
    }
    Ok(())
}

/// Load every `.yar` / `.yara` file under a directory and compile them
/// into a single [`Rules`] handle. Each file's stem becomes its namespace.
pub fn load_rules_from_dir(dir: &Path) -> crate::error::Result<Rules> {
    use crate::error::{ApkError, ParseLayer};
    let mut compiler = Compiler::new();
    if !dir.is_dir() {
        return Err(ApkError::Contract {
            detail: std::borrow::Cow::Owned(format!("{} is not a directory", dir.display())),
        });
    }
    let mut files: Vec<std::path::PathBuf> = std::fs::read_dir(dir)?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.extension()
                .and_then(|s| s.to_str())
                .map(|s| s == "yar" || s == "yara")
                .unwrap_or(false)
        })
        .collect();
    files.sort();

    for path in &files {
        let namespace = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("default");
        let source = std::fs::read_to_string(path).map_err(|e| ApkError::Structural {
            layer: ParseLayer::YaraRules,
            detail: std::borrow::Cow::Owned(format!("reading {}: {}", path.display(), e)),
        })?;
        compiler.new_namespace(namespace);
        compiler.add_source(&*source).map_err(|e| ApkError::Yara {
            namespace: namespace.to_string(),
            detail: format!("compiling {}: {}", path.display(), e),
        })?;
    }
    Ok(compiler.build())
}

/// Flatten a `yara_x::MetaValue` into a plain string. The value's `Debug`
/// representation looks like `String("foo")` / `Integer(42)`, which leaks
/// through to downstream finding consumers and breaks substring checks.
/// This helper returns the bare string / number / bool / bytes.
fn meta_value_to_string(v: &yara_x::MetaValue) -> String {
    match v {
        yara_x::MetaValue::String(s) => s.to_string(),
        yara_x::MetaValue::Integer(i) => i.to_string(),
        yara_x::MetaValue::Float(f) => f.to_string(),
        yara_x::MetaValue::Bool(b) => b.to_string(),
        yara_x::MetaValue::Bytes(b) => format!("{}", b),
    }
}

/// Scan a single byte buffer with the given rules and return matches tagged
/// with `target`.
///
/// Constructs a fresh `Scanner` on every call. Convenient for one-shot use
/// (single buffer, single rule set), but if you are scanning more than one
/// buffer with the same rules, prefer [`scan_bytes_with_scanner`] — yara-x's
/// `Scanner` is intended to be reused across `scan` calls and constructing a
/// new one per call is the dominant cost on adversarial inputs that produce
/// many small buffers (e.g. an HBC string-pool bundle with N strings).
pub fn scan_bytes(rules: &Rules, target: &str, data: &[u8]) -> Vec<YaraMatch> {
    let mut scanner = Scanner::new(rules);
    scan_bytes_with_scanner(&mut scanner, target, data)
}

/// Scan a single byte buffer using a caller-owned `Scanner` and return matches
/// tagged with `target`.
///
/// Identical to [`scan_bytes`] except the caller manages the scanner's
/// lifetime. Use this when scanning many buffers under the same rule set
/// inside a loop — construct one `Scanner` and pass it to each call. yara-x
/// scanners are explicitly designed to be reused (the `Compiler / Rules /
/// Scanner` separation exists for exactly this pattern), and reuse eliminates
/// the per-iteration Scanner-construction cost which is the heaviest part of
/// the scan call on small inputs.
///
/// Each call still scans `data` independently — `Scanner::scan` resets its
/// per-scan state internally. There is no carry-over between calls.
pub fn scan_bytes_with_scanner(scanner: &mut Scanner, target: &str, data: &[u8]) -> Vec<YaraMatch> {
    // Unbudgeted convenience for callers that don't share a cumulative
    // budget (single-target tests, ad-hoc CLI uses). The
    // [`MAX_YARA_CUMULATIVE_MATCH_BYTES`] cap fires here too — the budget
    // is just local to this call rather than threaded across siblings.
    let mut budget = YaraMatchBudget::new();
    scan_bytes_with_scanner_budgeted(scanner, target, data, &mut budget)
}

/// Like [`scan_bytes_with_scanner`] but consults the caller-supplied
/// [`YaraMatchBudget`] for the cumulative `matched_strings` byte cap.
/// On cap-hit the produced [`YaraMatch`]es still carry full `target` /
/// `rule` / `namespace` / `tags` / `metadata` but their
/// `matched_strings` field is empty, and `budget.record_truncation()` is
/// called once per such match.
pub fn scan_bytes_with_scanner_budgeted(
    scanner: &mut Scanner,
    target: &str,
    data: &[u8],
    budget: &mut YaraMatchBudget,
) -> Vec<YaraMatch> {
    let Ok(scan_results) = scanner.scan(data) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for rule in scan_results.matching_rules() {
        let metadata: Vec<(String, String)> = rule
            .metadata()
            .map(|(k, v)| (k.to_string(), meta_value_to_string(&v)))
            .collect();
        let tags: Vec<String> = rule.tags().map(|t| t.identifier().to_string()).collect();
        // Capture the first match bytes per pattern identifier, capped at
        // MATCHED_STRING_CAP per-pattern AND the caller's cumulative budget.
        // Only the first match per pattern is retained.
        let mut matched_strings: Vec<(String, Vec<u8>)> = Vec::new();
        let mut budget_exhausted = false;
        for pat in rule.patterns() {
            let Some(first) = pat.matches().next() else {
                continue;
            };
            let bytes: Vec<u8> = first
                .data()
                .iter()
                .take(MATCHED_STRING_CAP)
                .copied()
                .collect();
            if !budget.try_consume(bytes.len()) {
                // Cumulative cap fired. Drop this and all remaining
                // patterns' data for this rule.
                budget_exhausted = true;
                break;
            }
            matched_strings.push((pat.identifier().to_string(), bytes));
        }
        if budget_exhausted {
            // Keep emitting the Finding shells with empty
            // matched_strings so the Finding-set is still observable;
            // just drop the match data.
            budget.record_truncation();
            matched_strings.clear();
        }
        out.push(YaraMatch {
            target: target.to_string(),
            rule: rule.identifier().to_string(),
            namespace: rule.namespace().to_string(),
            tags,
            metadata,
            matched_strings,
        });
    }
    out
}

impl crate::apk::Apk {
    /// Scan every matchable artifact in this APK with the given rules.
    ///
    /// Targets scanned in order:
    /// 1. Raw `AndroidManifest.xml` (if present)
    /// 2. Each `classes*.dex` file
    /// 3. Each `resources.arsc` blob (one per split)
    /// 4. The raw bytes of every non-standard asset we already tracked in
    ///    [`crate::apk::Apk::asset_entropy`]
    /// 5. Every native `.so` file loaded by re-opening the APK container
    ///
    /// Returns a flat `Vec<YaraMatch>` paired with an optional
    /// `Finding` recording cumulative-match-data overflow if the
    /// [`MAX_YARA_CUMULATIVE_MATCH_BYTES`] cap fired. Callers can group
    /// matches by target or rule as they see fit; the Finding (when
    /// present) should be appended to the audit Finding set so analysts
    /// see the truncation count.
    pub fn yara_scan(&self, rules: &Rules) -> (Vec<YaraMatch>, Option<droidsaw_common::Finding>) {
        self.yara_scan_with_skip(rules, &[])
    }

    /// Like `Apk::yara_scan`, but skips raw-byte scanning of asset entries
    /// whose archive path appears in `skip_asset_paths`.
    ///
    /// Callers that drive a downstream precision-preserving scan over the
    /// same content (e.g. the top-binary's bundle-aware per-Hermes-string
    /// loop in `scan_hbc_per_string`) hand in those asset paths here so the
    /// raw-byte pass is never run for them. The raw-byte pass and the
    /// downstream precise pass would otherwise both run on the same bytes
    /// with the raw-byte matches then thrown away by the caller —
    /// significant wasted work on large embedded bundles.
    ///
    /// Manifest, DEX, ARSC, and native-library targets ignore the skip
    /// list — only the asset-loop branch consults it. SQLite-magic
    /// pre-filter, entry-size cap, and cumulative-match budget all
    /// continue to apply to the entries that ARE scanned.
    ///
    /// `skip_asset_paths` is consulted by equality on the archive entry
    /// name (the same string as what would otherwise be wrapped in
    /// `asset:<name>` in the match target). Empty slice => identical
    /// behaviour to `Apk::yara_scan`.
    pub fn yara_scan_with_skip(
        &self,
        rules: &Rules,
        skip_asset_paths: &[String],
    ) -> (Vec<YaraMatch>, Option<droidsaw_common::Finding>) {
        let mut matches = Vec::new();
        let mut budget = YaraMatchBudget::new();

        // Construct the Scanner ONCE and reuse across every artifact below.
        // yara-x's Scanner is designed to be reused (Compiler / Rules /
        // Scanner separation); per-call construction is the heaviest cost
        // on adversarial inputs producing many small buffers and amplifies
        // through the top-binary's HBC per-string scan loop.
        let mut scanner = Scanner::new(rules);

        if let Some(ref m) = self.manifest_raw {
            matches.extend(scan_bytes_with_scanner_budgeted(
                &mut scanner,
                "manifest",
                m,
                &mut budget,
            ));
        }
        // Single reusable target-label buffer across every per-entry scan
        // below (DEX / ARSC / native lib / asset). Each site clears + rebuilds
        // before passing `&target` to the scanner, which copies into an owned
        // `YaraMatch.target: String` at call time — so the &str never escapes
        // the loop iteration and reuse is safe. Replaces 4 per-iteration
        // `format!()` allocations that surfaced as ~13% libc-allocator CPU in
        // the Burrow APK audit flamegraph (2026-05).
        use std::fmt::Write as _;
        let mut target = String::with_capacity(64);
        for dex in &self.dex {
            target.clear();
            target.push_str("dex:");
            target.push_str(&dex.name);
            matches.extend(scan_bytes_with_scanner_budgeted(
                &mut scanner,
                &target,
                &dex.data,
                &mut budget,
            ));
        }
        for (i, arsc) in self.resources_arsc.iter().enumerate() {
            target.clear();
            // `write!` into a String only fails if the underlying writer
            // fails, which it cannot for String — discard the Result.
            #[allow(clippy::let_underscore_must_use, reason = "PROOF: write! into String returns Result only because fmt::Write requires it; the impl on String is infallible.")]
            let _ = write!(target, "resources.arsc:{i}");
            matches.extend(scan_bytes_with_scanner_budgeted(
                &mut scanner,
                &target,
                arsc,
                &mut budget,
            ));
        }

        // Re-open the APK container to stream native libs + asset bodies.
        // These aren't kept in the Apk struct to avoid retaining large
        // buffers; yara-x runs fast enough that one pass is fine.
        //
        // Per-entry cap (mirrors the archive decompressed-bytes budget):
        // yara-scanning is
        // feature-detection on small artifacts (signatures, headers,
        // markers). Without a cap, a 1 GiB deflate-bomb under `assets/`
        // would unroll into a 1 GiB Vec because this `read_to_end` had no
        // `.take()` cap — the structurally-identical pattern at
        // `apk.rs:854` uses `MAX_ENTRY_BYTES = 512 MiB`. We use a
        // tighter 128 MiB ceiling here since YARA matching doesn't
        // benefit from larger entries.
        const YARA_ENTRY_MAX: u64 = 128 * 1024 * 1024;
        // Zero-copy `HashSet<&str>` view over the caller-supplied skip
        // list. Built once per call before the archive loop; O(1)
        // `contains` in the per-entry asset gate replaces the previous
        // `skip_asset_paths.iter().any(|p| p == &name)` linear scan.
        // Real-world M is 1-3, so the wall difference is unobservable;
        // the hashset construction is defense-in-depth against an
        // adversarial APK whose central directory advertises millions
        // of asset entries (N) — without the swap, the per-entry skip
        // gate is O(N×M).
        let skip_set: std::collections::HashSet<&str> =
            skip_asset_paths.iter().map(String::as_str).collect();
        if let Ok(file) = std::fs::File::open(&self.path)
            && let Ok(mut archive) = zip::ZipArchive::new(file)
        {
            use std::io::Read as _;
            for i in 0..archive.len() {
                let Ok(mut entry) = archive.by_index(i) else {
                    continue;
                };
                let name = entry.name().to_string();
                let is_so = name.starts_with("lib/") && name.ends_with(".so");
                let is_asset = name.starts_with("assets/")
                    || (!is_so
                        && !name.ends_with(".dex")
                        && !name.ends_with(".arsc")
                        && !name.ends_with(".xml")
                        && !name.starts_with("META-INF/"));
                if !is_so && !is_asset {
                    continue;
                }
                // Caller-supplied skip list: asset entries already covered
                // by a precision-preserving downstream pass (top-binary's
                // per-Hermes-string scan) get filtered out here, before
                // we read+scan the bytes. See doc-comment on
                // `yara_scan_with_skip` for rationale.
                if is_asset && skip_set.contains(name.as_str()) {
                    continue;
                }
                // Pre-allocate to the uncompressed size, capped at the YARA
                // budget. Adversarial entries with an inflated size header
                // are clamped by `take(YARA_ENTRY_MAX)`; the with_capacity
                // is bounded by the same cap.
                #[allow(clippy::as_conversions, reason = "PROOF: YARA_ENTRY_MAX = 128 MiB is a u64 compile-time constant; .min() bounds the value at or below it, well under usize::MAX on every supported target (incl. 32-bit). Lossless u64 → usize cast.")]
                let cap = entry.size().min(YARA_ENTRY_MAX) as usize;
                let mut buf = Vec::with_capacity(cap);
                if entry.by_ref().take(YARA_ENTRY_MAX).read_to_end(&mut buf).is_err() {
                    continue;
                }
                if buf.is_empty() {
                    continue;
                }
                target.clear();
                if is_so {
                    target.push_str("so:");
                } else {
                    target.push_str("asset:");
                }
                target.push_str(&name);
                // S4 — SQLite magic-byte pre-scan gate (`top-yara-aws-secret-key-fp`).
                //
                // Skip credential-rule scanning on SQLite databases: the
                // `SQLite format 3\0` magic is definitive and no credential
                // can be recovered from binary page content (AKIA co-occurrence
                // is structural noise in page tables, indices, and B-tree nodes).
                // The existing verifier Predicate A catches SQLite files via the
                // `.db` / `.sqlite` extension post-match; this detector-local check is additive
                // for SQLite files that lack a recognisable extension (e.g.
                // a DB renamed or stored at a generic asset path).
                //
                // Future work may centralise container-magic-byte skips across
                // all detectors; this is the detector-local implementation.
                //
                // Bounds safety: `starts_with` on a slice is always safe
                // regardless of buffer length (returns false if buf is shorter
                // than the magic pattern).
                const SQLITE3_MAGIC: &[u8] = b"SQLite format 3\x00";
                if buf.starts_with(SQLITE3_MAGIC) {
                    continue;
                }
                matches.extend(scan_bytes_with_scanner_budgeted(
                    &mut scanner,
                    &target,
                    &buf,
                    &mut budget,
                ));
            }
        }

        (matches, budget.into_overflow_finding())
    }
}

/// Third-party library namespaces commonly responsible for false-positive
/// crypto-rule hits in the YARA bundle.
///
/// Each variant pairs with a stable byte marker — the DEX type-descriptor form
/// (`Lpath/to/package/`) — that, when present anywhere in a buffer, signals
/// that buffer ships the named library's code. Crypto-rule matches in the
/// same buffer are reclassified as `LIBRARY_CRYPTO` Info because the
/// app-team can't remediate library-internal cipher choices.
///
/// The list is conservative: only namespaces where a 21-app batch survey
/// observed dominant FP volume. Pickup-time additions appear here, not
/// at call sites; the marker bytes never change after the first ship.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LibraryNamespace {
    /// `org.bouncycastle.*` — the canonical example. Ships every JCA cipher
    /// suite known to flag `aes_ecb_mode`, `rc4_rc2_weak_cipher`,
    /// `pkcs1_v1_5_rsa`, and `custom_prng` (SHA1PRNG).
    BouncyCastle,
    /// `software.amazon.awssdk.*` (Java v2 SDK).
    AwsSdkJavaV2,
    /// `com.amazonaws.*` (Java v1 SDK / Mobile SDK).
    AwsSdkJavaV1,
    /// `com.nimbusds.jose.*` — JOSE/JWT library; flags `pkcs1_v1_5_rsa`
    /// because legacy JOSE algorithms are part of the spec surface.
    NimbusJose,
    /// `com.crashlytics.*` (legacy stand-alone Crashlytics).
    CrashlyticsLegacy,
    /// `com.google.firebase.crashlytics.*` (modern Firebase Crashlytics).
    FirebaseCrashlytics,
    /// `com.stripe.android.*` — payment SDK; flags multiple crypto rules
    /// because PCI flows touch many JCA primitives.
    StripeAndroid,
    /// `org.jasypt.*` — Java simplified encryption; ships ECB defaults
    /// behind a façade.
    Jasypt,
}

impl LibraryNamespace {
    /// All variants, in the order they're checked. Order is informational
    /// only — `detect_library_namespaces` returns a set.
    pub const ALL: &'static [LibraryNamespace] = &[
        LibraryNamespace::BouncyCastle,
        LibraryNamespace::AwsSdkJavaV2,
        LibraryNamespace::AwsSdkJavaV1,
        LibraryNamespace::NimbusJose,
        LibraryNamespace::CrashlyticsLegacy,
        LibraryNamespace::FirebaseCrashlytics,
        LibraryNamespace::StripeAndroid,
        LibraryNamespace::Jasypt,
    ];

    /// The DEX type-descriptor byte marker. Presence anywhere in a DEX
    /// buffer indicates the library is bundled.
    ///
    /// Markers are the `L<package_path>/` form because that's how DEX stores
    /// class FQNs in the type-descriptor pool — the form rarely appears in
    /// arbitrary string content outside a DEX, so we can scan any byte
    /// buffer with the same markers without DEX-aware parsing.
    pub fn marker(self) -> &'static [u8] {
        match self {
            LibraryNamespace::BouncyCastle => b"Lorg/bouncycastle/",
            LibraryNamespace::AwsSdkJavaV2 => b"Lsoftware/amazon/awssdk/",
            LibraryNamespace::AwsSdkJavaV1 => b"Lcom/amazonaws/",
            LibraryNamespace::NimbusJose => b"Lcom/nimbusds/jose/",
            LibraryNamespace::CrashlyticsLegacy => b"Lcom/crashlytics/",
            LibraryNamespace::FirebaseCrashlytics => b"Lcom/google/firebase/crashlytics/",
            LibraryNamespace::StripeAndroid => b"Lcom/stripe/android/",
            LibraryNamespace::Jasypt => b"Lorg/jasypt/",
        }
    }

    /// Human-readable label embedded in the re-tagged finding's detail.
    pub fn label(self) -> &'static str {
        match self {
            LibraryNamespace::BouncyCastle => "BouncyCastle",
            LibraryNamespace::AwsSdkJavaV2 => "AWS SDK for Java v2",
            LibraryNamespace::AwsSdkJavaV1 => "AWS SDK for Java v1",
            LibraryNamespace::NimbusJose => "Nimbus JOSE+JWT",
            LibraryNamespace::CrashlyticsLegacy => "Crashlytics (legacy)",
            LibraryNamespace::FirebaseCrashlytics => "Firebase Crashlytics",
            LibraryNamespace::StripeAndroid => "Stripe Android SDK",
            LibraryNamespace::Jasypt => "Jasypt",
        }
    }
}

/// Scan `data` once for every library-namespace marker and return the set of
/// libraries detected.
///
/// **Algorithm.** Single Aho-Corasick pass over `data`. Total work is
/// `O(|data| + Σ|markers|)`. The matcher is built once per process via
/// [`std::sync::OnceLock`] keyed on `LibraryNamespace::ALL`.
///
/// The implementation uses a single Aho-Corasick pass. The previous
/// approach ran one `data.windows(marker.len()).any(...)` pass per
/// marker — `O(K · |data|)`, dominant in profiles on large APKs. The
/// Aho-Corasick rewrite preserves the exact same return shape
/// (`BTreeSet<LibraryNamespace>`) and passes the existing
/// single/multi-marker tests + the
/// `detect_library_namespaces_legacy_equivalence` property test.
///
/// **Why no DEX parsing.** DEX-aware byte-offset → class_def mapping was
/// considered. Whole-buffer presence was chosen instead: parameter-free,
/// no scope creep across the dex-apk crate boundary, and it matches the
/// empirical pattern that libraries ship as monolithic namespace blocks.
///
/// **Adversarial input.** A hand-crafted DEX could embed `Lorg/bouncycastle/`
/// as a string literal without actually bundling BouncyCastle, suppressing a
/// legitimate crypto FP at Critical. This is acceptable: a malicious app
/// suppressing its own findings is self-defeating; the static-analysis surface
/// is still visible to the analyst via the `apk_yara` raw-match tool.
pub fn detect_library_namespaces(data: &[u8]) -> std::collections::BTreeSet<LibraryNamespace> {
    let mut found = std::collections::BTreeSet::new();
    if data.is_empty() {
        return found;
    }
    let matcher = library_namespace_matcher();
    for m in matcher.find_overlapping_iter(data) {
        if let Some(&ns) = LibraryNamespace::ALL.get(m.pattern().as_usize()) {
            found.insert(ns);
        }
    }
    found
}

/// Build (and cache) the Aho-Corasick matcher over every namespace marker.
///
/// `LibraryNamespace::ALL` is a static slice, so the pattern set is fixed
/// at compile time. The structural test
/// `library_namespace_markers_use_dex_descriptor_form` enforces that
/// every marker is at least 12 bytes; the standalone test
/// `library_namespace_matcher_builds` exercises this construction at
/// crate-test time, so any future regression that introduces an empty
/// marker fails CI before it can panic in production.
#[allow(
    clippy::expect_used,
    reason = "PROOF: LibraryNamespace::ALL has fixed compile-time content; markers are statically non-empty per library_namespace_markers_use_dex_descriptor_form"
)]
fn library_namespace_matcher() -> &'static aho_corasick::AhoCorasick {
    use aho_corasick::AhoCorasick;
    use std::sync::OnceLock;
    static MATCHER: OnceLock<AhoCorasick> = OnceLock::new();
    MATCHER.get_or_init(|| {
        let patterns: Vec<&'static [u8]> =
            LibraryNamespace::ALL.iter().map(|ns| ns.marker()).collect();
        debug_assert!(
            !patterns.is_empty() && patterns.iter().all(|p| !p.is_empty()),
            "LibraryNamespace::ALL must be non-empty with non-empty markers"
        );
        AhoCorasick::new(&patterns)
            .expect("LibraryNamespace markers are well-formed by construction")
    })
}

// ── Per-string YARA prefilter ────────────────────────────────────────────────

/// Fixed literal needles extracted from every regex leading anchor and every
/// literal-string pattern across the four bundled YARA rule files
/// (`credential.yar`, `packer.yar`, `crypto.yar`, `antianalysis.yar`).
///
/// Drives the Aho-Corasick prefilter consumed by the top-binary's
/// `scan_hbc_per_string` loop. The contract:
///
/// - **Sound for anchored rules (no false negatives).** Every bundled rule
///   whose regex begins with a literal substring or whose `strings:` block
///   contains a literal token contributes its needle(s) here. A string that
///   contains none of these needles cannot match any of those rules — pikevm
///   would report zero hits, so skipping pikevm preserves findings parity.
/// - **Approximate (false positives are fine).** Matching is case-insensitive
///   via `ascii_case_insensitive(true)`; a string that trips a needle but
///   doesn't satisfy the surrounding regex still incurs one pikevm dispatch.
///   That's a wasted scan, not a missed finding.
///
/// ### Rules without an extractable leading literal
///
/// Three credential rules have no useful literal anchor:
///
/// - `discord_bot_token` — `/[MNO][A-Za-z0-9]{23}\.[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{27}/`.
///   Leading character class `[MNO]`; single-char needles would admit
///   ~80% of strings through the prefilter, defeating the optimization.
/// - `telegram_bot_token` — `/[0-9]{8,10}:[A-Za-z0-9_\-]{35}/`. Leading
///   digit class; same single-char overbreadth.
/// - `twilio_account_sid` — `/AC[0-9a-f]{32}/`. Two-byte `AC` anchor is
///   too short to be selective (case-folded `ac` is in nearly every JS
///   identifier).
///
/// Strings rejected by this prefilter are NOT re-scanned for these three
/// rules. The W1 Exodus baseline observed zero `hermes-string:` matches
/// for any of them, so empirical parity holds on the current corpus. If
/// a future bundle embeds a discord/telegram/twilio token verbatim in
/// its string table, mitigation is a second `bundled_rules_unanchored()`
/// Scanner running unconditionally per string.
const CREDENTIAL_PREFIX_NEEDLES: &[&[u8]] = &[
    // credential.yar
    b"akia",
    b"asia",
    b"aiza",
    b"firebaseio.com",
    b"firebasedatabase.app",
    b"sk_live_",
    b"pk_live_",
    b"hooks.slack.com/services/",
    b"ghp_",
    b"github_pat_",
    b"sg.",
    b"key-",
    b"eyj",
    b"sk-",
    b"hf_",
    b"sk.eyj",
    b"pk.eyj",
    b"npm_",
    b"shppa_",
    b"shpat_",
    b"shpss_",
    b"aws_secret_access_key",
    b"secretaccesskey",
    b"sq0",
    b"eaaal",
    b"eaaaeouv",
    b"access_token$",
    b"access-production-",
    b"access-sandbox-",
    b"access-development-",
    b"link-production-",
    b"link-sandbox-",
    b"link-development-",
    b"cloudflare",
    b"cf_api_token",
    // crypto.yar — JCA cipher / digest identifiers.
    b"aes/ecb",
    b"aes_ecb",
    b"getinstance(\"aes\")",
    b"rsa/ecb/nopadding",
    b"rsa/none/nopadding",
    b"\"rc4\"",
    b"arcfour",
    b"\"rc2\"",
    b"rsa/ecb/pkcs1padding",
    b"rsa/none/pkcs1padding",
    b"sha1prng",
    // antianalysis.yar
    b"de.robv.android.xposed",
    b"xposedbridge",
    b"xposedhelpers",
    b"org.lsposed",
    b"com.topjohnwu.magisk",
    b"/sbin/.magisk",
    b"magiskhide",
    b"com.noshufou.android.su",
    b"eu.chainfire.supersu",
    b"com.koushikdutta.superuser",
    b"com.scottyab.rootbeer",
    b"/system/xbin/su",
    b"/system/bin/su",
    b"/sbin/su",
    b"superuser.apk",
    b"tracerpid",
    b"isdebuggerconnected",
    b"waitfordebugger",
    b"/proc/self/status",
    b"ptrace",
    // packer.yar — protector / obfuscator markers.
    b"libsecexe.so",
    b"libsecmain.so",
    b"com/bangcle/andjni",
    b"bangcle_core",
    b"libjiagu.so",
    b"libjiagu_a.so",
    b"libjiagu_x.so",
    b"com/qihoo/util",
    b"jiagu/s",
    b"libtprt.so",
    b"com/tencent/tprt",
    b"0oo00l111l1l",
    b"libjghook.so",
    b"com/netease/nis/andproxy",
    b"libnqshield.so",
    b"com/ijiami/amc",
    b"com/ijiami/sjni",
    b"libamc.so",
    b"com/guardsquare/dexguard",
    b"dexguardstringencryptor",
    b"com/guardsquare/proguard/repackaged",
    b"libarxanenginecore.so",
    b"com/arxan/androidsec",
    b"arxan",
    b"libkwsec.so",
    b"com/kiwisec",
    b"libwalle.so",
    b"libmobisec.so",
    b"com/alibaba/wireless/security",
    b"proguard.map",
    b"proguard-rules.pro",
    b"com.android.tools.r8",
    b"kotlin.metadata",
    b"libpromon.so",
    b"no/promon/shield",
    b"promonshield",
    b"libappsealing.so",
    b"com/inka/appsealing",
    b"appsealing",
    b"libliapp.so",
    b"com/lockincomp/liapp",
    b"libv-key.so",
    b"com/vkey/android",
    b"v-key",
    b"com/guardsquare/mobileprotect",
    b"mobileprotect",
    b"libverimatrix.so",
    b"com/verimatrix/protect",
    b"verimatrix",
    b"libirdeto.so",
    b"com/irdeto/shield",
    b"irdeto",
];

/// Build (and cache) the per-string YARA prefilter automaton.
///
/// One `OnceLock` shared across the process. `ascii_case_insensitive(true)`
/// folds case at the transition layer so the hot path performs zero
/// allocations — `is_match` walks the input bytes once and stops at the
/// first hit.
#[allow(
    clippy::expect_used,
    reason = "PROOF: CREDENTIAL_PREFIX_NEEDLES is a static non-empty array of non-empty literal byte slices verified by `credential_prefix_needles_well_formed`"
)]
fn credential_prefix_matcher() -> &'static aho_corasick::AhoCorasick {
    use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
    static MATCHER: OnceLock<AhoCorasick> = OnceLock::new();
    MATCHER.get_or_init(|| {
        debug_assert!(
            !CREDENTIAL_PREFIX_NEEDLES.is_empty()
                && CREDENTIAL_PREFIX_NEEDLES.iter().all(|n| !n.is_empty()),
            "CREDENTIAL_PREFIX_NEEDLES must be non-empty with non-empty entries"
        );
        AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .match_kind(MatchKind::LeftmostFirst)
            .build(CREDENTIAL_PREFIX_NEEDLES)
            .expect("CREDENTIAL_PREFIX_NEEDLES well-formed by construction")
    })
}

/// Returns `true` when `s` contains at least one literal anchor that an
/// anchored rule in the bundled YARA set could match. Strings for which this
/// returns `false` cannot match any rule with an extractable leading literal
/// — see `CREDENTIAL_PREFIX_NEEDLES` for the parity contract and the
/// documented exception list (`discord_bot_token`, `telegram_bot_token`,
/// `twilio_account_sid`).
///
/// Intended for the top-binary's `scan_hbc_per_string` loop: feed each
/// non-empty HBC string-table entry through this gate before invoking
/// pikevm. Zero allocations on the hot path —
/// `aho_corasick::AhoCorasick::is_match` walks the input bytes once with
/// case-insensitive transitions and stops at the first matching needle.
pub fn string_contains_credential_prefix(s: &str) -> bool {
    credential_prefix_matcher().is_match(s.as_bytes())
}

// ── JWT auto-decode ───────────────────────────────────────────────────────────

/// Maximum byte length of a single JWT claim value surfaced in a Finding
/// detail string. Prevents Detail bloat from pathologically large JWTs.
const JWT_CLAIM_TRUNCATE: usize = 256;

/// Attempt to base64url-decode and JSON-parse the header and payload segments
/// of a JWT token byte string. Returns a formatted claims summary string on
/// success, or `None` if:
/// - the token has fewer than 2 `.` separators (not a well-formed JWT),
/// - either segment fails base64url decoding, or
/// - either segment is not valid JSON.
///
/// JWE tokens (4 dots, 5 segments) return `Some("JWE (encrypted); decode
/// skipped")` rather than failing so the finding still notes the JWE shape.
///
/// Claim values are truncated at `JWT_CLAIM_TRUNCATE` characters to prevent
/// Detail bloat. No cryptographic verification is performed — decode only.
pub(crate) fn decode_jwt_claims(token: &[u8]) -> Option<String> {
    use base64::Engine as _;

    // Count '.' separators to distinguish JWS (2 dots) from JWE (4 dots).
    let dot_count = token.iter().filter(|&&b| b == b'.').count();
    if dot_count < 2 {
        return None;
    }
    if dot_count >= 4 {
        // JWE: encrypted content; cannot decode without the key.
        return Some("JWE (encrypted); decode skipped".to_string());
    }

    // Split into [header, payload, signature].
    let mut segments = token.splitn(3, |&b| b == b'.');
    let header_b64 = segments.next()?;
    let payload_b64 = segments.next()?;

    let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;

    let header_json = engine.decode(header_b64).ok()?;
    let payload_json = engine.decode(payload_b64).ok()?;

    let header: serde_json::Value = serde_json::from_slice(&header_json).ok()?;
    let payload: serde_json::Value = serde_json::from_slice(&payload_json).ok()?;

    // Format a single claim value as a bounded string.
    let claim_str = |v: &serde_json::Value| -> Option<String> {
        let s: String = match v {
            serde_json::Value::String(s) => s.clone(),
            serde_json::Value::Number(n) => n.to_string(),
            serde_json::Value::Array(a) => {
                // `aud` is sometimes an array of strings.
                let joined: Vec<String> = a
                    .iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect();
                joined.join(", ")
            }
            _ => return None,
        };
        if s.chars().count() > JWT_CLAIM_TRUNCATE {
            let truncated: String = s.chars().take(JWT_CLAIM_TRUNCATE).collect();
            Some(format!("{truncated}\u{2026}"))
        } else {
            Some(s)
        }
    };

    let mut parts_out: Vec<String> = Vec::new();

    if let Some(alg) = header.get("alg").and_then(claim_str) {
        parts_out.push(format!("alg={alg}"));
    }
    if let Some(iss) = payload.get("iss").and_then(claim_str) {
        parts_out.push(format!("iss={iss}"));
    }
    if let Some(sub) = payload.get("sub").and_then(claim_str) {
        parts_out.push(format!("sub={sub}"));
    }
    if let Some(aud) = payload.get("aud").and_then(claim_str) {
        parts_out.push(format!("aud={aud}"));
    }
    if let Some(exp) = payload.get("exp").and_then(|v| v.as_i64()) {
        let dt = format_unix_ts(exp);
        parts_out.push(format!("exp={dt}"));
    }

    if parts_out.is_empty() {
        return Some("decoded ok; no standard claims (iss/sub/aud/exp/alg)".to_string());
    }

    Some(parts_out.join(", "))
}

/// Format a Unix timestamp as a human-readable UTC date string.
///
/// Handles dates from 1970-01-01 through 9999-12-31. Returns the raw integer
/// string for out-of-range values so the finding always surfaces something.
fn format_unix_ts(ts: i64) -> String {
    if !(0..=253_402_300_800_i64).contains(&ts) {
        return ts.to_string();
    }
    #[allow(clippy::arithmetic_side_effects, reason = "ts is in [0, 253_402_300_800]; all divisions are pure u64 ops whose results are bounded by ts / 86400 ≤ 2_932_896 (days); no overflow.")]
    #[allow(clippy::as_conversions, reason = "PROOF: ts: i64 is range-checked to [0, 253_402_300_800] above; `as u64` is the positive-i64-to-u64 reinterpretation, exact and lossless.")]
    {
        let secs = ts as u64;
        let days_total = secs / 86400;
        let rem = secs % 86400;
        let hh = rem / 3600;
        let mm = (rem % 3600) / 60;
        let ss = rem % 60;
        let (year, month, day) = days_to_ymd(days_total);
        format!("{year:04}-{month:02}-{day:02}T{hh:02}:{mm:02}:{ss:02}Z")
    }
}

/// Convert a count of days since 1970-01-01 to (year, month, day).
///
/// Uses the Homann/Hinnant civil calendar algorithm. Integer-only, no panics.
/// Inputs are bounded by the caller: `days` ≤ 2_932_896 (year 9999).
/// All intermediate values fit in u64; no overflow is possible in this range.
#[allow(clippy::arithmetic_side_effects, reason = "Parser-bounded arithmetic; surrounding loop guards ensure pos/i remain within the slice (see preceding PROOF in this function or block).")]
#[allow(clippy::as_conversions, reason = "PROOF: `m: u64` is constrained to 1..=12 by the if/else above; `d: u64` is constrained to 1..=31 by the civil-calendar algorithm. Both narrow losslessly into `u8`.")]
fn days_to_ymd(days: u64) -> (u64, u8, u8) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m as u8, d as u8)
}

// ── match_to_finding ──────────────────────────────────────────────────────────

/// Convert a [`YaraMatch`] into a droidsaw-common [`droidsaw_common::Finding`].
///
/// The rule's `category` metadata field drives the finding `id`:
/// - `category = "credential"` → `YARA_CREDENTIAL`
/// - `category = "packer"` → `YARA_PACKER`
/// - `category = "obfuscator"` → `YARA_OBFUSCATOR`
/// - `category = "malware"` → `YARA_MALWARE`
/// - anything else (or missing) → `YARA_MATCH`
///
/// Severity similarly comes from the rule's `severity` metadata field,
/// parsed as "critical"/"high"/"medium"/"low"/"info". Default is `Info`.
///
/// **JWT auto-decode**: when `rule == "jwt_token"`, the first `$jwt`
/// matched string is base64url-decoded and its claims (`alg`, `iss`, `sub`,
/// `aud`, `exp`) are appended to the `detail` field. On decode failure the
/// detail is left unchanged. Claim values are truncated at
/// `JWT_CLAIM_TRUNCATE` characters.
pub fn match_to_finding(m: &YaraMatch) -> droidsaw_common::Finding {
    let metadata_get = |key: &str| -> Option<String> {
        m.metadata
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.clone())
    };

    let category = metadata_get("category").unwrap_or_default();
    let id = match category.as_str() {
        "credential" => "YARA_CREDENTIAL",
        "packer" => "YARA_PACKER",
        "obfuscator" => "YARA_OBFUSCATOR",
        "malware" => "YARA_MALWARE",
        "crypto" => "YARA_CRYPTO",
        "antianalysis" => "YARA_ANTIANALYSIS",
        _ => "YARA_MATCH",
    };

    let severity_str = metadata_get("severity").unwrap_or_default();
    let severity = match severity_str.as_str() {
        "critical" => droidsaw_common::Severity::Critical,
        "high" => droidsaw_common::Severity::High,
        "medium" => droidsaw_common::Severity::Medium,
        "low" => droidsaw_common::Severity::Low,
        _ => droidsaw_common::Severity::Info,
    };

    let vendor = metadata_get("vendor").unwrap_or_default();
    let description = metadata_get("description").unwrap_or_else(|| m.rule.clone());

    let base_detail = if !vendor.is_empty() {
        format!(
            "{} [{}]: {} (found in {})",
            m.rule, vendor, description, m.target
        )
    } else {
        format!("{}: {} (found in {})", m.rule, description, m.target)
    };

    // JWT auto-decode: when the jwt_token rule fires, attempt to base64url-
    // decode the header + payload and append the claims to the detail. This
    // lets analysts immediately classify the token (e.g. Brightcove CDN
    // bearer vs. a real credential leak) without a separate decode step. On
    // any decode failure the base detail is used unchanged.
    let detail = if m.rule == "jwt_token" {
        let claims_opt = m
            .matched_strings
            .iter()
            .find(|(ident, _)| ident == "$jwt")
            .and_then(|(_, bytes)| decode_jwt_claims(bytes));
        match claims_opt {
            Some(claims) => format!("{base_detail}; decoded: {claims}"),
            None => base_detail,
        }
    } else {
        base_detail
    };

    // Auto-triage: YARA pattern matches on non-code layers (assets, resources,
    // native libs) are likely byte-pattern noise — downgrade to Info unless the
    // finding is a credential (leaked keys are urgent regardless of location).
    let is_non_code = m.target.starts_with("asset:")
        || m.target.starts_with("resources")
        || m.target.starts_with("so:");
    let is_credential = id == "YARA_CREDENTIAL";
    let effective_severity = if is_non_code && !is_credential {
        droidsaw_common::Severity::Info
    } else {
        severity
    };

    droidsaw_common::Finding::new(id, droidsaw_common::Layer::Apk, effective_severity, detail)
        .with_source(droidsaw_common::Source::Yara)
}

/// Convert a [`YaraMatch`] into a [`droidsaw_common::Finding`], with awareness
/// of which third-party library namespaces are present in the DEX buffer this
/// match came from.
///
/// Callers pass the namespace set returned by [`detect_library_namespaces`]
/// over the same buffer (one set per DEX target). When the match's category
/// is `crypto` AND `namespaces` is non-empty, the finding is reclassified
/// from `YARA_CRYPTO` (Critical/High) to `LIBRARY_CRYPTO` (Info) and the
/// detail string names the responsible library.
///
/// Non-crypto matches and matches whose `namespaces` set is empty are
/// emitted unchanged via `match_to_finding`.
pub fn match_to_finding_with_provenance(
    m: &YaraMatch,
    namespaces: &std::collections::BTreeSet<LibraryNamespace>,
) -> droidsaw_common::Finding {
    let metadata_get = |key: &str| -> Option<String> {
        m.metadata
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.clone())
    };

    let category = metadata_get("category").unwrap_or_default();
    let is_crypto = category == "crypto";

    // Library-crypto re-tagging applies only to crypto rules. For every
    // other category, fall through to the legacy emit path so we don't
    // change behaviour for credentials, packers, obfuscators, etc. The
    // umbrella `provenance-aware-suppression-layer` will revisit the
    // other categories at its pickup.
    if !is_crypto || namespaces.is_empty() {
        return match_to_finding(m);
    }

    let description = metadata_get("description").unwrap_or_else(|| m.rule.clone());

    // Stable, sorted (BTreeSet iterates in order) library list embedded in
    // the detail string so analysts can see WHY the finding was downgraded.
    // Used only for non-empty sets — guarded above.
    let library_list: Vec<&'static str> = namespaces.iter().map(|n| n.label()).collect();
    let library_csv = library_list.join(", ");

    let detail = format!(
        "{}: {} (found in {}; namespace presence: {})",
        m.rule, description, m.target, library_csv
    );

    droidsaw_common::Finding::new(
        "LIBRARY_CRYPTO",
        droidsaw_common::Layer::Apk,
        droidsaw_common::Severity::Info,
        detail,
    )
    .with_source(droidsaw_common::Source::Yara)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compile_and_scan_trivial_rule() {
        let src = r#"
            rule finds_hello {
                strings:
                    $a = "hello"
                condition:
                    $a
            }
        "#;
        let rules = compile_rules_str(&[("test", src)]).unwrap();
        let matches = scan_bytes(&rules, "inline", b"the byte string hello is here");
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].rule, "finds_hello");
        assert_eq!(matches[0].namespace, "test");
        assert_eq!(matches[0].target, "inline");
    }

    #[test]
    fn no_match_on_clean_bytes() {
        let src = r#"
            rule never_fires {
                strings:
                    $a = "this_string_is_not_anywhere_in_the_input_zmQp7"
                condition:
                    $a
            }
        "#;
        let rules = compile_rules_str(&[("test", src)]).unwrap();
        let matches = scan_bytes(&rules, "inline", b"clean data");
        assert!(matches.is_empty());
    }

    #[test]
    fn bundled_credential_rules_compile_and_are_cached() {
        let first = bundled_credential_rules().expect("bundled rules must compile");
        let second = bundled_credential_rules().expect("cached call must succeed");
        // OnceLock-backed → same pointer on every call.
        assert!(std::ptr::eq(first, second));
        // Sanity: rule set fires on an obvious AWS access-key-shaped string.
        let matches = scan_bytes(first, "test", b"AKIAIOSFODNN7EXAMPLE");
        assert!(
            matches.iter().any(|m| m.namespace == "credential"),
            "bundled credential rules should match a well-known AWS access key literal",
        );
    }

    #[test]
    fn scan_bytes_with_scanner_matches_repeated_scan_bytes() {
        // Equivalence gate for the Scanner-reuse refactor: scanning N buffers
        // with one shared Scanner via `scan_bytes_with_scanner` must produce
        // the same matches (in the same order, with the same target tags) as
        // calling `scan_bytes` once per buffer with a fresh Scanner each
        // time. Confirms the refactor introduces no behavior change.
        let src = r#"
            rule finds_alpha { strings: $a = "alpha" condition: $a }
            rule finds_beta { strings: $b = "beta" condition: $b }
        "#;
        let rules = compile_rules_str(&[("test", src)]).unwrap();

        let buffers: &[(&str, &[u8])] = &[
            ("buf:0", b"plain text alpha here"),
            ("buf:1", b"both alpha and beta in one buffer"),
            ("buf:2", b"only beta this time"),
            ("buf:3", b"no matches here"),
            ("buf:4", b""),
        ];

        // Old shape — one Scanner per call.
        let mut per_call: Vec<YaraMatch> = Vec::new();
        for (target, data) in buffers {
            per_call.extend(scan_bytes(&rules, target, data));
        }

        // New shape — one Scanner reused across all calls.
        let mut scanner = Scanner::new(&rules);
        let mut reused: Vec<YaraMatch> = Vec::new();
        for (target, data) in buffers {
            reused.extend(scan_bytes_with_scanner(&mut scanner, target, data));
        }

        assert_eq!(
            per_call.len(),
            reused.len(),
            "match count must match between per-call and reused-Scanner shapes",
        );
        for (a, b) in per_call.iter().zip(reused.iter()) {
            assert_eq!(a.target, b.target);
            assert_eq!(a.rule, b.rule);
            assert_eq!(a.namespace, b.namespace);
        }
    }

    #[test]
    fn multiple_rules_in_namespace() {
        let src = r#"
            rule r1 { strings: $a = "alpha" condition: $a }
            rule r2 { strings: $a = "beta" condition: $a }
        "#;
        let rules = compile_rules_str(&[("t", src)]).unwrap();
        let matches = scan_bytes(&rules, "x", b"alpha beta gamma");
        assert_eq!(matches.len(), 2);
        let names: std::collections::BTreeSet<_> =
            matches.iter().map(|m| m.rule.as_str()).collect();
        assert!(names.contains("r1"));
        assert!(names.contains("r2"));
    }

    // ───────── library-namespace gating (LIBRARY_CRYPTO re-tagging) ──────

    #[test]
    fn detect_library_namespaces_empty_buffer() {
        let nss = detect_library_namespaces(b"");
        assert!(nss.is_empty());
    }

    #[test]
    fn detect_library_namespaces_no_marker_buffer() {
        // App-only DEX shape — has class FQNs but none from the allowlist.
        let buf = b"\
            ...DEX header bytes...\
            Lcom/example/myapp/MainActivity;\
            Lkotlin/jvm/internal/Intrinsics;\
            \"AES/ECB/PKCS5Padding\"\
        ";
        let nss = detect_library_namespaces(buf);
        assert!(nss.is_empty(), "no library marker should yield empty set");
    }

    #[test]
    fn detect_library_namespaces_bouncycastle_buffer() {
        let buf = b"\
            ...DEX header bytes...\
            Lorg/bouncycastle/crypto/engines/AESEngine;\
            \"AES/ECB\"\
        ";
        let nss = detect_library_namespaces(buf);
        assert_eq!(nss.len(), 1);
        assert!(nss.contains(&LibraryNamespace::BouncyCastle));
    }

    #[test]
    fn detect_library_namespaces_multiple_libraries_buffer() {
        let buf = b"\
            Lorg/bouncycastle/crypto/engines/AESEngine;\
            Lcom/amazonaws/services/s3/S3Client;\
            Lcom/stripe/android/PaymentSession;\
        ";
        let nss = detect_library_namespaces(buf);
        assert_eq!(nss.len(), 3);
        assert!(nss.contains(&LibraryNamespace::BouncyCastle));
        assert!(nss.contains(&LibraryNamespace::AwsSdkJavaV1));
        assert!(nss.contains(&LibraryNamespace::StripeAndroid));
    }

    /// Exercise the matcher's builder path so any future regression that
    /// introduces an empty marker (the only `AhoCorasick::new` failure
    /// mode given fixed-content `LibraryNamespace::ALL`) fails at
    /// crate-test time, not on the first scan in production.
    #[test]
    fn library_namespace_matcher_builds() {
        let _ = library_namespace_matcher();
    }

    /// Pin the equivalence invariant: the Aho-Corasick scanner returns
    /// the same set as the `data.windows(...).any(...)` scanner on every
    /// input. The reference implementation is inlined here so this test
    /// pins behavior even if the production fn is rewritten again later.
    #[test]
    fn detect_library_namespaces_legacy_equivalence() {
        fn legacy(data: &[u8]) -> std::collections::BTreeSet<LibraryNamespace> {
            let mut found = std::collections::BTreeSet::new();
            for &ns in LibraryNamespace::ALL {
                let marker = ns.marker();
                if marker.is_empty() || data.len() < marker.len() {
                    continue;
                }
                if data.windows(marker.len()).any(|w| w == marker) {
                    found.insert(ns);
                }
            }
            found
        }

        // Three corpus shapes: empty / no-marker / multi-marker. The
        // multi-marker case includes one marker prefixed-but-not-matched
        // (`Lorg/bouncyc/` — substring of BouncyCastle's marker that does
        // NOT contain the full `Lorg/bouncycastle/` prefix) to guard
        // against any-substring-of-marker false positives in either side.
        let inputs: &[&[u8]] = &[
            b"",
            b"Lcom/example/myapp/Foo; Lkotlin/jvm/internal/Bar;",
            b"\
                Lorg/bouncycastle/crypto/engines/AESEngine;\
                Lcom/amazonaws/services/s3/S3Client;\
                Lcom/stripe/android/PaymentSession;\
                Lorg/bouncyc/NotEnough;\
                Lcom/google/firebase/crashlytics/CoreKt;\
                random other bytes \xC0\x80\x00\xff\
            ",
        ];
        for &input in inputs {
            assert_eq!(
                detect_library_namespaces(input),
                legacy(input),
                "input mismatch: {input:?}"
            );
        }
    }

    #[test]
    fn detect_library_namespaces_buffer_smaller_than_marker() {
        // Buffer shorter than the shortest marker (Lorg/jasypt/ = 12 bytes).
        let nss = detect_library_namespaces(b"abc");
        assert!(nss.is_empty());
    }

    #[test]
    fn match_to_finding_with_provenance_non_crypto_falls_through() {
        // Credential category should NOT be re-tagged even when namespaces
        // is non-empty. The umbrella owns credential gating.
        let m = YaraMatch {
            target: "dex:classes.dex".to_string(),
            rule: "aws_secret_access_key".to_string(),
            namespace: "credential".to_string(),
            tags: vec![],
            metadata: vec![
                ("category".to_string(), "credential".to_string()),
                ("severity".to_string(), "critical".to_string()),
            ],
            matched_strings: vec![],
        };
        let mut nss = std::collections::BTreeSet::new();
        nss.insert(LibraryNamespace::BouncyCastle);
        let f = match_to_finding_with_provenance(&m, &nss);
        assert_eq!(f.id, "YARA_CREDENTIAL");
        assert_eq!(f.severity, droidsaw_common::Severity::Critical);
    }

    #[test]
    fn match_to_finding_with_provenance_crypto_empty_namespaces_falls_through() {
        // Crypto match in a DEX with NO library namespaces present. Must
        // emit YARA_CRYPTO at the rule's stated severity (Critical).
        let m = YaraMatch {
            target: "dex:classes.dex".to_string(),
            rule: "aes_ecb_mode".to_string(),
            namespace: "crypto".to_string(),
            tags: vec![],
            metadata: vec![
                ("category".to_string(), "crypto".to_string()),
                ("severity".to_string(), "critical".to_string()),
            ],
            matched_strings: vec![],
        };
        let nss = std::collections::BTreeSet::new();
        let f = match_to_finding_with_provenance(&m, &nss);
        assert_eq!(f.id, "YARA_CRYPTO");
        assert_eq!(f.severity, droidsaw_common::Severity::Critical);
    }

    #[test]
    fn native_lib_crypto_match_downgrades_to_info() {
        // A weak-crypto byte-pattern match inside a native .so (target prefix
        // "so:") is unsubstantiated: droidsaw does no native disassembly, so it
        // cannot distinguish a bundled crypto library's own implementation
        // (e.g. libsqlcipher) from app misuse. It downgrades to Info via the
        // non-code-layer auto-triage rather than firing at Critical.
        let m = YaraMatch {
            target: "so:lib/arm64-v8a/libsqlcipher.so".to_string(),
            rule: "aes_ecb_mode".to_string(),
            namespace: "crypto".to_string(),
            tags: vec![],
            metadata: vec![
                ("category".to_string(), "crypto".to_string()),
                ("severity".to_string(), "critical".to_string()),
            ],
            matched_strings: vec![],
        };
        let f = match_to_finding(&m);
        assert_eq!(f.id, "YARA_CRYPTO");
        assert_eq!(
            f.severity,
            droidsaw_common::Severity::Info,
            "native-.so crypto byte-pattern must downgrade to Info (non-code layer)"
        );
    }

    #[test]
    fn native_lib_credential_match_stays_at_severity() {
        // Credentials are exempt from the non-code downgrade — a leaked key in
        // a native .so is still a leak. A YARA_CREDENTIAL keeps its severity.
        let m = YaraMatch {
            target: "so:lib/arm64-v8a/libsecrets.so".to_string(),
            rule: "aws_secret_access_key".to_string(),
            namespace: "credential".to_string(),
            tags: vec![],
            metadata: vec![
                ("category".to_string(), "credential".to_string()),
                ("severity".to_string(), "critical".to_string()),
            ],
            matched_strings: vec![],
        };
        let f = match_to_finding(&m);
        assert_eq!(f.id, "YARA_CREDENTIAL");
        assert_eq!(
            f.severity,
            droidsaw_common::Severity::Critical,
            "native-.so credential must not be downgraded (leaked key is urgent regardless of layer)"
        );
    }

    #[test]
    fn match_to_finding_with_provenance_crypto_with_namespace_retags_to_library_crypto() {
        // Acceptance gate 1 (mechanism): crypto + library namespace ⇒
        // LIBRARY_CRYPTO Info. The detail string names the library.
        let m = YaraMatch {
            target: "dex:classes.dex".to_string(),
            rule: "rc4_rc2_weak_cipher".to_string(),
            namespace: "crypto".to_string(),
            tags: vec![],
            metadata: vec![
                ("category".to_string(), "crypto".to_string()),
                ("severity".to_string(), "critical".to_string()),
                (
                    "description".to_string(),
                    "RC4 or RC2 stream cipher".to_string(),
                ),
            ],
            matched_strings: vec![],
        };
        let mut nss = std::collections::BTreeSet::new();
        nss.insert(LibraryNamespace::BouncyCastle);
        let f = match_to_finding_with_provenance(&m, &nss);
        assert_eq!(f.id, "LIBRARY_CRYPTO");
        assert_eq!(f.severity, droidsaw_common::Severity::Info);
        assert!(f.detail.contains("BouncyCastle"));
        assert!(f.detail.contains("rc4_rc2_weak_cipher"));
        assert!(f.detail.contains("dex:classes.dex"));
    }

    #[test]
    fn match_to_finding_with_provenance_lists_multiple_namespaces() {
        // When multiple libraries are present in the same buffer, list
        // all of them in the detail string (sorted, comma-separated).
        let m = YaraMatch {
            target: "dex:classes.dex".to_string(),
            rule: "aes_ecb_mode".to_string(),
            namespace: "crypto".to_string(),
            tags: vec![],
            metadata: vec![
                ("category".to_string(), "crypto".to_string()),
                ("severity".to_string(), "critical".to_string()),
            ],
            matched_strings: vec![],
        };
        let mut nss = std::collections::BTreeSet::new();
        nss.insert(LibraryNamespace::BouncyCastle);
        nss.insert(LibraryNamespace::Jasypt);
        let f = match_to_finding_with_provenance(&m, &nss);
        assert_eq!(f.id, "LIBRARY_CRYPTO");
        // BouncyCastle (variant ordinal 0) before Jasypt (ordinal 7) per
        // BTreeSet ordering on the enum's declared variant order.
        assert!(f.detail.contains("BouncyCastle, Jasypt"));
    }

    #[test]
    fn match_to_finding_with_provenance_preserves_legacy_for_non_dex_targets() {
        // A crypto match on a non-DEX target (asset/lib/manifest) doesn't
        // pass through the namespace gate — caller passes empty set, we
        // fall through to the legacy emit which already auto-downgrades
        // non-code targets to Info.
        let m = YaraMatch {
            target: "asset:weird.bin".to_string(),
            rule: "aes_ecb_mode".to_string(),
            namespace: "crypto".to_string(),
            tags: vec![],
            metadata: vec![
                ("category".to_string(), "crypto".to_string()),
                ("severity".to_string(), "critical".to_string()),
            ],
            matched_strings: vec![],
        };
        let nss = std::collections::BTreeSet::new();
        let f = match_to_finding_with_provenance(&m, &nss);
        // Existing non-code auto-triage downgrades to Info, but keeps the
        // YARA_CRYPTO id (not LIBRARY_CRYPTO).
        assert_eq!(f.id, "YARA_CRYPTO");
        assert_eq!(f.severity, droidsaw_common::Severity::Info);
    }

    #[test]
    fn library_namespace_markers_use_dex_descriptor_form() {
        // Defense in depth: every marker must start with `L` (DEX type
        // descriptor prefix) and end with `/` (sub-package boundary). An
        // accidental edit that drops the descriptor shape would silently
        // suppress none of the FPs while looking fine.
        for ns in LibraryNamespace::ALL {
            let marker = ns.marker();
            assert!(
                marker.starts_with(b"L"),
                "marker for {:?} must start with `L` (DEX descriptor)",
                ns,
            );
            assert!(
                marker.ends_with(b"/"),
                "marker for {:?} must end with `/` (sub-package boundary)",
                ns,
            );
            assert!(
                marker.len() >= 12,
                "marker for {:?} must be at least 12 bytes (avoid hashing-collision FP risk on tiny strings)",
                ns,
            );
        }
    }

    // ───────── compile_rules_str_restricted / include+import gating ──────

    /// `include "/etc/passwd"` must be rejected before the compiler is invoked.
    #[test]
    fn restricted_rejects_include_directive() {
        let src = r#"
            include "/etc/passwd"
            rule dummy { condition: false }
        "#;
        let err = compile_rules_str_restricted(&[("test", src)])
            .expect_err("include must be rejected");
        match err {
            crate::error::ApkError::YaraRuleSourceRestricted { ref directive, ref detail } => {
                assert_eq!(directive, "include");
                assert_eq!(detail, "/etc/passwd");
            }
            other => panic!("expected YaraRuleSourceRestricted, got {other:?}"),
        }
    }

    /// `include` with a relative path is also rejected.
    #[test]
    fn restricted_rejects_include_relative_path() {
        let src = r#"include "../../secret.yar""#;
        let err = compile_rules_str_restricted(&[("test", src)])
            .expect_err("relative include must be rejected");
        match err {
            crate::error::ApkError::YaraRuleSourceRestricted { ref directive, .. } => {
                assert_eq!(directive, "include");
            }
            other => panic!("expected YaraRuleSourceRestricted, got {other:?}"),
        }
    }

    /// `include` inside a comment must NOT trigger a rejection.
    #[test]
    fn restricted_allows_include_in_line_comment() {
        let src = r#"
            // include "/etc/passwd"  -- this is a comment, must not trigger
            rule ok { condition: false }
        "#;
        compile_rules_str_restricted(&[("test", src)])
            .expect("include in line comment must be accepted");
    }

    /// `include` inside a block comment must NOT trigger a rejection.
    #[test]
    fn restricted_allows_include_in_block_comment() {
        let src = r#"
            /* include "/etc/passwd" */
            rule ok { condition: false }
        "#;
        compile_rules_str_restricted(&[("test", src)])
            .expect("include in block comment must be accepted");
    }

    /// `import "pe"` — allowlisted builtin — must succeed.
    #[test]
    fn restricted_allows_import_pe() {
        // A rule that imports `pe` and uses it in a condition that always
        // evaluates to false (so the rule compiles but never fires).
        let src = r#"
            import "pe"
            rule test_pe_import { condition: false }
        "#;
        compile_rules_str_restricted(&[("test", src)])
            .expect("import pe must be accepted");
    }

    /// `import "math"` — allowlisted builtin — must succeed.
    #[test]
    fn restricted_allows_import_math() {
        let src = r#"
            import "math"
            rule test_math_import { condition: false }
        "#;
        compile_rules_str_restricted(&[("test", src)])
            .expect("import math must be accepted");
    }

    /// `import "elf"` — allowlisted builtin — must succeed.
    #[test]
    fn restricted_allows_import_elf() {
        let src = r#"
            import "elf"
            rule test_elf_import { condition: false }
        "#;
        compile_rules_str_restricted(&[("test", src)])
            .expect("import elf must be accepted");
    }

    /// `import "hash"` — allowlisted builtin — must succeed.
    #[test]
    fn restricted_allows_import_hash() {
        let src = r#"
            import "hash"
            rule test_hash_import { condition: false }
        "#;
        compile_rules_str_restricted(&[("test", src)])
            .expect("import hash must be accepted");
    }

    /// A non-allowlisted module (`dex`) must be rejected.
    #[test]
    fn restricted_rejects_import_non_allowlisted_module() {
        let src = r#"
            import "dex"
            rule dummy { condition: false }
        "#;
        let err = compile_rules_str_restricted(&[("test", src)])
            .expect_err("import dex must be rejected");
        match err {
            crate::error::ApkError::YaraRuleSourceRestricted { ref directive, ref detail } => {
                assert_eq!(directive, "import");
                assert_eq!(detail, "dex");
            }
            // The compiler may also reject it via ban_module (which maps to
            // ApkError::Yara). Either typed error is acceptable — the important
            // thing is that it IS rejected.
            crate::error::ApkError::Yara { .. } => {}
            other => panic!("expected restricted or yara error, got {other:?}"),
        }
    }

    /// Legitimate rule with no restricted directives must compile and run.
    #[test]
    fn restricted_compiles_plain_rule() {
        let src = r#"
            rule finds_secret {
                strings:
                    $a = "secret_key"
                condition:
                    $a
            }
        "#;
        let rules = compile_rules_str_restricted(&[("test", src)])
            .expect("plain rule must compile under restricted mode");
        let matches = scan_bytes(&rules, "buf", b"the secret_key is here");
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].rule, "finds_secret");
    }

    /// Defense-in-depth: even with no pre-scan hit, the compiler's
    /// `enable_includes(false)` setting must reject an include directive
    /// that the pre-scan also catches. Verified by ensuring the error is
    /// either `YaraRuleSourceRestricted` (pre-scan) or `Yara` (compiler).
    #[test]
    fn restricted_defense_in_depth_compiler_also_rejects_include() {
        let src = r#"include "/tmp/harmless""#;
        // We expect either the pre-scan or compiler to catch this.
        let err = compile_rules_str_restricted(&[("test", src)])
            .expect_err("include must be rejected by pre-scan or compiler");
        // Accept either variant — the important invariant is rejection.
        assert!(
            matches!(
                err,
                crate::error::ApkError::YaraRuleSourceRestricted { .. }
                    | crate::error::ApkError::Yara { .. }
            ),
            "expected YaraRuleSourceRestricted or Yara, got {err:?}"
        );
    }

    // ───────── JWT auto-decode (decode_jwt_claims + match_to_finding) ────────

    /// Acceptance gate 1: Brightcove-shaped JWT → iss/sub/alg appear in finding.
    ///
    /// Token:
    ///   header:  {"alg":"HS256","typ":"JWT"}
    ///   payload: {"iss":"brightcove","sub":"accid:4394098893001","exp":1799280000}
    #[test]
    fn jwt_decode_brightcove_shape_injects_claims_into_finding() {
        use base64::Engine as _;
        let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let header = engine.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
        let payload =
            engine.encode(br#"{"iss":"brightcove","sub":"accid:4394098893001","exp":1799280000}"#);
        let token = format!("{header}.{payload}.FAKESIG");

        // Verify decode_jwt_claims directly.
        let claims = decode_jwt_claims(token.as_bytes())
            .expect("well-formed JWT must decode successfully");
        assert!(claims.contains("iss=brightcove"), "iss not found: {claims}");
        assert!(
            claims.contains("sub=accid:4394098893001"),
            "sub not found: {claims}"
        );
        assert!(claims.contains("alg=HS256"), "alg not found: {claims}");
        assert!(claims.contains("exp=2027"), "exp timestamp not found: {claims}");

        // Full path: match_to_finding with jwt_token injects the decode.
        let m = YaraMatch {
            target: "dex:classes.dex".to_string(),
            rule: "jwt_token".to_string(),
            namespace: "credential".to_string(),
            tags: vec![],
            metadata: vec![
                ("category".to_string(), "credential".to_string()),
                ("severity".to_string(), "info".to_string()),
                (
                    "description".to_string(),
                    "JWT token with three base64url segments.".to_string(),
                ),
            ],
            matched_strings: vec![("$jwt".to_string(), token.into_bytes())],
        };
        let f = match_to_finding(&m);
        assert!(
            f.detail.contains("iss=brightcove"),
            "finding detail must contain iss=brightcove: {}",
            f.detail
        );
        assert!(
            f.detail.contains("sub=accid:4394098893001"),
            "finding detail must contain sub: {}",
            f.detail
        );
    }

    /// Acceptance gate 2: malformed JWT → finding detail unchanged, no crash.
    #[test]
    fn jwt_decode_malformed_leaves_detail_unchanged() {
        let malformed_inputs: &[&[u8]] = &[
            b"notajwt",
            b"eyJtoo.short",
            b"",
            b"eyJhbGciOiJIUzI1NiJ9.INVALIDBASE64!!!.sig",
        ];
        for input in malformed_inputs {
            let result = decode_jwt_claims(input);
            assert!(
                result.is_none(),
                "malformed input {:?} should return None, got {:?}",
                std::str::from_utf8(input).unwrap_or("<bytes>"),
                result,
            );
        }

        // match_to_finding with malformed matched_strings must not inject claims.
        let m = YaraMatch {
            target: "dex:classes.dex".to_string(),
            rule: "jwt_token".to_string(),
            namespace: "credential".to_string(),
            tags: vec![],
            metadata: vec![
                ("category".to_string(), "credential".to_string()),
                ("severity".to_string(), "info".to_string()),
                ("description".to_string(), "JWT token".to_string()),
            ],
            matched_strings: vec![("$jwt".to_string(), b"notajwt".to_vec())],
        };
        let f = match_to_finding(&m);
        assert!(
            !f.detail.contains("; decoded:"),
            "malformed JWT must not inject decoded claims: {}",
            f.detail
        );
    }

    /// Acceptance gate 2b: jwt_token match with empty matched_strings → detail unchanged.
    #[test]
    fn jwt_decode_missing_matched_strings_leaves_detail_unchanged() {
        let m = YaraMatch {
            target: "dex:classes.dex".to_string(),
            rule: "jwt_token".to_string(),
            namespace: "credential".to_string(),
            tags: vec![],
            metadata: vec![
                ("category".to_string(), "credential".to_string()),
                ("severity".to_string(), "info".to_string()),
            ],
            matched_strings: vec![],
        };
        let f = match_to_finding(&m);
        assert!(
            !f.detail.contains("; decoded:"),
            "missing matched_strings must not inject decoded claims: {}",
            f.detail
        );
    }

    /// Acceptance gate 3: adversarial input — oversized payload, no panic.
    #[test]
    fn jwt_decode_oversized_payload_no_panic() {
        // Build a token with a payload that is all 'A's (not valid JSON after decode).
        // The bytes will decode successfully as base64 but fail JSON parse.
        let oversized: Vec<u8> = b"eyJhbGciOiJIUzI1NiJ9.".iter().copied()
            .chain(std::iter::repeat_n(b'A', 10 * 1024 * 1024))
            .chain(b".FAKESIG".iter().copied())
            .collect();
        // Must not panic regardless of input size.
        let _ = decode_jwt_claims(&oversized);
    }

    /// Acceptance gate 4: non-jwt_token YARA rule matches are unaffected.
    #[test]
    fn jwt_decode_non_jwt_rule_unaffected() {
        let m = YaraMatch {
            target: "dex:classes.dex".to_string(),
            rule: "aws_secret_access_key".to_string(),
            namespace: "credential".to_string(),
            tags: vec![],
            metadata: vec![
                ("category".to_string(), "credential".to_string()),
                ("severity".to_string(), "critical".to_string()),
                ("description".to_string(), "AWS secret key".to_string()),
            ],
            matched_strings: vec![(
                "$key".to_string(),
                b"FAKESECRETKEYVALUEXXXXXXXXXX".to_vec(),
            )],
        };
        let f = match_to_finding(&m);
        assert!(
            !f.detail.contains("; decoded:"),
            "non-jwt rule must not inject decoded claims: {}",
            f.detail
        );
        assert_eq!(f.id, "YARA_CREDENTIAL");
    }

    /// Acceptance gate 5: JWE shape (4+ dots) returns the skip marker.
    #[test]
    fn jwt_decode_jwe_returns_skip_marker() {
        // A 5-segment JWE token shape (header.key.iv.ciphertext.tag).
        let jwe = b"eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkEyNTZHQ00ifQ.OKOawDo13ge8.48V1.5eym8TW.XFBoMYUZodet";
        let result = decode_jwt_claims(jwe);
        assert!(result.is_some(), "JWE input must return Some (skip marker)");
        let s = result.unwrap();
        assert!(s.contains("JWE"), "JWE result must contain JWE: {s}");
        assert!(s.contains("skipped"), "JWE result must contain skipped: {s}");
    }

    /// Acceptance gate 6: bundled jwt_token rule fires on a well-formed JWT
    /// and the resulting finding includes decoded claims.
    #[test]
    fn bundled_jwt_rule_fires_and_finding_includes_decoded_claims() {
        use base64::Engine as _;
        let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let header = engine.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
        let payload = engine.encode(
            br#"{"iss":"brightcove","sub":"accid:4394098893001","aud":"cdn.brightcove.com","exp":1830816000}"#,
        );
        // Signature must be >= 10 chars (jwt_token rule requires {10,} on all 3 segments).
        let token = format!("{header}.{payload}.FAKESIGNATUREX");

        let rules = bundled_credential_rules().expect("bundled rules compile");
        let matches = scan_bytes(rules, "test", token.as_bytes());
        let jwt_match = matches
            .iter()
            .find(|m| m.rule == "jwt_token")
            .expect("jwt_token rule must fire on well-formed JWT");

        let f = match_to_finding(jwt_match);
        assert!(
            f.detail.contains("iss=brightcove"),
            "finding must contain decoded iss: {}",
            f.detail
        );
        assert!(
            f.detail.contains("sub=accid:4394098893001"),
            "finding must contain decoded sub: {}",
            f.detail
        );
        assert!(
            f.detail.contains("aud=cdn.brightcove.com"),
            "finding must contain decoded aud: {}",
            f.detail
        );
        assert!(
            f.detail.contains("alg=RS256"),
            "finding must contain decoded alg: {}",
            f.detail
        );
    }

    #[test]
    fn credential_prefix_needles_well_formed() {
        assert!(
            !CREDENTIAL_PREFIX_NEEDLES.is_empty(),
            "needle list must not be empty"
        );
        for n in CREDENTIAL_PREFIX_NEEDLES {
            assert!(!n.is_empty(), "needle must be non-empty: {:?}", n);
        }
    }

    #[test]
    fn prefilter_matcher_builds() {
        let _ = credential_prefix_matcher();
    }

    #[test]
    fn prefilter_matches_known_anchors() {
        let positives = [
            "AKIA0123456789ABCDEF",
            "AIzaSyABCDEF__placeholder",
            "sk-proj-redacted_token_value",
            "ghp_redacted_personal_access_token",
            "AES/ECB/PKCS5Padding",
            "com.topjohnwu.magisk",
            "MagiskHide",
            "com.android.tools.r8",
            "TracerPid",
        ];
        for case in positives {
            assert!(
                string_contains_credential_prefix(case),
                "prefilter must match: {case}"
            );
        }
    }

    #[test]
    fn prefilter_skips_unrelated_strings() {
        let negatives = [
            "module.exports",
            "useEffect",
            "addEventListener",
            "<<empty>>",
            "{}",
            "react/jsx-runtime",
            "Component",
            "Object.prototype.hasOwnProperty",
        ];
        for case in negatives {
            assert!(
                !string_contains_credential_prefix(case),
                "prefilter must skip: {case}"
            );
        }
    }

    #[test]
    fn prefilter_is_case_insensitive() {
        // Case-sensitive rules also hit through case folding — false
        // positives are tolerated (pikevm makes the actual decision).
        assert!(string_contains_credential_prefix("akia0123456789abcdef"));
        assert!(string_contains_credential_prefix("AES/ECB/pkcs5padding"));
    }

    // ── yara_scan_with_skip — HashSet swap semantics ──────────────────────

    /// Build a minimal APK with two asset entries each carrying a
    /// rule-triggering credential string, then drive `yara_scan_with_skip`
    /// with various skip-list shapes and assert the right asset matches
    /// survive. The `aws_access_key_id` rule fires on the AKIA prefix +
    /// 16 uppercase alphanumeric chars — a stable, low-FP shape for
    /// fixture tests.
    fn build_two_asset_credential_apk() -> (tempfile::TempDir, std::path::PathBuf) {
        use std::io::Write as _;
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("two-asset.apk");
        let f = std::fs::File::create(&path).expect("create");
        let mut zip = zip::ZipWriter::new(f);
        let opts: zip::write::SimpleFileOptions = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        // Required so `Apk::parse` succeeds.
        zip.start_file("AndroidManifest.xml", opts).expect("start manifest");
        // Body kept minimal — `Apk::parse` only needs the entry to exist.
        // assets/alpha and assets/beta each carry an AWS access-key shape.
        zip.start_file("assets/alpha.bin", opts).expect("start alpha");
        zip.write_all(b"prelude AKIA0123456789ABCDEF tail").expect("write alpha");
        zip.start_file("assets/beta.bin", opts).expect("start beta");
        zip.write_all(b"prelude AKIAFEDCBA9876543210 tail").expect("write beta");
        zip.finish().expect("finish");
        (dir, path)
    }

    fn asset_match_targets(matches: &[YaraMatch]) -> Vec<String> {
        matches
            .iter()
            .filter(|m| m.rule == "aws_access_key_id" && m.target.starts_with("asset:"))
            .map(|m| m.target.clone())
            .collect()
    }

    #[test]
    fn yara_scan_with_skip_empty_list_matches_yara_scan_delegate() {
        let (_dir, path) = build_two_asset_credential_apk();
        let apk = crate::apk::Apk::parse(&path).expect("parse two-asset apk");
        let rules = bundled_credential_rules().expect("bundled rules compile");
        let (with_empty, _) = apk.yara_scan_with_skip(rules, &[]);
        let (default, _) = apk.yara_scan(rules);
        assert_eq!(
            asset_match_targets(&with_empty),
            asset_match_targets(&default),
            "yara_scan_with_skip(rules, &[]) must produce the same asset matches as yara_scan(rules)",
        );
    }

    #[test]
    fn yara_scan_with_skip_single_entry_filters_that_asset_only() {
        let (_dir, path) = build_two_asset_credential_apk();
        let apk = crate::apk::Apk::parse(&path).expect("parse");
        let rules = bundled_credential_rules().expect("bundled rules");
        let skip = vec!["assets/alpha.bin".to_string()];
        let (matches, _) = apk.yara_scan_with_skip(rules, &skip);
        let surviving = asset_match_targets(&matches);
        assert_eq!(
            surviving,
            vec!["asset:assets/beta.bin".to_string()],
            "only beta should survive when alpha is skipped; got {surviving:?}",
        );
    }

    #[test]
    fn yara_scan_with_skip_duplicate_entries_idempotent() {
        let (_dir, path) = build_two_asset_credential_apk();
        let apk = crate::apk::Apk::parse(&path).expect("parse");
        let rules = bundled_credential_rules().expect("bundled rules");
        // Duplicates compress to one in the HashSet — semantically a no-op.
        let skip = vec![
            "assets/alpha.bin".to_string(),
            "assets/alpha.bin".to_string(),
            "assets/alpha.bin".to_string(),
        ];
        let (matches, _) = apk.yara_scan_with_skip(rules, &skip);
        assert_eq!(
            asset_match_targets(&matches),
            vec!["asset:assets/beta.bin".to_string()],
        );
    }

    #[test]
    fn yara_scan_with_skip_non_matching_entries_have_no_effect() {
        let (_dir, path) = build_two_asset_credential_apk();
        let apk = crate::apk::Apk::parse(&path).expect("parse");
        let rules = bundled_credential_rules().expect("bundled rules");
        let skip = vec![
            "assets/this-does-not-exist.bin".to_string(),
            "assets/alpha.bin.tampered".to_string(), // near-miss
            "assets/ALPHA.BIN".to_string(),          // case mismatch
        ];
        let (matches, _) = apk.yara_scan_with_skip(rules, &skip);
        let mut surviving = asset_match_targets(&matches);
        surviving.sort();
        assert_eq!(
            surviving,
            vec![
                "asset:assets/alpha.bin".to_string(),
                "asset:assets/beta.bin".to_string(),
            ],
            "non-matching skip entries must not affect the scan",
        );
    }

    /// Adversarial-shape regression: a 1000-entry skip list with the
    /// real target embedded at the tail still filters correctly.
    /// Pre-swap this was O(N×M) = 1000 lookups per archive entry; the
    /// hashset swap makes it O(1) per entry. Correctness MUST hold
    /// across both implementations on this input.
    #[test]
    fn yara_scan_with_skip_n_1000_entries_still_filters() {
        let (_dir, path) = build_two_asset_credential_apk();
        let apk = crate::apk::Apk::parse(&path).expect("parse");
        let rules = bundled_credential_rules().expect("bundled rules");
        let mut skip: Vec<String> = (0..999).map(|i| format!("padding/entry-{i}.bin")).collect();
        skip.push("assets/alpha.bin".to_string());
        let (matches, _) = apk.yara_scan_with_skip(rules, &skip);
        assert_eq!(
            asset_match_targets(&matches),
            vec!["asset:assets/beta.bin".to_string()],
            "N=1000 skip list with the real target at tail must still filter alpha",
        );
    }

}
