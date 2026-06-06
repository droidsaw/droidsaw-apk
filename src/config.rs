//! Parse-time configuration shared across the APK container parsers.
//!
//! Introduced so that container-level parsers — AXML (binary XML), ARSC
//! (resources.arsc), and NSC (`network_security_config.xml`) — can route
//! "unknown chunk / element" encounters through a single policy knob
//! rather than silently swallowing them at each site.
//!
//! **Default is strict.** A parser that doesn't understand a chunk it
//! observes can't honestly claim to have parsed the document, so the
//! default behavior is to surface a typed `Err`. Batch processors and
//! best-effort extractors that explicitly want the old permissive
//! behavior opt in via [`ParseConfig::lenient`] or by flipping
//! [`ParseConfig::lenient_unknown_chunks`] on a default-constructed
//! config.

/// One unknown chunk that the lenient parser recovered from. Reported
/// back through `BinaryXml::unknown_chunks` so callers (MCP `_meta`
/// warnings, audit-side `COMMERCIAL_OBFUSCATOR_DETECTED` finding) can
/// surface what was skipped without re-parsing.
///
/// The strict-mode parser never produces these — it returns `Err` on
/// the first unknown chunk. Only the lenient path appends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct UnknownChunk {
    /// AXML chunk-type tag observed (e.g. `0x0104` is the DexGuard /
    /// commercial-obfuscator marker that appears mid-stream in some
    /// production manifests).
    pub chunk_type: u16,
    /// Byte offset within the parsed input where the chunk header
    /// started. Useful for forensic correlation against the source APK.
    pub offset: usize,
}

/// Parser policy knobs. Construct via [`ParseConfig::strict`] (the
/// default) or [`ParseConfig::lenient`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ParseConfig {
    /// When `true`, unknown chunk types in AXML / ARSC / NSC parsers are
    /// skipped silently. When `false` (the default), they surface as a
    /// hard `Err` from the entry-point parse function.
    ///
    /// "Unknown" means: the container-level dispatcher saw a chunk /
    /// element it has no handler for. Malformed chunks (truncated
    /// headers, size mismatches) are not controlled by this flag — they
    /// continue to surface their own typed errors regardless.
    pub lenient_unknown_chunks: bool,

    /// Namespaced bundle of opt-ins for accepting parses that would
    /// otherwise return `Err::Structural` on adversarial input. See
    /// [`PermissiveRecoveryOpts`] for the full menu and the threat-model writeup
    /// for each. Every field on `PermissiveRecoveryOpts` defaults to `false`; opt
    /// in only when a consumer actively scans `BinaryXml::findings` and
    /// can tolerate the recorded malformation.
    ///
    /// Grouped under a single struct so every "I am knowingly accepting
    /// adversarial-shaped input" decision lives at one grep-able call
    /// site — `cfg.permissive_recovery.<opt> = true`. A future CLI surface should
    /// map `--permissive-recovery=foo,bar` to the matching fields and refuse
    /// unknown opt names rather than silently no-op'ing.
    pub permissive_recovery: PermissiveRecoveryOpts,
}

/// Opt-ins for accepting malformed input that the default parser would
/// reject as `ApkError::Structural`. Every variant carries a documented
/// threat model — read the per-field doc-comment before enabling.
///
/// New variants are added behind the `#[non_exhaustive]` attribute so a
/// downstream `ParseConfig { permissive_recovery: PermissiveRecoveryOpts { ..} }` literal
/// won't compile in user code; instead, start from
/// `ParseConfig::strict()` (or `::lenient()`) and toggle the specific
/// field, e.g.:
///
/// ```
/// # use droidsaw_apk::ParseConfig;
/// let mut cfg = ParseConfig::strict();
/// cfg.permissive_recovery.accept_multi_root = true;
/// ```
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct PermissiveRecoveryOpts {
    /// Accept AXML documents with multiple top-level elements (spec
    /// violation — XML allows exactly one root). Default-`false`
    /// behavior: parse returns `Err::Structural`. Enabled: first-wins
    /// recovery (first observed root is preserved, subsequent siblings
    /// dropped) + `AXML_MULTIPLE_ROOTS` Critical Finding emitted.
    ///
    /// Threat model: adversarial AXML can prepend a benign decoy
    /// element 1 and stuff real payload (package overrides, permission
    /// grants, provider authorities) into element 2 — under first-wins
    /// the payload is silently memory-holed. The Finding makes this
    /// visible, but consumers that don't inspect `findings` will not
    /// see the dropped payload. Use only in audit pipelines that
    /// actively scan `BinaryXml::findings`.
    ///
    /// **AOSP runtime parity (audited).** Matches. AOSP's
    /// `ResXMLTree::setTo()` (`frameworks/base/libs/androidfw/ResourceTypes.cpp`)
    /// `break`s out of the chunk-init loop after the first XML chunk —
    /// subsequent top-level elements are never reached. droidsaw's
    /// first-wins recovery has identical root-selection semantics.
    ///
    /// Nuance: droidsaw still processes the dropped sibling's attributes
    /// during chunk walk before the multi-root check fires at
    /// END_ELEMENT, so OOB string-pool-index findings on the second
    /// root's attrs DO surface in `BinaryXml::findings`. AOSP runtime
    /// never reads those attrs. This is forensic-extra info (not
    /// misleading semantics) but consumers correlating droidsaw
    /// findings with runtime behavior should know.
    pub accept_multi_root: bool,

    /// Accept AXML documents whose element stack is non-empty at EOF
    /// (one or more `START_ELEMENT` chunks lacking matching
    /// `END_ELEMENT` chunks). Default-`false` behavior: parse returns
    /// `Err::Structural`. Enabled: dangling stack frames are DROPPED
    /// (not force-closed); the bottom-of-stack becomes `root` if root
    /// was not yet set; upper-stack frames are discarded along with
    /// their open child state; an `AXML_UNCLOSED_ELEMENTS` Critical
    /// Finding is emitted listing the dropped element names.
    ///
    /// **AOSP runtime parity (audited).** Matches.
    /// `ResXMLTree::setTo()` in
    /// `frameworks/base/libs/androidfw/ResourceTypes.cpp` silently
    /// terminates its chunk-walking loop at buffer boundaries — no
    /// auto-close, no error. `ResXMLParser::nextNode()` returns
    /// `END_DOCUMENT` regardless of unclosed elements. Downstream
    /// consumers (`PackageManager`) exit their per-element processing
    /// loops on `END_DOCUMENT`; elements that never received their
    /// `END_TAG` are NOT committed to the parsed manifest.
    ///
    /// droidsaw's data model commits elements to `parent.children`
    /// only at `END_ELEMENT` time, so unclosed elements at EOF were
    /// never committed under any opt-in. Dropping them (rather than
    /// force-closing) preserves runtime parity: the surviving tree is
    /// isomorphic to what `PackageManager` committed, plus the
    /// finding for forensic correlation.
    ///
    /// Threat model: attacker truncates an AXML payload mid-element.
    /// Runtime drops the unclosed content. A force-close recovery
    /// would synthesize content the device never processed —
    /// producing a tree the audit consumer trusts that diverges from
    /// runtime reality (misleading-finding class). The drop-don't-
    /// close shape avoids this exact bypass.
    pub accept_unclosed_elements: bool,

    /// Accept AXML documents containing `END_ELEMENT` chunks that have
    /// no matching open `START_ELEMENT` (the element stack is empty
    /// when the END_ELEMENT is encountered). Default-`false` behavior:
    /// parse returns `Err::Structural`. Enabled: the orphan END is
    /// SKIPPED + an `AXML_ORPHAN_END_ELEMENT` Critical Finding is
    /// emitted; subsequent chunks continue to be processed.
    ///
    /// **AOSP runtime parity (Gate 0 over-report policy, audited).** AOSP's `ResXMLParser::nextNode()` has NO depth
    /// counter — orphan END_ELEMENT chunks are emitted as `END_TAG`
    /// events to the consumer regardless. Downstream consumer
    /// behavior varies by wrapper: some `XmlResourceParser` consumers
    /// track depth + exit early on underflow; others continue
    /// iterating their outer loops.
    ///
    /// Skip-and-continue recovery is OVER-REPORT relative to
    /// consumers that exit early (droidsaw surfaces content those
    /// consumers skip) and never UNDER-REPORT relative to consumers
    /// that continue iterating (droidsaw sees everything they do).
    /// Per the Gate 0 over-report policy, this is the safe direction:
    /// audit pipelines might cry wolf on runtime-invisible content
    /// but never miss content the runtime processes.
    ///
    /// Threat model: attacker injects orphan END to short-circuit a
    /// runtime consumer's per-tag loop, hiding subsequent siblings
    /// from that consumer. Skip-and-continue catches the hidden
    /// content + emits the finding so an analyst can correlate.
    pub accept_orphan_end_element: bool,
}

impl ParseConfig {
    /// Strict parser: every unknown chunk surfaces as `Err`. Equivalent
    /// to `ParseConfig::default()`.
    pub const fn strict() -> Self {
        Self {
            lenient_unknown_chunks: false,
            permissive_recovery: PermissiveRecoveryOpts {
                accept_multi_root: false,
                accept_unclosed_elements: false,
                accept_orphan_end_element: false,
            },
        }
    }

    /// Lenient parser: unknown chunks are skipped by their declared size
    /// (and recorded as an `ARSC_UNKNOWN_CHUNK_TYPE` Finding) rather than
    /// surfacing as `Err`. Intended for batch / corpus processing where
    /// partial parses are preferable to no parse at all.
    ///
    /// Note: `lenient()` does NOT toggle any `permissive_recovery.*` opt-in.
    /// `lenient` covers vendor-extension chunk-type quirks; `permissive_recovery`
    /// covers structural malformations that an attacker shapes. Opt in
    /// explicitly per-field when constructing the config.
    pub const fn lenient() -> Self {
        Self {
            lenient_unknown_chunks: true,
            permissive_recovery: PermissiveRecoveryOpts {
                accept_multi_root: false,
                accept_unclosed_elements: false,
                accept_orphan_end_element: false,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_is_strict() {
        let cfg = ParseConfig::default();
        assert!(!cfg.lenient_unknown_chunks);
        assert_eq!(cfg, ParseConfig::strict());
    }

    #[test]
    fn lenient_opts_in() {
        let cfg = ParseConfig::lenient();
        assert!(cfg.lenient_unknown_chunks);
        assert_ne!(cfg, ParseConfig::strict());
    }
}
