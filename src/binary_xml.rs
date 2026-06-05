//! Android binary XML decoder.
//!
//! Android compiles XML resources (AndroidManifest.xml, layout files,
//! network_security_config.xml) into a binary format (AXML/ARSC).
//! This module decodes binary XML back to structured data.

//!
//! Binary XML format:
//! - Magic: 0x00080003
//! - String pool (all strings used in the XML)
//! - Resource ID table (resource references)
//! - Namespace/element start/end chunks
//!
//! Reference: <https://justanapplication.wordpress.com/category/android/android-binary-xml/>
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss,
    reason = "PROOF: APK wire-format parsing. Offsets/counts/lengths are read via bounds-checked `.get()` slices; cast back to usize/u32 is widening on 64-bit and bounded by the slice cap on 32-bit (which `.get()` re-checks). u64→u8/u32 narrowing on AAB feature-flag protobuf fields is bounded by the .proto schema (varint length-prefix capped at u32). PROOF: signed/unsigned reinterpretation in APK signing-block + AXML cursor arithmetic; values bounded by the per-entry size cap (`ArchiveByteBudget`). PROOF: entropy thresholds tolerate f32 mantissa loss; values come from byte-counted histograms bounded by APK entry size (< 2^48 in practice). Thresholds compare to 0.01-class deltas. PROOF: APK signing-block / DER parsing — values originate from unsigned wire fields; signed encoding is solely for cross-type ergonomics (rusqlite parameter binding, DER tag encoding)."
)]

#![allow(missing_docs, reason = "internal")]

use crate::error::{ApkError, ParseLayer};
use droidsaw_common::finding::{Finding, Layer, Severity, Source};

/// Result of looking up an AXML string-pool index. Disambiguates the
/// three observable outcomes that the without the guard `unwrap_or_default()`
/// silently collapsed into one empty `String`:
///
/// * `Resolved(s)` — index is in range; `s` may legitimately be empty
///   (e.g. an `<attr value=""/>` source attribute).
/// * `OutOfBounds(idx)` — non-negative index past the end of the string
///   pool. Indicates a malformed AXML; recorded as the
///   `AXML_STRING_POOL_INDEX_OOB` Finding so an empty-string return at the
///   call site is policy, not a fall-through.
///
/// Negative-`i32` sentinel values (the AXML "no string" marker on
/// namespace and attribute-value positions) are filtered by the call site
/// before this helper runs.
enum AxmlString {
    Resolved(String),
    OutOfBounds(u32),
}

#[inline]
fn axml_resolve_string(strings: &[String], idx: u32) -> AxmlString {
    #[allow(clippy::as_conversions, reason = "PROOF: widen u32→usize; lossless on 64-bit targets; 32-bit targets: .get() re-checks the bound post-cast so any truncation is safe.")]
    match strings.get(idx as usize) {
        Some(s) => AxmlString::Resolved(s.clone()),
        None => AxmlString::OutOfBounds(idx),
    }
}

/// AOSP-canonical `header_size` for a given AXML chunk type, derived from
/// `frameworks/base/include/androidfw/ResourceTypes.h`. Returns `None` for
/// chunk types that are not part of the AXML walker (the lenient-skip
/// `unknown_chunks` surface already covers those).
const fn axml_canonical_header_size(chunk_type: u16) -> Option<usize> {
    match chunk_type {
        CHUNK_STRING_POOL => Some(28),
        CHUNK_RESOURCE_IDS => Some(8),
        CHUNK_START_NAMESPACE
        | CHUNK_END_NAMESPACE
        | CHUNK_START_ELEMENT
        | CHUNK_END_ELEMENT
        | CHUNK_CDATA => Some(16),
        _ => None,
    }
}

/// Module-local helper: read a little-endian `u16` at `data[offset..offset+2]`,
/// or return a typed `Truncated` / `ArithmeticOverflow` error tagged for the
/// AndroidXml parse layer. Strict-gauge replacement for `u16::from_le_bytes([data[i], data[i+1]])`
/// patterns that assumed bounds-check-then-index — now bound-checked
/// at the helper boundary so per-site indexing disappears.
#[inline]
fn read_u16_ax(data: &[u8], offset: usize) -> Result<u16, ApkError> {
    let end = offset.checked_add(2).ok_or(ApkError::ArithmeticOverflow {
        layer: ParseLayer::AndroidXml,
        context: "axml: read_u16_ax offset+2",
    })?;
    #[allow(clippy::as_conversions, reason = "PROOF: usize→u64 widens on all supported targets (usize ≤ 64-bit); std has no From<usize> for u64 since usize is target-width.")]
    let have_u64 = (data.len() as u64).saturating_sub(offset as u64);
    #[allow(clippy::as_conversions, reason = "PROOF: usize→u64 widen; same dominator as have_u64 above.")]
    let offset_u64 = offset as u64;
    let bytes: [u8; 2] = data
        .get(offset..end)
        .and_then(|s| s.try_into().ok())
        .ok_or(ApkError::Truncated {
            layer: ParseLayer::AndroidXml,
            need: 2,
            have: have_u64,
            offset: offset_u64,
        })?;
    Ok(u16::from_le_bytes(bytes))
}

/// Module-local helper: read a little-endian `u32` at `data[offset..offset+4]`.
/// See [`read_u16_ax`].
#[inline]
fn read_u32_ax(data: &[u8], offset: usize) -> Result<u32, ApkError> {
    let end = offset.checked_add(4).ok_or(ApkError::ArithmeticOverflow {
        layer: ParseLayer::AndroidXml,
        context: "axml: read_u32_ax offset+4",
    })?;
    #[allow(clippy::as_conversions, reason = "PROOF: usize→u64 widens on all supported targets (usize ≤ 64-bit); std has no From<usize> for u64 since usize is target-width.")]
    let have_u64 = (data.len() as u64).saturating_sub(offset as u64);
    #[allow(clippy::as_conversions, reason = "PROOF: usize→u64 widen; same dominator as have_u64 above.")]
    let offset_u64 = offset as u64;
    let bytes: [u8; 4] = data
        .get(offset..end)
        .and_then(|s| s.try_into().ok())
        .ok_or(ApkError::Truncated {
            layer: ParseLayer::AndroidXml,
            need: 4,
            have: have_u64,
            offset: offset_u64,
        })?;
    Ok(u32::from_le_bytes(bytes))
}

const CHUNK_AXML: u32 = 0x0008_0003;
const CHUNK_STRING_POOL: u16 = 0x0001;
const CHUNK_RESOURCE_IDS: u16 = 0x0180;
const CHUNK_START_NAMESPACE: u16 = 0x0100;
const CHUNK_END_NAMESPACE: u16 = 0x0101;
const CHUNK_START_ELEMENT: u16 = 0x0102;
const CHUNK_END_ELEMENT: u16 = 0x0103;
/// Canonical CDATA chunk type. droidsaw treats this as the DexGuard /
/// commercial-obfuscator marker and surfaces it via `unknown_chunks`; the
/// canonical-header-size table still includes it so that a non-canonical
/// header on a `0x0104` chunk yields a Finding alongside the existing
/// commercial-obfuscator surface.
const CHUNK_CDATA: u16 = 0x0104;

/// String-id of the Finding emitted when an AXML chunk's declared
/// `header_size` differs from the AOSP canonical value for that chunk type.
/// Production AOSP `aapt`/`aapt2` always emits the canonical value, so this
/// fires only on hand-crafted or repackaged AXML — a parser-confusion
/// primitive in the TARmageddon class. Lenient-parse contract: parsing
/// continues with the declared value even when this Finding is emitted.
pub const AXML_NON_CANONICAL_HEADER_SIZE: &str = "AXML_NON_CANONICAL_HEADER_SIZE";

/// String-id of the Finding emitted when a `START_ELEMENT`'s attribute
/// extent declares a non-canonical `attributeStart` or `attributeSize`
/// (AOSP canonical: both `0x14` / 20). Android's `PackageParser` walks
/// attribute records by the declared `attributeSize` stride and reads the
/// first record at the declared `attributeStart`; apktool/jadx/androguard
/// hardcode 20, so a crafted stride desyncs the analyst's attribute view
/// from what the device installs (attribute-stride hiding — Cleafy
/// "Malfixer" anti-analysis class, CWE-436). Lenient-parse contract:
/// droidsaw honors the declared stride (matching the device) so the
/// recovered attribute set equals the device's, and emits this Finding.
pub const AXML_NON_CANONICAL_ATTR_STRIDE: &str = "AXML_NON_CANONICAL_ATTR_STRIDE";

/// String-id of the Finding emitted when an AXML attribute or element
/// references a string-pool index that lies past the end of the resolved
/// string pool. Without this Finding, an OOB index surfaces as a silent
/// empty `String` from `unwrap_or_default()`, allowing an attacker to
/// craft a manifest where `<activity android:name=""/>` launches the
/// package's default activity without droidsaw flagging it.
pub const AXML_STRING_POOL_INDEX_OOB: &str = "AXML_STRING_POOL_INDEX_OOB";

/// String-id of the Info-severity summary Finding emitted when an AXML
/// parse exceeds the `MAX_AXML_FINDINGS` cap. Bounds the worst-case
/// `BinaryXml::findings` size on adversarial input — a 1 MiB crafted
/// manifest with thousands of OOB attribute records would otherwise emit
/// one Finding per OOB lookup (linear, not exponential, but still ~25 MB
/// of Finding bodies). The summary records the total dropped count so
/// callers can detect and surface "this manifest tripped the cap."
pub const AXML_FINDINGS_TRUNCATED: &str = "AXML_FINDINGS_TRUNCATED";

/// Hard cap on `BinaryXml::findings.len()`. Adversarial-input ceiling.
/// Production-corpus measurement shows zero Findings emitted on real input,
/// so legitimate AOSP-canonical parses cannot approach this — a parse that
/// hits 1024 is structurally malformed by definition.
const MAX_AXML_FINDINGS: usize = 1024;

/// Cap on `element_stack.len()` during AXML parse. Real Android manifests
/// rarely exceed depth ~10; 64 is generous headroom. Crossing this depth
/// implies attacker-crafted nesting amplification — a 512 MiB AXML can
/// declare millions of `START_ELEMENT` chunks; without this cap each push
/// onto `element_stack: Vec<XmlElement>` carries ~100-byte fixed overhead
/// before any attribute payload. On cap-hit further `START_ELEMENT`s are
/// dropped (with matching `END_ELEMENT`s consumed via phantom-depth
/// pairing so the protocol balance is preserved); one
/// [`AXML_TREE_DEPTH_EXCEEDED`] Finding is emitted.
pub const MAX_AXML_DEPTH: usize = 64;

/// Cap on the total number of `XmlElement` instances produced by a single
/// AXML parse, counted as the cumulative number of `START_ELEMENT` chunks
/// admitted. Real manifests have hundreds of elements at most; 4096 is
/// well above any production envelope. On cap-hit further pushes are
/// dropped (paired-skip) and one [`AXML_TREE_ELEMENT_COUNT_EXCEEDED`]
/// Finding is emitted.
pub const MAX_AXML_ELEMENT_COUNT: usize = 4096;

/// String-id of the Medium-severity Finding emitted when an AXML parse
/// pushes past [`MAX_AXML_DEPTH`] nested `START_ELEMENT` chunks. Fires
/// once per parse (dedup by flag); further over-depth chunks are
/// silently truncated with matching ENDs paired.
pub const AXML_TREE_DEPTH_EXCEEDED: &str = "AXML_TREE_DEPTH_EXCEEDED";

/// String-id of the Medium-severity Finding emitted when an AXML parse
/// admits more than [`MAX_AXML_ELEMENT_COUNT`] `START_ELEMENT` chunks
/// cumulatively. Fires once per parse (dedup by flag).
pub const AXML_TREE_ELEMENT_COUNT_EXCEEDED: &str = "AXML_TREE_ELEMENT_COUNT_EXCEEDED";

/// String-id of the Medium-severity Finding emitted when the AXML string
/// pool contains entries that fail `std::str::from_utf8` (UTF-8 pool) or
/// produce `char::REPLACEMENT_CHARACTER` substitutions from
/// `String::from_utf16_lossy` (UTF-16LE pool). When this Finding is
/// emitted, one or more string-pool entries in the parsed AXML were
/// silently U+FFFD-substituted — element / attribute strings shown in
/// droidsaw's output may differ from the raw bytes in the file.
/// Threat model: a packer that embeds non-UTF-8/non-valid-UTF-16 bytes
/// in AndroidManifest.xml string-pool entries can cause audit-side
/// string matching to operate on substituted content rather than the
/// original bytes.
pub const AXML_STRING_POOL_LOSSY: &str = "AXML_STRING_POOL_LOSSY";

/// String-id of the Critical-severity Finding emitted when an AXML parse
/// observes a second top-level `START_ELEMENT`/`END_ELEMENT` pair after a
/// document root has already been assigned. XML allows exactly one root
/// document element; multi-root input is malformed by spec.
///
/// Only emitted when the parser is configured with
/// `ParseConfig::permissive_recovery.accept_multi_root = true` — by default,
/// multi-root AXML surfaces as `ApkError::Structural` and the parse
/// fails entirely. When the opt-in is enabled, first-wins recovery
/// applies (first observed root is preserved as `BinaryXml::root`,
/// subsequent top-level siblings are dropped) and this finding records
/// the dropped sibling's tag name + byte offset.
///
/// Threat model: prior droidsaw behavior (silently overwriting root via
/// `binary_xml.rs:787-792`) made the malformation invisible to
/// consumers. An attacker could prepend a benign decoy root + stuff
/// real payload (package overrides, permission grants, provider
/// authorities) into a second root. The default-Err policy closes the
/// bypass for consumers that don't scan findings; the opt-in path
/// surfaces the malformation as a Critical Finding for consumers that
/// do.
pub const AXML_MULTIPLE_ROOTS: &str = "AXML_MULTIPLE_ROOTS";

/// String-id of the Critical-severity Finding emitted when an AXML parse
/// reaches the end of input with element-stack frames still open (no
/// matching `END_ELEMENT` chunks).
///
/// Only emitted when the parser is configured with
/// `ParseConfig::permissive_recovery.accept_unclosed_elements = true` — by default,
/// unclosed AXML surfaces as `ApkError::Structural` and the parse fails
/// entirely. When the opt-in is enabled, the dangling stack frames are
/// DROPPED (not force-closed): the bottom-of-stack becomes `root` if no
/// root was set, and any upper-stack frames are discarded along with any
/// open child state. This matches AOSP runtime semantics — `ResXMLTree`
/// silently terminates the chunk walk at EOF; `ResXMLParser::nextNode()`
/// returns `END_DOCUMENT`; consumers like `PackageManager` exit their
/// per-element loops, and elements that never received their `END_TAG`
/// are NEVER committed to the parsed manifest.
///
/// Threat model: an attacker truncates an AXML payload mid-element. The
/// runtime drops the unclosed content. A naive force-close recovery in
/// droidsaw would synthesize END_ELEMENTs and commit content the device
/// never processed — producing a tree the audit consumer trusts that
/// diverges from runtime reality. Option-B recovery (drop, don't
/// force-close) preserves runtime parity: droidsaw's surviving tree is
/// what PackageManager would have committed, plus this finding for
/// forensic correlation.
pub const AXML_UNCLOSED_ELEMENTS: &str = "AXML_UNCLOSED_ELEMENTS";

/// String-id of the Critical-severity Finding emitted when an AXML parse
/// encounters an `END_ELEMENT` chunk with an empty element stack — i.e.,
/// no matching `START_ELEMENT` was seen first.
///
/// Only emitted when the parser is configured with
/// `ParseConfig::permissive_recovery.accept_orphan_end_element = true` — by
/// default, orphan END_ELEMENTs surface as `ApkError::Structural` and
/// the parse fails entirely. When the opt-in is enabled, the orphan
/// is SKIPPED and the parser continues processing subsequent chunks;
/// this finding is emitted for forensic correlation with the byte
/// offset.
///
/// **AOSP runtime parity (Gate 0 over-report policy)**. AOSP's
/// `ResXMLParser::nextNode()` has NO depth counter — orphan END_ELEMENT
/// chunks are emitted as `END_TAG` events to the consumer regardless
/// of stack state. Downstream consumer behavior is wrapper-specific:
/// some `XmlResourceParser` consumers track depth and exit early on
/// underflow; others continue iterating outer loops.
///
/// droidsaw's skip-and-continue recovery is OVER-REPORT relative to
/// consumers that exit early on orphan END (droidsaw will surface
/// content those consumers skip) and never UNDER-REPORT relative to
/// consumers that continue iterating (droidsaw sees everything they
/// do). Over-reporting is the safe direction — audit pipelines catch
/// everything, might cry wolf on runtime-invisible content, never
/// miss content the runtime processes.
///
/// Threat model: attacker injects orphan END to short-circuit a
/// runtime consumer's per-tag loop, hiding subsequent sibling
/// content from that consumer. The runtime consumer that exits early
/// won't see the hidden content; droidsaw skip-and-continue WILL,
/// surfacing the content + the orphan-END finding so an analyst can
/// correlate with the specific consumer behavior.
pub const AXML_ORPHAN_END_ELEMENT: &str = "AXML_ORPHAN_END_ELEMENT";

// Compile-time guard: AxmlFindings::push uses `MAX_AXML_FINDINGS - 1` to
// reserve slot N-1 for the truncation summary. If MAX is ever lowered to
// 0 in a future edit (e.g. feature-flag experiment), the const subtraction
// would underflow on a usize and wrap to usize::MAX, silently disabling
// the cap. Fail at compile time instead.
const _: () = assert!(MAX_AXML_FINDINGS >= 1);

/// Bounded sink for `Finding`s emitted during AXML parse. Wraps a
/// `Vec<Finding>` with a hard cap and a dropped-count tally; on
/// [`AxmlFindings::into_vec`], if any pushes were dropped, appends one
/// summary Finding (`AXML_FINDINGS_TRUNCATED`, Severity::Info) recording
/// the dropped total.
///
/// Reserves slot `N-1` for the summary so the final returned `Vec` has
/// length exactly `MAX_AXML_FINDINGS` on cap-hit (no truncation surprise).
struct AxmlFindings {
    inner: Vec<Finding>,
    dropped: u64,
}

impl AxmlFindings {
    fn new() -> Self {
        Self {
            inner: Vec::new(),
            dropped: 0,
        }
    }

    /// Push a Finding if capacity remains. Slot `N-1` is reserved for the
    /// summary, so this stops accepting new pushes once `inner.len()`
    /// reaches `N-1`. Drops are tallied via `saturating_add` so the
    /// counter never wraps on a worst-case bomb.
    fn push(&mut self, f: Finding) {
        if self.inner.len() < MAX_AXML_FINDINGS - 1 {
            self.inner.push(f);
        } else {
            self.dropped = self.dropped.saturating_add(1);
        }
    }

    /// Materialize the Vec, appending the truncation-summary Finding if
    /// any pushes were dropped. Caller-side guarantee: returned
    /// `Vec::len()` is at most `MAX_AXML_FINDINGS`.
    fn into_vec(mut self) -> Vec<Finding> {
        if self.dropped > 0 {
            self.inner.push(
                Finding::new(
                    AXML_FINDINGS_TRUNCATED,
                    Layer::Apk,
                    Severity::Info,
                    format!(
                        "AXML parse exceeded the {MAX_AXML_FINDINGS}-Finding cap; {} additional Findings dropped",
                        self.dropped
                    ),
                )
                .with_source(Source::Manifest)
                .with_extra(format!(
                    "cap={MAX_AXML_FINDINGS};dropped={}",
                    self.dropped
                )),
            );
        }
        self.inner
    }
}

/// A parsed binary XML document.
#[derive(Debug, serde::Serialize)]
pub struct BinaryXml {
    /// String pool (all strings referenced by index)
    pub strings: Vec<String>,
    /// Root element
    pub root: Option<XmlElement>,
    /// Chunks that the lenient parser skipped over. Empty in strict
    /// mode (path is unreachable — strict mode returns `Err` on the
    /// first unknown chunk). Populated only when the caller passed
    /// [`crate::config::ParseConfig::lenient`]. The `_meta.warnings`
    /// surface in the MCP `manifest` tool reads this field; the audit
    /// pipeline reads it to emit `COMMERCIAL_OBFUSCATOR_DETECTED` when
    /// chunk type `0x0104` (DexGuard / commercial-obfuscator marker)
    /// appears.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unknown_chunks: Vec<crate::config::UnknownChunk>,
    /// Findings recorded during AXML parse. Populated by both strict and
    /// lenient modes — these are *post-decode* observations about the
    /// shape of the parsed AXML, not parser errors. Currently surfaces:
    ///
    /// * [`AXML_NON_CANONICAL_HEADER_SIZE`] — a chunk's declared
    ///   `header_size` differs from AOSP-canonical. Production
    ///   `aapt`/`aapt2` always emits the canonical value, so this fires
    ///   only on adversarial / repackaged AXML.
    /// * [`AXML_STRING_POOL_INDEX_OOB`] — an element/attribute references
    ///   a string-pool index past the resolved pool. Without this
    ///   Finding, the OOB index gets silently masked by
    ///   `unwrap_or_default()` falling back to an empty `String`.
    ///
    /// Lenient-parse contract: parsing continues even when these Findings
    /// are emitted. Callers wire this surface into the audit pipeline with
    /// the same shape as `unknown_chunks → COMMERCIAL_OBFUSCATOR_DETECTED`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<Finding>,
}

/// An XML element with attributes and children.
#[derive(Debug, Clone, serde::Serialize)]
pub struct XmlElement {
    /// Namespace URI (empty if none)
    pub namespace: String,
    /// Element name
    pub name: String,
    /// Attributes as (namespace, name, value)
    pub attributes: Vec<XmlAttribute>,
    /// Child elements
    pub children: Vec<XmlElement>,
}

impl XmlElement {
    /// Get an attribute value by namespace and name.
    /// Empty namespace matches any namespace.
    pub fn attr(&self, namespace: &str, name: &str) -> Option<String> {
        self.attributes
            .iter()
            .find(|a| a.name == name && (namespace.is_empty() || a.namespace == namespace))
            .map(|a| a.value.clone())
    }

    /// Find a direct child element by name.
    pub fn child(&self, name: &str) -> Option<&XmlElement> {
        self.children.iter().find(|c| c.name == name)
    }
}

/// An XML attribute.
#[derive(Debug, Clone, serde::Serialize)]
pub struct XmlAttribute {
    pub namespace: String,
    pub name: String,
    pub value: String,
}

/// Recursive helper for `BinaryXml::to_shape`: counts every element in the
/// tree + sums attribute counts. Bounded by production caps
/// (`MAX_AXML_ELEMENTS` + `MAX_AXML_DEPTH`); no stack overflow on
/// adversarial input.
#[cfg(any(test, kani, fuzzing))]
fn count_elements_recursive(elt: &XmlElement, ec: &mut u32, ac: &mut u32) {
    *ec = ec.saturating_add(1);
    *ac = ac.saturating_add(u32::try_from(elt.attributes.len()).unwrap_or(u32::MAX));
    for child in &elt.children {
        count_elements_recursive(child, ec, ac);
    }
}

impl BinaryXml {
    /// Extract an [`crate::binary_xml_oracle::AxmlParseShape`] from the
    /// production-parsed AXML for differential comparison against the
    /// naive oracle's `naive_parse_axml`.
    ///
    /// Lives behind `#[cfg(any(test, kani, fuzzing))]` because the oracle
    /// module is test/fuzz-only and the shape type is not exported in
    /// release builds.
    #[cfg(any(test, kani, fuzzing))]
    pub fn to_shape(&self) -> crate::binary_xml_oracle::AxmlParseShape {
        let string_count = u32::try_from(self.strings.len()).unwrap_or(u32::MAX);
        let (element_count, attribute_count_total) = match &self.root {
            None => (0u32, 0u32),
            Some(root) => {
                let mut ec: u32 = 0;
                let mut ac: u32 = 0;
                count_elements_recursive(root, &mut ec, &mut ac);
                (ec, ac)
            }
        };
        let root_element_name = self.root.as_ref().map(|r| r.name.clone());
        crate::binary_xml_oracle::AxmlParseShape {
            string_count,
            element_count,
            attribute_count_total,
            root_element_name,
        }
    }

    /// Decode binary XML from raw bytes.
    ///
    /// Parses in **strict** mode: unknown chunk types cause the call to
    /// fail with a typed `Err`. Use [`BinaryXml::decode_with_config`] to
    /// opt into lenient behavior.
    pub fn decode(data: &[u8]) -> crate::error::Result<Self> {
        Self::decode_with_config(data, &crate::config::ParseConfig::strict())
    }

    /// Decode binary XML with an explicit [`crate::config::ParseConfig`].
    ///
    /// Strict mode surfaces unknown chunk types as `Err`. Lenient mode
    /// preserves the skip-silent behavior that earlier versions of this
    /// parser used by default.
    pub fn decode_with_config(
        data: &[u8],
        cfg: &crate::config::ParseConfig,
    ) -> crate::error::Result<Self> {
        if data.len() < 8 {
            #[allow(clippy::as_conversions, reason = "PROOF: usize→u64 widens on all supported targets (usize ≤ 64-bit); std has no From<usize> for u64 since usize is target-width.")]
            let have_u64 = data.len() as u64;
            return Err(ApkError::Truncated {
                layer: ParseLayer::AndroidXml,
                need: 8,
                have: have_u64,
                offset: 0,
            });
        }
        let magic = read_u32_ax(data, 0)?;
        if magic != CHUNK_AXML {
            return Err(ApkError::BadMagic {
                layer: ParseLayer::AndroidXml,
                expected: &[0x03, 0x00, 0x08, 0x00],
                got: data.get(..4).map(<[u8]>::to_vec).unwrap_or_default(),
            });
        }

        let mut strings = Vec::new();
        let mut element_stack: Vec<XmlElement> = Vec::new();
        let mut root: Option<XmlElement> = None;
        let mut unknown_chunks: Vec<crate::config::UnknownChunk> = Vec::new();
        let mut findings = AxmlFindings::new();
        // Cumulative count of `START_ELEMENT` chunks admitted to
        // `element_stack`. Tracks against `MAX_AXML_ELEMENT_COUNT`. Counts
        // up only; not decremented on `END_ELEMENT` pops.
        let mut total_elements: usize = 0;
        // Number of `START_ELEMENT` chunks dropped on cap-hit that still
        // owe a paired `END_ELEMENT`. On `END_ELEMENT`, if this is > 0 the
        // END consumes a phantom (decrement) rather than popping
        // `element_stack`. Keeps the protocol balanced so the trailing
        // unclosed-stack Err at the end of decode doesn't fire on truncation.
        let mut phantom_depth: usize = 0;
        // Dedup flags so each cap-Finding fires at most once per parse.
        let mut depth_cap_announced = false;
        let mut count_cap_announced = false;
        let mut pos: usize = 8; // skip magic + file size

        while pos.checked_add(4).ok_or(ApkError::ArithmeticOverflow {
            layer: ParseLayer::AndroidXml,
            context: "axml: chunk header loop guard (pos + 4)",
        })? <= data.len()
        {
            let chunk_hdr_end = pos.checked_add(8).ok_or(ApkError::ArithmeticOverflow {
                layer: ParseLayer::AndroidXml,
                context: "axml: chunk header tail (pos + 8)",
            })?;
            if chunk_hdr_end > data.len() {
                break;
            }
            let chunk_type = read_u16_ax(data, pos)?;
            let header_size = usize::from(read_u16_ax(data, pos.saturating_add(2))?);
            #[allow(clippy::as_conversions, reason = "PROOF: u32→usize widens on 64-bit; std has no From<u32> for usize since usize may be 32-bit. chunk_size drives checked_add(chunk_size) below, which bounds-checks against data.len().")]
            let chunk_size = read_u32_ax(data, pos.saturating_add(4))? as usize;

            let chunk_end = pos
                .checked_add(chunk_size)
                .ok_or(ApkError::ArithmeticOverflow {
                    layer: ParseLayer::AndroidXml,
                    context: "axml: chunk end (pos + chunk_size)",
                })?;
            // Lenient-truncation semantics: an undersized chunk header or
            // a chunk that extends past the file is treated as end-of-
            // stream (break), not a typed Err. Matches the pre-existing
            // contract that AOSP-produced AXML with a trailing partial
            // chunk still yields whatever element tree had resolved before
            // the truncated tail. Overflow itself already surfaced above
            // via ArithmeticOverflow — this branch only fires when the
            // arithmetic succeeded but the bounds are unreachable.
            //
            // `header_size < 8` is the same shape as `chunk_size < 8` — a
            // chunk header must be at least the 8-byte ResChunk_header it
            // declares, otherwise body-offset arithmetic below is
            // ill-defined. `header_size > chunk_size` puts the body start
            // past the chunk end, also ill-defined.
            if chunk_size < 8
                || chunk_end > data.len()
                || header_size < 8
                || header_size > chunk_size
            {
                break;
            }

            // Honoring `header_size` as the canonical anchor (matching the
            // ARSC discipline at `resources.rs:207`) replaces the prior
            // hard-coded `+36` literal in START_ELEMENT. When the declared
            // value differs from AOSP-canonical, record a Finding but
            // continue parsing with the declared value (lenient-parse).
            if let Some(canon) = axml_canonical_header_size(chunk_type)
                && header_size != canon
            {
                findings.push(
                    Finding::new(
                        AXML_NON_CANONICAL_HEADER_SIZE,
                        Layer::Apk,
                        Severity::Medium,
                        format!(
                            "AXML chunk type 0x{chunk_type:04x} declared header_size={header_size}, expected {canon}"
                        ),
                    )
                    .with_source(Source::Manifest)
                    .with_extra(format!(
                        "chunk_type=0x{chunk_type:04x};declared={header_size};expected={canon};offset={pos}"
                    )),
                );
            }

            match chunk_type {
                CHUNK_STRING_POOL => {
                    #[allow(clippy::as_conversions, reason = "PROOF (next 3 casts): usize→u64 widens on all supported targets; std has no From<usize> for u64. chunk_size and pos are usize values bounded by data.len() (chunk_size < data.len() via the `chunk_end > data.len()` break above; pos advances by chunk_size).")]
                    let pool_slice = data.get(pos..chunk_end).ok_or(ApkError::Truncated {
                        layer: ParseLayer::AndroidXml,
                        need: chunk_size as u64,
                        have: (data.len() as u64).saturating_sub(pos as u64),
                        offset: pos as u64,
                    })?;
                    let (pool, pool_any_lossy) = decode_string_pool(pool_slice, header_size)?;
                    strings = pool;
                    if pool_any_lossy {
                        findings.push(
                            Finding::new(
                                AXML_STRING_POOL_LOSSY,
                                Layer::Apk,
                                Severity::Medium,
                                "AXML string pool contains non-UTF-8 or non-valid-UTF-16 \
                                 entries; one or more strings were U+FFFD-substituted. \
                                 Element / attribute names shown by droidsaw may differ \
                                 from the on-disk bytes (audit-side string matching \
                                 operates on substituted content).",
                            )
                            .with_source(Source::Manifest)
                            .with_cwe(116),
                        );
                    }
                }
                CHUNK_START_ELEMENT => {
                    // Anchor every offset against the declared `header_size`
                    // rather than a hard-coded `+36` literal (= legacy
                    // `pos + 16 (canonical AXML header) + 20 (attrExt body)`).
                    // Production AXML uses `header_size = 16` and an
                    // `attributeStart = 20` body, so this path is
                    // bit-identical to the legacy +36 on AOSP-canonical
                    // input. The non-canonical Finding above already
                    // records the deviation when `header_size != 16`.
                    let body_start =
                        pos.checked_add(header_size)
                            .ok_or(ApkError::ArithmeticOverflow {
                                layer: ParseLayer::AndroidXml,
                                context: "axml: START_ELEMENT body_start (pos + header_size)",
                            })?;
                    // attrExt body: ns(4) + name(4) + attributeStart(2) +
                    // attributeSize(2) + attributeCount(2) + idIndex(2) +
                    // classIndex(2) + styleIndex(2) = 20 bytes — always
                    // present, to read the eight fields. The first attribute
                    // record begins at body_start + the declared
                    // `attributeStart` and records are strided by the
                    // declared `attributeSize`; both are honored below
                    // (matching `PackageParser`), with a Finding when either
                    // deviates from the AOSP-canonical 20.
                    const ATTREXT_FIXED_SIZE: usize = 20;
                    const CANONICAL_ATTR_STRIDE: usize = 20;
                    let body_end = body_start.checked_add(ATTREXT_FIXED_SIZE).ok_or(
                        ApkError::ArithmeticOverflow {
                            layer: ParseLayer::AndroidXml,
                            context: "axml: START_ELEMENT body_end (body_start + 20)",
                        },
                    )?;
                    if body_end <= chunk_end {
                        let ns_off = body_start;
                        let name_off =
                            body_start
                                .checked_add(4)
                                .ok_or(ApkError::ArithmeticOverflow {
                                    layer: ParseLayer::AndroidXml,
                                    context: "axml: START_ELEMENT name offset (body + 4)",
                                })?;
                        let attr_count_off =
                            body_start
                                .checked_add(12)
                                .ok_or(ApkError::ArithmeticOverflow {
                                    layer: ParseLayer::AndroidXml,
                                    context: "axml: START_ELEMENT attr_count offset (body + 12)",
                                })?;

                        #[allow(clippy::as_conversions, reason = "PROOF: u32→i32 reinterpret; AXML uses negative sentinel (−1) to indicate \"no namespace\". The bit-pattern reinterpret is spec-defined (AOSP ResourceTypes.h ResXMLTree_node::ns).")]
                        let ns_idx = read_u32_ax(data, ns_off)? as i32;
                        let name_idx = read_u32_ax(data, name_off)?;
                        let attr_count = usize::from(read_u16_ax(data, attr_count_off)?);

                        // Honor the declared attributeStart/attributeSize.
                        // PackageParser reads the first attribute record at
                        // `attributeStart` and strides records by
                        // `attributeSize`; forward parsers (apktool/jadx/
                        // androguard) hardcode 20, so a crafted value desyncs
                        // their attribute view from the device's. Both fields
                        // sit inside the 20-byte attrExt body already bounded
                        // by `body_end <= chunk_end`.
                        let attr_start_off =
                            body_start
                                .checked_add(8)
                                .ok_or(ApkError::ArithmeticOverflow {
                                    layer: ParseLayer::AndroidXml,
                                    context: "axml: attributeStart offset (body + 8)",
                                })?;
                        let attr_size_off =
                            body_start
                                .checked_add(10)
                                .ok_or(ApkError::ArithmeticOverflow {
                                    layer: ParseLayer::AndroidXml,
                                    context: "axml: attributeSize offset (body + 10)",
                                })?;
                        let attr_start = usize::from(read_u16_ax(data, attr_start_off)?);
                        let attr_size = usize::from(read_u16_ax(data, attr_size_off)?);
                        if attr_start != CANONICAL_ATTR_STRIDE
                            || attr_size != CANONICAL_ATTR_STRIDE
                        {
                            findings.push(
                                Finding::new(
                                    AXML_NON_CANONICAL_ATTR_STRIDE,
                                    Layer::Apk,
                                    Severity::Medium,
                                    format!(
                                        "AXML START_ELEMENT declared attributeStart={attr_start}, attributeSize={attr_size}; expected {CANONICAL_ATTR_STRIDE} for both — attribute-stride hiding desyncs forward parsers (apktool/jadx/androguard hardcode 20) from PackageParser (CWE-436)"
                                    ),
                                )
                                .with_source(Source::Manifest)
                                .with_extra(format!(
                                    "attributeStart={attr_start};attributeSize={attr_size};expected={CANONICAL_ATTR_STRIDE};offset={pos}"
                                )),
                            );
                        }
                        // First attribute record at the declared
                        // `attributeStart` (canonically == body_end).
                        let first_attr_off =
                            body_start
                                .checked_add(attr_start)
                                .ok_or(ApkError::ArithmeticOverflow {
                                    layer: ParseLayer::AndroidXml,
                                    context: "axml: first attribute offset (body_start + attributeStart)",
                                })?;

                        let namespace = if ns_idx < 0 {
                            // -1 sentinel: element has no namespace prefix.
                            String::new()
                        } else {
                            #[allow(clippy::as_conversions, reason = "PROOF: ns_idx ≥ 0 is proven by the `if ns_idx < 0` branch above; i32→u32 is lossless for non-negative values.")]
                            match axml_resolve_string(&strings, ns_idx as u32) {
                                AxmlString::Resolved(s) => s,
                                AxmlString::OutOfBounds(idx) => {
                                    findings.push(oob_finding(
                                        idx,
                                        strings.len(),
                                        "element namespace",
                                    ));
                                    String::new()
                                }
                            }
                        };
                        let name = match axml_resolve_string(&strings, name_idx) {
                            AxmlString::Resolved(s) => s,
                            AxmlString::OutOfBounds(idx) => {
                                findings.push(oob_finding(idx, strings.len(), "element name"));
                                String::new()
                            }
                        };

                        let mut attributes = Vec::with_capacity(attr_count);
                        for a in 0..attr_count {
                            let stride =
                                a.checked_mul(attr_size).ok_or(ApkError::ArithmeticOverflow {
                                    layer: ParseLayer::AndroidXml,
                                    context: "axml: attribute stride (a * attributeSize)",
                                })?;
                            let attr_off = first_attr_off.checked_add(stride).ok_or(
                                ApkError::ArithmeticOverflow {
                                    layer: ParseLayer::AndroidXml,
                                    context: "axml: attribute offset (first_attr_off + a * attributeSize)",
                                },
                            )?;
                            let attr_end =
                                attr_off
                                    .checked_add(20)
                                    .ok_or(ApkError::ArithmeticOverflow {
                                        layer: ParseLayer::AndroidXml,
                                        context: "axml: attribute end (attr_off + 20)",
                                    })?;
                            if attr_end > chunk_end {
                                break;
                            }
                            #[allow(clippy::as_conversions, reason = "PROOF: u32→i32 reinterpret; AXML uses −1 sentinel to mean \"no namespace/no value\". Spec-defined in AOSP ResXMLTree_attrExt.")]
                            let ans_idx = read_u32_ax(data, attr_off)? as i32;
                            let aname_idx = read_u32_ax(data, attr_off.saturating_add(4))?;
                            #[allow(clippy::as_conversions, reason = "PROOF: same as ans_idx; aval_idx = −1 means typed-value path.")]
                            let aval_idx = read_u32_ax(data, attr_off.saturating_add(8))? as i32;
                            // Typed value: size(2) + res0(1) + type(1) + data(4) at attr_off+12..20
                            #[allow(clippy::as_conversions, reason = "PROOF: usize→u64 widens on all supported targets; std has no From<usize> for u64. attr_off and data.len() are both usize.")]
                            let typed_type = *data.get(attr_off.saturating_add(15)).ok_or(
                                ApkError::Truncated {
                                    layer: ParseLayer::AndroidXml,
                                    need: 16,
                                    have: (data.len() as u64).saturating_sub(attr_off as u64),
                                    offset: attr_off as u64,
                                },
                            )?;
                            let typed_data = read_u32_ax(data, attr_off.saturating_add(16))?;

                            let attr_ns = if ans_idx < 0 {
                                String::new()
                            } else {
                                #[allow(clippy::as_conversions, reason = "PROOF: ans_idx ≥ 0 proven by `if ans_idx < 0` guard above; i32→u32 is lossless for non-negative values.")]
                                match axml_resolve_string(&strings, ans_idx as u32) {
                                    AxmlString::Resolved(s) => s,
                                    AxmlString::OutOfBounds(idx) => {
                                        findings.push(oob_finding(
                                            idx,
                                            strings.len(),
                                            "attribute namespace",
                                        ));
                                        String::new()
                                    }
                                }
                            };
                            let attr_name = match axml_resolve_string(&strings, aname_idx) {
                                AxmlString::Resolved(s) => s,
                                AxmlString::OutOfBounds(idx) => {
                                    findings.push(oob_finding(
                                        idx,
                                        strings.len(),
                                        "attribute name",
                                    ));
                                    String::new()
                                }
                            };
                            // Disambiguate the three attribute-value cases
                            // by index validity, not by emptiness. A legitimate
                            // `<attr value=""/>` (Resolved-empty) collapses into the same
                            // branch as an OOB string-pool index (silent-empty fallback),
                            // and both get overwritten by `format_typed_value(...)` without
                            // this check. Correct behavior:
                            //   * aval_idx < 0    → typed-value path (no string-pool ref)
                            //   * Resolved(s)     → s (may legitimately be empty)
                            //   * OutOfBounds     → record Finding, fall back to typed
                            //                       value (preserves the visible string
                            //                       so downstream detectors don't lose
                            //                       the typed bytes the OOB reference
                            //                       would otherwise mask)
                            let attr_value = if aval_idx < 0 {
                                format_typed_value(typed_type, typed_data, &strings, &mut findings)
                            } else {
                                #[allow(clippy::as_conversions, reason = "PROOF: aval_idx ≥ 0 proven by `if aval_idx < 0` guard above; i32→u32 is lossless for non-negative values.")]
                                match axml_resolve_string(&strings, aval_idx as u32) {
                                    AxmlString::Resolved(s) => s,
                                    AxmlString::OutOfBounds(idx) => {
                                        findings.push(oob_finding(
                                            idx,
                                            strings.len(),
                                            "attribute value",
                                        ));
                                        format_typed_value(
                                            typed_type,
                                            typed_data,
                                            &strings,
                                            &mut findings,
                                        )
                                    }
                                }
                            };

                            attributes.push(XmlAttribute {
                                namespace: attr_ns,
                                name: attr_name,
                                value: attr_value,
                            });
                        }

                        let depth_cap_hit = element_stack.len() >= MAX_AXML_DEPTH;
                        let count_cap_hit = total_elements >= MAX_AXML_ELEMENT_COUNT;
                        if depth_cap_hit || count_cap_hit {
                            if depth_cap_hit && !depth_cap_announced {
                                depth_cap_announced = true;
                                findings.push(
                                    Finding::new(
                                        AXML_TREE_DEPTH_EXCEEDED,
                                        Layer::Apk,
                                        Severity::Medium,
                                        format!(
                                            "AXML parse hit depth cap ({MAX_AXML_DEPTH}); further START_ELEMENT chunks truncated"
                                        ),
                                    )
                                    .with_source(Source::Manifest)
                                    .with_extra(format!("cap={MAX_AXML_DEPTH}")),
                                );
                            }
                            if count_cap_hit && !count_cap_announced {
                                count_cap_announced = true;
                                findings.push(
                                    Finding::new(
                                        AXML_TREE_ELEMENT_COUNT_EXCEEDED,
                                        Layer::Apk,
                                        Severity::Medium,
                                        format!(
                                            "AXML parse hit element-count cap ({MAX_AXML_ELEMENT_COUNT}); further START_ELEMENT chunks truncated"
                                        ),
                                    )
                                    .with_source(Source::Manifest)
                                    .with_extra(format!("cap={MAX_AXML_ELEMENT_COUNT}")),
                                );
                            }
                            // Track the dropped START so the matching END
                            // can be consumed without unbalancing the stack.
                            phantom_depth = phantom_depth.saturating_add(1);
                        } else {
                            element_stack.push(XmlElement {
                                namespace,
                                name,
                                attributes,
                                children: Vec::new(),
                            });
                            total_elements = total_elements.saturating_add(1);
                        }
                    }
                }
                CHUNK_END_ELEMENT => {
                    if phantom_depth > 0 {
                        // Consume the END paired with a previously-truncated
                        // START. `element_stack` is intentionally not popped.
                        #[allow(clippy::arithmetic_side_effects, reason = "`phantom_depth > 0` is the guard.")]
                        {
                            phantom_depth -= 1;
                        }
                    } else if let Some(element) = element_stack.pop() {
                        if let Some(parent) = element_stack.last_mut() {
                            parent.children.push(element);
                        } else if root.is_some() {
                            // Multi-root malformation: a second top-level
                            // START/END pair completed after the document
                            // root was already assigned. XML allows
                            // exactly one root document element.
                            //
                            // Default behavior (`!permissive_recovery.accept_multi_root`):
                            // return Err::Structural so the malformation
                            // cannot bypass a consumer that isn't scanning
                            // findings. A naked finding-emit would let an
                            // attacker stuff a benign decoy as element 1
                            // and the real payload as element 2 — with
                            // first-wins, the payload is silently dropped
                            // (the bug we're closing, in the opposite
                            // direction).
                            //
                            // Opt-in (`permissive_recovery.accept_multi_root = true`):
                            // emit Critical finding + first-wins so audit
                            // pipelines that knowingly accept adversarial
                            // input can still complete the parse. The
                            // `permissive_recovery_` prefix exists so a code reviewer
                            // sees the risk at the call site.
                            if !cfg.permissive_recovery.accept_multi_root {
                                return Err(ApkError::Structural {
                                    layer: ParseLayer::AndroidXml,
                                    detail: std::borrow::Cow::Owned(format!(
                                        "multiple top-level elements in AXML (spec violation): root '{}' already assigned, second sibling '{}' encountered at offset {pos}",
                                        root.as_ref().map(|r| r.name.as_str()).unwrap_or(""),
                                        element.name,
                                    )),
                                });
                            }
                            findings.push(
                                Finding::new(
                                    AXML_MULTIPLE_ROOTS,
                                    Layer::Apk,
                                    Severity::Critical,
                                    format!(
                                        "AXML contains multiple top-level elements; root '{}' kept, sibling '{}' dropped (offset {pos})",
                                        root.as_ref().map(|r| r.name.as_str()).unwrap_or(""),
                                        element.name,
                                    ),
                                )
                                .with_source(Source::Manifest)
                                .with_cwe(707)
                                .with_extra(format!(
                                    "first_root={};dropped_sibling={};offset={pos}",
                                    root.as_ref().map(|r| r.name.as_str()).unwrap_or(""),
                                    element.name,
                                )),
                            );
                        } else {
                            root = Some(element);
                        }
                    } else if cfg.permissive_recovery.accept_orphan_end_element {
                        // Opt-in recovery: skip the orphan + emit finding.
                        // AOSP ResXMLParser has no depth counter and emits
                        // orphan END_TAG events to the consumer regardless;
                        // consumer behavior is wrapper-specific
                        // (XmlResourceParser depth tracking varies). Skip-
                        // and-continue is OVER-REPORT relative to consumers
                        // that exit early on orphan END (droidsaw will show
                        // more findings than such consumers); never
                        // UNDER-REPORT relative to consumers that continue
                        // iterating (droidsaw sees everything they do).
                        // Per Gate 0 OVER-REPORT-allowed policy.
                        findings.push(
                            Finding::new(
                                AXML_ORPHAN_END_ELEMENT,
                                Layer::Apk,
                                Severity::Critical,
                                format!(
                                    "AXML orphan END_ELEMENT at offset {pos} (stack was empty); skipped per permissive_recovery.accept_orphan_end_element"
                                ),
                            )
                            .with_source(Source::Manifest)
                            .with_cwe(707)
                            .with_extra(format!("offset={pos}")),
                        );
                    } else {
                        return Err(ApkError::Structural {
                            layer: ParseLayer::AndroidXml,
                            detail: "mismatched END_ELEMENT: stack is empty".into(),
                        });
                    }
                }
                CHUNK_START_NAMESPACE | CHUNK_END_NAMESPACE | CHUNK_RESOURCE_IDS => {}
                _ if cfg.lenient_unknown_chunks => {
                    unknown_chunks.push(crate::config::UnknownChunk {
                        chunk_type,
                        offset: pos,
                    });
                }
                _ => {
                    return Err(ApkError::Structural {
                        layer: ParseLayer::AndroidXml,
                        detail: std::borrow::Cow::Owned(format!(
                            "unknown AXML chunk type: 0x{chunk_type:04x} at offset {pos} \
                             (strict mode; pass ParseConfig::lenient to skip)"
                        )),
                    });
                }
            }

            pos = chunk_end;
        }

        if !element_stack.is_empty() {
            if !cfg.permissive_recovery.accept_unclosed_elements {
                return Err(ApkError::Structural {
                    layer: ParseLayer::AndroidXml,
                    detail: std::borrow::Cow::Owned(format!(
                        "unclosed element(s) at end of binary XML (stack size {}): {:?}",
                        element_stack.len(),
                        element_stack
                            .iter()
                            .map(|e| e.name.clone())
                            .collect::<Vec<_>>()
                    )),
                });
            }
            // Opt-in recovery: drop dangling stack frames, mirroring AOSP
            // runtime semantics. PackageManager exits per-element loops
            // on END_DOCUMENT; elements that never received END_TAG are
            // not committed to the parsed manifest. Force-closing here
            // would synthesize content the device never processed (a
            // misleading-finding class). Instead: bottom-of-stack
            // becomes root if root was not yet set; upper-stack frames
            // are discarded with whatever partial child state they
            // carried. Emit AXML_UNCLOSED_ELEMENTS for forensic record.
            let dropped: Vec<String> =
                element_stack.iter().map(|e| e.name.clone()).collect();
            let stack_size = element_stack.len();
            if root.is_none() {
                // Bottom-of-stack survives as document root with its
                // already-committed children (anything that closed
                // before the truncation point made it into
                // bottom.children at END_ELEMENT time).
                let bottom = element_stack.remove(0);
                root = Some(bottom);
            }
            // Remaining element_stack frames (if any) are silently
            // discarded — matches PackageManager's "loop exits at
            // END_DOCUMENT" behavior on uncommitted elements.
            element_stack.clear();
            findings.push(
                Finding::new(
                    AXML_UNCLOSED_ELEMENTS,
                    Layer::Apk,
                    Severity::Critical,
                    format!(
                        "AXML EOF reached with {stack_size} unclosed element(s): {dropped:?}; dropped per AOSP runtime parity (ResXMLTree silently terminates on unclosed elements; PackageManager does not commit uncommitted children)"
                    ),
                )
                .with_source(Source::Manifest)
                .with_cwe(707)
                .with_extra(format!(
                    "stack_size={stack_size};dropped={dropped:?}"
                )),
            );
        }

        if root.is_none() {
            let chunk_type = read_u16_ax(data, pos).unwrap_or(0);
            return Err(ApkError::Structural {
                layer: ParseLayer::AndroidXml,
                detail: std::borrow::Cow::Owned(format!(
                    "no root element found in binary XML (pos: {}, len: {}, next_type: 0x{:04x})",
                    pos,
                    data.len(),
                    chunk_type
                )),
            });
        }

        let parsed = BinaryXml {
            strings,
            root,
            unknown_chunks,
            findings: findings.into_vec(),
        };
        droidsaw_common::diag::stage_dump("binary_xml", &parsed);
        Ok(parsed)
    }
}

/// Build the `AXML_STRING_POOL_INDEX_OOB` Finding for one OOB lookup site.
/// `where_in_axml` names the structural position so triage can distinguish
/// element-name OOB (almost always exploit-shaped) from attribute-value
/// OOB (more often a malformed-but-benign repacker artifact).
#[inline]
fn oob_finding(idx: u32, pool_len: usize, where_in_axml: &'static str) -> Finding {
    Finding::new(
        AXML_STRING_POOL_INDEX_OOB,
        Layer::Apk,
        Severity::High,
        format!(
            "AXML string-pool index {idx} out of bounds (pool size {pool_len}) at {where_in_axml}"
        ),
    )
    .with_source(Source::Manifest)
    .with_extra(format!(
        "idx={idx};pool_len={pool_len};where={where_in_axml}"
    ))
}

// Typed value type constants (from Android ResourceTypes.h)
const TYPE_NULL: u8 = 0x00;
const TYPE_REFERENCE: u8 = 0x01;
const TYPE_STRING: u8 = 0x03;
const TYPE_INT_DEC: u8 = 0x10;
const TYPE_INT_HEX: u8 = 0x11;
const TYPE_INT_BOOLEAN: u8 = 0x12;
const TYPE_ATTRIBUTE: u8 = 0x02;
const TYPE_FLOAT: u8 = 0x04;
const TYPE_DIMENSION: u8 = 0x05;
const TYPE_FRACTION: u8 = 0x06;

const DIMENSION_UNITS: &[&str] = &["px", "dp", "sp", "pt", "in", "mm"];
const RADIX_SHIFTS: [f32; 4] = [1.0, 1.0 / 128.0, 1.0 / 32768.0, 1.0 / 8388608.0];

/// Decode Android's complex float encoding (used for dimensions and fractions).
/// Matches AOSP ResourceTypes.h `complexToFloat()`.
fn complex_to_float(data: u32) -> f32 {
    #[allow(clippy::as_conversions, reason = "PROOF: u32→i32 reinterpret; AOSP complexToFloat() treats the upper 24 bits as a signed mantissa (sign bit preserved by the bit-pattern reinterpret).")]
    let mantissa = (data >> 8) as i32;
    #[allow(clippy::as_conversions, reason = "PROOF: `& 0x03` bounds the u32 value to 0..=3; usize::from is unavailable for u32 on 32-bit targets. The masked value indexes RADIX_SHIFTS (len=4); the indexing_slicing allow below guards that access.")]
    let radix = ((data >> 4) & 0x03) as usize;
    // WHY: `radix` is masked with `0x03`, so radix ∈ {0, 1, 2, 3} = RADIX_SHIFTS.len()
    // exactly. Type-bounded; refactor to .get() would add Option-handling for an
    // unreachable case.
    #[allow(
        clippy::indexing_slicing,
        reason = "radix masked & 0x03 yields 0..=3 = RADIX_SHIFTS.len()"
    )]
    let shift = RADIX_SHIFTS[radix];
    #[allow(clippy::as_conversions, reason = "PROOF: i32→f32 precision loss tolerated; AOSP complexToFloat() spec defines this as a floating-point multiply for display formatting only (dimension/fraction values), not security-sensitive arithmetic. The wire mantissa is 24 bits; f32 has 23-bit significand; values near ±2^23 may lose the LSB — acceptable per AOSP spec.")]
    let result = mantissa as f32 * shift;
    result
}

/// Format a typed value based on its type byte and data.
///
/// `findings` is the parser's running Finding sink. `TYPE_STRING` paths
/// that resolve to an OOB string-pool index push an
/// `AXML_STRING_POOL_INDEX_OOB` Finding (Severity::High,
/// position=`"typed-value string"`) and fall back to a hex rendering of
/// the raw `data` so downstream detectors still see the typed-data bytes
/// the OOB reference would otherwise have masked. Other typed-value arms
/// have no string-pool lookup and do not push Findings.
fn format_typed_value(
    value_type: u8,
    data: u32,
    strings: &[String],
    findings: &mut AxmlFindings,
) -> String {
    match value_type {
        TYPE_NULL => String::new(),
        TYPE_REFERENCE | TYPE_ATTRIBUTE => format!("@0x{data:08x}"),
        TYPE_STRING => match axml_resolve_string(strings, data) {
            AxmlString::Resolved(s) => s,
            AxmlString::OutOfBounds(idx) => {
                findings.push(oob_finding(idx, strings.len(), "typed-value string"));
                // Hex fallback so the visible attribute value still
                // carries the typed-data bytes for downstream detectors
                // rather than silently collapsing to an empty string.
                format!("0x{data:08x}")
            }
        },
        TYPE_FLOAT => format!("{}", f32::from_bits(data)),
        TYPE_DIMENSION => {
            let value = complex_to_float(data);
            #[allow(clippy::as_conversions, reason = "PROOF: `& 0x0F` masks u32 to 0..=15; usize::from is unavailable for u32 on 32-bit targets. The result indexes DIMENSION_UNITS (len=6) via .get(), which handles OOB via unwrap_or.")]
            let unit_idx = (data & 0x0F) as usize;
            let unit = DIMENSION_UNITS.get(unit_idx).unwrap_or(&"??");
            // Format cleanly: 16dp not 16.0dp
            if value.fract() == 0.0 {
                #[allow(clippy::as_conversions, clippy::cast_possible_truncation, reason = "PROOF: Rust 1.45+ saturating-cast semantics — f32 → i32 saturates to MIN/MAX on out-of-range, no UB. Display-only path (AOSP dimension formatting, e.g. 16dp); clamping to MIN/MAX on an attacker-crafted f32 outside i32 range is acceptable visual rendering.")]
                let v_int = value as i32;
                format!("{v_int}{unit}")
            } else {
                format!("{value}{unit}")
            }
        }
        TYPE_FRACTION => format!("{}%", complex_to_float(data)),
        TYPE_INT_DEC => data.to_string(),
        TYPE_INT_HEX => format!("0x{data:08x}"),
        TYPE_INT_BOOLEAN => {
            if data != 0 {
                "true".into()
            } else {
                "false".into()
            }
        }
        // Colors (0x1C-0x1F) and unknown — hex fallback
        _ => format!("0x{data:08x}"),
    }
}

/// Decode an Android string pool chunk (shared by binary XML and resources.arsc).
///
/// `header_size` is the chunk's declared `ResChunk_header::headerSize`,
/// which the AOSP `ResStringPool_header` struct fixes at 28. Caller has
/// already validated it at the chunk-dispatch level (and emitted a
/// non-canonical Finding if `header_size != 28` via the existing
/// `AXML_NON_CANONICAL_HEADER_SIZE` gate). This function uses it as the
/// anchor for the offset table that immediately follows the chunk
/// header — the only chunk-internal offset that is genuinely
/// `header_size`-relative. The other field positions (`stringCount`@8,
/// `flags`@16, `stringsStart`@20) are fixed by the AOSP
/// `ResStringPool_header` struct layout and do not move with declared
/// `headerSize`.
///
/// Returns `Err` when the header's declared `string_count` is larger than
/// the chunk can physically hold — the offset table that follows the
/// header is 4 bytes per entry, so `string_count × 4` must fit in
/// `data.len()`. Without this guard, a crafted `string_count = 0xFFFF_FFFF`
/// in an AXML header drives a ~24 GiB `Vec<String>` pre-allocation from a
/// tiny input.
/// Decode the AXML/ARSC string pool chunk.
///
/// Returns `Ok((strings, any_lossy))` where `any_lossy` is `true` when at
/// least one pool entry required U+FFFD substitution (see
/// [`decode_utf8_string`] and [`decode_utf16_string`]). Callers MUST
/// propagate `any_lossy` to emit an [`AXML_STRING_POOL_LOSSY`] finding
/// when the pool is used in a security-relevant context (AXML parse,
/// ARSC parse).
pub fn decode_string_pool(data: &[u8], header_size: usize) -> crate::error::Result<(Vec<String>, bool)> {
    // Struct-minimum guard: the full ResStringPool_header occupies the
    // first 28 bytes regardless of declared headerSize (header_size > 28
    // is permitted in the format; smaller is malformed). Independent of
    // header_size — fixed AOSP layout.
    if data.len() < 28 {
        return Ok((Vec::new(), false));
    }
    let string_count_raw = read_u32_ax(data, 8)?;
    let flags = read_u32_ax(data, 16)?;
    #[allow(clippy::as_conversions, reason = "PROOF: u32→usize widens on 64-bit targets; std has no From<u32> for usize (usize may be 32-bit). strings_start drives a checked_add below, so any post-cast truncation on 32-bit is caught by the arithmetic bound-check.")]
    let strings_start = read_u32_ax(data, 20)? as usize;
    let is_utf8 = (flags & (1 << 8)) != 0;

    const STRING_OFFSET_STRIDE: usize = 4;
    let string_count = droidsaw_common::guard::bound_count(
        u64::from(string_count_raw),
        STRING_OFFSET_STRIDE,
        data.len(),
        "axml string_count",
    )
    .map_err(|e| ApkError::QuotaExceeded {
        layer: ParseLayer::AndroidXml,
        detail: std::borrow::Cow::Owned(e.to_string()),
    })?;

    let mut result = Vec::with_capacity(string_count);
    let mut any_lossy = false;

    for i in 0..string_count {
        // `header_size + i * 4` stride: the offset table immediately
        // follows the chunk header. Hard-coding `+28` (the canonical
        // `header_size`) would let a crafted chunk declaring
        // `header_size = 32` (extra padding before the offset table)
        // mis-anchor the entire pool by 4 bytes. `i` is bounded by
        // `string_count` from the loop, but string_count is attacker-
        // derived from the parsed header, so the multiplication can
        // overflow on 32-bit. Break on overflow.
        let Some(stride) = i.checked_mul(4).and_then(|s| s.checked_add(header_size)) else {
            break;
        };
        let offset_pos = stride;
        let Ok(entry) = crate::guard::slice_at(
            data,
            offset_pos,
            4,
            ParseLayer::AndroidXml,
            "axml string offset entry",
        ) else {
            break;
        };
        // entry came from slice_at(data, offset_pos, 4, ..) so it is exactly 4 bytes;
        // try_into is unfailable here.
        #[allow(clippy::as_conversions, reason = "PROOF: u32→usize widens on 64-bit; no From<u32> for usize on 32-bit. str_offset drives strings_start.checked_add(str_offset) below, so any truncation on 32-bit is caught by the overflow check.")]
        let str_offset =
            u32::from_le_bytes(<[u8; 4]>::try_from(entry).unwrap_or([0u8; 4])) as usize;
        // `strings_start + str_offset`: both attacker-controlled. Break on
        // overflow rather than silently wrap.
        let Some(abs_offset) = strings_start.checked_add(str_offset) else {
            break;
        };

        if abs_offset >= data.len() {
            result.push(String::new());
            continue;
        }

        let (s, entry_lossy) = if is_utf8 {
            decode_utf8_string(data, abs_offset)
        } else {
            decode_utf16_string(data, abs_offset).map_err(|e| ApkError::QuotaExceeded {
                layer: ParseLayer::AndroidXml,
                detail: std::borrow::Cow::Owned(e.to_string()),
            })?
        };
        if entry_lossy {
            any_lossy = true;
        }
        result.push(s);
    }

    Ok((result, any_lossy))
}

/// Decode one UTF-8-encoded string from an AXML string pool.
///
/// Returns `(decoded, had_lossy)` where `had_lossy` is `true` when
/// `std::str::from_utf8` failed on the raw bytes and
/// `String::from_utf8_lossy` (U+FFFD substitution) was applied instead.
/// Callers MUST propagate `had_lossy` upward so that
/// [`decode_string_pool`] can emit an [`AXML_STRING_POOL_LOSSY`]
/// finding when any pool entry triggered substitution.
fn decode_utf8_string(data: &[u8], offset: usize) -> (String, bool) {
    use crate::error::ParseLayer;
    // Option-and-skip: the "too-short input → empty string" contract is
    // preserved by routing through slice_at and breaking out with the
    // existing sentinel when the read fails.
    if crate::guard::slice_at(
        data,
        offset,
        2,
        ParseLayer::AndroidXml,
        "axml utf8 len prefix",
    )
    .is_err()
    {
        return (String::new(), false);
    }
    // Skip char count (1-2 bytes) and byte count (1-2 bytes).
    //
    // PROOF for the stride advances below (all proven-by-construction):
    // after the slice_at guard above, `offset + 2 <= data.len()` holds, and
    // Rust guarantees `data.len() <= isize::MAX`, so `pos <= offset + 4 <=
    // data.len() + 4 <= isize::MAX + 4 < usize::MAX` on every target. Each
    // `pos += K` below stays safely below `usize::MAX`; `data.get(pos)`
    // handles any post-advance OOB by returning `None`.
    let mut pos = offset;
    // Char count
    #[allow(clippy::arithmetic_side_effects, reason = "Parser-bounded arithmetic; surrounding loop guards ensure pos/i remain within the slice (see preceding PROOF in this function or block).")]
    if data.get(pos).is_some_and(|b| b & 0x80 != 0) {
        pos += 2;
    } else {
        pos += 1;
    }
    // Byte count
    let byte_len = if data.get(pos).is_some_and(|b| b & 0x80 != 0) {
        let hi = usize::from(*data.get(pos).unwrap_or(&0) & 0x7F);
        #[allow(clippy::arithmetic_side_effects, reason = "Parser-bounded arithmetic; surrounding loop guards ensure pos/i remain within the slice (see preceding PROOF in this function or block).")]
        {
            pos += 1;
        }
        let lo = usize::from(*data.get(pos).unwrap_or(&0));
        #[allow(clippy::arithmetic_side_effects, reason = "Parser-bounded arithmetic; surrounding loop guards ensure pos/i remain within the slice (see preceding PROOF in this function or block).")]
        {
            pos += 1;
        }
        (hi << 8) | lo
    } else {
        let len = usize::from(*data.get(pos).unwrap_or(&0));
        #[allow(clippy::arithmetic_side_effects, reason = "Parser-bounded arithmetic; surrounding loop guards ensure pos/i remain within the slice (see preceding PROOF in this function or block).")]
        {
            pos += 1;
        }
        len
    };

    // Preserve this function's documented "empty on malformed" contract
    // (see line 382's early return). Saturating-add guards the release-build
    // wrap of `pos + byte_len`, and clamping to `data.len()` then checking
    // `pos > end` guards the two ways `pos` can outrun the buffer: (1) the
    // length-prefix walks above can advance it past `data.len()`, and
    // (2) the `byte_len`-extended `end` is still capped at `data.len()`.
    // Invariant: `pos <= end <= data.len()`.
    let end = pos.saturating_add(byte_len).min(data.len());
    if pos > end {
        return (String::new(), false);
    }
    let raw = data.get(pos..end).unwrap_or(&[]);
    match std::str::from_utf8(raw) {
        Ok(s) => (s.to_owned(), false),
        Err(_) => (String::from_utf8_lossy(raw).into_owned(), true),
    }
}

/// Decode one UTF-16LE-encoded string from an AXML/ARSC string pool.
///
/// Returns `Ok((decoded, had_lossy))` where `had_lossy` is `true` when
/// `String::from_utf16` failed (unpaired surrogates or other ill-formed
/// code-unit sequences) and `String::from_utf16_lossy` (U+FFFD
/// substitution) was applied instead. Callers MUST propagate `had_lossy`
/// upward so that [`decode_string_pool`] can emit an
/// [`AXML_STRING_POOL_LOSSY`] finding.
///
/// Returns `Err` when the length prefix would drive an allocation the
/// remaining buffer can't physically back — each UTF-16 code unit is
/// two bytes on disk, so `char_count × 2` must fit in `data.len()`.
fn decode_utf16_string(data: &[u8], offset: usize) -> anyhow::Result<(String, bool)> {
    use crate::error::ParseLayer;
    // Option-and-skip: migrate the outer-header bounds guard onto slice_at.
    // The UTF-16 length prefix occupies either 2 or 4 bytes starting at
    // `offset`; the 4-byte read branch handles both shapes since the 2-byte
    // case still fits inside a 4-byte slice.
    let Ok(hdr) = crate::guard::slice_at(
        data,
        offset,
        4,
        ParseLayer::AndroidXml,
        "axml utf16 len prefix",
    ) else {
        return Ok((String::new(), false));
    };
    // UTF-16 length encoding: if high bit set, length spans 4 bytes.
    // After the 4-byte slice_at, all `offset + K` reads for K ∈ {1, 2, 3}
    // resolve to `hdr[K]` without raw arithmetic. `offset + 2` / `offset + 4`
    // return values feed the next slice_at as a `start` cursor; they are
    // proven-by-construction via the dominator and the isize::MAX invariant
    // (see per-site PROOF below).
    let (char_count_raw, start) = {
        // hdr was obtained via slice_at(data, offset, 4, ..); 4-byte length is fixed.
        // Pattern-destructure rather than [N] indexing.
        let &[h0, h1, h2, h3] = <&[u8; 4]>::try_from(hdr).unwrap_or(&[0u8; 4]);
        let first = u16::from_le_bytes([h0, h1]);
        if first & 0x8000 != 0 {
            let hi = u64::from(first & 0x7FFF);
            let lo = u64::from(u16::from_le_bytes([h2, h3]));
            #[allow(clippy::arithmetic_side_effects, reason = "Parser-bounded arithmetic; surrounding loop guards ensure pos/i remain within the slice (see preceding PROOF in this function or block).")]
            // PROOF: hdr came from slice_at(data, offset, 4, ..), so
            // offset + 4 <= data.len() <= isize::MAX < usize::MAX.
            let start = offset + 4;
            ((hi << 16) | lo, start)
        } else {
            #[allow(clippy::arithmetic_side_effects, reason = "Parser-bounded arithmetic; surrounding loop guards ensure pos/i remain within the slice (see preceding PROOF in this function or block).")]
            // PROOF: as above; offset + 2 <= offset + 4 <= isize::MAX.
            let start = offset + 2;
            (u64::from(first), start)
        }
    };
    const UTF16_UNIT_STRIDE: usize = 2;
    let char_count = droidsaw_common::guard::bound_count(
        char_count_raw,
        UTF16_UNIT_STRIDE,
        data.len(),
        "axml utf16 char_count",
    )?;
    let mut chars = Vec::with_capacity(char_count);
    for i in 0..char_count {
        // `start + i * 2` stride: `i ≤ char_count` from the loop, but
        // char_count is attacker-derived from the parsed AXML chunk, so
        // checked_mul + checked_add break the loop on 32-bit overflow.
        let Some(pos) = i.checked_mul(2).and_then(|s| start.checked_add(s)) else {
            break;
        };
        let Ok(unit) =
            crate::guard::slice_at(data, pos, 2, ParseLayer::AndroidXml, "axml utf16 code unit")
        else {
            break;
        };
        // unit came from slice_at(data, pos, 2, ..); 2-byte length is fixed.
        let c = u16::from_le_bytes(<[u8; 2]>::try_from(unit).unwrap_or([0u8; 2]));
        if c == 0 {
            break;
        }
        chars.push(c);
    }
    match String::from_utf16(&chars) {
        Ok(s) => Ok((s, false)),
        Err(_) => Ok((String::from_utf16_lossy(&chars), true)),
    }
}

#[cfg(test)]
mod axml_negative_properties {
    //! Negative properties for `BinaryXml::decode`: a malformed AXML envelope
    //! must surface a typed `ApkError`, never `Ok` of a silently-empty/partial
    //! tree. Each generator targets one accept-gate.
    use super::*;
    use proptest::prelude::*;

    proptest! {
        // An AXML chunk shorter than the 8-byte ResChunk_header is a typed
        // `Truncated`, never `Ok` of an empty tree.
        #[test]
        fn axml_too_short_is_truncated(bytes in prop::collection::vec(any::<u8>(), 0..8)) {
            let r = BinaryXml::decode(&bytes);
            prop_assert!(
                matches!(r, Err(ApkError::Truncated { .. })),
                "expected Truncated for {}-byte input, got {r:?}",
                bytes.len()
            );
        }

        // A well-sized chunk whose leading magic u32 is not `CHUNK_AXML`
        // (0x0008_0003) is a typed `BadMagic`, never silently accepted.
        #[test]
        fn axml_bad_magic_is_typed_err(
            magic in any::<u32>().prop_filter("exclude AXML magic", |m| *m != 0x0008_0003),
            tail in prop::collection::vec(any::<u8>(), 4..32),
        ) {
            let mut buf = magic.to_le_bytes().to_vec();
            buf.extend_from_slice(&tail);
            let r = BinaryXml::decode(&buf);
            prop_assert!(
                matches!(r, Err(ApkError::BadMagic { .. })),
                "expected BadMagic for magic={magic:#010x}, got {r:?}"
            );
        }
    }
}
