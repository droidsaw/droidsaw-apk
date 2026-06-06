//! Android compiled resource table (resources.arsc) parser.
//!
//! Parses the binary resource table to build a map from resource IDs
//! (0xPPTTEEEE) to their string values. This enables resolving resource
//! references (`@0x7f...`) found in binary XML attributes.

//!
//! Resource ID format:
//! - PP: package ID (0x7f = app, 0x01 = framework)
//! - TT: type ID (1-based)
//! - EEEE: entry index (0-based)
//!
//! We only extract string and file-path values — images, colors, dimensions
//! etc. are not needed for manifest/NSC analysis.
#![allow(
    clippy::cast_possible_truncation,
    clippy::as_conversions,
    reason = "PROOF: APK wire-format parsing. Offsets/counts/lengths are read via bounds-checked `.get()` slices; cast back to usize/u32 is widening on 64-bit and bounded by the slice cap on 32-bit (which `.get()` re-checks). u64→u8/u32 narrowing on AAB feature-flag protobuf fields is bounded by the .proto schema (varint length-prefix capped at u32). as_conversions (23 sites) joins this bulk allow because the cast taxonomy is fully described above; bulk-cluster allow."
)]

#![allow(missing_docs, reason = "internal")]

use std::collections::{BTreeMap, BTreeSet};

use crate::error::ApkError;

// Chunk type codes (little-endian u16 at offset 0 of each chunk header)
const RES_TABLE_TYPE: u16 = 0x0002;
const RES_STRING_POOL_TYPE: u16 = 0x0001;
const RES_TABLE_PACKAGE_TYPE: u16 = 0x0200;
const RES_TABLE_TYPE_TYPE: u16 = 0x0201;
// const RES_TABLE_TYPE_SPEC_TYPE: u16 = 0x0202;

// AOSP-defined chunk types (`ResourceTypes.h`). The framework knows how to
// advance past each of these by its declared `chunk_size`; a chunk type
// outside this set is truly unrecognized to AOSP itself.
const RES_NULL_TYPE: u16 = 0x0000;
const RES_XML_TYPE: u16 = 0x0003;
const RES_TABLE_TYPE_SPEC_TYPE: u16 = 0x0202;
const RES_TABLE_LIBRARY_TYPE: u16 = 0x0203;
const RES_TABLE_OVERLAYABLE_TYPE: u16 = 0x0204;
const RES_TABLE_OVERLAYABLE_POLICY_TYPE: u16 = 0x0205;
const RES_TABLE_STAGED_ALIAS_TYPE: u16 = 0x0206;

/// Returns `true` if `ct` is an AOSP-defined ARSC chunk type
/// (`ResourceTypes.h`). The framework can advance past any of these by its
/// declared `chunk_size`, so an undispatched-but-defined type is a known
/// future/unhandled chunk (severity Info), whereas a type outside this set is
/// truly unknown to AOSP (severity Medium).
fn is_aosp_defined_chunk_type(ct: u16) -> bool {
    matches!(
        ct,
        RES_NULL_TYPE
            | RES_STRING_POOL_TYPE
            | RES_TABLE_TYPE
            | RES_XML_TYPE
            | RES_TABLE_PACKAGE_TYPE
            | RES_TABLE_TYPE_TYPE
            | RES_TABLE_TYPE_SPEC_TYPE
            | RES_TABLE_LIBRARY_TYPE
            | RES_TABLE_OVERLAYABLE_TYPE
            | RES_TABLE_OVERLAYABLE_POLICY_TYPE
            | RES_TABLE_STAGED_ALIAS_TYPE
    )
}

// Minimum legal header_size for each ARSC chunk type droidsaw parses.
//
// RES_TABLE (0x0002): chunk_type(2) + header_size(2) + total_size(4) +
//   package_count(4) = 12 bytes.
const ARSC_MIN_HEADER_SIZE_TABLE: usize = 12;
// RES_TABLE_PACKAGE (0x0200): the last field droidsaw reads is
//   key_strings_offset at byte 276 (u32 = 4 bytes) → header must be
//   at least 280. AOSP ResTable_package is 288 bytes; we enforce the
//   minimum we actually read.
const ARSC_MIN_HEADER_SIZE_PACKAGE: usize = 280;
// RES_TABLE_TYPE (0x0201): chunk_type(2) + header_size(2) + total_size(4) +
//   type_id(1) + flags(1) + reserved(2) + entry_count(4) + entries_start(4) +
//   config starts at offset 20 → header must be at least 20 bytes.
// The `flags` byte (offset 9) carries FLAG_SPARSE=0x01 / FLAG_OFFSET16=0x02
// per AOSP `ResourceTypes.h` (was named `res0` in pre-SDK-26 layouts).
const ARSC_MIN_HEADER_SIZE_TYPE: usize = 20;

/// `ResTable_type.flags & FLAG_SPARSE` (0x01) — entry-offset table is
/// `(idx:u16, offset_div_4:u16)` pairs sorted by `idx`. Each pair's
/// `offset` field is the byte offset from `entriesStart`, divided by 4.
const FLAG_SPARSE: u8 = 0x01;

/// `ResTable_type.flags & FLAG_OFFSET16` (0x02) — entry-offset table is
/// dense `u16` offsets multiplied by 4 to recover byte offset. `0xFFFF`
/// is the absent-entry sentinel (mirrors `0xFFFFFFFF` in dense u32 mode).
const FLAG_OFFSET16: u8 = 0x02;

/// Mask of the two layout bits droidsaw honors. Any bit outside this
/// mask is reserved (MBZ per AOSP); set bits trigger the
/// `ARSC_RESERVED_TYPE_FLAGS_SET` Finding.
const FLAGS_KNOWN_MASK: u8 = FLAG_SPARSE | FLAG_OFFSET16;

/// Android resource configuration (ResTable_config).
/// Matches the 64-byte structure used in modern Android.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct ResTableConfig {
    pub size: u32,
    pub imsi: u32,
    pub locale: u32,
    pub screen_type: u32,
    pub input: u32,
    pub screen_size: u32,
    pub version: u32,
    pub screen_config: u32,
    pub screen_size_extension: u32,
    pub screen_config_extension: u32,
    pub locale_extension: [u8; 8],
    pub screen_config_pad: u32,
}

impl ResTableConfig {
    /// Spec-minimum byte length of the on-disk `ResTable_config`
    /// structure. AOSP `ResTable_config` is 28 bytes for the
    /// "core" fields (`size + imsi + locale + screen_type + input +
    /// screen_size + version`); later device generations extend it
    /// (32 / 36 / 48 / 52 / 56 / 64) but the first 28 bytes are
    /// fixed-position. A declared size below 28 is malformed.
    pub const MIN_SIZE: usize = 28;

    /// Parse a `ResTable_config` from a byte slice.
    ///
    /// Returns [`ApkError::ResTableConfigTruncated`] when
    /// `data.len() < Self::MIN_SIZE`. Without this typed `Err`, the
    /// truncated case silently returns [`ResTableConfig::default()`],
    /// collapsing per-locale resources onto the default config key —
    /// a primitive a packer can use to shadow localized strings with
    /// attacker-controlled values.
    pub fn parse(data: &[u8]) -> Result<Self, ApkError> {
        if data.len() < Self::MIN_SIZE {
            return Err(ApkError::ResTableConfigTruncated {
                declared_size: data.len() as u32,
            });
        }
        // `data.len() >= MIN_SIZE = 28` verified above, so every
        // `u32_le(data, off)` read with `off + 4 <= 28` succeeds. The
        // `.map_err` arms convert the structurally-unreachable failure
        // to the same typed Err shape rather than `.expect()` (workspace
        // lint floor denies expect on parse paths).
        let trunc = || ApkError::ResTableConfigTruncated {
            declared_size: data.len() as u32,
        };
        // We only parse enough to distinguish basic configs for now.
        // Full 64-byte parsing if size allows.
        Ok(Self {
            size: u32_le(data, 0).map_err(|_e| trunc())?,
            imsi: u32_le(data, 4).map_err(|_e| trunc())?,
            locale: u32_le(data, 8).map_err(|_e| trunc())?,
            screen_type: u32_le(data, 12).map_err(|_e| trunc())?,
            input: u32_le(data, 16).map_err(|_e| trunc())?,
            screen_size: u32_le(data, 20).map_err(|_e| trunc())?,
            version: u32_le(data, 24).map_err(|_e| trunc())?,
            ..Default::default()
        })
    }

    /// Whether this is the default (empty) configuration.
    pub fn is_default(&self) -> bool {
        self.imsi == 0 && self.locale == 0 && self.version == 0
    }
}

/// Validate the `type_id` byte of a `RES_TABLE_TYPE` (0x0201) chunk.
///
/// AOSP `ResTable_type::id` is a 1-based index into the enclosing
/// package's `type_strings` pool; spec-legal values are `1..=255`.
/// A zero is structurally malformed — the prior call site computed
/// `(0_u8 as usize).wrapping_sub(1) = usize::MAX`, which then
/// silently produced an empty `type_name` and a `res_id` with a zero
/// type-byte. Returning a `NonZeroU8` lets the consumer benefit from
/// typestate (no need to re-check downstream).
pub(crate) fn validate_type_id(raw: u8) -> Result<core::num::NonZeroU8, ApkError> {
    core::num::NonZeroU8::new(raw).ok_or(ApkError::ResourcesTypeIdZero)
}

/// A resolved resource value.
#[derive(Debug, Clone)]
pub enum ResourceValue {
    String(String),
    Reference(u32),
    Boolean(bool),
    Integer(u32),
    Bag(Vec<(u32, ResourceValue)>), // (parent/key, value)
    Other(u8, u32),                 // type, data
}

impl ResourceValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            ResourceValue::String(s) => Some(s.as_str()),
            _ => None,
        }
    }
}

/// A resolved resource entry, containing its key and values across configurations.
#[derive(Debug, Clone)]
pub struct ResourceEntry {
    /// Resource key name (e.g., "xml/network_security_config")
    pub key: String,
    /// Values indexed by their configuration.
    pub values: Vec<(ResTableConfig, ResourceValue)>,
}

impl ResourceEntry {
    /// Find the best value for this entry. Currently prefers the default config
    /// or the first available value.
    #[allow(clippy::indexing_slicing, reason = "indexes `self.values[0]` guarded by the `!self.values.is_empty()` check above; the empty case returns None before the index runs.")]
    pub fn best_value(&self) -> Option<&ResourceValue> {
        if self.values.is_empty() {
            return None;
        }
        // Prefer default config
        if let Some((_, v)) = self.values.iter().find(|(c, _)| c.is_default()) {
            return Some(v);
        }
        // Fallback to first
        Some(&self.values[0].1)
    }
}

/// String-id of the Info-severity Finding emitted when the ARSC
/// `ResTable_header::size` field disagrees with the actual input
/// byte length. Production AOSP `aapt`/`aapt2` always emits matching
/// values, so the Finding fires only on repackaged or adversarial ARSC
/// where the declared total-size anchor diverges from the
/// content-extraction boundary — the TARmageddon bug-class fingerprint.
pub const ARSC_TOTAL_SIZE_MISMATCH: &str = "ARSC_TOTAL_SIZE_MISMATCH";

/// String-id of the Critical-severity Finding emitted when `Apk::parse`
/// encounters a `resources.arsc` entry that fails to parse entirely
/// (the parser returns `Err` from `ResourceTable::append_parse` —
/// typically because the file is too short for any sensible parse or
/// the magic is not `RES_TABLE_TYPE`).
///
/// Without this Finding, ARSC parse errors only landed in
/// `apk.resource_parse_errors` (a structured Apk-level field). Audit
/// pipelines that scan `findings` but not `resource_parse_errors`
/// missed the signal — a channel-mismatch shape identical to the
/// pre-fix multi-root case (`AXML_MULTIPLE_ROOTS` channel closure) and
/// the pre-fix signing_info case (`MalformedCertEnvelope` channel
/// closure).
///
/// Threat model: a packer truncates `resources.arsc` (banking trojan
/// anti-static-analysis primitive — keeps DEX payload intact but
/// frustrates resource-table extraction). Prior behavior: droidsaw
/// emitted no finding for this; audit pipeline saw clean findings
/// list. Closure: every `Err` from `append_parse` now pushes this
/// Critical Finding alongside the structured `resource_parse_errors`
/// entry, surfacing the truncation/malformation at the primary audit
/// channel.
pub const ARSC_PARSE_FAILED: &str = "ARSC_PARSE_FAILED";

/// String-id of the Medium-severity Finding emitted when the ARSC
/// `ResTable_header::packageCount` field disagrees with the actual
/// count of `RES_TABLE_PACKAGE_TYPE` chunks observed during the walk.
/// An attacker can ship N packages with `packageCount = K < N` and
/// have droidsaw silently parse the extra K..N packages (later
/// packages override earlier same-id entries in
/// `ResourceTable::entries`) — the smuggling primitive this finding
/// addresses.
pub const ARSC_PACKAGE_COUNT_MISMATCH: &str = "ARSC_PACKAGE_COUNT_MISMATCH";

/// String-id of the Medium-severity Finding emitted once per `res_id`
/// when [`MAX_ARSC_CONFIGS_PER_RES_ID`] (Config, Value) pairs have
/// accumulated on a single `ResourceEntry`. Real Android resources
/// rarely exceed ~30 Config permutations; hitting 64 indicates an
/// adversarial ARSC permuting Configs to force resource-table
/// amplification. Further pushes for that res_id are dropped.
pub const ARSC_CONFIG_PERMUTATION_OVERFLOW: &str = "ARSC_CONFIG_PERMUTATION_OVERFLOW";

/// String-id of the High-severity Finding emitted once per parse when
/// cumulative `Σ values.len()` across all `ResourceEntry`s reaches
/// [`MAX_ARSC_TOTAL_VALUES`]. After this point the parser stops
/// consuming further `RES_TABLE_TYPE_TYPE` chunks: the rest of the
/// input is structurally pathological enough that resolving more
/// entries would amplify memory use without analyst value.
pub const ARSC_TOTAL_VALUES_OVERFLOW: &str = "ARSC_TOTAL_VALUES_OVERFLOW";

/// String-id of the Medium-severity Finding emitted when an ARSC chunk's
/// declared `header_size` is smaller than the minimum required to safely
/// read all fields for that chunk type. Production `aapt`/`aapt2` never
/// emits undersized headers; an adversarial `header_size = 4` on the
/// top-level RES_TABLE chunk causes the chunk-walk loop to re-parse the
/// `total_size` / `package_count` fields as a new chunk header — the
/// TARmageddon-class misparse this finding addresses. The malformed
/// chunk is skipped (tolerant-parse).
pub const ARSC_CHUNK_HEADER_SIZE_UNDERSIZED: &str = "ARSC_CHUNK_HEADER_SIZE_UNDERSIZED";

/// String-id of the Medium-severity Finding emitted when a
/// `RES_TABLE_TYPE` chunk declares a `header_size` that leaves fewer
/// than [`ResTableConfig::MIN_SIZE`] bytes for the embedded
/// `ResTable_config` (or that overflows the enclosing chunk's
/// `data.len()`). Without this Finding, the parser would silently
/// substitute [`ResTableConfig::default()`], collapsing per-locale
/// resource entries onto the default-config key — letting a packer
/// shadow localized strings with attacker-controlled values. With it,
/// the type chunk is skipped (tolerant-parse non-negotiable) and this
/// Finding fires with the declared config-region length so analysts
/// see the structural anomaly explicitly.
pub const ARSC_RESTABLECONFIG_TRUNCATED: &str = "ARSC_RESTABLECONFIG_TRUNCATED";

/// String-id of the Medium-severity Finding emitted when a
/// `RES_TABLE_TYPE` chunk declares `type_id = 0`. AOSP
/// `ResTable_type::id` is a 1-based index into the package's
/// `type_strings` pool; a zero is structurally malformed. Without this
/// Finding, the parser would compute
/// `(0_u8 as usize).wrapping_sub(1) = usize::MAX`,
/// `type_strings.get(usize::MAX)` returns `None`, and downstream
/// resource entries get keyed under a prefixless empty `type_name` —
/// a packer-friendly primitive to obscure resource lineage. With it,
/// the type chunk is skipped (tolerant-parse non-negotiable) and this
/// Finding fires so analysts see the structural anomaly.
pub const ARSC_RESOURCES_TYPE_ID_ZERO: &str = "ARSC_RESOURCES_TYPE_ID_ZERO";

/// String-id of the Medium-severity Finding emitted when a
/// `RES_TABLE_TYPE` chunk declares `flags` with reserved bits set
/// (anything outside `FLAG_SPARSE | FLAG_OFFSET16`). AOSP
/// `ResourceTypes.h` defines only these two layout bits; the rest of
/// the byte is MBZ. A non-zero reserved bit means the parser cannot
/// honor an unknown layout discipline — the chunk is skipped
/// (tolerant-parse non-negotiable) and this Finding fires so analysts
/// see the structural anomaly explicitly. Without the guard, a future
/// AOSP layout flag would silently mis-decode resources under the
/// current dense-or-sparse dispatch.
pub const ARSC_RESERVED_TYPE_FLAGS_SET: &str = "ARSC_RESERVED_TYPE_FLAGS_SET";

/// String-id of the Finding emitted when an ARSC chunk walk encounters a
/// chunk type droidsaw does not dispatch. The AOSP framework advances by the
/// declared `chunk_size` and skips chunk types it does not recognise; that
/// skip-by-size hides the chunk body from any tool that walks the table
/// without rejecting it. Strict tools (apktool/androguard) reject the unknown
/// type instead — the interpretation conflict this Finding surfaces (CWE-436).
///
/// Severity is calibrated by [`is_aosp_defined_chunk_type`]: a rare chunk type
/// defined by AOSP `ResourceTypes.h` but not dispatched here (LIBRARY 0x0203,
/// OVERLAYABLE 0x0204/0x0205, STAGED_ALIAS 0x0206) fires at [`Severity::Info`]
/// because its mere occurrence is the anomaly. A chunk type outside the
/// AOSP-defined set entirely fires at [`Severity::Medium`] — it is truly
/// unrecognised, the classic ignored-region smuggling primitive.
///
/// TYPE_SPEC 0x0202 is the one defined-but-undispatched type present in
/// essentially every package; it is handled identically by the framework and
/// by strict tools, so it is skipped (no Finding) rather than surfaced — a
/// presence-keyed Finding on it would fire on every APK with no power to
/// distinguish a smuggle from the universal benign case.
pub const ARSC_UNKNOWN_CHUNK_TYPE: &str = "ARSC_UNKNOWN_CHUNK_TYPE";

/// Cap on `(Config, Value)` pairs accumulated under a single `res_id`.
/// Real Android resources rarely exceed ~30 permutations across all
/// shipped locales / densities / orientations; 64 is a 2× headroom over
/// the production envelope. On cap-hit the parser drops further pushes
/// for that res_id and emits one [`ARSC_CONFIG_PERMUTATION_OVERFLOW`]
/// Finding per affected res_id.
pub const MAX_ARSC_CONFIGS_PER_RES_ID: usize = 64;

/// Cap on cumulative `(Config, Value)` pairs across all `ResourceEntry`s
/// during a single ARSC parse (or `append_parse` chain). 256 K covers
/// Android system resource tables (~30-50 K entries × 1-2 configs each)
/// with ~5× headroom; reaching it means the input is amplifying. On
/// cap-hit the parser stops consuming `RES_TABLE_TYPE_TYPE` chunks
/// and emits one [`ARSC_TOTAL_VALUES_OVERFLOW`] Finding for the parse.
pub const MAX_ARSC_TOTAL_VALUES: usize = 262_144;

/// Cap on per-parse [`ARSC_UNKNOWN_CHUNK_TYPE`] findings. A hostile ARSC can
/// pack its input with back-to-back 8-byte chunk headers (`input_len / 8` of
/// them); without this cap the findings vector would grow to ~`MAX_ENTRY_BYTES
/// / 8` entries, each heap-allocating two Strings. On cap-hit the emitter stops
/// pushing per-chunk findings and emits one summary Finding for the parse.
pub const MAX_ARSC_UNKNOWN_CHUNK_FINDINGS: usize = 256;

/// Per-parse mutable progress + cap state threaded through
/// [`parse_package`] → [`parse_type_chunk`]. Centralises the cap-hit
/// dedup (one Finding per affected res_id; one cumulative Finding per
/// parse) and the `halt_parse` short-circuit signal that bubbles back
/// up to stop the outer chunk loop.
struct ArscParseProgress<'a> {
    findings: &'a mut Vec<droidsaw_common::finding::Finding>,
    total_values: usize,
    halt_parse: bool,
    cumulative_announced: bool,
    per_res_id_announced: BTreeSet<u32>,
    unknown_chunk_count: usize,
    unknown_chunk_cap_announced: bool,
}

impl<'a> ArscParseProgress<'a> {
    fn new(
        findings: &'a mut Vec<droidsaw_common::finding::Finding>,
        seed_total: usize,
    ) -> Self {
        Self {
            findings,
            total_values: seed_total,
            halt_parse: false,
            cumulative_announced: false,
            per_res_id_announced: BTreeSet::new(),
            unknown_chunk_count: 0,
            unknown_chunk_cap_announced: false,
        }
    }

    fn announce_cumulative(&mut self) {
        if self.cumulative_announced {
            return;
        }
        self.cumulative_announced = true;
        self.findings.push(
            droidsaw_common::finding::Finding::new(
                ARSC_TOTAL_VALUES_OVERFLOW,
                droidsaw_common::finding::Layer::Apk,
                droidsaw_common::finding::Severity::High,
                format!(
                    "ARSC parse stopped at cumulative {MAX_ARSC_TOTAL_VALUES} (Config, Value) pairs (resource-amplification guard; further RES_TABLE_TYPE chunks ignored)"
                ),
            )
            .with_extra(format!("cap={MAX_ARSC_TOTAL_VALUES}")),
        );
    }

    fn announce_per_res_id(&mut self, res_id: u32) {
        if !self.per_res_id_announced.insert(res_id) {
            return;
        }
        self.findings.push(
            droidsaw_common::finding::Finding::new(
                ARSC_CONFIG_PERMUTATION_OVERFLOW,
                droidsaw_common::finding::Layer::Apk,
                droidsaw_common::finding::Severity::Medium,
                format!(
                    "ARSC res_id 0x{res_id:08x}: dropping further (Config, Value) pushes after {MAX_ARSC_CONFIGS_PER_RES_ID} accumulated (resource-amplification guard)"
                ),
            )
            .with_extra(format!("res_id={res_id};cap={MAX_ARSC_CONFIGS_PER_RES_ID}")),
        );
    }

    /// Emit an [`ARSC_UNKNOWN_CHUNK_TYPE`] Finding for an undispatched chunk.
    /// `walk` is `"outer"` (top-level `ResTable` walk) or `"inner"`
    /// (`parse_package` walk); `offset` is the chunk's offset within the walked
    /// region; `body_len` is `chunk_size - 8`. Severity is Info for
    /// AOSP-defined-but-undispatched types (e.g. TYPE_SPEC 0x0202), Medium for
    /// types outside the AOSP-defined set.
    fn announce_unknown_chunk(&mut self, walk: &str, ct: u16, offset: usize, body_len: usize) {
        if self.unknown_chunk_count >= MAX_ARSC_UNKNOWN_CHUNK_FINDINGS {
            if !self.unknown_chunk_cap_announced {
                self.unknown_chunk_cap_announced = true;
                self.findings.push(
                    droidsaw_common::finding::Finding::new(
                        ARSC_UNKNOWN_CHUNK_TYPE,
                        droidsaw_common::finding::Layer::Apk,
                        droidsaw_common::finding::Severity::Medium,
                        format!(
                            "ARSC unknown-chunk findings capped at {MAX_ARSC_UNKNOWN_CHUNK_FINDINGS} (chunk-amplification guard; further undispatched chunks suppressed)"
                        ),
                    )
                    .with_cwe(436)
                    .with_extra(format!("cap={MAX_ARSC_UNKNOWN_CHUNK_FINDINGS}")),
                );
            }
            return;
        }
        self.unknown_chunk_count = self.unknown_chunk_count.saturating_add(1);
        let severity = if is_aosp_defined_chunk_type(ct) {
            droidsaw_common::finding::Severity::Info
        } else {
            droidsaw_common::finding::Severity::Medium
        };
        self.findings.push(
            droidsaw_common::finding::Finding::new(
                ARSC_UNKNOWN_CHUNK_TYPE,
                droidsaw_common::finding::Layer::Apk,
                severity,
                format!(
                    "ARSC {walk} walk: undispatched chunk type 0x{ct:04x} at offset {offset}, body_len={body_len} (framework skips by chunk_size)"
                ),
            )
            .with_cwe(436)
            .with_extra(format!(
                "chunk_type=0x{ct:04x};offset={offset};body_len={body_len};walk={walk}"
            )),
        );
    }

    /// Push `(config, value)` onto `entry.values` honouring both caps.
    /// Sets `halt_parse` when the cumulative cap fires so the outer
    /// chunk loop can short-circuit.
    fn try_push(
        &mut self,
        entry: &mut ResourceEntry,
        res_id: u32,
        config: ResTableConfig,
        value: ResourceValue,
    ) {
        if self.total_values >= MAX_ARSC_TOTAL_VALUES {
            self.announce_cumulative();
            self.halt_parse = true;
            return;
        }
        if entry.values.len() >= MAX_ARSC_CONFIGS_PER_RES_ID {
            self.announce_per_res_id(res_id);
            return;
        }
        entry.values.push((config, value));
        self.total_values = self.total_values.saturating_add(1);
    }
}

/// Parsed resource table: maps resource IDs to resolved entries.
#[derive(Debug, Default)]
pub struct ResourceTable {
    /// Resource ID -> resolved entry
    entries: BTreeMap<u32, ResourceEntry>,
    /// Findings recorded during ARSC parse. Populated by both strict
    /// and lenient modes. Currently surfaces:
    /// * [`ARSC_TOTAL_SIZE_MISMATCH`] — declared `total_size` ≠ input length.
    /// * [`ARSC_PACKAGE_COUNT_MISMATCH`] — declared package count ≠ observed.
    ///
    /// Lenient-parse contract: parsing continues even when these
    /// Findings are emitted. Append-parse semantics: each call to
    /// [`Self::append_parse`] accumulates Findings.
    pub findings: Vec<droidsaw_common::finding::Finding>,
    /// Global string pool entries observed across every `RES_STRING_POOL`
    /// chunk parsed into this table — the same data that
    /// `parse_string_pool` produces. Each `append_parse` call extends
    /// this vector with the new file's pool. Read-only accessor for
    /// downstream string-search tools (e.g. `droidsaw strings`); the
    /// indices here are NOT stable resource-pool indices across splits
    /// (every split contributes its own pool sequentially) so callers
    /// must treat the vector as an opaque sequence.
    pub global_strings: Vec<String>,
}

/// Lightweight snapshot of a [`ResourceTable`] for `droidsaw_common::diag`
/// bundle dumps. The full table is unserializable as-is (`ResourceValue`
/// recurses via `Bag`, `entries` is private) and a split-APK merge can
/// push hundreds of thousands of entries — the summary reports structural
/// counts instead.
#[derive(serde::Serialize)]
pub(crate) struct ResourceTableSummary {
    pub entry_count: usize,
    pub package_count: usize,
    pub type_id_count: usize,
}

impl From<&ResourceTable> for ResourceTableSummary {
    fn from(t: &ResourceTable) -> Self {
        let mut packages = std::collections::BTreeSet::new();
        let mut types = std::collections::BTreeSet::new();
        for id in t.entries.keys() {
            packages.insert((*id >> 24) as u8);
            types.insert(((*id >> 16) & 0xff) as u8);
        }
        Self {
            entry_count: t.entries.len(),
            package_count: packages.len(),
            type_id_count: types.len(),
        }
    }
}

impl ResourceTable {
    /// Parse a resources.arsc file and merge it into this table.
    ///
    /// Strict mode: unknown chunk types inside the ResTable produce a
    /// typed `Err`. Use [`ResourceTable::append_parse_with_config`] to
    /// opt into lenient mode.
    pub fn append_parse(&mut self, data: &[u8]) -> crate::error::Result<()> {
        self.append_parse_with_config(data, &crate::config::ParseConfig::strict())
    }

    /// Parse a resources.arsc file and merge it into this table with an
    /// explicit [`crate::config::ParseConfig`].
    pub fn append_parse_with_config(
        &mut self,
        data: &[u8],
        cfg: &crate::config::ParseConfig,
    ) -> crate::error::Result<()> {
        self.append_parse_inner(data, cfg)
            .map_err(|source| crate::error::ApkError::ParseFailed {
                layer: crate::error::ParseLayer::Arsc,
                source,
            })
    }

    // WHY: chunk-walk loop where every `data[pos..chunk_end]` /
    // `data[pos..hdr_end]` slice is preceded by a checked_add overflow
    #[allow(clippy::indexing_slicing, reason = "chunk-walk loop where every `data[pos..chunk_end]` / `data[pos..hdr_end]` slice is preceded by a checked_add overflow guard followed by `chunk_end > data.len() { break }` / `hdr_end > data.len() { break }` bounds check. The empty-values index `entry.values[0]` is gated by `!entry.values.is_empty()`. ARSC parser idiom: header-then-bounds-then-slice; every site in this fn body follows it.")]
    fn append_parse_inner(
        &mut self,
        data: &[u8],
        cfg: &crate::config::ParseConfig,
    ) -> anyhow::Result<()> {
        if data.len() < 12 {
            anyhow::bail!("resources.arsc too short");
        }

        let chunk_type = u16_le(data, 0)?;
        if chunk_type != RES_TABLE_TYPE {
            anyhow::bail!("not a resource table (type: 0x{chunk_type:04x})");
        }

        let header_size = u16_le(data, 2)? as usize;

        // Anchor-discipline: validate header_size before using it as the
        // chunk-walk cursor. An adversarial header_size < 12 makes `pos`
        // land inside the header itself; the loop then re-parses total_size
        // and package_count bytes as a child-chunk header — silent misparse,
        // empty table emitted. Emit a Medium finding and bail: the top-level
        // table header is unrecoverable (no outer loop to skip-and-continue).
        if header_size < ARSC_MIN_HEADER_SIZE_TABLE {
            self.findings.push(
                droidsaw_common::finding::Finding::new(
                    ARSC_CHUNK_HEADER_SIZE_UNDERSIZED,
                    droidsaw_common::finding::Layer::Apk,
                    droidsaw_common::finding::Severity::Medium,
                    format!(
                        "ARSC RES_TABLE header_size={header_size} < minimum {ARSC_MIN_HEADER_SIZE_TABLE}; table unparseable"
                    ),
                )
                .with_extra(format!(
                    "chunk_type=0x0002;declared={header_size};minimum={ARSC_MIN_HEADER_SIZE_TABLE}"
                )),
            );
            return Ok(());
        }

        let total_size = u64::from(u32_le(data, 4)?);
        let declared_package_count = u32_le(data, 8)?;

        // TARmageddon-shape anchor-discipline: declared `total_size`
        // is one anchor for the table's logical extent; `data.len()`
        // is the other (used for stream advancement). Production
        // aapt/aapt2 always emits matching values; mismatch is the
        // bug-class fingerprint. Emit a Finding and continue —
        // lenient-parse non-negotiable.
        if total_size != data.len() as u64 {
            self.findings.push(
                droidsaw_common::finding::Finding::new(
                    ARSC_TOTAL_SIZE_MISMATCH,
                    droidsaw_common::finding::Layer::Apk,
                    droidsaw_common::finding::Severity::Info,
                    format!(
                        "ARSC ResTable_header declared total_size={total_size}, input is {} bytes",
                        data.len()
                    ),
                )
                .with_extra(format!("declared={total_size};observed={}", data.len())),
            );
        }

        // Track actual RES_TABLE_PACKAGE_TYPE chunks observed during the
        // walk for the post-loop package_count cross-validation.
        let mut actual_package_count: u32 = 0;

        // Global string pool (value strings referenced by entries)
        let mut global_strings: Vec<String> = Vec::new();

        // Seed the parse-progress cumulative counter with whatever entries
        // had already accumulated via prior `append_parse` calls so multi-
        // input attacker splits can't bypass the cap by chunking input
        // across ARSC files. The sum is bounded by past caps.
        let seed_total: usize = self
            .entries
            .values()
            .map(|e| e.values.len())
            .sum();
        let mut progress = ArscParseProgress::new(&mut self.findings, seed_total);

        // Parse chunks after the ResTable header
        let mut pos: usize = header_size;
        loop {
            let hdr_end = pos.checked_add(8).ok_or_else(|| {
                anyhow::anyhow!("arsc: arithmetic overflow at chunk-header end (pos + 8)")
            })?;
            if hdr_end > data.len() {
                break;
            }
            let hdr = &data[pos..hdr_end];
            let ct = u16_le(hdr, 0)?;
            let chunk_size = u32_le(hdr, 4)? as usize;
            let chunk_end = pos.checked_add(chunk_size).ok_or_else(|| {
                anyhow::anyhow!("arsc: arithmetic overflow at chunk end (pos + chunk_size)")
            })?;
            if chunk_size < 8 || chunk_end > data.len() {
                break;
            }

            match ct {
                RES_STRING_POOL_TYPE => {
                    if global_strings.is_empty() {
                        global_strings = parse_string_pool(&data[pos..chunk_end])?;
                        // Retain on the table so downstream tools
                        // (`droidsaw strings`) can search the pool
                        // without re-parsing the arsc bytes. Each split
                        // contributes its own pool, append-style.
                        self.global_strings.extend(global_strings.iter().cloned());
                    }
                }
                RES_TABLE_PACKAGE_TYPE => {
                    actual_package_count = actual_package_count.saturating_add(1);
                    parse_package(
                        &data[pos..chunk_end],
                        &global_strings,
                        &mut self.entries,
                        &mut progress,
                    )?;
                    if progress.halt_parse {
                        // Cumulative cap fired during this package; stop
                        // consuming further chunks in the outer ResTable
                        // loop. The Finding has already been pushed.
                        break;
                    }
                }
                _ if cfg.lenient_unknown_chunks => {
                    // Lenient mode: the AOSP framework would skip this chunk by
                    // its declared `chunk_size`, hiding the body. Emit a Finding
                    // rather than skipping silently, then advance past it.
                    progress.announce_unknown_chunk(
                        "outer",
                        ct,
                        pos,
                        chunk_size.saturating_sub(8),
                    );
                }
                _ => {
                    anyhow::bail!(
                        "unknown ARSC chunk type: 0x{ct:04x} at offset {pos} \
                         (strict mode; pass ParseConfig::lenient to skip)"
                    );
                }
            }

            pos = chunk_end;
        }

        // Post-walk package-count cross-validation. An attacker that
        // declares `package_count = K` but ships N > K packages
        // smuggles the extra packages into `self.entries` (later
        // packages override earlier same-id entries silently). AOSP
        // production ARSC always emits matching values (corpus 0/302).
        if declared_package_count != actual_package_count {
            self.findings.push(
                droidsaw_common::finding::Finding::new(
                    ARSC_PACKAGE_COUNT_MISMATCH,
                    droidsaw_common::finding::Layer::Apk,
                    droidsaw_common::finding::Severity::Medium,
                    format!(
                        "ARSC ResTable_header declared packageCount={declared_package_count}, observed {actual_package_count} RES_TABLE_PACKAGE chunks"
                    ),
                )
                .with_extra(format!(
                    "declared={declared_package_count};actual={actual_package_count}"
                )),
            );
        }

        droidsaw_common::diag::stage_dump("arsc", &ResourceTableSummary::from(&*self));
        Ok(())
    }

    /// Parse a single resources.arsc file.
    ///
    /// Strict mode (see [`ResourceTable::parse_with_config`] for the
    /// lenient variant).
    pub fn parse(data: &[u8]) -> crate::error::Result<Self> {
        Self::parse_with_config(data, &crate::config::ParseConfig::strict())
    }

    /// Extract an [`crate::resources_oracle::ArscParseShape`] from the
    /// production-parsed table for differential comparison against the
    /// naive oracle's `naive_parse_arsc`.
    ///
    /// Lives behind `#[cfg(any(test, kani, fuzzing))]` because the oracle
    /// module is test/fuzz-only and the shape type is not exported in
    /// release builds.
    #[cfg(any(test, kani, fuzzing))]
    pub fn to_shape(&self) -> crate::resources_oracle::ArscParseShape {
        let entry_count =
            u32::try_from(self.entries.len()).unwrap_or(u32::MAX);
        let mut packages = std::collections::BTreeSet::new();
        let mut types = std::collections::BTreeSet::new();
        let mut first_pkg: Option<u8> = None;
        for id in self.entries.keys() {
            #[allow(clippy::cast_possible_truncation, reason = "PROOF: u32>>24 yields a u8 by construction")]
            let pkg = (*id >> 24) as u8;
            #[allow(clippy::cast_possible_truncation, reason = "PROOF: byte mask yields u8")]
            let ty = ((*id >> 16) & 0xff) as u8;
            packages.insert(pkg);
            types.insert(ty);
            if first_pkg.is_none() {
                first_pkg = Some(pkg);
            }
        }
        crate::resources_oracle::ArscParseShape {
            entry_count,
            package_count: u32::try_from(packages.len()).unwrap_or(u32::MAX),
            type_id_count: u32::try_from(types.len()).unwrap_or(u32::MAX),
            first_package_id: first_pkg,
        }
    }

    /// Parse a single resources.arsc file with an explicit
    /// [`crate::config::ParseConfig`].
    pub fn parse_with_config(
        data: &[u8],
        cfg: &crate::config::ParseConfig,
    ) -> crate::error::Result<Self> {
        let mut table = Self::default();
        table.append_parse_with_config(data, cfg)?;
        Ok(table)
    }

    /// Look up a resource ID, returning the entry if known.
    pub fn get(&self, res_id: u32) -> Option<&ResourceEntry> {
        self.entries.get(&res_id)
    }

    /// Resolve a resource ID to its best human-readable name.
    pub fn resolve(&self, res_id: u32) -> Option<&str> {
        self.entries.get(&res_id).map(|e| e.key.as_str())
    }

    /// Resolve a string that might be a resource reference (`@0x7f...`).
    pub fn resolve_or_passthrough<'a>(&'a self, value: &'a str) -> &'a str {
        if let Some(hex) = value.strip_prefix("@0x")
            && let Ok(id) = u32::from_str_radix(hex, 16)
            && let Some(resolved) = self.resolve(id)
        {
            return resolved;
        }
        value
    }

    /// Resolve a string resource to its best terminal value.
    pub fn resolve_value_or_passthrough<'a>(&'a self, value: &'a str) -> &'a str {
        if let Some(hex) = value.strip_prefix("@0x")
            && let Ok(id) = u32::from_str_radix(hex, 16)
            && let Some(resolved) = self.resolve_value(id)
        {
            return resolved;
        }
        value
    }

    /// Number of resolved entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Iterate (resource_id, entry) pairs in id-sorted order.
    pub fn iter(&self) -> impl Iterator<Item = (u32, &ResourceEntry)> {
        self.entries.iter().map(|(id, e)| (*id, e))
    }

    /// Whether the table is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Insert an entry manually (mostly for tests).
    pub fn insert(&mut self, res_id: u32, entry: ResourceEntry) {
        self.entries.insert(res_id, entry);
    }

    /// Look up a resource string by its symbolic key name (e.g.
    /// `"google_api_key"`), scanning all entries. Returns the first
    /// matching entry's best string value.
    ///
    /// Matches entries whose key is either the bare name (`foo`) or
    /// the fully-qualified `"string/foo"` form. AAPT-compiled arsc
    /// stores entries with the `type/name` prefix, so callers that
    /// pass a bare name will still hit the expected row.
    ///
    /// Used by the Firebase project extractor (M.1) to recover the
    /// constants that the Firebase Gradle plugin inlines into
    /// `res/values/values.xml` at build time.
    pub fn find_string_by_key(&self, key: &str) -> Option<&str> {
        let qualified = format!("string/{}", key);
        self.entries
            .values()
            .find(|e| e.key == key || e.key == qualified)
            .and_then(|e| e.best_value())
            .and_then(|v| v.as_str())
    }

    /// Resolve a resource ID to its string value, following TYPE_REFERENCE chains.
    pub fn resolve_value(&self, res_id: u32) -> Option<&str> {
        let mut id = res_id;
        for _ in 0..8 {
            let entry = self.entries.get(&id)?;
            let val = entry.best_value()?;
            match val {
                ResourceValue::String(s) => return Some(s.as_str()),
                ResourceValue::Reference(ref_id) => id = *ref_id,
                _ => return None,
            }
        }
        None
    }

    /// Find resource references in a list of strings that cannot be resolved.
    pub fn unresolved_refs<'a>(&self, values: impl Iterator<Item = &'a str>) -> Vec<u32> {
        let mut out = Vec::new();
        for v in values {
            if let Some(hex) = v.strip_prefix("@0x")
                && let Ok(id) = u32::from_str_radix(hex, 16)
                && self.resolve(id).is_none()
            {
                out.push(id);
            }
        }
        out
    }

    /// Audit the table for "Resource Shadowing" where an ID has multiple values across
    /// configurations that may indicate a policy split.
    ///
    /// Returns a list of (resource_id, key, detail) for divergent entries.
    // WHY: `entry.values[0]` index gated by the `entry.values.len() < 2`
    // skip-continue above (so the loop body only runs when `len >= 2`).
    #[allow(clippy::indexing_slicing, reason = "`entry.values[0]` index gated by the `entry.values.len() < 2` skip-continue above (so the loop body only runs when `len >= 2`).")]
    pub fn detect_shadowing(&self) -> Vec<(u32, String, String)> {
        let mut findings = Vec::new();
        for (&id, entry) in &self.entries {
            if entry.values.len() < 2 {
                continue;
            }

            // For security-sensitive resources, any divergence is interesting.
            let is_sensitive = entry.key.contains("network_security_config")
                || entry.key.contains("debug")
                || entry.key.contains("trust");

            // Check if values actually differ (ignoring the config itself for now)
            let first_val = &entry.values[0].1;
            let divergent = entry
                .values
                .iter()
                .skip(1)
                .any(|(_, v)| !values_equal(first_val, v));

            if divergent && is_sensitive {
                findings.push((
                    id,
                    entry.key.clone(),
                    format!(
                        "Resource shadowing: {} different values across {} configs",
                        entry.values.len(),
                        entry.values.len()
                    ),
                ));
            }
        }
        findings
    }
}

fn values_equal(a: &ResourceValue, b: &ResourceValue) -> bool {
    match (a, b) {
        (ResourceValue::String(s1), ResourceValue::String(s2)) => s1 == s2,
        (ResourceValue::Reference(r1), ResourceValue::Reference(r2)) => r1 == r2,
        (ResourceValue::Boolean(b1), ResourceValue::Boolean(b2)) => b1 == b2,
        (ResourceValue::Integer(i1), ResourceValue::Integer(i2)) => i1 == i2,
        (ResourceValue::Other(t1, d1), ResourceValue::Other(t2, d2)) => t1 == t2 && d1 == d2,
        _ => false,
    }
}

/// Parse a package chunk, extracting resource entries.
///
/// Returns `Err` only on adversarial bound-exceed conditions propagated
/// from `parse_string_pool` / `parse_type_chunk`. Malformed-but-benign
/// inputs (truncated header fields, OOB offsets) still fall through
/// the pre-existing graceful-skip contract as `return Ok(())` with
/// whatever entries had been resolved before the malformed region.
// WHY: per-package ARSC chunk walk. Same header-then-bounds-then-slice
// idiom as `append_parse_inner`: `data[type_strings_offset..ts_hdr_end]`,
// `data[type_strings_offset..ts_chunk_end]`, `data[key_strings_offset..ks_hdr_end]`,
// `data[key_strings_offset..ks_chunk_end]`, `data[pos..hdr_end]`,
// `data[pos..chunk_end]` are each preceded by their respective
// `*_end > data.len() { return Ok(()); }` (or `break`) bounds check.
#[allow(clippy::indexing_slicing, reason = "per-package ARSC chunk walk. Same header-then-bounds-then-slice idiom as `append_parse_inner`: `data[type_strings_offset..ts_hdr_end]`, `data[type_strings_offset..ts_chunk_end]`, `data[key_strings_offset..ks_hdr_end]`, `data[key_strings_offset..ks_chunk_end]`, `data[pos..hdr_end]`, `data[pos..chunk_end]` are each preceded by their respective `*_end > data.len() { return Ok(()); }` (or `break`) bounds check.")]
fn parse_package(
    data: &[u8],
    global_strings: &[String],
    entries: &mut BTreeMap<u32, ResourceEntry>,
    progress: &mut ArscParseProgress<'_>,
) -> anyhow::Result<()> {
    if data.len() < 284 {
        return Ok(());
    }

    let Ok(header_size) = u16_le(data, 2).map(|v| v as usize) else {
        return Ok(());
    };

    // Anchor-discipline: validate header_size before using it as the inner
    // chunk-walk cursor. header_size < ARSC_MIN_HEADER_SIZE_PACKAGE means the
    // cursor would start inside (or before the end of) the package header
    // itself, re-parsing header fields as child-chunk headers. Emit a Medium
    // finding and skip this package (tolerant-parse: other packages may still
    // be well-formed).
    if header_size < ARSC_MIN_HEADER_SIZE_PACKAGE {
        progress.findings.push(
            droidsaw_common::finding::Finding::new(
                ARSC_CHUNK_HEADER_SIZE_UNDERSIZED,
                droidsaw_common::finding::Layer::Apk,
                droidsaw_common::finding::Severity::Medium,
                format!(
                    "ARSC RES_TABLE_PACKAGE header_size={header_size} < minimum {ARSC_MIN_HEADER_SIZE_PACKAGE}; package skipped"
                ),
            )
            .with_extra(format!(
                "chunk_type=0x0200;declared={header_size};minimum={ARSC_MIN_HEADER_SIZE_PACKAGE}"
            )),
        );
        return Ok(());
    }

    let Ok(package_id) = u32_le(data, 8) else {
        return Ok(());
    };
    let Ok(type_strings_offset) = u32_le(data, 268).map(|v| v as usize) else {
        return Ok(());
    };
    let Ok(key_strings_offset) = u32_le(data, 276).map(|v| v as usize) else {
        return Ok(());
    };

    let mut type_strings: Vec<String> = Vec::new();
    let mut key_strings: Vec<String> = Vec::new();

    if type_strings_offset > 0
        && let Some(ts_hdr_end) = type_strings_offset.checked_add(8)
        && ts_hdr_end <= data.len()
    {
        let ts_hdr = &data[type_strings_offset..ts_hdr_end];
        let Ok(chunk_size) = u32_le(ts_hdr, 4).map(|v| v as usize) else {
            return Ok(());
        };
        let Some(ts_chunk_end) = type_strings_offset.checked_add(chunk_size) else {
            anyhow::bail!("arsc: arithmetic overflow at type_strings chunk end");
        };
        if ts_chunk_end <= data.len() {
            type_strings = parse_string_pool(&data[type_strings_offset..ts_chunk_end])?;
        }
    }

    if key_strings_offset > 0
        && let Some(ks_hdr_end) = key_strings_offset.checked_add(8)
        && ks_hdr_end <= data.len()
    {
        let ks_hdr = &data[key_strings_offset..ks_hdr_end];
        let Ok(chunk_size) = u32_le(ks_hdr, 4).map(|v| v as usize) else {
            return Ok(());
        };
        let Some(ks_chunk_end) = key_strings_offset.checked_add(chunk_size) else {
            anyhow::bail!("arsc: arithmetic overflow at key_strings chunk end");
        };
        if ks_chunk_end <= data.len() {
            key_strings = parse_string_pool(&data[key_strings_offset..ks_chunk_end])?;
        }
    }

    let mut pos: usize = header_size;
    loop {
        let Some(hdr_end) = pos.checked_add(8) else {
            anyhow::bail!("arsc: arithmetic overflow at package chunk-header end");
        };
        if hdr_end > data.len() {
            break;
        }
        let hdr = &data[pos..hdr_end];
        let Ok(ct) = u16_le(hdr, 0) else {
            break;
        };
        let Ok(chunk_size) = u32_le(hdr, 4).map(|v| v as usize) else {
            break;
        };
        let Some(chunk_end) = pos.checked_add(chunk_size) else {
            anyhow::bail!("arsc: arithmetic overflow at package chunk end (pos + chunk_size)");
        };
        if chunk_size < 8 || chunk_end > data.len() {
            break;
        }

        if ct == RES_TABLE_TYPE_TYPE {
            parse_type_chunk(
                &data[pos..chunk_end],
                package_id,
                global_strings,
                &type_strings,
                &key_strings,
                entries,
                progress,
            )?;
            if progress.halt_parse {
                // Cumulative cap fired inside this type chunk; stop
                // consuming further chunks in this package. The caller
                // (`append_parse_inner`) also short-circuits its outer
                // loop.
                break;
            }
        } else if ct != RES_STRING_POOL_TYPE && ct != RES_TABLE_TYPE_SPEC_TYPE {
            // This inner walk dispatches only RES_TABLE_TYPE_TYPE. Two chunk
            // types are expected here and skipped without a Finding:
            //   - RES_STRING_POOL_TYPE: the type_strings/key_strings pools were
            //     already read above via the package-header offsets and
            //     re-appear in the child region.
            //   - RES_TABLE_TYPE_SPEC_TYPE: present in essentially every package
            //     and handled identically by the framework and by strict tools
            //     (apktool/androguard), so an undispatched TYPE_SPEC is not an
            //     interpretation conflict. A Finding keyed on its presence keys
            //     on chunk-type membership, not on a body anomaly, so it cannot
            //     distinguish a smuggle from the universal benign case — it
            //     would fire on every APK with no discriminating power.
            // Any other type is skipped by chunk_size like the framework does;
            // emit a Finding so the hidden body is not silent. AOSP-defined but
            // rare types (LIBRARY/OVERLAYABLE/STAGED_ALIAS) still surface at Info
            // because their occurrence is itself the anomaly.
            progress.announce_unknown_chunk("inner", ct, pos, chunk_size.saturating_sub(8));
        }

        pos = chunk_end;
    }

    Ok(())
}

/// Parse a Type chunk to extract resource entries.
///
/// Returns `Err` on adversarial `count` fields that would drive a
/// `Vec::with_capacity` allocation bigger than the chunk can
/// physically hold (see `bound_count` call on the FLAG_COMPLEX bag
/// path below). Malformed-but-benign conditions stay on the
/// pre-existing `return Ok(())` / `break` graceful paths.
// WHY: `data[8]` and `data[20..header_size]` slice accesses preceded
// by `data.len() < ARSC_TYPE_CHUNK_HEADER_MIN_SIZE` length guard at
// the top of the fn body. ARSC type-chunk headers are spec-fixed at
// ≥24 bytes; the guard rejects shorter inputs before any byte read.
#[allow(clippy::too_many_arguments, clippy::indexing_slicing, reason = "`data[8]` and `data[20..header_size]` slice accesses preceded by `data.len() < ARSC_TYPE_CHUNK_HEADER_MIN_SIZE` length guard at the top of the fn body. ARSC type-chunk headers are spec-fixed at ≥24 bytes; the guard rejects shorter inputs before any byte read.")]
fn parse_type_chunk(
    data: &[u8],
    package_id: u32,
    global_strings: &[String],
    type_strings: &[String],
    key_strings: &[String],
    entries: &mut BTreeMap<u32, ResourceEntry>,
    progress: &mut ArscParseProgress<'_>,
) -> anyhow::Result<()> {
    if data.len() < 20 {
        return Ok(());
    }

    let Ok(header_size) = u16_le(data, 2).map(|v| v as usize) else {
        return Ok(());
    };

    // Anchor-discipline: reject header_size values that are too small to
    // safely read the mandatory fields at offsets 8..20. An undersized
    // header_size also causes entries_start < header_size (the guard below)
    // to fire first, but that guard is silent. Emit a typed Finding here
    // so analysts see the structural anomaly explicitly.
    if header_size < ARSC_MIN_HEADER_SIZE_TYPE {
        progress.findings.push(
            droidsaw_common::finding::Finding::new(
                ARSC_CHUNK_HEADER_SIZE_UNDERSIZED,
                droidsaw_common::finding::Layer::Apk,
                droidsaw_common::finding::Severity::Medium,
                format!(
                    "ARSC RES_TABLE_TYPE header_size={header_size} < minimum {ARSC_MIN_HEADER_SIZE_TYPE}; type chunk skipped"
                ),
            )
            .with_extra(format!(
                "chunk_type=0x0201;declared={header_size};minimum={ARSC_MIN_HEADER_SIZE_TYPE}"
            )),
        );
        return Ok(());
    }

    // Read `flags` byte at offset 9 and reject any reserved bit. The
    // 20-byte minimum-header guard above ensures `data[9]` is reachable.
    // AOSP `ResourceTypes.h` defines only `FLAG_SPARSE=0x01` and
    // `FLAG_OFFSET16=0x02`; any other bit set means the layout is not
    // one droidsaw knows how to walk. Record-and-skip with a typed
    // Finding rather than promote to a hard error, mirroring the
    // tolerant-parse pattern used by the type_id=0 / config-truncated
    // arms below.
    let flags = match data.get(9).copied() {
        Some(f) => f,
        None => {
            // Unreachable under the 20-byte guard above; defensive.
            return Ok(());
        }
    };
    if flags & !FLAGS_KNOWN_MASK != 0 {
        progress.findings.push(
            droidsaw_common::finding::Finding::new(
                ARSC_RESERVED_TYPE_FLAGS_SET,
                droidsaw_common::finding::Layer::Apk,
                droidsaw_common::finding::Severity::Medium,
                format!(
                    "ARSC RES_TABLE_TYPE chunk declared reserved flags bits set (observed=0x{flags:02X}, allowed=0x{FLAGS_KNOWN_MASK:02X}); type chunk skipped"
                ),
            )
            .with_extra(format!(
                "chunk_type=0x0201;observed_flags=0x{flags:02X};allowed_mask=0x{FLAGS_KNOWN_MASK:02X};data_len={data_len}",
                data_len = data.len(),
            )),
        );
        return Ok(());
    }
    let is_sparse = flags & FLAG_SPARSE != 0;
    let is_offset16 = flags & FLAG_OFFSET16 != 0;

    // Reject type_id = 0 at the parse boundary. AOSP `ResTable_type::id`
    // is 1-based; without the guard the prefix-resolution at `type_strings.get(
    // (type_id as usize).wrapping_sub(1))` underflowed to `usize::MAX`
    // and silently produced an empty `type_name`, letting a packer
    // collide resource families under a prefixless empty key.
    let type_id = match validate_type_id(data[8]) {
        Ok(t) => t.get(),
        Err(_) => {
            progress.findings.push(
                droidsaw_common::finding::Finding::new(
                    ARSC_RESOURCES_TYPE_ID_ZERO,
                    droidsaw_common::finding::Layer::Apk,
                    droidsaw_common::finding::Severity::Medium,
                    "ARSC RES_TABLE_TYPE chunk declared type_id = 0; type chunk skipped"
                        .to_string(),
                )
                .with_extra(format!(
                    "chunk_type=0x0201;type_id=0;data_len={data_len}",
                    data_len = data.len(),
                )),
            );
            return Ok(());
        }
    };
    let Ok(entry_count) = u32_le(data, 12).map(|v| v as usize) else {
        return Ok(());
    };
    let Ok(entries_start) = u32_le(data, 16).map(|v| v as usize) else {
        return Ok(());
    };

    // Parse config (starts at offset 20). Guard header_size ≤ data.len()
    // before slicing — an adversarial chunk header can declare a
    // header_size larger than the enclosing slice without triggering the
    // earlier `u16_le` range check. If the declared config region is
    // shorter than the 28-byte spec minimum or overflows the chunk
    // length, emit ARSC_RESTABLECONFIG_TRUNCATED and skip the chunk:
    // the prior silent `ResTableConfig::default()` fallback collapsed
    // per-locale entries onto the default-config key.
    let config_region_len = header_size.saturating_sub(20);
    if config_region_len < ResTableConfig::MIN_SIZE || header_size > data.len() {
        progress.findings.push(
            droidsaw_common::finding::Finding::new(
                ARSC_RESTABLECONFIG_TRUNCATED,
                droidsaw_common::finding::Layer::Apk,
                droidsaw_common::finding::Severity::Medium,
                format!(
                    "ARSC RES_TABLE_TYPE config region length={config_region_len} < minimum {min}; type chunk skipped",
                    min = ResTableConfig::MIN_SIZE,
                ),
            )
            .with_extra(format!(
                "chunk_type=0x0201;header_size={header_size};declared_size={config_region_len};minimum={min};data_len={data_len}",
                min = ResTableConfig::MIN_SIZE,
                data_len = data.len(),
            )),
        );
        return Ok(());
    }
    let parsed = ResTableConfig::parse(&data[20..header_size]);
    // Structurally unreachable: the guard above proves the slice
    // length equals `header_size - 20 >= 28 = MIN_SIZE`, so `parse`
    // cannot return `ResTableConfigTruncated` from this call site.
    // The `debug_assert!` is the loud gauge in debug builds — a
    // future regression that weakens the guard surfaces here
    // immediately rather than collapsing silently through
    // `unwrap_or_default()`.
    debug_assert!(
        parsed.is_ok(),
        "config_region_len >= MIN_SIZE guard above must rule out parse Err",
    );
    let config = parsed.unwrap_or_default();

    if entries_start > data.len() || entries_start < header_size {
        return Ok(());
    }

    let type_name = type_strings
        .get((type_id as usize).wrapping_sub(1))
        .map(|s| s.as_str())
        .unwrap_or("");

    // Dispatch on `flags` to read the entry-offset table:
    //   * dense + u32  (flags=0):    stride 4 bytes; sentinel 0xFFFFFFFF; entry_idx = loop index.
    //   * dense + u16  (FLAG_OFFSET16): stride 2 bytes; sentinel 0xFFFF; offset *= 4; entry_idx = loop index.
    //   * sparse       (FLAG_SPARSE):  stride 4 bytes per (idx:u16, offset_div_4:u16) pair;
    //                                  no sentinel; offset *= 4; entry_idx = pair.idx.
    //   * sparse|u16   (FLAG_SPARSE|FLAG_OFFSET16): same as sparse; FLAG_OFFSET16 is structurally
    //                                  redundant when FLAG_SPARSE is set (sparse pairs already
    //                                  store offset_div_4 in u16). AOSP treats them orthogonally
    //                                  but the runtime walk is identical.
    let table_stride: usize = if is_sparse || !is_offset16 { 4 } else { 2 };
    for i in 0..entry_count {
        // `header_size + i * table_stride`: i ≤ entry_count is loop-bounded
        // but entry_count is attacker-derived; checked_mul + checked_add
        // catch 32-bit overflow.
        let Some(stride) = i.checked_mul(table_stride).and_then(|s| header_size.checked_add(s))
        else {
            break;
        };
        let offset_pos = stride;
        // `offset_pos + table_stride > entries_start` compares against the
        // application-level entries_start bound, not data.len(); slice_at
        // can't replace it. Use checked_add to catch overflow on 32-bit.
        let Some(offset_end) = offset_pos.checked_add(table_stride) else {
            break;
        };
        if offset_end > entries_start {
            break;
        }

        let (entry_idx, entry_offset): (u32, usize) = if is_sparse {
            // Sparse pair: (idx:u16, offset_div_4:u16). No sentinel —
            // entries not in the pair list are simply absent.
            let Ok(pair_idx) = u16_le(data, offset_pos) else {
                break;
            };
            let Ok(pair_off_div_4) = u16_le(data, offset_pos.saturating_add(2)) else {
                break;
            };
            let Some(byte_off) = usize::from(pair_off_div_4).checked_mul(4) else {
                break;
            };
            (u32::from(pair_idx), byte_off)
        } else if is_offset16 {
            // Dense u16 offset_div_4. Sentinel 0xFFFF means absent entry.
            let Ok(off16) = u16_le(data, offset_pos) else {
                break;
            };
            if off16 == 0xFFFF {
                continue;
            }
            let Some(byte_off) = usize::from(off16).checked_mul(4) else {
                break;
            };
            #[allow(clippy::as_conversions, reason = "PROOF: loop counter i is u32-sized by construction (`for i in 0..entry_count` where entry_count was read as u32 via u32_le).")]
            let idx_u32 = i as u32;
            (idx_u32, byte_off)
        } else {
            // Dense u32 offset. Sentinel 0xFFFFFFFF means absent entry.
            let Ok(off32) = u32_le(data, offset_pos) else {
                break;
            };
            if off32 == 0xFFFFFFFF {
                continue;
            }
            #[allow(clippy::as_conversions, reason = "PROOF: loop counter i is u32-sized by construction (`for i in 0..entry_count` where entry_count was read as u32 via u32_le).")]
            let idx_u32 = i as u32;
            (idx_u32, off32 as usize)
        };

        // `entries_start + entry_offset` adds attacker-controlled u32.
        let Some(entry_pos) = entries_start.checked_add(entry_offset) else {
            break;
        };
        let Ok(entry_hdr) = crate::guard::slice_at(
            data,
            entry_pos,
            8,
            crate::error::ParseLayer::Arsc,
            "arsc entry header",
        ) else {
            continue;
        };

        let res_id = (package_id << 24) | (u32::from(type_id) << 16) | entry_idx;

        let Ok(entry_size) = u16_le(entry_hdr, 0).map(|v| v as usize) else {
            break;
        };
        let Ok(entry_flags) = u16_le(entry_hdr, 2) else {
            break;
        };
        let Ok(key_idx) = u32_le(entry_hdr, 4).map(|v| v as usize) else {
            break;
        };

        let key_name = key_strings.get(key_idx).map(|s| s.as_str()).unwrap_or("");
        let key = if !type_name.is_empty() && !key_name.is_empty() {
            format!("{type_name}/{key_name}")
        } else if !key_name.is_empty() {
            key_name.to_string()
        } else {
            continue;
        };

        // FLAG_COMPLEX (0x0001) means it's a map entry (bag)
        if entry_flags & 0x0001 != 0 {
            let Ok(bag_hdr) = crate::guard::slice_at(
                data,
                entry_pos,
                16,
                crate::error::ParseLayer::Arsc,
                "arsc bag entry prefix",
            ) else {
                break;
            };
            let Ok(_parent) = u32_le(bag_hdr, 8) else {
                break;
            };
            let Ok(count_raw) = u32_le(bag_hdr, 12) else {
                break;
            };
            // ResTable_map = 4 (name) + 8 (Res_value) = 12 bytes/entry.
            const RES_TABLE_MAP_STRIDE: usize = 12;
            let count = droidsaw_common::guard::bound_count(
                u64::from(count_raw),
                RES_TABLE_MAP_STRIDE,
                data.len(),
                "arsc bag entry count",
            )?;

            let mut items = Vec::with_capacity(count);
            // `entry_pos + entry_size` adds attacker-controlled u16-cast.
            let Some(mut map_pos) = entry_pos.checked_add(entry_size) else {
                break;
            };

            for _ in 0..count {
                let Ok(map_chunk) = crate::guard::slice_at(
                    data,
                    map_pos,
                    12,
                    crate::error::ParseLayer::Arsc,
                    "arsc bag map entry",
                ) else {
                    break;
                };
                let Ok(name_id) = u32_le(map_chunk, 0) else {
                    break;
                };
                // `map_pos + 4` for the Res_value read-offset.
                let Some(val_pos) = map_pos.checked_add(4) else {
                    break;
                };
                let val = parse_resource_value(data, val_pos, global_strings);
                if let Some(v) = val {
                    items.push((name_id, v));
                }
                // ResTable_map = 4 (name) + 8 (Res_value) = 12 bytes/entry.
                let Some(next_map_pos) = map_pos.checked_add(12) else {
                    break;
                };
                map_pos = next_map_pos;
            }

            let entry = entries.entry(res_id).or_insert_with(|| ResourceEntry {
                key: key.clone(),
                values: Vec::new(),
            });
            progress.try_push(entry, res_id, config.clone(), ResourceValue::Bag(items));
            if progress.halt_parse {
                return Ok(());
            }
            continue;
        }

        // Simple value: after the entry header. `entry_pos + entry_size`
        // adds attacker-controlled u16-cast; checked_add catches overflow.
        let Some(value_pos) = entry_pos.checked_add(entry_size) else {
            continue;
        };
        let val = parse_resource_value(data, value_pos, global_strings);
        if let Some(v) = val {
            let entry = entries.entry(res_id).or_insert_with(|| ResourceEntry {
                key,
                values: Vec::new(),
            });
            progress.try_push(entry, res_id, config.clone(), v);
            if progress.halt_parse {
                return Ok(());
            }
        }
    }

    Ok(())
}

/// Helper to parse a standard Res_value structure (8 bytes).
// WHY: `chunk[3]` byte read on `chunk` returned by `guard::slice_at(data, pos, 8, ...)`.
// `slice_at` guarantees the returned slice is exactly 8 bytes (or returns Err
// which the `?` above converts to None). chunk[3] is always in-range.
#[allow(clippy::indexing_slicing, reason = "`chunk[3]` byte read on `chunk` returned by `guard::slice_at(data, pos, 8, ...)`. `slice_at` guarantees the returned slice is exactly 8 bytes (or returns Err which the `?` above converts to None). chunk[3] is always in-range.")]
fn parse_resource_value(
    data: &[u8],
    pos: usize,
    global_strings: &[String],
) -> Option<ResourceValue> {
    let chunk = crate::guard::slice_at(
        data,
        pos,
        8,
        crate::error::ParseLayer::Arsc,
        "arsc Res_value",
    )
    .ok()?;

    let value_type = chunk[3];
    let value_data = u32_le(chunk, 4).ok()?;

    const TYPE_REFERENCE: u8 = 0x01;
    const TYPE_STRING: u8 = 0x03;
    const TYPE_INT_DEC: u8 = 0x10;
    const TYPE_INT_HEX: u8 = 0x11;
    const TYPE_INT_BOOLEAN: u8 = 0x12;

    match value_type {
        TYPE_STRING => global_strings
            .get(value_data as usize)
            .map(|s| ResourceValue::String(s.clone())),
        TYPE_REFERENCE => Some(ResourceValue::Reference(value_data)),
        TYPE_INT_BOOLEAN => Some(ResourceValue::Boolean(value_data != 0)),
        TYPE_INT_DEC | TYPE_INT_HEX => Some(ResourceValue::Integer(value_data)),
        _ => Some(ResourceValue::Other(value_type, value_data)),
    }
}

/// Delegate to the shared string pool decoder in binary_xml.
///
/// Extracts the declared `headerSize` from the chunk header (offset 2, u16)
/// and passes it through so the pool's offset-table anchor honors the
/// declared value rather than the canonical 28. Malformed slices that
/// lack a full 8-byte chunk header fall through with a sentinel
/// `header_size = 28` so the decoder's existing length-floor check fires.
fn parse_string_pool(data: &[u8]) -> anyhow::Result<Vec<String>> {
    let header_size = data
        .get(2..4)
        .and_then(|s| <[u8; 2]>::try_from(s).ok())
        .map(|b| u16::from_le_bytes(b) as usize)
        .unwrap_or(28);
    // ARSC string-pool lossy-decode tracking is out of scope here
    // ("ARSC string-pool UTF-8 / UTF-16LE branches — separate concern").
    // The `any_lossy` bool is intentionally discarded; a follow-up covers ARSC.
    let (strings, _any_lossy) = crate::binary_xml::decode_string_pool(data, header_size)?;
    Ok(strings)
}

use droidsaw_common::{u16_le, u32_le};

#[cfg(test)]
mod validate_type_id_tests {
    use super::*;

    #[test]
    fn zero_returns_typed_err() {
        let err = validate_type_id(0).expect_err("type_id = 0 must Err");
        assert!(matches!(err, ApkError::ResourcesTypeIdZero));
    }

    #[test]
    fn nonzero_returns_nonzero_u8_with_same_value() {
        for raw in 1u8..=255u8 {
            let t = validate_type_id(raw).expect("nonzero type_id must Ok");
            assert_eq!(t.get(), raw);
        }
    }

    /// Build a minimal RES_TABLE_TYPE chunk with the supplied
    /// `type_id` byte. header_size = 48 (= 20 + ResTableConfig::MIN_SIZE)
    /// so the truncation guard from the prior stream does not fire
    /// and we exercise the type_id guard directly.
    fn build_type_chunk(type_id_byte: u8) -> Vec<u8> {
        let total_size: u32 = 68;
        let header_size: u16 = 48;
        let mut out = Vec::with_capacity(total_size as usize);
        out.extend_from_slice(&0x0201u16.to_le_bytes());
        out.extend_from_slice(&header_size.to_le_bytes());
        out.extend_from_slice(&total_size.to_le_bytes());
        out.push(type_id_byte);
        out.push(0);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // entry_count = 0
        out.extend_from_slice(&total_size.to_le_bytes()); // entries_start
        out.extend_from_slice(&[0u8; 28]); // config region
        while out.len() < total_size as usize {
            out.push(0);
        }
        out
    }

    #[test]
    fn type_chunk_with_type_id_zero_emits_finding_and_skips() {
        let chunk = build_type_chunk(0);
        let mut findings = Vec::new();
        let mut entries = BTreeMap::new();
        let mut progress = ArscParseProgress::new(&mut findings, 0);

        let result = parse_type_chunk(
            &chunk,
            0x7f,
            &[],
            &[],
            &[],
            &mut entries,
            &mut progress,
        );
        assert!(result.is_ok(), "tolerant-parse non-negotiable");

        let f = findings
            .iter()
            .find(|f| f.id == ARSC_RESOURCES_TYPE_ID_ZERO)
            .expect("ARSC_RESOURCES_TYPE_ID_ZERO must fire");
        let extra = f.extra.as_deref().expect("Finding must carry extra field");
        assert!(
            extra.contains("type_id=0"),
            "Finding extra must record the violating type_id: {extra}",
        );
        assert!(entries.is_empty(), "skipped chunk must not yield entries");
    }

    #[test]
    fn type_chunk_with_type_id_one_does_not_emit_type_id_zero_finding() {
        let chunk = build_type_chunk(1);
        let mut findings = Vec::new();
        let mut entries = BTreeMap::new();
        let mut progress = ArscParseProgress::new(&mut findings, 0);

        let result = parse_type_chunk(
            &chunk,
            0x7f,
            &[],
            &[],
            &[],
            &mut entries,
            &mut progress,
        );
        assert!(result.is_ok());
        assert!(
            !findings.iter().any(|f| f.id == ARSC_RESOURCES_TYPE_ID_ZERO),
            "no Finding for legal type_id = 1",
        );
    }
}

#[cfg(test)]
mod restableconfig_parse_tests {
    use super::*;

    #[test]
    fn truncated_below_min_size_returns_typed_err_with_declared_size() {
        for n in 0..ResTableConfig::MIN_SIZE {
            let data = vec![0u8; n];
            let err = ResTableConfig::parse(&data).expect_err("must Err below MIN_SIZE");
            match err {
                ApkError::ResTableConfigTruncated { declared_size } => {
                    assert_eq!(
                        declared_size as usize, n,
                        "declared_size must carry data.len() verbatim",
                    );
                }
                other => panic!("wrong variant: {other:?}"),
            }
        }
    }

    #[test]
    fn exactly_min_size_parses_zeroed_config() {
        let data = vec![0u8; ResTableConfig::MIN_SIZE];
        let cfg = ResTableConfig::parse(&data).expect("MIN_SIZE bytes must parse Ok");
        // All-zero input → all-zero config; matches Default.
        assert_eq!(cfg, ResTableConfig::default());
        assert!(cfg.is_default());
    }

    #[test]
    fn over_min_size_reads_first_28_bytes_only() {
        let mut data = vec![0u8; 64];
        data[0..4].copy_from_slice(&64u32.to_le_bytes()); // size
        data[4..8].copy_from_slice(&0xAAu32.to_le_bytes()); // imsi
        data[8..12].copy_from_slice(&0xBBu32.to_le_bytes()); // locale
        data[24..28].copy_from_slice(&0xCCu32.to_le_bytes()); // version
        // Bytes past offset 28 must be ignored at this layer.
        data[28..32].copy_from_slice(&0xDEADBEEFu32.to_le_bytes());

        let cfg = ResTableConfig::parse(&data).expect("64-byte input must parse Ok");
        assert_eq!(cfg.size, 64);
        assert_eq!(cfg.imsi, 0xAA);
        assert_eq!(cfg.locale, 0xBB);
        assert_eq!(cfg.version, 0xCC);
    }

    /// Build a minimal RES_TABLE_TYPE chunk wrapping the supplied
    /// `header_size` (controlling the embedded config region length).
    fn build_type_chunk(header_size: u16, total_size: u32) -> Vec<u8> {
        let mut out = Vec::with_capacity(total_size as usize);
        out.extend_from_slice(&0x0201u16.to_le_bytes()); // chunk_type
        out.extend_from_slice(&header_size.to_le_bytes()); // header_size
        out.extend_from_slice(&total_size.to_le_bytes()); // total_size
        out.push(1); // type_id
        out.push(0); // res0
        out.extend_from_slice(&0u16.to_le_bytes()); // res1
        out.extend_from_slice(&0u32.to_le_bytes()); // entry_count
        out.extend_from_slice(&(total_size).to_le_bytes()); // entries_start (no entries)
        // Pad to header_size with zeros (the config region).
        while out.len() < header_size as usize {
            out.push(0);
        }
        // Pad to total_size.
        while out.len() < total_size as usize {
            out.push(0);
        }
        out
    }

    /// The `parse_table_type` walker (private) skips the chunk and emits
    /// `ARSC_RESTABLECONFIG_TRUNCATED` when the declared config region
    /// is shorter than `ResTableConfig::MIN_SIZE`. Without this guard,
    /// the parser silently substitutes `ResTableConfig::default()`.
    #[test]
    fn type_chunk_with_truncated_config_emits_finding_and_skips() {
        // header_size = 36 → config region length = 36 - 20 = 16 < 28.
        let chunk = build_type_chunk(36, 36);
        let mut findings = Vec::new();
        let mut entries = BTreeMap::new();
        let mut progress = ArscParseProgress::new(&mut findings, 0);

        let result = parse_type_chunk(
            &chunk,
            0x7f,
            &[],
            &[],
            &[],
            &mut entries,
            &mut progress,
        );
        assert!(result.is_ok(), "tolerant-parse non-negotiable");

        let trunc = findings
            .iter()
            .find(|f| f.id == ARSC_RESTABLECONFIG_TRUNCATED)
            .expect("ARSC_RESTABLECONFIG_TRUNCATED must fire");
        assert!(
            trunc.detail.contains("config region length=16"),
            "Finding detail must record declared_size: {}",
            trunc.detail,
        );
        let extra = trunc.extra.as_deref().expect("Finding must carry extra field");
        assert!(
            extra.contains("declared_size=16"),
            "Finding extra must record declared_size: {extra}",
        );
        assert!(entries.is_empty(), "skipped chunk must not yield entries");
    }

    /// A header_size that overflows the chunk slice still fires the
    /// Finding (the second-half of the outer truncation guard).
    #[test]
    fn type_chunk_with_oversized_header_emits_finding_and_skips() {
        // header_size = 64, total_size = 48 — declared header overflows the slice.
        let mut chunk = build_type_chunk(20, 48);
        // Manually patch the header_size field to 64 to model the
        // overflow case without expanding the buffer.
        chunk[2..4].copy_from_slice(&64u16.to_le_bytes());

        let mut findings = Vec::new();
        let mut entries = BTreeMap::new();
        let mut progress = ArscParseProgress::new(&mut findings, 0);

        let result = parse_type_chunk(
            &chunk,
            0x7f,
            &[],
            &[],
            &[],
            &mut entries,
            &mut progress,
        );
        assert!(result.is_ok());

        assert!(
            findings.iter().any(|f| f.id == ARSC_RESTABLECONFIG_TRUNCATED),
            "ARSC_RESTABLECONFIG_TRUNCATED must fire when header_size > data.len()",
        );
    }

    /// header_size at the lower boundary (48 = 20 + MIN_SIZE) must NOT
    /// emit the truncation Finding; this is the smallest legal config
    /// region.
    #[test]
    fn type_chunk_at_min_config_size_does_not_emit_finding() {
        let chunk = build_type_chunk(48, 48);
        let mut findings = Vec::new();
        let mut entries = BTreeMap::new();
        let mut progress = ArscParseProgress::new(&mut findings, 0);

        let result = parse_type_chunk(
            &chunk,
            0x7f,
            &[],
            &[],
            &[],
            &mut entries,
            &mut progress,
        );
        assert!(result.is_ok());
        assert!(
            !findings.iter().any(|f| f.id == ARSC_RESTABLECONFIG_TRUNCATED),
            "no Finding at the legal lower-boundary config region size",
        );
    }
}

#[cfg(test)]
mod progress_tests {
    use super::*;

    fn dummy_entry() -> ResourceEntry {
        ResourceEntry {
            key: "k".to_string(),
            values: Vec::new(),
        }
    }

    #[test]
    fn per_res_id_cap_dedups_finding_across_repeated_pushes() {
        let mut findings = Vec::new();
        let mut entry = dummy_entry();
        let halted = {
            let mut progress = ArscParseProgress::new(&mut findings, 0);
            for _ in 0..100 {
                progress.try_push(
                    &mut entry,
                    0xdead_beef,
                    ResTableConfig::default(),
                    ResourceValue::Integer(0),
                );
            }
            progress.halt_parse
        };
        assert_eq!(entry.values.len(), MAX_ARSC_CONFIGS_PER_RES_ID);
        assert!(!halted, "no halt — cumulative cap far above 100");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, ARSC_CONFIG_PERMUTATION_OVERFLOW);
    }

    #[test]
    fn cumulative_cap_halts_parse_after_threshold() {
        let mut findings = Vec::new();
        let mut entry = dummy_entry();
        let halted = {
            let mut progress = ArscParseProgress::new(
                &mut findings,
                MAX_ARSC_TOTAL_VALUES.saturating_sub(2),
            );
            for i in 0..2 {
                progress.try_push(
                    &mut entry,
                    i,
                    ResTableConfig::default(),
                    ResourceValue::Integer(0),
                );
            }
            assert_eq!(entry.values.len(), 2);
            assert!(!progress.halt_parse, "halt before threshold must be false");

            progress.try_push(
                &mut entry,
                42,
                ResTableConfig::default(),
                ResourceValue::Integer(0),
            );
            assert_eq!(entry.values.len(), 2, "post-cap push must be dropped");

            // Further pushes stay halted; no duplicate Finding.
            progress.try_push(
                &mut entry,
                43,
                ResTableConfig::default(),
                ResourceValue::Integer(0),
            );
            progress.halt_parse
        };
        assert!(halted, "halt_parse must flip on cumulative cap");
        assert_eq!(findings.len(), 1, "cumulative Finding must dedup");
        assert_eq!(findings[0].id, ARSC_TOTAL_VALUES_OVERFLOW);
    }
}

#[cfg(test)]
mod global_strings_tests {
    use super::*;

    /// Build a minimal valid `resources.arsc` carrying a top-level
    /// `RES_STRING_POOL` chunk with two UTF-8 strings, then a zero
    /// `package_count` ResTable header. Layout mirrors the existing
    /// `build_arsc_bag_count_bomb` test, simplified — no packages.
    fn arsc_with_two_global_strings(a: &str, b: &str) -> Vec<u8> {
        let a_bytes = a.as_bytes();
        let b_bytes = b.as_bytes();
        assert!(a_bytes.len() <= 0x7f && b_bytes.len() <= 0x7f);

        // Per-string body: char_count(1) + byte_count(1) + bytes + NUL.
        let entry = |bytes: &[u8]| {
            let mut v = Vec::with_capacity(bytes.len().saturating_add(3));
            v.push(bytes.len() as u8); // char_count (ASCII so == byte count)
            v.push(bytes.len() as u8); // byte_count
            v.extend_from_slice(bytes);
            v.push(0x00); // NUL terminator
            v
        };
        let e0 = entry(a_bytes);
        let e1 = entry(b_bytes);
        let body_size = e0.len().saturating_add(e1.len());
        let offset_table_size = 8_u32; // two u32 entries
        let strings_start = 28_u32.saturating_add(offset_table_size); // pool header + offsets
        let chunk_size = 28_u32
            .saturating_add(offset_table_size)
            .saturating_add(body_size as u32);

        let mut pool = Vec::with_capacity(chunk_size as usize);
        pool.extend_from_slice(&RES_STRING_POOL_TYPE.to_le_bytes()); // type
        pool.extend_from_slice(&28_u16.to_le_bytes()); // header_size
        pool.extend_from_slice(&chunk_size.to_le_bytes()); // chunk_size
        pool.extend_from_slice(&2_u32.to_le_bytes()); // string_count
        pool.extend_from_slice(&0_u32.to_le_bytes()); // style_count
        pool.extend_from_slice(&(1_u32 << 8).to_le_bytes()); // flags = UTF-8
        pool.extend_from_slice(&strings_start.to_le_bytes()); // strings_start
        pool.extend_from_slice(&0_u32.to_le_bytes()); // styles_start
        pool.extend_from_slice(&0_u32.to_le_bytes()); // offset_table[0]
        pool.extend_from_slice(&(e0.len() as u32).to_le_bytes()); // offset_table[1]
        pool.extend_from_slice(&e0);
        pool.extend_from_slice(&e1);
        assert_eq!(pool.len() as u32, chunk_size, "pool size sanity");

        let total_size = 12_u32.saturating_add(chunk_size);
        let mut out = Vec::with_capacity(total_size as usize);
        out.extend_from_slice(&0x0002_u16.to_le_bytes()); // RES_TABLE_TYPE
        out.extend_from_slice(&12_u16.to_le_bytes()); // header_size
        out.extend_from_slice(&total_size.to_le_bytes()); // total_size
        out.extend_from_slice(&0_u32.to_le_bytes()); // package_count = 0
        out.extend_from_slice(&pool);
        out
    }

    /// Negative properties for `ResourceTable::parse` (ARSC). The ARSC contract
    /// is **lenient-parse + Finding**, not hard-error: a malformed top-level
    /// envelope is tolerated and recorded as a typed Finding. Asserting `Err`
    /// here would mis-frame that documented contract — so each property asserts
    /// `Ok` AND the specific Finding id.
    mod negative_properties {
        use super::*;
        use proptest::prelude::*;

        fn put_u16(buf: &mut [u8], off: usize, v: u16) {
            buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
        }
        fn put_u32(buf: &mut [u8], off: usize, v: u32) {
            buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
        }

        proptest! {
            // A declared `total_size` (RES_TABLE header @ byte 4) that disagrees
            // with the actual byte length parses Ok and records
            // ARSC_TOTAL_SIZE_MISMATCH (the TARmageddon-shape smuggling guard).
            #[test]
            fn arsc_total_size_mismatch_is_ok_plus_finding(delta in 1u32..100_000) {
                let mut raw = arsc_with_two_global_strings("a", "b");
                let wrong = (raw.len() as u32).wrapping_add(delta);
                put_u32(&mut raw, 4, wrong);
                let rt = ResourceTable::parse(&raw).expect("lenient parse stays Ok");
                prop_assert!(
                    rt.findings.iter().any(|f| f.id == ARSC_TOTAL_SIZE_MISMATCH),
                    "expected ARSC_TOTAL_SIZE_MISMATCH; got {:?}",
                    rt.findings.iter().map(|f| f.id.clone()).collect::<Vec<_>>()
                );
            }

            // An undersized RES_TABLE `header_size` (@ byte 2, < 12) is
            // recoverable-lenient: Ok + ARSC_CHUNK_HEADER_SIZE_UNDERSIZED (the
            // table is unparseable but the parse does not hard-error).
            #[test]
            fn arsc_undersized_table_header_is_ok_plus_finding(hs in 0u16..12) {
                let mut raw = arsc_with_two_global_strings("a", "b");
                put_u16(&mut raw, 2, hs);
                let rt = ResourceTable::parse(&raw).expect("lenient parse stays Ok");
                prop_assert!(
                    rt.findings.iter().any(|f| f.id == ARSC_CHUNK_HEADER_SIZE_UNDERSIZED),
                    "expected ARSC_CHUNK_HEADER_SIZE_UNDERSIZED; got {:?}",
                    rt.findings.iter().map(|f| f.id.clone()).collect::<Vec<_>>()
                );
            }
        }
    }

    #[test]
    fn parse_populates_global_strings_with_pool_entries() {
        let raw = arsc_with_two_global_strings("hello", "world");
        let rt = ResourceTable::parse(&raw).expect("minimal arsc must parse");
        assert_eq!(
            rt.global_strings, vec!["hello".to_string(), "world".to_string()],
            "global_strings must contain every entry from the top-level RES_STRING_POOL",
        );
    }

    #[test]
    fn append_parse_accumulates_pools_across_splits() {
        // Each call to append_parse simulates a new split contributing
        // its own RES_STRING_POOL chunk. Production multi-split APKs
        // exercise exactly this path via Apk::parse_multiple.
        let split_a = arsc_with_two_global_strings("alpha", "bravo");
        let split_b = arsc_with_two_global_strings("charlie", "delta");
        let mut rt = ResourceTable::default();
        rt.append_parse(&split_a).expect("split A parses");
        rt.append_parse(&split_b).expect("split B parses");
        assert_eq!(
            rt.global_strings,
            vec![
                "alpha".to_string(),
                "bravo".to_string(),
                "charlie".to_string(),
                "delta".to_string(),
            ],
            "append_parse must accumulate every split's pool sequentially",
        );
    }

    #[test]
    fn global_strings_empty_when_arsc_has_no_string_pool() {
        // ResTable header with package_count = 0 and no inner chunks at
        // all. Parses Ok, global_strings stays empty.
        let mut out = Vec::new();
        out.extend_from_slice(&0x0002_u16.to_le_bytes());
        out.extend_from_slice(&12_u16.to_le_bytes());
        out.extend_from_slice(&12_u32.to_le_bytes());
        out.extend_from_slice(&0_u32.to_le_bytes());
        let rt = ResourceTable::parse(&out).expect("empty arsc must parse");
        assert!(rt.global_strings.is_empty());
    }
}

#[cfg(test)]
mod sparse_offset16_tests {
    //! AOSP `ResTable_type.flags` bit dispatch tests covering the
    //! `FLAG_SPARSE=0x01` and `FLAG_OFFSET16=0x02` layouts emitted by
    //! AAPT2 on SDK 32+ output.
    //!
    //! Each fixture drives `parse_type_chunk` directly with a hand-rolled
    //! RES_TABLE_TYPE chunk + `key_strings` so the entry-walker semantics
    //! are exercised without the outer ARSC/package framing.

    use super::*;

    /// Build a complete RES_TABLE_TYPE chunk: 20-byte type header +
    /// 28-byte zeroed `ResTable_config` (the spec minimum) + an
    /// entry-offset table sized to `table_size` + a packed entries
    /// region. Each `entries_data` element is appended verbatim.
    ///
    /// `flags` is written at offset 9 of the type header (the field
    /// renamed from `res0` in pre-SDK-26 AOSP layouts).
    /// `entry_count` is written at offset 12.
    fn build_arsc_type_chunk(
        flags: u8,
        entry_count: u32,
        offset_table: &[u8],
        entries_data: &[u8],
    ) -> Vec<u8> {
        const HEADER_SIZE: usize = 20 + 28; // type header + min config
        let entries_start = HEADER_SIZE.saturating_add(offset_table.len());
        let total_size = entries_start.saturating_add(entries_data.len());

        let mut out = Vec::with_capacity(total_size);
        out.extend_from_slice(&0x0201_u16.to_le_bytes()); // chunk_type
        #[allow(clippy::cast_possible_truncation, reason = "PROOF: HEADER_SIZE is the const 48; fits u16 trivially.")]
        let header_size_u16: u16 = HEADER_SIZE as u16;
        out.extend_from_slice(&header_size_u16.to_le_bytes()); // header_size
        #[allow(clippy::cast_possible_truncation, reason = "PROOF: test fixture sizes bounded by entries_data.len() set per test < 64K.")]
        let total_size_u32: u32 = total_size as u32;
        out.extend_from_slice(&total_size_u32.to_le_bytes()); // total_size
        out.push(1); // type_id
        out.push(flags); // flags (offset 9)
        out.extend_from_slice(&0_u16.to_le_bytes()); // reserved (MBZ)
        out.extend_from_slice(&entry_count.to_le_bytes());
        #[allow(clippy::cast_possible_truncation, reason = "PROOF: entries_start is HEADER_SIZE + offset_table.len() which is test-fixture sized < 64K.")]
        let entries_start_u32: u32 = entries_start as u32;
        out.extend_from_slice(&entries_start_u32.to_le_bytes());

        // Zeroed 28-byte ResTable_config (spec minimum) fills the rest
        // of the header region.
        out.resize(HEADER_SIZE, 0);

        out.extend_from_slice(offset_table);
        out.extend_from_slice(entries_data);
        out
    }

    /// 16-byte simple (non-bag) entry: 8-byte `ResTable_entry` + 8-byte
    /// `Res_value`. Encodes an integer value (`TYPE_INT_DEC = 0x10`).
    fn build_simple_int_entry(key_idx: u32, value: u32) -> Vec<u8> {
        let mut out = Vec::with_capacity(16);
        out.extend_from_slice(&8_u16.to_le_bytes()); // entry size
        out.extend_from_slice(&0_u16.to_le_bytes()); // entry flags (not bag)
        out.extend_from_slice(&key_idx.to_le_bytes()); // key string-pool index
        out.extend_from_slice(&8_u16.to_le_bytes()); // Res_value.size
        out.push(0); // Res_value.res0
        out.push(0x10); // Res_value.dataType = TYPE_INT_DEC
        out.extend_from_slice(&value.to_le_bytes()); // Res_value.data
        out
    }

    /// FLAG_SPARSE: `(idx:u16, offset_div_4:u16)` pairs. The two pairs
    /// place entries at non-contiguous indices `idx={5, 10}`, exercising
    /// the load-bearing "res_id index comes from the pair's idx, not
    /// the loop counter" semantic. Sparse offsets are byte-offset / 4
    /// per AOSP `ResTable_sparseTypeEntry`.
    #[test]
    fn sparse_dispatch_walks_pairs_and_uses_idx_for_res_id() {
        let entry_a = build_simple_int_entry(0, 42); // first entry: value 42
        let entry_b = build_simple_int_entry(0, 99); // second entry: value 99
        let mut entries_region = Vec::new();
        entries_region.extend_from_slice(&entry_a);
        entries_region.extend_from_slice(&entry_b);

        // Sparse pairs: idx=5 -> offset 0 (offset_div_4=0);
        //               idx=10 -> offset 16 (offset_div_4=4).
        let mut offset_table = Vec::with_capacity(8);
        offset_table.extend_from_slice(&5_u16.to_le_bytes());
        offset_table.extend_from_slice(&0_u16.to_le_bytes());
        offset_table.extend_from_slice(&10_u16.to_le_bytes());
        offset_table.extend_from_slice(&4_u16.to_le_bytes());

        let chunk = build_arsc_type_chunk(
            FLAG_SPARSE,
            2,
            &offset_table,
            &entries_region,
        );

        let mut findings = Vec::new();
        let mut entries = BTreeMap::new();
        let mut progress = ArscParseProgress::new(&mut findings, 0);
        let key_strings = vec!["KEY".to_string()];

        let r = parse_type_chunk(&chunk, 0x7f, &[], &[], &key_strings, &mut entries, &mut progress);
        assert!(r.is_ok(), "sparse parse must Ok: {r:?}");
        // res_id = (package_id << 24) | (type_id << 16) | entry_idx.
        let res_id_5: u32 = (0x7f_u32 << 24) | (1_u32 << 16) | 5;
        let res_id_10: u32 = (0x7f_u32 << 24) | (1_u32 << 16) | 10;
        assert!(entries.contains_key(&res_id_5), "sparse entry at idx=5 must populate res_id_5 (entries={:?})", entries.keys().collect::<Vec<_>>());
        assert!(entries.contains_key(&res_id_10), "sparse entry at idx=10 must populate res_id_10");
        assert_eq!(entries.len(), 2, "exactly 2 entries; nothing else populated");
        // res_id at loop index 0 / 1 must NOT exist — those would be the
        // dense-walker's (wrong) keys.
        let res_id_0: u32 = (0x7f_u32 << 24) | (1_u32 << 16);
        let res_id_1: u32 = res_id_0 | 1;
        assert!(!entries.contains_key(&res_id_0), "dense-walker key res_id_0 must NOT be populated under sparse dispatch");
        assert!(!entries.contains_key(&res_id_1), "dense-walker key res_id_1 must NOT be populated under sparse dispatch");
    }

    /// FLAG_OFFSET16: dense u16 offsets multiplied by 4. The third
    /// entry uses the `0xFFFF` absent-entry sentinel and must be
    /// skipped without populating the entries map.
    #[test]
    fn offset16_dispatch_reads_u16_offsets_and_honors_absent_sentinel() {
        let entry_a = build_simple_int_entry(0, 11);
        let entry_b = build_simple_int_entry(0, 22);
        let mut entries_region = Vec::new();
        entries_region.extend_from_slice(&entry_a);
        entries_region.extend_from_slice(&entry_b);

        // Three u16 slots:
        //   slot 0: offset_div_4 = 0  -> byte offset 0  (entry_a)
        //   slot 1: 0xFFFF             -> absent
        //   slot 2: offset_div_4 = 4  -> byte offset 16 (entry_b)
        let mut offset_table = Vec::with_capacity(6);
        offset_table.extend_from_slice(&0_u16.to_le_bytes());
        offset_table.extend_from_slice(&0xFFFF_u16.to_le_bytes());
        offset_table.extend_from_slice(&4_u16.to_le_bytes());

        let chunk = build_arsc_type_chunk(
            FLAG_OFFSET16,
            3,
            &offset_table,
            &entries_region,
        );

        let mut findings = Vec::new();
        let mut entries = BTreeMap::new();
        let mut progress = ArscParseProgress::new(&mut findings, 0);
        let key_strings = vec!["KEY".to_string()];

        let r = parse_type_chunk(&chunk, 0x7f, &[], &[], &key_strings, &mut entries, &mut progress);
        assert!(r.is_ok(), "offset16 parse must Ok: {r:?}");
        let res_id_0: u32 = (0x7f_u32 << 24) | (1_u32 << 16);
        let res_id_1: u32 = res_id_0 | 1;
        let res_id_2: u32 = res_id_0 | 2;
        assert!(entries.contains_key(&res_id_0), "offset16 entry at idx=0 must populate");
        assert!(!entries.contains_key(&res_id_1), "absent-sentinel 0xFFFF at idx=1 must NOT populate");
        assert!(entries.contains_key(&res_id_2), "offset16 entry at idx=2 must populate");
        assert_eq!(entries.len(), 2, "exactly 2 populated; absent slot skipped");
    }

    /// FLAG_SPARSE | FLAG_OFFSET16: AOSP treats the two bits
    /// orthogonally but the runtime walk is identical to FLAG_SPARSE
    /// alone (sparse pairs already store the offset_div_4 in u16).
    #[test]
    fn sparse_and_offset16_combined_walk_matches_sparse_alone() {
        let entry_a = build_simple_int_entry(0, 7);
        let entry_b = build_simple_int_entry(0, 13);
        let mut entries_region = Vec::new();
        entries_region.extend_from_slice(&entry_a);
        entries_region.extend_from_slice(&entry_b);

        let mut offset_table = Vec::with_capacity(8);
        offset_table.extend_from_slice(&100_u16.to_le_bytes());
        offset_table.extend_from_slice(&0_u16.to_le_bytes());
        offset_table.extend_from_slice(&200_u16.to_le_bytes());
        offset_table.extend_from_slice(&4_u16.to_le_bytes());

        let chunk = build_arsc_type_chunk(
            FLAG_SPARSE | FLAG_OFFSET16,
            2,
            &offset_table,
            &entries_region,
        );

        let mut findings = Vec::new();
        let mut entries = BTreeMap::new();
        let mut progress = ArscParseProgress::new(&mut findings, 0);
        let key_strings = vec!["KEY".to_string()];

        let r = parse_type_chunk(&chunk, 0x7f, &[], &[], &key_strings, &mut entries, &mut progress);
        assert!(r.is_ok(), "combined-flags parse must Ok: {r:?}");
        let res_id_100: u32 = (0x7f_u32 << 24) | (1_u32 << 16) | 100;
        let res_id_200: u32 = (0x7f_u32 << 24) | (1_u32 << 16) | 200;
        assert!(entries.contains_key(&res_id_100));
        assert!(entries.contains_key(&res_id_200));
        assert_eq!(entries.len(), 2);
    }

    /// Reserved bits set: tolerant-parse skip + ARSC_RESERVED_TYPE_FLAGS_SET
    /// Finding fires with the observed flag value in the detail.
    #[test]
    fn reserved_flags_bits_set_emits_finding_and_skips_chunk() {
        let offset_table = vec![0u8; 0];
        let entries_region = vec![0u8; 0];
        // flags = 0x04 — outside FLAG_SPARSE | FLAG_OFFSET16 mask.
        let chunk = build_arsc_type_chunk(0x04, 0, &offset_table, &entries_region);

        let mut findings = Vec::new();
        let mut entries = BTreeMap::new();
        let mut progress = ArscParseProgress::new(&mut findings, 0);

        let r = parse_type_chunk(&chunk, 0x7f, &[], &[], &[], &mut entries, &mut progress);
        assert!(r.is_ok(), "tolerant-parse non-negotiable: {r:?}");
        let f = findings
            .iter()
            .find(|f| f.id == ARSC_RESERVED_TYPE_FLAGS_SET)
            .expect("ARSC_RESERVED_TYPE_FLAGS_SET must fire");
        assert!(
            f.detail.contains("observed=0x04"),
            "Finding detail must record observed flags byte: {}",
            f.detail
        );
        assert!(entries.is_empty(), "reserved-flags chunk must not populate entries");
    }

    /// flags = 0x80 (high bit) — exercises a different reserved bit
    /// path; ensures the gate isn't accidentally narrow.
    #[test]
    fn reserved_high_bit_set_also_skips() {
        let chunk = build_arsc_type_chunk(0x80, 0, &[], &[]);
        let mut findings = Vec::new();
        let mut entries = BTreeMap::new();
        let mut progress = ArscParseProgress::new(&mut findings, 0);
        let r = parse_type_chunk(&chunk, 0x7f, &[], &[], &[], &mut entries, &mut progress);
        assert!(r.is_ok());
        assert!(findings.iter().any(|f| f.id == ARSC_RESERVED_TYPE_FLAGS_SET));
        assert!(entries.is_empty());
    }

    // ------------------------------------------------------------------
    // Adversarial-idx coverage for the SPARSE pair walker.
    //
    // Sparse pair idx is a u16; the entire 0..=65535 range is legal per
    // AOSP `ResTable_sparseTypeEntry`. The walker packs `entry_idx` into
    // the low 16 bits of `res_id`. These tests assert (a) the high-end
    // boundary (u16::MAX), (b) the low-end boundary (0), and (c) the
    // spec-silent duplicate-idx case (BTreeMap `or_insert_with` +
    // `values.push` merges both pairs into one entry's `values` vec;
    // documented here as a gauge so a future maintainer doesn't
    // regress to last-write-wins or first-wins-and-drop).
    // ------------------------------------------------------------------

    /// `pair.idx == u16::MAX` — the maximum legal sparse index. The
    /// `res_id` packs `0xFFFF` into the low 16 bits; verify the entry
    /// lands under that key.
    #[test]
    fn sparse_dispatch_pair_idx_at_u16_max_populates_res_id_low16() {
        let entry = build_simple_int_entry(0, 7);
        let entries_region = entry;
        // One pair: idx=u16::MAX, offset_div_4=0.
        let mut offset_table = Vec::with_capacity(4);
        offset_table.extend_from_slice(&u16::MAX.to_le_bytes());
        offset_table.extend_from_slice(&0_u16.to_le_bytes());

        let chunk = build_arsc_type_chunk(FLAG_SPARSE, 1, &offset_table, &entries_region);

        let mut findings = Vec::new();
        let mut entries = BTreeMap::new();
        let mut progress = ArscParseProgress::new(&mut findings, 0);
        let key_strings = vec!["KEY".to_string()];

        let r = parse_type_chunk(
            &chunk, 0x7f, &[], &[], &key_strings, &mut entries, &mut progress,
        );
        assert!(r.is_ok(), "u16::MAX idx must parse Ok: {r:?}");
        let res_id_max: u32 = (0x7f_u32 << 24) | (1_u32 << 16) | u32::from(u16::MAX);
        assert!(
            entries.contains_key(&res_id_max),
            "sparse entry at u16::MAX must populate res_id with low16=0xFFFF"
        );
        assert_eq!(entries.len(), 1);
    }

    /// `pair.idx == 0` — the minimum legal sparse index. Confirms the
    /// boundary at the bottom of the index space.
    #[test]
    fn sparse_dispatch_pair_idx_zero_populates_res_id_low16_zero() {
        let entry = build_simple_int_entry(0, 3);
        let entries_region = entry;
        let mut offset_table = Vec::with_capacity(4);
        offset_table.extend_from_slice(&0_u16.to_le_bytes());
        offset_table.extend_from_slice(&0_u16.to_le_bytes());

        let chunk = build_arsc_type_chunk(FLAG_SPARSE, 1, &offset_table, &entries_region);

        let mut findings = Vec::new();
        let mut entries = BTreeMap::new();
        let mut progress = ArscParseProgress::new(&mut findings, 0);
        let key_strings = vec!["KEY".to_string()];

        let r = parse_type_chunk(
            &chunk, 0x7f, &[], &[], &key_strings, &mut entries, &mut progress,
        );
        assert!(r.is_ok());
        let res_id_zero: u32 = (0x7f_u32 << 24) | (1_u32 << 16);
        assert!(entries.contains_key(&res_id_zero), "sparse entry at idx=0 must populate");
        assert_eq!(entries.len(), 1);
    }

    /// Duplicate `pair.idx` across two pairs is spec-silent — AOSP
    /// `ResTable_sparseTypeEntry` says the array is sorted but does not
    /// explicitly forbid duplicates. The droidsaw walker uses
    /// `BTreeMap::entry().or_insert_with()` + `entry.values.push(...)`,
    /// which keeps the first-encountered `key` and APPENDS each pair's
    /// `(config, value)` to the same entry's `values` vec. This test
    /// documents the merge-on-collision semantic so a future maintainer
    /// doesn't accidentally regress to first-wins-and-drop or last-
    /// write-replaces.
    #[test]
    fn sparse_dispatch_duplicate_pair_idx_merges_into_values_vec() {
        // entry_a at byte offset 0, entry_b at byte offset 16.
        let entry_a = build_simple_int_entry(0, 100);
        let entry_b = build_simple_int_entry(0, 200);
        let mut entries_region = Vec::new();
        entries_region.extend_from_slice(&entry_a);
        entries_region.extend_from_slice(&entry_b);

        // Two pairs both with idx=5; first points at entry_a, second
        // at entry_b. Both contribute to the same res_id_5 entry.
        let mut offset_table = Vec::with_capacity(8);
        offset_table.extend_from_slice(&5_u16.to_le_bytes()); // dup idx
        offset_table.extend_from_slice(&0_u16.to_le_bytes()); // -> entry_a
        offset_table.extend_from_slice(&5_u16.to_le_bytes()); // dup idx
        offset_table.extend_from_slice(&4_u16.to_le_bytes()); // -> entry_b (16/4)

        let chunk = build_arsc_type_chunk(FLAG_SPARSE, 2, &offset_table, &entries_region);

        let mut findings = Vec::new();
        let mut entries = BTreeMap::new();
        let mut progress = ArscParseProgress::new(&mut findings, 0);
        let key_strings = vec!["KEY".to_string()];

        let r = parse_type_chunk(
            &chunk, 0x7f, &[], &[], &key_strings, &mut entries, &mut progress,
        );
        assert!(r.is_ok());
        let res_id_5: u32 = (0x7f_u32 << 24) | (1_u32 << 16) | 5;
        let e = entries.get(&res_id_5).expect("res_id_5 must populate");
        // Both pairs merged into the same entry's `values` vec.
        assert_eq!(
            e.values.len(),
            2,
            "duplicate-idx walker must append both (config, value) pairs to the same entry"
        );
        let observed: Vec<u32> = e
            .values
            .iter()
            .filter_map(|(_, v)| match v {
                ResourceValue::Integer(n) => Some(*n),
                _ => None,
            })
            .collect();
        assert_eq!(
            observed,
            vec![100, 200],
            "values vec must preserve insertion order (first pair 100, second pair 200)"
        );
        assert_eq!(entries.len(), 1, "exactly 1 unique res_id under duplicate idx");
    }
}

#[cfg(test)]
mod arsc_reserved_type_flags_set_err_tests {
    //! Smoke tests for the `ApkError::ArscReservedTypeFlagsSet` typed-Err
    //! variant. The variant is declared for future strict-parse callers
    //! and is not constructed in production today (the existing
    //! `parse_type_chunk` uses tolerant record-and-skip with the
    //! `ARSC_RESERVED_TYPE_FLAGS_SET` Finding instead). This module
    //! locks the variant's Display contract so an accidental field
    //! rename or message change surfaces at test time, not in a strict-
    //! parse caller's UI months later.

    use crate::error::ApkError;

    #[test]
    fn display_formats_observed_byte_as_hex() {
        let e = ApkError::ArscReservedTypeFlagsSet { observed: 0x80 };
        let s = e.to_string();
        assert!(
            s.contains("observed=0x80"),
            "Display must format observed as 0x{{02X}}; got: {s}"
        );
        assert!(s.contains("allowed=0x03"), "Display must name allowed mask: {s}");
    }

    #[test]
    fn display_low_bits_zero_pad() {
        let e = ApkError::ArscReservedTypeFlagsSet { observed: 0x04 };
        let s = e.to_string();
        assert!(
            s.contains("observed=0x04"),
            "Display must zero-pad to two hex digits; got: {s}"
        );
    }

    #[test]
    fn construction_preserves_observed_field() {
        // Exercise the field name itself — a rename would break this
        // line and fail at compile time, satisfying M3's "catch
        // accidental variant drift" requirement.
        let e = ApkError::ArscReservedTypeFlagsSet { observed: 0xFC };
        if let ApkError::ArscReservedTypeFlagsSet { observed } = e {
            assert_eq!(observed, 0xFC);
        } else {
            panic!("variant must round-trip");
        }
    }
}

#[cfg(test)]
mod unknown_chunk_type_tests {
    //! `ARSC_UNKNOWN_CHUNK_TYPE`: the AOSP framework advances past a chunk it
    //! does not recognise by its declared `chunk_size`, hiding the body from a
    //! tool that walks the table without rejecting the chunk. Both the outer
    //! `ResTable` walk and the inner `parse_package` walk now record that
    //! skipped region as a Finding (Medium for truly-unknown types, Info for
    //! AOSP-defined-but-undispatched types).

    use super::*;
    use crate::config::ParseConfig;
    use droidsaw_common::finding::Severity;

    /// One arbitrary chunk: `chunk_type(2) + header_size(2) + chunk_size(4)`
    /// then `body_len` zero bytes. `chunk_size` is `8 + body_len`.
    fn build_chunk(chunk_type: u16, body_len: usize) -> Vec<u8> {
        let chunk_size = 8usize.saturating_add(body_len);
        let mut out = Vec::with_capacity(chunk_size);
        out.extend_from_slice(&chunk_type.to_le_bytes()); // chunk_type
        out.extend_from_slice(&8u16.to_le_bytes()); // header_size
        #[allow(clippy::cast_possible_truncation, reason = "PROOF: test fixture body_len set per test < 64K.")]
        let chunk_size_u32 = chunk_size as u32;
        out.extend_from_slice(&chunk_size_u32.to_le_bytes()); // chunk_size
        out.resize(chunk_size, 0); // body
        out
    }

    /// Wrap `inner_chunks` in a minimal 12-byte `RES_TABLE` header with
    /// `package_count = 0`. The outer chunk-walk starts at offset 12.
    fn build_res_table(inner_chunks: &[u8]) -> Vec<u8> {
        let total = 12usize.saturating_add(inner_chunks.len());
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&RES_TABLE_TYPE.to_le_bytes()); // 0x0002
        out.extend_from_slice(&12u16.to_le_bytes()); // header_size
        #[allow(clippy::cast_possible_truncation, reason = "PROOF: test fixture total set per test < 64K.")]
        let total_u32 = total as u32;
        out.extend_from_slice(&total_u32.to_le_bytes()); // total_size
        out.extend_from_slice(&0u32.to_le_bytes()); // package_count = 0
        out.extend_from_slice(inner_chunks);
        out
    }

    fn unknown_chunk_findings(rt: &ResourceTable) -> Vec<&droidsaw_common::finding::Finding> {
        rt.findings
            .iter()
            .filter(|f| f.id == ARSC_UNKNOWN_CHUNK_TYPE)
            .collect()
    }

    /// Positive: a truly-unknown outer chunk type (0x0400) wrapping a hidden
    /// body fires `ARSC_UNKNOWN_CHUNK_TYPE` at Medium, carrying the offset and
    /// body length the framework would skip.
    #[test]
    fn outer_unknown_chunk_fires_medium() {
        let raw = build_res_table(&build_chunk(0x0400, 16));
        let rt = ResourceTable::parse_with_config(&raw, &ParseConfig::lenient())
            .expect("lenient parse stays Ok");
        let hits = unknown_chunk_findings(&rt);
        assert_eq!(hits.len(), 1, "exactly one unknown-chunk finding: {:?}",
            rt.findings.iter().map(|f| &f.id).collect::<Vec<_>>());
        let f = hits[0];
        assert_eq!(f.severity, Severity::Medium, "0x0400 is outside the AOSP-defined set → Medium");
        assert_eq!(f.cwe, Some(436));
        let extra = f.extra.as_deref().expect("extra carries the structured detail");
        assert!(extra.contains("chunk_type=0x0400"), "extra: {extra}");
        assert!(extra.contains("offset=12"), "body sits at outer offset 12; extra: {extra}");
        assert!(extra.contains("body_len=16"), "body_len = chunk_size - 8 = 16; extra: {extra}");
        assert!(extra.contains("walk=outer"), "extra: {extra}");
    }

    /// Info case: an AOSP-defined-but-undispatched outer chunk type
    /// (0x0203 LIBRARY) fires at Info, not Medium — the framework knows it.
    #[test]
    fn outer_library_chunk_fires_info() {
        let raw = build_res_table(&build_chunk(RES_TABLE_LIBRARY_TYPE, 8));
        let rt = ResourceTable::parse_with_config(&raw, &ParseConfig::lenient())
            .expect("lenient parse stays Ok");
        let hits = unknown_chunk_findings(&rt);
        assert_eq!(hits.len(), 1, "exactly one unknown-chunk finding");
        assert_eq!(hits[0].severity, Severity::Info,
            "0x0203 LIBRARY is AOSP-defined-but-undispatched → Info");
    }

    /// Negative / no-FP: a ResTable carrying only dispatched chunk types
    /// (STRING_POOL + PACKAGE) records NO Medium unknown-chunk finding — the
    /// guard does not flood clean tables.
    #[test]
    fn clean_table_no_medium_unknown_chunk() {
        // A package chunk is well-formed enough to dispatch; pair it with a
        // string pool. Neither is undispatched at the outer walk.
        let mut inner = build_chunk(RES_STRING_POOL_TYPE, 8);
        inner.extend_from_slice(&build_package_chunk(&[]));
        let raw = build_res_table(&inner);
        let rt = ResourceTable::parse_with_config(&raw, &ParseConfig::lenient())
            .expect("lenient parse stays Ok");
        assert!(
            !rt.findings.iter().any(|f|
                f.id == ARSC_UNKNOWN_CHUNK_TYPE && f.severity == Severity::Medium),
            "clean table must not flood Medium unknown-chunk findings: {:?}",
            rt.findings.iter().map(|f| (&f.id, f.severity)).collect::<Vec<_>>(),
        );
    }

    /// Build a `RES_TABLE_PACKAGE` chunk with a 288-byte header,
    /// `type_strings_offset = 0` and `key_strings_offset = 0` (no string
    /// pools), and the supplied child-chunk bytes appended after the header.
    /// The inner walk starts at offset 288 = `header_size`.
    fn build_package_chunk(child_chunks: &[u8]) -> Vec<u8> {
        const HEADER_SIZE: usize = 288;
        let chunk_size = HEADER_SIZE.saturating_add(child_chunks.len());
        let mut out = vec![0u8; HEADER_SIZE];
        out[0..2].copy_from_slice(&RES_TABLE_PACKAGE_TYPE.to_le_bytes()); // chunk_type
        out[2..4].copy_from_slice(&(HEADER_SIZE as u16).to_le_bytes()); // header_size
        #[allow(clippy::cast_possible_truncation, reason = "PROOF: test fixture chunk_size set per test < 64K.")]
        let chunk_size_u32 = chunk_size as u32;
        out[4..8].copy_from_slice(&chunk_size_u32.to_le_bytes()); // chunk_size
        out[8..12].copy_from_slice(&0x7fu32.to_le_bytes()); // package_id
        // type_strings_offset @ 268 and key_strings_offset @ 276 stay 0.
        out.extend_from_slice(child_chunks);
        out
    }

    /// Inner walk: a TYPE_SPEC (0x0202) child is skipped WITHOUT a Finding
    /// (universal + handled identically by framework and strict tools, so its
    /// presence carries no discriminating power), while a truly-unknown 0x0400
    /// child fires Medium. A legitimate exact-fit TYPE_SPEC and a smuggling one
    /// are byte-identical to a presence-keyed finding, so TYPE_SPEC is noise:
    /// PoC‖GTFO-adjudicated, skip it.
    #[test]
    fn inner_walk_typespec_skipped_unknown_medium() {
        let mut children = build_chunk(RES_TABLE_TYPE_SPEC_TYPE, 8); // 16 bytes
        children.extend_from_slice(&build_chunk(0x0400, 24));
        let pkg = build_package_chunk(&children);

        let mut findings = Vec::new();
        let mut entries = BTreeMap::new();
        let mut progress = ArscParseProgress::new(&mut findings, 0);
        parse_package(&pkg, &[], &mut entries, &mut progress).expect("package parses");

        let hits: Vec<_> = findings
            .iter()
            .filter(|f| f.id == ARSC_UNKNOWN_CHUNK_TYPE)
            .collect();
        assert_eq!(hits.len(), 1, "TYPE_SPEC skipped, only the unknown fires: {:?}",
            findings.iter().map(|f| (&f.id, f.severity)).collect::<Vec<_>>());
        assert!(
            !hits.iter().any(|f|
                f.extra.as_deref().is_some_and(|e| e.contains("chunk_type=0x0202"))),
            "TYPE_SPEC 0x0202 must NOT produce a finding (universal, no discriminating power)",
        );

        let unk = hits[0];
        assert!(unk.extra.as_deref().is_some_and(|e| e.contains("chunk_type=0x0400")),
            "the surviving finding is the unknown 0x0400: {:?}", unk.extra);
        assert_eq!(unk.severity, Severity::Medium, "0x0400 outside AOSP set → Medium");
        assert_eq!(unk.cwe, Some(436));
        assert!(unk.extra.as_deref().is_some_and(|e| e.contains("body_len=24")),
            "unknown body_len = 24: {:?}", unk.extra);
        assert!(unk.extra.as_deref().is_some_and(|e| e.contains("offset=304")),
            "second child at offset 288+16=304 (after the 16-byte TYPE_SPEC): {:?}", unk.extra);
    }

    /// Inner walk: a rare AOSP-defined-but-undispatched type (STAGED_ALIAS
    /// 0x0206 — the commercial-protector-abused class) still fires at Info. Its
    /// occurrence is itself the anomaly, so unlike TYPE_SPEC it is not skipped:
    /// the Info finding is the only thing that surfaces the hidden body.
    #[test]
    fn inner_walk_rare_defined_type_fires_info() {
        let children = build_chunk(RES_TABLE_STAGED_ALIAS_TYPE, 24);
        let pkg = build_package_chunk(&children);

        let mut findings = Vec::new();
        let mut entries = BTreeMap::new();
        let mut progress = ArscParseProgress::new(&mut findings, 0);
        parse_package(&pkg, &[], &mut entries, &mut progress).expect("package parses");

        let hits: Vec<_> = findings
            .iter()
            .filter(|f| f.id == ARSC_UNKNOWN_CHUNK_TYPE)
            .collect();
        assert_eq!(hits.len(), 1, "STAGED_ALIAS fires exactly one finding: {:?}",
            findings.iter().map(|f| (&f.id, f.severity)).collect::<Vec<_>>());
        assert_eq!(hits[0].severity, Severity::Info,
            "0x0206 STAGED_ALIAS is AOSP-defined-but-rare → Info");
        assert!(hits[0].extra.as_deref().is_some_and(|e| e.contains("chunk_type=0x0206")));
        assert!(hits[0].extra.as_deref().is_some_and(|e| e.contains("body_len=24")),
            "Info finding points at the 24-byte hidden body: {:?}", hits[0].extra);
    }

    /// Inner walk no-FP: a package whose only child is a dispatched
    /// `RES_TABLE_TYPE` chunk records no unknown-chunk finding.
    #[test]
    fn inner_walk_type_chunk_no_finding() {
        // Minimal RES_TABLE_TYPE chunk (just a header; entry_count = 0).
        let mut type_chunk = Vec::new();
        type_chunk.extend_from_slice(&RES_TABLE_TYPE_TYPE.to_le_bytes()); // 0x0201
        type_chunk.extend_from_slice(&48u16.to_le_bytes()); // header_size (20 + 28 config)
        type_chunk.extend_from_slice(&48u32.to_le_bytes()); // chunk_size
        type_chunk.push(1); // type_id
        type_chunk.push(0); // flags
        type_chunk.extend_from_slice(&0u16.to_le_bytes()); // reserved
        type_chunk.extend_from_slice(&0u32.to_le_bytes()); // entry_count = 0
        type_chunk.extend_from_slice(&48u32.to_le_bytes()); // entries_start
        type_chunk.resize(48, 0); // zeroed config region
        let pkg = build_package_chunk(&type_chunk);

        let mut findings = Vec::new();
        let mut entries = BTreeMap::new();
        let mut progress = ArscParseProgress::new(&mut findings, 0);
        parse_package(&pkg, &[], &mut entries, &mut progress).expect("package parses");

        assert!(
            !findings.iter().any(|f| f.id == ARSC_UNKNOWN_CHUNK_TYPE),
            "dispatched RES_TABLE_TYPE must not emit an unknown-chunk finding: {:?}",
            findings.iter().map(|f| &f.id).collect::<Vec<_>>(),
        );
    }

    /// Amplification guard: a package packed with far more undispatched child
    /// chunks than the cap must not grow the findings vector unbounded. The
    /// inner walk is reachable through the default strict `audit` path, so a
    /// hostile ARSC could otherwise force ~`input_len / 8` findings. The
    /// emitter caps per-chunk findings and appends one summary Finding.
    #[test]
    fn unknown_chunk_findings_are_capped() {
        let over = MAX_ARSC_UNKNOWN_CHUNK_FINDINGS.saturating_add(50);
        let mut children = Vec::new();
        for _ in 0..over {
            // 0x0400 is outside the AOSP-defined set → would each be a Medium
            // finding without the cap.
            children.extend_from_slice(&build_chunk(0x0400, 0));
        }
        let pkg = build_package_chunk(&children);

        let mut findings = Vec::new();
        let mut entries = BTreeMap::new();
        let mut progress = ArscParseProgress::new(&mut findings, 0);
        parse_package(&pkg, &[], &mut entries, &mut progress).expect("package parses");

        let hits = findings
            .iter()
            .filter(|f| f.id == ARSC_UNKNOWN_CHUNK_TYPE)
            .count();
        // cap per-chunk findings + exactly one summary Finding.
        assert_eq!(
            hits,
            MAX_ARSC_UNKNOWN_CHUNK_FINDINGS.saturating_add(1),
            "unknown-chunk findings must be capped, not {over}",
        );
        assert!(
            findings.iter().any(|f| f.id == ARSC_UNKNOWN_CHUNK_TYPE
                && f.extra.as_deref().is_some_and(|e| e.contains("cap="))),
            "a summary cap Finding must be present",
        );
    }
}
