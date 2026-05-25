//! Typed public-API error surface for `droidsaw-apk`.
//!
//! The crate's public API surfaces `Result<_, ApkError>` instead of
//! `anyhow::Error`. Internal helpers may still use `anyhow` — the
//! conversion to `ApkError` happens at each crate-boundary `pub fn`
//! via an explicit `map_err(...)` call that tags the failure with a
//! `ParseLayer` and a precise [`ApkError`] variant. There is deliberately
//! no `From<anyhow::Error> for ApkError` impl — the absence forces
//! every boundary-crossing `?` to state what *kind* of failure it is.
//! Un-migrated internal `anyhow` debt must be textually visible at
//! every call site, not laundered through an `Other` variant.
//!
//! # Taxonomy axes
//!
//! Variants are carved along two orthogonal axes: **what failed**
//! (the [`ApkError`] discriminant — truncation, bad magic, structural
//! violation, quota, contract) and **where it failed** (the [`ParseLayer`]
//! payload — ZIP / AAB / DEX / ELF / ARSC / …). Callers distinguish
//! by the discriminant to pick a response class (reject as malformed,
//! report caller bug, bubble up I/O); they read the `ParseLayer` field for
//! diagnostic display only.
//!
//! A variant exists iff a caller can take a distinct action on it.
//! ParseLayer is a tag on the failure, not a partitioning of the enum.

use std::borrow::Cow;

use thiserror::Error;

/// The parser layer at which a failure was detected. A diagnostic tag
/// attached to [`ApkError::Truncated`], [`ApkError::BadMagic`],
/// [`ApkError::Structural`], [`ApkError::QuotaExceeded`], and
/// [`ApkError::ArithmeticOverflow`]; callers should not branch on the
/// `ParseLayer` — branch on the `ApkError` discriminant — but use it
/// for human-readable display.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParseLayer {
    /// Outer ZIP container (pre-APK parse: central-directory walk, EOCD scan).
    Zip,
    /// XAPK (ZIP-of-APKs) wrapper layer.
    Xapk,
    /// AAB (Android App Bundle — ZIP with protobuf `BundleConfig.pb`).
    Aab,
    /// DEX bytecode file (`classes*.dex`).
    Dex,
    /// ELF shared library (`lib/<abi>/*.so`).
    Elf,
    /// Compiled Android resource table (`resources.arsc`).
    Arsc,
    /// Compiled Android binary XML (manifest + resource-referenced XML).
    AndroidXml,
    /// `res/xml/network_security_config.xml` schema layer.
    NetworkSecurityXml,
    /// `accessibility-service` XML descriptor schema layer.
    AccessibilityXml,
    /// `appwidget-provider` XML descriptor schema layer (referenced
    /// from a `<receiver>` `<meta-data android:name="android.appwidget.provider">`
    /// resource pointer; the provider XML carries the `android:configure`
    /// attribute that names the configure activity).
    AppWidgetXml,
    /// DER-encoded ASN.1 (PKCS#7 signing block inner structure).
    Der,
    /// PKCS#7 outer structure (SignedData, certificates field, …).
    Pkcs7,
    /// YARA-X rule source compilation (external tool; not APK input).
    YaraRules,
    /// ART baseline profile (`baseline.prof` / `baseline.profm`) header
    /// and zlib-compressed body. Two valid magics (`pro\0` / `prm\0`);
    /// parser surface in `crate::baseline_profile`.
    BaselineProfile,
}

impl std::fmt::Display for ParseLayer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            ParseLayer::Zip => "zip",
            ParseLayer::Xapk => "xapk",
            ParseLayer::Aab => "aab",
            ParseLayer::Dex => "dex",
            ParseLayer::Elf => "elf",
            ParseLayer::Arsc => "arsc",
            ParseLayer::AndroidXml => "android-xml",
            ParseLayer::NetworkSecurityXml => "network-security-xml",
            ParseLayer::AccessibilityXml => "accessibility-xml",
            ParseLayer::AppWidgetXml => "appwidget-xml",
            ParseLayer::Der => "der",
            ParseLayer::Pkcs7 => "pkcs7",
            ParseLayer::YaraRules => "yara-rules",
            ParseLayer::BaselineProfile => "baseline-profile",
        };
        f.write_str(s)
    }
}

/// Public-API error type for `droidsaw-apk`. Variants are carved by
/// **caller response class**, not by source file of origin.
///
/// # Variants
///
/// - [`ApkError::Truncated`] — input ended before a required field
///   was fully read. Any layer; caller should report "malformed
///   input". Triggers: short ZIP central-directory, short DEX header,
///   short ELF magic, AXML chunk claiming more bytes than the file
///   holds, DER TLV extending past the buffer, ARSC string-pool
///   length past end-of-chunk.
///
/// - [`ApkError::BadMagic`] — input's format signature bytes do not
///   match the expected value for `layer`. Caller should report
///   "wrong format". Triggers: DEX missing `dex\n`, ELF missing
///   `\x7fELF`, XAPK missing ZIP magic.
///
/// - [`ApkError::Structural`] — input is well-formed at the byte
///   level but violates a grammatical / schema invariant of `layer`.
///   Caller should report "malformed input". Triggers: AAB missing
///   `BundleConfig.pb`, AXML root element not found, network-security
///   XML has `<base-config>` outside the expected nesting, DER tag
///   length byte absent, PKCS#7 `SignedData` has no `certificates`
///   field.
///
/// - [`ApkError::QuotaExceeded`] — an internal resource guard was
///   tripped by attacker-controlled input. Caller should report
///   "input exceeds quota" (not a panic-able programmer bug).
///   Triggers: `MAX_ENTRY_BYTES` (512 MiB) overrun on a ZIP entry,
///   XAPK entry exceeding 2 GiB size guard.
///
/// - [`ApkError::ArithmeticOverflow`] — a `checked_add` /
///   `checked_mul` / `checked_sub` on attacker-controlled parse
///   arithmetic (ZIP EOCD offsets, AXML/ARSC chunk-size walks, ELF
///   program/section-header strides, Protobuf varint accumulators)
///   returned `None`. Caller should report "malformed input" — the
///   overflow is unreachable from well-formed input. `context` names
///   the arithmetic site (e.g. `"cdh.compressed_size + local_header_offset"`)
///   for diagnostic display.
///
/// - [`ApkError::Contract`] — the caller violated the API contract.
///   Report as programmer bug; not input-malformed. Triggers: empty
///   path slice to `parse_multiple`, directory path to a file-only
///   function.
///
/// - [`ApkError::Io`] — underlying `std::io::Error` from a read /
///   open / seek. Caller may choose to retry or report at user level.
///
/// - [`ApkError::Zip`] — underlying `zip` crate error. Typically
///   indicates "input is not a valid ZIP" (caller's side) or an
///   I/O fault during extraction (environmental).
///
/// - [`ApkError::Yara`] — YARA-X rule source failed to compile.
///   Caller should report "rules bug" (our code, not user's input).
///
/// # No `Other(anyhow::Error)` variant
///
/// Deliberately omitted. A transitional bubble-up variant would launder
/// un-migrated internal `anyhow::bail!` through the type system and
/// defeat the point of the migration. Instead, every crate-boundary
/// `?` that currently lifts an internal `anyhow::Error` must instead
/// write an explicit `.map_err(|e| ApkError::<variant> { ... })`
/// call that states what kind of failure this is. The textual
/// visibility of those `map_err`s is a feature — it makes remaining
/// internal `anyhow` debt grep-able and removable over time.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ApkError {
    /// Input ended before a required field was fully read.
    #[error("{layer}: truncated — need {need} bytes, have {have} (at offset {offset:#x})")]
    Truncated {
        /// Which parser layer detected the truncation.
        layer: ParseLayer,
        /// Bytes the parser needed to advance.
        need: u64,
        /// Bytes actually remaining in the buffer.
        have: u64,
        /// File-absolute offset at which the shortage was detected.
        offset: u64,
    },

    /// Input's format magic does not match the expected signature for `layer`.
    #[error("{layer}: bad magic — expected {expected:02x?}, got {got:02x?}")]
    BadMagic {
        /// Which parser layer detected the magic mismatch.
        layer: ParseLayer,
        /// The fixed-length magic sequence the parser expected.
        expected: &'static [u8],
        /// The bytes actually seen at the header offset.
        got: Vec<u8>,
    },

    /// Input is well-formed byte-wise but violates a schema invariant.
    #[error("{layer}: structural violation — {detail}")]
    Structural {
        /// Which parser layer detected the schema violation.
        layer: ParseLayer,
        /// Human-readable detail of which invariant was violated.
        detail: Cow<'static, str>,
    },

    /// A size / count guard was tripped by adversarial input.
    #[error("{layer}: quota exceeded — {detail}")]
    QuotaExceeded {
        /// Which parser layer tripped the guard.
        layer: ParseLayer,
        /// Human-readable detail (guard name + observed vs. limit).
        detail: Cow<'static, str>,
    },

    /// `checked_add` / `checked_mul` / `checked_sub` on attacker-controlled
    /// parse arithmetic returned `None`. Unreachable from well-formed input;
    /// `context` names the arithmetic site for diagnostic display.
    #[error("{layer}: arithmetic overflow at {context}")]
    ArithmeticOverflow {
        /// Which parser layer computed the overflowing arithmetic.
        layer: ParseLayer,
        /// Static name of the arithmetic site (e.g. `"cdh.offset + size"`).
        context: &'static str,
    },

    /// Caller violated the API contract (empty slice, directory-vs-file, etc.).
    #[error("contract violation — {detail}")]
    Contract {
        /// Which contract clause was violated.
        detail: Cow<'static, str>,
    },

    /// Underlying I/O failure.
    #[error(transparent)]
    Io(#[from] std::io::Error),

    /// Underlying ZIP-parser failure.
    #[error(transparent)]
    Zip(#[from] zip::result::ZipError),

    /// YARA-X rule-source compilation failed.
    #[error("yara rule compile error in namespace {namespace:?}: {detail}")]
    Yara {
        /// Namespace under which the failing rule was registered.
        namespace: String,
        /// Compiler diagnostic text (yara-x errors are not stably typed,
        /// so we capture the Display form).
        detail: String,
    },

    /// Parse pipeline failed at the named `layer`; the inner `anyhow::Error`
    /// chain is preserved via `#[source]` so `Display`/`Debug` and any
    /// `std::error::Error::source()` walker can recover the original cause
    /// chain without consulting `Display` text. Replaces the prior
    /// `Structural { layer, detail: e.to_string() }` collapse pattern at
    /// the apk parse entry points (`Apk::parse`, `Apk::parse_aab`,
    /// `Apk::parse_xapk`, `Apk::parse_multiple`).
    #[error("{layer}: parse failed — {source:#}")]
    ParseFailed {
        /// Which parser layer initiated the failing call.
        layer: ParseLayer,
        /// Inner cause chain from the parse dispatcher.
        #[source]
        source: anyhow::Error,
    },

    /// AAB protobuf `XmlNode`/`XmlElement` walker bounced past the recursion
    /// depth cap. Mirrors `MAX_AXML_DEPTH = 64` in `binary_xml.rs`: the AAB
    /// path is recursive (not iterative like AXML's stack walker), so on
    /// adversarial nesting we must abort with a typed `Err` to prevent
    /// stack overflow.
    #[error("aab: xml node recursion depth {depth} reached cap {cap}")]
    AabXmlNodeRecursionDepth {
        /// The depth at which the cap was tripped.
        depth: usize,
        /// The configured cap (`MAX_AAB_XML_NODE_DEPTH`).
        cap: usize,
    },

    /// ARSC `ResTable_config` parsed from a slice shorter than the
    /// 28-byte spec minimum. Without this typed `Err`, the parse would
    /// silently degrade to `ResTableConfig::default()`, collapsing
    /// per-locale entries onto the default config key. Surfacing the
    /// truncation at the parse boundary lets callers record-and-skip
    /// rather than shadow legitimate per-config resources with the
    /// default.
    #[error(
        "arsc: ResTable_config truncated — declared_size {declared_size} < spec minimum 28"
    )]
    ResTableConfigTruncated {
        /// Length of the slice passed to `ResTableConfig::parse` (equals
        /// the declared config-region size for the calling chunk's
        /// `header_size - 20`; at the public `parse` boundary it is the
        /// `data.len()` of the input).
        declared_size: u32,
    },

    /// ARSC `RES_TABLE_TYPE` (0x0201) chunk declared `type_id = 0`.
    /// AOSP `ResTable_type::id` is a 1-based index into the package's
    /// `type_strings` pool; a zero is structurally malformed. Without
    /// this guard, `(0_u8 as usize).wrapping_sub(1)` underflows to
    /// `usize::MAX`, `type_strings.get(usize::MAX)` returns `None`, and
    /// downstream resource entries get keyed under a prefixless empty
    /// `type_name`. A packer can use that to obscure resource lineage
    /// or collide multiple resource families under the same blank key.
    #[error("arsc: ResTable_type chunk declared type_id = 0 (spec requires 1-based)")]
    ResourcesTypeIdZero,

    /// ARSC `RES_TABLE_TYPE` (0x0201) chunk declared `flags` with bits
    /// outside `FLAG_SPARSE | FLAG_OFFSET16` (0x03) set. AOSP
    /// `ResourceTypes.h` defines only these two layout bits on
    /// `ResTable_type.flags`; remaining bits are MBZ. A non-zero value
    /// for the reserved bits is structurally malformed and the parser
    /// cannot honor an unknown layout discipline.
    ///
    /// In tolerant-parse callers (the current `parse_type_chunk`
    /// shape), the parser records `ARSC_RESERVED_TYPE_FLAGS_SET` and
    /// skips the chunk rather than promoting to a hard error. This
    /// variant exists for strict-parse callers that want the typed
    /// error to bubble.
    #[error(
        "arsc: ResTable_type chunk declared reserved flags bits set (observed=0x{observed:02X}, allowed=0x03 = FLAG_SPARSE|FLAG_OFFSET16)"
    )]
    ArscReservedTypeFlagsSet {
        /// Raw byte value of the `flags` field, with the two known bits
        /// (`FLAG_SPARSE`, `FLAG_OFFSET16`) preserved so a forensic
        /// reader can see which reserved bit was set.
        observed: u8,
    },

    /// A caller-supplied YARA rule used a restricted DSL directive (`include`
    /// or a non-allowlisted `import`). This is a security boundary: the MCP
    /// surface must not allow DSL-embedded filesystem reads.
    ///
    /// The `directive` field names the token (`include` or `import`); `detail`
    /// carries the value (path or module name). Callers should surface this as
    /// a typed rejection, NOT as a generic compile error — the distinction
    /// prevents an attacker from mining error messages for filesystem layout.
    #[error("yara rule source restricted: directive `{directive}` is not permitted (value: {detail:?})")]
    YaraRuleSourceRestricted {
        /// The restricted directive token: `"include"` or `"import"`.
        directive: String,
        /// The path or module name provided to the directive.
        detail: String,
    },

    /// On-disk APK file exceeds the [`crate::apk::MAX_APK_FILE_BYTES`]
    /// budget. The [`crate::apk::Apk::signing_info`] path reads the
    /// whole archive into memory for signing-block walking (separate
    /// from the per-entry `MAX_ENTRY_BYTES` budget consumed during
    /// decompression). Without this guard a ZIP64 archive can be
    /// legitimately 50+ GiB and would allocate that whole footprint
    /// before any signing analysis runs. The cap is set to 4 GiB —
    /// well above the largest production APKs observed in public corpora
    /// (~1 GiB) but small enough to foreclose the
    /// OOM-by-`std::fs::read` primitive.
    ///
    /// `layer` is [`ParseLayer::Zip`]: the check fires before any
    /// PKCS#7 / signing-block parsing begins; the failure is about the
    /// outer container size, not the signature subsystem.
    #[error("{layer}: apk file too large for signing-block scan — observed {observed} bytes, cap {cap}")]
    FileTooLarge {
        /// Which parser layer's pre-read gate tripped.
        layer: ParseLayer,
        /// `metadata.len()` observed on disk (open-fd metadata, not a
        /// path-based stat — closes the TOCTOU window between size
        /// check and read).
        observed: u64,
        /// Static cap (currently `MAX_APK_FILE_BYTES = 4 GiB`).
        cap: u64,
    },
}

/// Alias for `Result<T, ApkError>`. Public-API `pub fn`s return this;
/// internal helpers may still use `anyhow::Result` if convenient.
pub type Result<T> = std::result::Result<T, ApkError>;

/// Lift `droidsaw_common::guard::CountExceeded` into [`ApkError::QuotaExceeded`]
/// when a call site doesn't have explicit [`ParseLayer`] context. Defaults
/// to [`ParseLayer::Zip`] (outer-container catchall) — call sites that
/// know their inner-format layer should prefer explicit
/// `.map_err(|e| ApkError::QuotaExceeded { layer: ParseLayer::X,
/// detail: Cow::Owned(e.to_string()) })` to preserve the layer tag.
///
/// The Display form of `CountExceeded` (derived via `thiserror`) carries
/// `{item}: count {got} exceeds maximum {max} items ...` — `got` / `max` /
/// `item` are all preserved into `QuotaExceeded.detail`.
impl From<droidsaw_common::guard::CountExceeded> for ApkError {
    fn from(e: droidsaw_common::guard::CountExceeded) -> Self {
        ApkError::QuotaExceeded {
            layer: ParseLayer::Zip,
            detail: Cow::Owned(e.to_string()),
        }
    }
}

/// Convert a `Result<T, E>` where `E: Display` into `Result<T, ApkError>`
/// by tagging the error with a [`ParseLayer`] and wrapping as
/// [`ApkError::Structural`]. Used at crate-boundary `pub fn`s to lift
/// internal helpers (which may still return `anyhow::Error` or other
/// error types) into the typed public surface.
///
/// Textual visibility is the point: every call site states which
/// [`ParseLayer`] the failure occurred at, so un-migrated internal
/// `anyhow::bail!` debt is grep-able.
pub trait IntoApk<T> {
    /// Convert to `Result<T, ApkError::Structural { layer, detail }>`.
    fn structural(self, layer: ParseLayer) -> Result<T>;
}

impl<T, E: std::fmt::Display> IntoApk<T> for std::result::Result<T, E> {
    fn structural(self, layer: ParseLayer) -> Result<T> {
        self.map_err(|e| ApkError::Structural {
            layer,
            detail: Cow::Owned(e.to_string()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_count_exceeded_preserves_got_max_and_item() {
        let ce = droidsaw_common::guard::CountExceeded {
            got: 0x4000_0000,
            max: 7,
            item: "axml string_count",
        };
        let err: ApkError = ce.into();
        match err {
            ApkError::QuotaExceeded { layer, detail } => {
                assert!(matches!(layer, ParseLayer::Zip), "default layer is Zip");
                assert!(
                    detail.contains("axml string_count"),
                    "item preserved: {detail}"
                );
                assert!(
                    detail.contains("count 1073741824"),
                    "got preserved: {detail}"
                );
                assert!(detail.contains("maximum 7"), "max preserved: {detail}");
            }
            other => panic!("expected QuotaExceeded, got {other:?}"),
        }
    }
}
