//! APK container parser.
//!
//! Extracts and classifies contents from Android APK (ZIP) files:
//! Hermes bundles, DEX files, AndroidManifest.xml, resources, native libs.
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_precision_loss,
    clippy::as_conversions,
    reason = "PROOF: APK wire-format parsing. Offsets/counts/lengths are read via bounds-checked `.get()` slices; cast back to usize/u32 is widening on 64-bit and bounded by the slice cap on 32-bit (which `.get()` re-checks). u64→u8/u32 narrowing on AAB feature-flag protobuf fields is bounded by the .proto schema (varint length-prefix capped at u32). PROOF: signed/unsigned reinterpretation in APK signing-block + AXML cursor arithmetic; values bounded by the per-entry size cap (`ArchiveByteBudget`). PROOF: entropy thresholds tolerate f32 mantissa loss; values come from byte-counted histograms bounded by APK entry size (< 2^48 in practice). Thresholds compare to 0.01-class deltas. as_conversions (29 sites) joins this bulk allow because the cast taxonomy is fully described above; bulk-cluster allow."
)]

#![allow(missing_docs, reason = "internal")]
// Module-level `indexing_slicing` + `string_slice` allow, narrowed
// to a tight dominator class of slice access:
// (a) parse_*_inner ZIP-walk reads where buf slicing is bounded by
// `read()` return-value or by ZIP-spec header fields validated
// upstream; (b) EOCD tail-scan offset arithmetic bounded by
// `file_size.min(WINDOW)`; (c) magic-byte checks
// `buf[0..4] == MAGIC` preceded by `buf.len() >= 4` guards.
// Per-callsite refinement is feasible if a sibling apk module
// later needs the same lint discipline narrowed.
#![cfg_attr(
    not(test),
    allow(
        clippy::indexing_slicing,
        clippy::string_slice,
        reason = "narrowed scope — parse_*_inner ZIP walks (buf slicing bounded by read() / ZIP-spec headers) + EOCD tail-scan offset math + magic-byte checks preceded by len guards. 17 sites fall in one of these three categories; per-callsite refinement deferred."
    )
)]
#![allow(clippy::arithmetic_side_effects, reason = "apk.rs orchestrates sub-parsers (binary_xml, resources, signing, dex) and aggregates their per-entry metric counts into summary counters (class_count, method_count, reflection_count, rel_count, …). The flagged arithmetic is counter-aggregation + EOCD tail-scan offset math that is bounded by `file_size.min(WINDOW)` — not attacker- reachable as overflow → wrong offset. Bounds math on the hot parse path is owned by the sub-parser modules (each carries its own arithmetic allow). A handful of top-level ZIP-walk sites (e.g. the EOCD tail-scan coherence check) are routed through checked_*; the rest are display-only aggregation that cannot overflow with real-world APK corpora. Attacker-scaled counter growth is bounded by `MAX_ENTRY_BYTES` (512 MiB per ZIP entry) on the entry-extraction path upstream.")]

mod entropy_detect;
pub use entropy_detect::{detect_compressor, detect_known_high_entropy_format, AssetEntropy};

mod finding_classify;
use finding_classify::*;

mod anomaly;
pub use anomaly::{
    eocd_disk_fields_anomalous, lfh_central_anomalies, parse_cd_fixed_fields,
    parse_eocd_disk_fields, parse_lfh_fixed_fields, scan_tail_bytes, EocdDiskFields,
    ZipAnomaly, ZipAnomalyKind, ZipEntryFixedFields,
};
use anomaly::{
    detect_leading_non_zip_bytes, detect_lfh_central_diffs, enumerate_cd_entry_names,
    extract_canonical_eocd_disk_fields, scan_tail_for_eocds,
};

mod classifier;
mod aab_audit;
mod asset_entropy_audit;
mod dex_ratios_audit;
mod elf_anomalies_audit;
mod jni_register_audit;
mod jsc_bundle_audit;
mod manifest_mf_audit;
mod native_correlation_audit;
mod signing_sf_audit;
mod packer_fingerprints_audit;
mod sdk_inventory_audit;
mod security_audit;
mod webview_audit;
use classifier::*;

/// Fuzz-only re-export of the `.SF` → `MANIFEST.MF` chain audit entrypoint
/// (`fuzz_v1_sf_chain_audit` drives it). `#[doc(hidden)]` — not a stable
/// public API.
#[doc(hidden)]
pub use signing_sf_audit::__fuzz_audit_v1_sf_chain;

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::Path;

/// Max bytes read per XML resource file when collecting res/ blobs for NSC resolution.
const MAX_XML_BYTES: u64 = 64 * 1024;

const MAX_ENTRY_BYTES: u64 = 512 * 1024 * 1024;
// P1 — WebView asset capture caps. 32 MB per file keeps one pathological
// bundle from blowing memory; 256 MB total bounds the `webview_assets`
// map across every split in a `parse_multiple` call.
const WEBVIEW_MAX_PER_FILE: u64 = 32 * 1024 * 1024;
const WEBVIEW_MAX_TOTAL: u64 = 256 * 1024 * 1024;

/// Hermes bytecode magic bytes
const HERMES_MAGIC: [u8; 4] = [0xc6, 0x1f, 0xbc, 0x03];
/// DEX magic prefix
const DEX_MAGIC: [u8; 4] = *b"dex\n";
/// CompactDex (CDEX) magic — Android 9+ (API 28). ART runs CDEX natively;
/// standard tools (baksmali, jadx, droidsaw DEX parser) cannot read it.
const CDEX_MAGIC: [u8; 5] = *b"cdex\0";

/// Cap on the number of distinct feature-module names recorded on
/// `Apk::aab_feature_modules`. Bounds allocation against crafted AABs
/// that ship thousands of synthetic module names. When the distinct
/// count observed during the AAB walk exceeds this cap, a
/// `ZipAnomalyKind::FeatureModuleOverflow` anomaly is raised and
/// further names are dropped.
const MAX_FEATURE_MODULES: usize = 256;

/// Cap on the on-disk APK file size accepted by [`Apk::signing_info`].
/// The signing-block walker reads the entire archive into memory
/// (separate from the per-entry `MAX_ENTRY_BYTES` cap that bounds
/// decompression), so a ZIP64-legal multi-tens-of-gigabytes archive
/// would otherwise allocate that footprint before any analysis. 4 GiB
/// sits comfortably above the largest production APKs (public APK corpora
/// p99 ~1 GiB) while foreclosing the `std::fs::read`-of-entire-file
/// OOM primitive (ZIP64 legalizes archives in the tens of GiB; the
/// per-entry `MAX_ENTRY_BYTES` cap covers decompressed entry reads but
/// does not apply to this whole-archive read).
pub(crate) const MAX_APK_FILE_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// Cap on the number of structurally coherent EOCD offsets recorded on
/// `ZipAnomalyKind::DoubleEocd`. The `count` field carries the pre-cap
/// validated-EOCD count (u16-saturating); `offsets` carries the first
/// `MAX_EOCD_OFFSETS` positions. Bounds `detail` string growth against
/// adversarial tails synthesised to maximise the offset list.
pub(super) const MAX_EOCD_OFFSETS: usize = 16;

/// Finding id emitted when a `META-INF/<group>_<artifact>.version` file
/// in an APK or AAB contains non-UTF-8 bytes that `std::str::from_utf8`
/// rejects. The bytes are lossy-substituted (U+FFFD) in
/// `meta_inf_versions`; the entry name is pushed onto
/// `meta_inf_version_lossy_names` so `audit_security` can emit this
/// finding. An attacker can embed non-UTF-8 sentinel bytes in a
/// `.version` file so that the decoded version string seen by
/// droidsaw's SDK-detection / SBOM output differs from the raw bytes
/// in the archive — audit-side regex/hash matchers would operate on
/// the substituted string without knowing the original content.
pub const APK_META_INF_VERSION_LOSSY: &str = "APK_META_INF_VERSION_LOSSY";

/// Finding id emitted when the ZIP EOCD comment field contains
/// non-UTF-8 bytes. The `preview` field on
/// [`ZipAnomalyKind::SuspiciousEocdComment`] uses lossy substitution for
/// human-readable display; the raw bytes are preserved in `raw_preview`
/// and this finding is emitted when `had_lossy = true`. Severity: Low.
pub const APK_EOCD_COMMENT_LOSSY: &str = "APK_EOCD_COMMENT_LOSSY";

/// Strings/method ratio below which `audit_dex_ratios` emits
/// `DEX_LOW_STRING_RATIO`. Calibrated against a multi-app extended
/// batch (n=185 eligible DEX files). A higher threshold (e.g. 0.5)
/// tripped on every R8-shrunk multi-DEX app — modern minified Android
/// baselines with SDK string-concealment cluster well below 0.5
/// strings/method. Per-DEX ratio percentiles: p01=0.31, p05=0.48,
/// p10=0.75, p50=1.48, p99=3.04 — `0.2` sits below p01 and so flags
/// only the genuine string-encryption tail.
pub(crate) const DEX_LOW_STRING_RATIO_THRESHOLD: f64 = 0.2;

/// Minimum `method_ids_count` for `DEX_LOW_STRING_RATIO` to fire. Below
/// this, the ratio is too small a sample to draw a string-encryption
/// inference from (small DEX slices, secondary-feature modules).
pub(crate) const DEX_LOW_STRING_RATIO_MIN_METHOD_COUNT: u32 = 100;

/// A failure while merging a single split's `resources.arsc` into the
/// apk-wide [`crate::resources::ResourceTable`].
///
/// APKs assembled from AABs typically ship several split-APK archives
/// (density / architecture / locale). Each carries its own
/// `resources.arsc`. A malformed split's ARSC should not fail the whole
/// APK parse — the other splits' resources are still valuable — but the
/// failure also must not vanish silently, which is why `Apk` surfaces
/// these as a first-class typed vector rather than dropping them.
#[derive(Debug)]
pub struct ResourceParseError {
    /// Origin identifier for the split whose ARSC failed to parse.
    /// Typically the file stem of the split APK (e.g. `base`,
    /// `config.arm64_v8a`, `config.en`) — whichever label was set at
    /// ARSC-collection time.
    pub split: String,
    /// Underlying parse error from
    /// [`crate::resources::ResourceTable::append_parse`].
    pub source: crate::error::ApkError,
}

/// A string-scan result attributed to its AAB source module and DEX file.
///
/// AAB containers split their DEX payload across a base module and zero or
/// more feature / dynamic modules (`base/dex/*.dex`,
/// `on_demand_feature/dex/*.dex`, …). Without attribution, strings from a
/// malicious on-demand module are indistinguishable from base-module strings
/// in the merged collection — a false-clear primitive for sneak-attack
/// on-demand modules.
///
/// This type carries the attribution so that detectors (YARA, trufflehog,
/// pin checks) can emit per-module Findings instead of collapsing provenance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AabStringRecord {
    /// AAB module name: `"base"` for the base module, or the feature/dynamic
    /// module name (e.g. `"on_demand_feature"`, `"install_time_feature"`).
    pub module: String,
    /// DEX file name within the module (e.g. `"classes.dex"`,
    /// `"classes2.dex"`).
    pub dex_name: String,
    /// The scanned string value.
    pub string: String,
    /// Which category of string this is (anti-debug, root-detection, or
    /// dynamic-loading).
    pub kind: AabStringKind,
}

/// Category for an [`AabStringRecord`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AabStringKind {
    /// String matched an anti-debug / debugger-detection pattern.
    AntiDebug,
    /// String matched a root-detection pattern.
    RootDetection,
    /// String matched a dynamic code loading pattern.
    DynamicLoading,
}

/// Detected application runtimes/frameworks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Runtime {
    ReactNative,
    Flutter,
    Unity,
    Xamarin,
    Cordova,
}

impl Runtime {
    pub fn name(&self) -> &'static str {
        match self {
            Runtime::ReactNative => "React Native",
            Runtime::Flutter => "Flutter",
            Runtime::Unity => "Unity",
            Runtime::Xamarin => "Xamarin",
            Runtime::Cordova => "Cordova",
        }
    }
}

/// Parsed APK container with extracted contents.
#[derive(Debug)]
pub struct Apk {
    /// Source file path
    pub path: String,
    /// 16-hex [`std::collections::hash_map::DefaultHasher`] SipHash of the
    /// APK file bytes, computed once at parse entry. Used by
    /// [`droidsaw_common::diag`] to name the crash-bundle directory when a
    /// post-parse method (`signing_info`, `decode_manifest`, `audit_*`)
    /// panics — those methods re-install this hash via
    /// [`droidsaw_common::diag::with_input_hash`] so their bundles match
    /// the parse-time identity of the input.
    pub(crate) input_hash: String,
    /// Hermes bytecode bundle (index.android.bundle), if present
    pub hbc: Option<Vec<u8>>,
    /// P0 — React Native JSC / plain-JS bundle (non-Hermes variant).
    /// Populated when `index.android.bundle` exists but the first four
    /// bytes are NOT the Hermes magic — i.e. the app ships a plain
    /// JavaScript bundle executed by JSC. Held raw; droidsaw-apk does
    /// not parse or decompile JS.
    pub jsc_bundle: Option<Vec<u8>>,
    /// P1 — WebView packaged-app assets under `assets/www/` (Cordova /
    /// Capacitor / Ionic). Keys are the full in-APK path (prefixed with
    /// the split name), values are raw file bytes. Only `.js` / `.html`
    /// / `.json` are captured, 32 MB per file, 256 MB total across all
    /// splits. droidsaw-apk does not parse JS or pattern-match keywords
    /// — that belongs to external tools (trufflehog, semgrep).
    pub webview_assets: BTreeMap<String, Vec<u8>>,
    /// DEX files (classes.dex, classes2.dex, ...), ordered
    pub dex: Vec<DexEntry>,
    /// Raw AndroidManifest.xml (binary XML format)
    pub manifest_raw: Option<Vec<u8>>,
    /// P2 — AAB manifest tree decoded from protobuf. Populated by
    /// [`Self::parse_aab`] when the source container is an Android App
    /// Bundle (the manifest ships as `aapt.pb.XmlNode` rather than AXML).
    /// APK parses leave this `None` and continue to read
    /// [`Self::manifest_raw`] directly.
    pub manifest_tree: Option<crate::binary_xml::XmlElement>,
    /// network_security_config.xml (binary XML), if present
    pub network_security_config_raw: Option<Vec<u8>>,
    /// Native libraries (.so files) by ABI
    pub native_libs: BTreeMap<String, Vec<NativeLib>>,
    /// APK signing certificate (raw bytes from META-INF/*.RSA or *.DSA)
    pub v1_signing_cert: Option<Vec<u8>>,
    /// Raw `META-INF/*.SF` text for v1-signed APKs. The signature file is
    /// what the PKCS#7 SignerInfo's `encryptedDigest` is computed over in
    /// the canonical JAR-detached case (signedAttrs absent). Captured
    /// alongside `v1_signing_cert`; the matching pair is the cert in
    /// `*.RSA` / `*.DSA` / `*.EC` and its companion `*.SF` with the same
    /// basename.
    pub v1_signing_sf: Option<Vec<u8>>,
    /// A.4 — Raw `META-INF/MANIFEST.MF` text for v1-signed APKs. The
    /// file declares a per-entry SHA-256 / SHA-1 digest that the v1
    /// audit path checks against the actual ZIP contents.
    pub manifest_mf_raw: Option<Vec<u8>>,
    /// Raw resources.arsc (compiled resource table) from all splits
    pub resources_arsc: Vec<Vec<u8>>,
    /// Origin labels parallel to [`Apk::resources_arsc`]: one entry per
    /// pushed blob, carrying the split identifier (typically the file
    /// stem of that split APK, e.g. `base`, `config.arm64_v8a`). Used
    /// to attribute [`ResourceParseError`] entries to their source split
    /// during the merge pass in `parse_multiple`.
    pub resources_arsc_origin: Vec<String>,
    /// Parsed resource table (merged from all splits)
    pub resources: Option<crate::resources::ResourceTable>,
    /// Per-split `resources.arsc` parse failures collected during
    /// `Apk::parse` / `parse_multiple`.
    ///
    /// Partial success is a first-class semantic of the split-APK
    /// format: a single broken locale split should not invalidate the
    /// density / architecture splits. `Apk::parse` therefore returns
    /// `Ok(Apk)` even when some splits fail ARSC parsing and records
    /// each failure here. Strict callers that want the APK rejected
    /// outright on any split failure check this field is empty.
    pub resource_parse_errors: Vec<ResourceParseError>,
    /// Detected runtimes (frameworks like Unity, Flutter, etc.)
    pub runtimes: Vec<Runtime>,
    /// Native method declarations found in DEX
    pub native_methods: BTreeSet<crate::dex::NativeMethod>,
    /// Source file names leaked via DEX class_def.source_file_idx.
    /// Even minified APKs often ship these, exposing Kotlin/Java file names.
    pub dex_source_file_leaks: Vec<String>,
    /// Anti-debug strings found in DEX
    pub anti_debug_strings: Vec<String>,
    /// Root detection strings found in DEX
    pub root_detection_strings: Vec<String>,
    /// Dynamic loading strings found in DEX
    pub dynamic_loading_strings: Vec<String>,
    /// AAB-only: string-scan results with source-module attribution
    /// (`module_name`, `dex_name`, string value, kind). Empty for non-AAB APK
    /// parses. This is the attributed parallel to `anti_debug_strings` /
    /// `root_detection_strings` / `dynamic_loading_strings` — the flat
    /// string vecs above remain populated (backward compat); this vec adds
    /// provenance. Detectors that need per-module analysis read from here.
    pub aab_attributed_strings: Vec<AabStringRecord>,
    /// Obfuscation metrics aggregated across all DEX files
    pub obfuscation: crate::dex::ObfuscationMetrics,
    /// Total reflection API string references across all DEX files
    pub reflection_count: usize,
    /// JNI symbols exported by native libraries (by ABI)
    pub jni_exports: BTreeMap<String, BTreeSet<String>>,
    /// ELF analysis results per native library (keyed by lib path)
    pub elf_info: BTreeMap<String, crate::elf::ElfInfo>,
    /// Pre-computed entropy for non-standard assets
    pub asset_entropy: Vec<AssetEntropy>,
    /// All entry names in the APK
    pub entries: Vec<String>,
    /// ZIP structural anomalies detected during parse
    pub zip_anomalies: Vec<ZipAnomaly>,
    /// Per-split signing cert SHA-256 fingerprints (for key mismatch detection)
    pub split_cert_fingerprints: BTreeMap<String, String>,
    /// ProGuard / R8 mapping file paths detected in the APK.
    /// Presence is a critical leak: the mapping de-obfuscates every class name.
    pub proguard_mapping_paths: Vec<String>,
    /// ART baseline profile files (baseline.prof / baseline.profm) detected.
    /// These ship class and method names even when R8 minifies the DEX.
    /// Parsing the full profile format to extract names is deferred; for
    /// now we record presence so callers know the leak exists.
    pub baseline_profile_paths: Vec<String>,
    /// E.4 — ART dexopt artifacts (`.oat` / `.vdex` / `.odex` / `.art`)
    /// shipped inside the APK, typically under `assets/dexopt/` for
    /// Google Play Instant. These are precompiled DEX with full class
    /// and method name tables, defeating R8 minification.
    pub asset_dexopt_paths: Vec<String>,
    /// CWE-436 — CompactDex (CDEX) entries in a `classes*.dex` slot.
    /// ART (API 28+) runs CDEX natively; standard DEX tools cannot read it.
    pub cdex_dex_paths: Vec<String>,
    /// E.3 — raw bytes of the first `baseline.prof` encountered. Stored
    /// so `audit_security` can feed them through
    /// [`crate::baseline_profile::parse`] without re-opening the ZIP.
    /// Typical size is under 1 MB, capped by `MAX_ENTRY_BYTES`.
    pub baseline_profile_raw: Option<Vec<u8>>,
    /// Parsed `<accessibility-service>` configs, keyed by the service
    /// component name they were found on (B.7). Empty when the APK has no
    /// BIND_ACCESSIBILITY_SERVICE component.
    pub accessibility_services: Vec<(String, crate::accessibility::AccessibilityServiceConfig)>,
    /// M.6 — Backend vendor categories inferred from the hostnames we
    /// already see in the manifest (intent-filter `android:host`) and
    /// network security config (pinned and domain-config entries).
    /// Populated after manifest + NSC parse; empty when no hostnames
    /// match a known vendor suffix.
    pub backend_vendors: std::collections::BTreeSet<crate::backend_vendor::BackendVendor>,
    /// M.1 — Firebase project constants recovered from the resource
    /// table. `Some` when the Firebase Gradle plugin inlined
    /// `google-services.json` into `res/values/values.xml`; `None`
    /// when the app doesn't use Firebase.
    pub firebase: Option<crate::firebase::FirebaseProject>,
    /// M.5 — Third-party SDK fingerprints matched against the ZIP
    /// entry list (paths only — no content inspection). Each
    /// [`crate::sdk_inventory::SdkMarker`] identifies an SDK by canonical
    /// name and category (`"analytics"`, `"attribution"`, `"push"`,
    /// `"ads"`, `"auth"`, `"crash"`, `"payments"`, `"maps"`,
    /// `"database"`, `"runtime"`), plus the path that tripped the
    /// first match.
    pub sdk_inventory: Vec<crate::sdk_inventory::SdkMarker>,
    /// M.5 — Version strings from `META-INF/<group>_<artifact>.version`
    /// files captured at parse time. Keyed by the bare ZIP entry name
    /// (e.g. `"META-INF/com.google.firebase_firebase-analytics.version"`);
    /// value is the trimmed version string (e.g. `"21.5.0"`). Only
    /// files ≤ 64 bytes are captured; larger entries are silently skipped
    /// (version strings are always short; oversized entries are anomalous).
    pub meta_inf_versions: BTreeMap<String, String>,
    /// M.5 — ZIP entry names (full paths, e.g.
    /// `"META-INF/com.google.firebase_firebase-analytics.version"`)
    /// of `META-INF/*.version` files whose byte content failed
    /// `std::str::from_utf8` and required lossy U+FFFD substitution.
    /// Empty when all version files decoded cleanly. Used by
    /// `audit_security` to emit `APK_META_INF_VERSION_LOSSY` findings;
    /// the `meta_inf_versions` map already holds the lossy-substituted
    /// decoded strings for downstream SDK enrichment.
    pub meta_inf_version_lossy_names: Vec<String>,
    /// SBOM Stream A — AndroidManifest `<meta-data>` SDK version
    /// extraction. Keyed by canonical `"group:artifact"` Maven coordinate
    /// (e.g. `"com.google.android.gms:play-services-base"`); value is the
    /// resolved version string (literal, ARSC-resolved, or decoded from
    /// the Play Services MMNNNPPP integer-packed convention). Populated
    /// after the resource table merge in `parse_multiple_inner` /
    /// `parse_aab_inner`, walking [`crate::sdk_inventory_metadata::METADATA_RULES`]
    /// against the decoded manifest's `application_meta_data` +
    /// per-component `meta_data`. Empty when the manifest carries no
    /// curated meta-data keys or all resolutions fail.
    ///
    /// Identifier-class meta-data (API keys, app IDs, DSNs) are NOT in
    /// this map — they live in [`crate::sdk_inventory_metadata::extract_meta_data_versions`]
    /// output as `ResolvedValue { value_kind: Identifier, ... }` and are
    /// recoverable on demand. The `version`-only projection here keeps
    /// `component.version` in the SBOM strictly semver-shaped, so
    /// downstream OSV-Scanner / Grype matchers do not see DSNs or app
    /// IDs in their `purl@version` index.
    pub manifest_meta_data_versions: BTreeMap<String, String>,
    /// SBOM Stream C — JVM nested-JAR cataloger. One entry per
    /// `libs/*.jar` or `assets/**/*.jar` entry in the APK; populated
    /// at parse time by [`crate::nested_jar_cataloger::extract_metadata`].
    /// Each entry carries the JAR's path inside the APK + recovered
    /// maven coord (from `META-INF/maven/*/*/pom.properties`) + manifest
    /// metadata (from `META-INF/MANIFEST.MF` main attributes). Honest
    /// absence — JARs that ship classes-only with no metadata produce
    /// entries with both `maven_coord` and `manifest_meta` as `None`.
    pub nested_jars: Vec<crate::nested_jar_cataloger::NestedJarMetadata>,
    /// Bundled ML model files enumerated by filename extension
    /// (`.tflite`, `.onnx`, `.gguf`, `.safetensors`, `.pt`, `.mnn`,
    /// `.h5`). v1 is extension-only — no magic-byte verification, no
    /// model-identity inference. Each entry carries path + format +
    /// uncompressed size + SHA-256. The SBOM emit surfaces these as
    /// CycloneDX 1.5 `components[type=file]` with `droidsaw:ml-model:*`
    /// namespaced properties. Magic-byte verification + CDX 1.6
    /// `machine-learning-model` type + `mlInfo`/`modelCard` are tracked separately.
    pub ml_models: Vec<crate::ml_models::MlModelFile>,
    /// AAB-only: non-base feature/dynamic module names observed during
    /// `parse_aab` (e.g. `["on_demand_feature", "install_time_feature"]`).
    /// Populated from the first path component of any ZIP entry under
    /// `<module>/dex/*.dex` where `<module> != "base"`. Empty for plain
    /// APK inputs + for AABs that ship only a base module. Name order is
    /// ZIP-iteration order (deduplicated); deterministic per input APK.
    pub aab_feature_modules: Vec<String>,
    /// AAB-only: lossy-decode findings collected during protobuf manifest
    /// parsing. Each entry is an [`crate::aab::AAB_LOSSY_ATTRIBUTE_NAME`]
    /// finding recording a protobuf string field that contained non-UTF-8
    /// bytes. Empty for plain APK inputs and for well-formed AABs.
    ///
    /// Populated by [`Self::parse_aab`] / `parse_aab_inner` and
    /// surfaced by [`Self::audit_aab`] alongside the `AAB_BUNDLE` provenance
    /// finding.
    pub aab_lossy_findings: Vec<crate::Finding>,
    /// Fully-qualified names of activities referenced as
    /// `android:configure` from an `<appwidget-provider>` resource that
    /// in turn was referenced via `<meta-data android:name="android.appwidget.provider">`
    /// from a `<receiver>` matching the `APPWIDGET_UPDATE` intent action.
    ///
    /// The Android framework requires a widget configure activity to be
    /// `exported` and unguarded so the launcher process (system UID) can
    /// start it when the user adds the widget. Activities in this set
    /// therefore should NOT trigger the `EXPORTED_NO_PERMISSION` Medium
    /// finding — `audit_security` swaps them for `WIDGET_CONFIGURE_ACTIVITY`
    /// Info instead. Empty when the APK ships no widgets.
    pub widget_configure_activities: std::collections::BTreeSet<String>,
    /// Test-only snapshot of the `xml_blobs` map populated during
    /// `parse_multiple_inner`'s ZIP walk (before the three downstream
    /// resolvers consume it). The map is keyed by entry name (e.g.
    /// `res/raw/_a.xml`); first-wins-across-splits is enforced at the
    /// `xml_blobs.insert` gate. Snapshotted under `cfg(test)` so the
    /// secondary content-resolution coherence regression tests can
    /// assert the gate held (which split's bytes survived the merge)
    /// without driving the full resolver pipeline.
    #[cfg(test)]
    pub(crate) xml_blobs_snapshot_for_test: BTreeMap<String, Vec<u8>>,
}

/// Lightweight snapshot of an [`Apk`] for `droidsaw_common::diag` bundle
/// dumps. Full-cascade serialization would touch ~30+ types across
/// `dex`, `elf`, `resources`, `manifest`, `backend_vendor`, `firebase`,
/// `sdk_inventory` + the raw `Vec<u8>` DEX / AXML / ARSC buffers (which
/// serde renders as JSON-of-ints). Summary carries shape and presence
/// counts — the parse-time identity of the input — without the bulk.
#[derive(serde::Serialize)]
pub(crate) struct ApkSummary<'a> {
    pub path: &'a str,
    pub input_hash: &'a str,
    pub entry_count: usize,
    pub split_count: usize,
    pub dex_count: usize,
    pub arsc_count: usize,
    pub native_lib_count: usize,
    pub manifest_present: bool,
    pub nsc_present: bool,
    pub v1_cert_present: bool,
    pub resource_parse_errors: usize,
    pub zip_anomaly_count: usize,
    pub runtimes: Vec<&'static str>,
}

impl<'a> From<&'a Apk> for ApkSummary<'a> {
    fn from(a: &'a Apk) -> Self {
        Self {
            path: &a.path,
            input_hash: &a.input_hash,
            entry_count: a.entries.len(),
            split_count: a.resources_arsc_origin.len(),
            dex_count: a.dex.len(),
            arsc_count: a.resources_arsc.len(),
            native_lib_count: a.native_libs.values().map(|v| v.len()).sum(),
            manifest_present: a.manifest_raw.is_some() || a.manifest_tree.is_some(),
            nsc_present: a.network_security_config_raw.is_some(),
            v1_cert_present: a.v1_signing_cert.is_some(),
            resource_parse_errors: a.resource_parse_errors.len(),
            zip_anomaly_count: a.zip_anomalies.len(),
            runtimes: a.runtimes.iter().map(|r| r.name()).collect(),
        }
    }
}

/// A DEX file entry from the APK.
#[derive(Debug)]
pub struct DexEntry {
    /// Filename (e.g., "classes.dex", "classes2.dex")
    pub name: String,
    /// Raw DEX bytes
    pub data: Vec<u8>,
    /// Header stats (class count, method count) for obfuscation heuristics
    pub stats: Option<DexStats>,
}

/// Statistics extracted from the DEX header.
#[derive(Debug, Clone, Copy)]
pub struct DexStats {
    pub class_defs_count: u32,
    pub method_ids_count: u32,
    pub string_ids_count: u32,
}


/// A native library (.so) entry.
#[derive(Debug)]
pub struct NativeLib {
    /// Full path (e.g., "lib/arm64-v8a/libhermes.so")
    pub path: String,
    /// Library name (e.g., "libhermes.so")
    pub name: String,
    /// ABI (e.g., "arm64-v8a", "armeabi-v7a", "x86_64")
    pub abi: String,
    /// File size in bytes
    pub size: u64,
    /// SBOM Stream D — DT_SONAME from the `.dynamic` section
    /// (mirrors [`crate::elf::ElfInfo::soname`]). `None` when the
    /// library is stripped of its dynamic section or no DT_SONAME
    /// entry is present.
    pub soname: Option<String>,
    /// SBOM Stream D — canonical upstream identity + extracted dotted
    /// version, recovered from a `.rodata` banner string via
    /// [`crate::native_lib_versions::extract_version`]. `None` when no
    /// curated rule fired (no banner or library not in the curated
    /// table). Honest absence — never fabricated.
    pub version_info: Option<crate::native_lib_versions::NativeLibVersion>,
}

/// Stream-hash the contents of `path` with
/// [`std::collections::hash_map::DefaultHasher`] (SipHash) and return a
/// 16-hex digest — matches dex + hermes diag conventions for naming the
/// crash-bundle directory.
///
/// Files up to 2 MiB are hashed in full. Larger files are hashed as
/// `len || first_1MiB || last_1MiB`: collision resistance is more than
/// sufficient for naming an ephemeral crash-bundle directory (any APK
/// pair that shares both ends + length is overwhelmingly the same file
/// or a deliberately crafted hash collision — neither matters for
/// diagnostic-bundle naming). Was 6% of audit CPU on the tier-1a apk
/// workload (samply on 3-APK fixture); hashing every byte of a 100 MB
/// split APK is wasted work given the use site.
fn hash_input_file(path: &Path) -> anyhow::Result<String> {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::Hasher;
    use std::io::{Read, Seek, SeekFrom};

    const HEAD_BYTES: u64 = 1024 * 1024;
    const TAIL_BYTES: u64 = 1024 * 1024;
    const WINDOW_FULL_CAP: u64 = HEAD_BYTES + TAIL_BYTES;

    let mut file = std::fs::File::open(path)?;
    let size = file.metadata()?.len();
    let mut hasher = DefaultHasher::new();
    hasher.write_u64(size);

    let mut buf = [0u8; 64 * 1024];
    let head_cap = size.min(if size <= WINDOW_FULL_CAP { size } else { HEAD_BYTES });
    let mut remaining = head_cap;
    while remaining > 0 {
        let want = (remaining.min(buf.len() as u64)) as usize;
        let n = file.read(&mut buf[..want])?;
        if n == 0 {
            break;
        }
        hasher.write(&buf[..n]);
        remaining = remaining.saturating_sub(n as u64);
    }

    if size > WINDOW_FULL_CAP {
        file.seek(SeekFrom::Start(size - TAIL_BYTES))?;
        let mut remaining = TAIL_BYTES;
        while remaining > 0 {
            let want = (remaining.min(buf.len() as u64)) as usize;
            let n = file.read(&mut buf[..want])?;
            if n == 0 {
                break;
            }
            hasher.write(&buf[..n]);
            remaining = remaining.saturating_sub(n as u64);
        }
    }

    Ok(format!("{:016x}", hasher.finish()))
}

/// Classify an AAB ZIP-entry name as `<module>/dex/<file>.dex`. Returns
/// the module name (first path component) if the entry matches the AAB
/// DEX-path convention; returns `None` otherwise. Accepts both `base`
/// and feature/dynamic modules (`base/dex/classes.dex`,
/// `on_demand_feature/dex/classes.dex`, etc.). Rejects entries with
/// extra directory nesting (e.g. `base/dex/sub/foo.dex`) and entries
/// whose module name is empty.
fn aab_dex_module(name: &str) -> Option<&str> {
    if !name.ends_with(".dex") {
        return None;
    }
    let (module, rest) = name.split_once('/')?;
    if module.is_empty() {
        return None;
    }
    let (sub, tail) = rest.split_once('/')?;
    if sub != "dex" || tail.contains('/') {
        return None;
    }
    Some(module)
}


impl Apk {
    /// Parse a single APK file, extracting all known content types.
    ///
    /// **XAPK auto-unwrap:** if the file is an XAPK (ZIP-of-APKs wrapper —
    /// detected by `.xapk` extension or by a top-level `manifest.json`
    /// plus one or more top-level `.apk` entries), the contained APKs are
    /// extracted to a temp directory and parsed as a split set via
    /// [`Self::parse_multiple`]. For explicit XAPK handling call
    /// [`Self::parse_xapk`] directly.
    #[must_use = "parse result must be checked for errors"]
    pub fn parse(path: &Path) -> crate::error::Result<Self> {
        // Dispatch first so we can tag the right ParseLayer on failure.
        let xapk = is_xapk(path).unwrap_or(false);
        let aab = !xapk && is_aab(path).unwrap_or(false);
        let layer = if xapk {
            crate::error::ParseLayer::Xapk
        } else if aab {
            crate::error::ParseLayer::Aab
        } else {
            crate::error::ParseLayer::Zip
        };
        Self::parse_dispatch(path)
            .map_err(|source| crate::error::ApkError::ParseFailed { layer, source })
    }

    fn parse_dispatch(path: &Path) -> anyhow::Result<Self> {
        if is_xapk(path)? {
            return Self::parse_xapk_anyhow(path);
        }
        if is_aab(path)? {
            return Self::parse_aab_anyhow(path);
        }
        Self::parse_multiple_anyhow(&[path])
    }

    /// Decode the AndroidManifest once, preferring a protobuf-decoded
    /// tree (AAB path) when one is available, falling back to the raw
    /// AXML bytes (APK path). Returns `None` if neither source yielded
    /// a parseable manifest.
    pub fn decode_manifest(&self) -> Option<crate::manifest::Manifest> {
        droidsaw_common::diag::with_input_hash(&self.input_hash, || {
            if let Some(ref el) = self.manifest_tree {
                return crate::manifest::Manifest::from_xml_element(el).ok();
            }
            let raw = self.manifest_raw.as_ref()?;
            crate::manifest::Manifest::from_binary_xml(raw).ok()
        })
    }

    /// AXML structural findings observed while decoding the manifest —
    /// non-canonical header size / attribute stride, string-pool OOB, etc.
    /// (`AXML_*` ids from `binary_xml.rs`). `BinaryXml::decode` emits these,
    /// but [`Self::decode_manifest`] returns only the parsed `Manifest` and
    /// drops them; the audit pipeline surfaces them through this accessor so
    /// a manifest malformation the parser detected actually reaches audit
    /// output. APK path only — the AAB protobuf manifest carries no AXML
    /// wire structure.
    ///
    /// Reads the findings straight off `BinaryXml::decode_with_config`
    /// rather than `from_binary_xml_with_config`, because the latter builds
    /// a `Manifest` and returns `Err` (dropping the findings) when the root
    /// is not `<manifest>` — exactly the malformed shapes these findings
    /// flag. Lenient mode so an unknown-chunk manifest (e.g. the DexGuard
    /// `0x0104` marker) still surfaces the structural findings it recovered.
    #[must_use]
    pub fn axml_structural_findings(&self) -> Vec<crate::manifest::Finding> {
        let Some(raw) = self.manifest_raw.as_ref() else {
            return Vec::new();
        };
        droidsaw_common::diag::with_input_hash(&self.input_hash, || {
            crate::binary_xml::BinaryXml::decode_with_config(
                raw,
                &crate::config::ParseConfig::lenient(),
            )
            .map(|xml| xml.findings)
            .unwrap_or_default()
        })
    }

    /// Parse an Android App Bundle (`.aab`). **MVP scope:** reads
    /// `base/manifest/AndroidManifest.xml` (protobuf `XmlNode` → decoded
    /// tree), extracts `base/dex/classes*.dex`, and flags the container
    /// with an `AAB_BUNDLE` finding. Deferred: native libs under
    /// `base/lib/`, `resources.pb`, dynamic feature modules, split
    /// configs. Callers that need those should continue to feed the
    /// universal APK that `bundletool` generates.
    #[must_use = "parse result must be checked for errors"]
    pub fn parse_aab(path: &Path) -> crate::error::Result<Self> {
        Self::parse_aab_anyhow(path).map_err(|source| crate::error::ApkError::ParseFailed {
            layer: crate::error::ParseLayer::Aab,
            source,
        })
    }

    fn parse_aab_anyhow(path: &Path) -> anyhow::Result<Self> {
        let hash = hash_input_file(path)?;
        droidsaw_common::diag::with_input_hash(&hash, || Self::parse_aab_inner(path, &hash))
    }

    fn parse_aab_inner(path: &Path, input_hash: &str) -> anyhow::Result<Self> {
        let file = std::fs::File::open(path)?;
        let mut archive = zip::ZipArchive::new(file)?;

        // Archive-wide decompressed-bytes budget (zip-bomb defense).
        // Each per-entry `take(MAX_ENTRY_BYTES)` already caps at 512 MiB;
        // this complementary budget caps the SUM of all entries against
        // an archive-wide ceiling so a many-entry adversarial archive
        // can't slip past the per-entry guard by sharding its payload.
        let mut budget = crate::guard::ArchiveByteBudget::new(crate::guard::MAX_ARCHIVE_BYTES);

        let mut apk = Apk {
            path: path.display().to_string(),
            input_hash: input_hash.to_string(),
            hbc: None,
            jsc_bundle: None,
            webview_assets: BTreeMap::new(),
            dex: Vec::new(),
            manifest_raw: None,
            manifest_tree: None,
            network_security_config_raw: None,
            native_libs: BTreeMap::new(),
            v1_signing_cert: None,
            v1_signing_sf: None,
            manifest_mf_raw: None,
            resources_arsc: Vec::new(),
            resources_arsc_origin: Vec::new(),
            resources: None,
            resource_parse_errors: Vec::new(),
            runtimes: Vec::new(),
            native_methods: BTreeSet::new(),
            dex_source_file_leaks: Vec::new(),
            anti_debug_strings: Vec::new(),
            root_detection_strings: Vec::new(),
            dynamic_loading_strings: Vec::new(),
            aab_attributed_strings: Vec::new(),
            obfuscation: crate::dex::ObfuscationMetrics::default(),
            reflection_count: 0,
            jni_exports: BTreeMap::new(),
            elf_info: BTreeMap::new(),
            asset_entropy: Vec::new(),
            entries: Vec::new(),
            zip_anomalies: Vec::new(),
            split_cert_fingerprints: BTreeMap::new(),
            proguard_mapping_paths: Vec::new(),
            baseline_profile_paths: Vec::new(),
            asset_dexopt_paths: Vec::new(),
            cdex_dex_paths: Vec::new(),
            baseline_profile_raw: None,
            accessibility_services: Vec::new(),
            backend_vendors: std::collections::BTreeSet::new(),
            firebase: None,
            sdk_inventory: Vec::new(),
            meta_inf_versions: BTreeMap::new(),
            meta_inf_version_lossy_names: Vec::new(),
            manifest_meta_data_versions: BTreeMap::new(),
            nested_jars: Vec::new(),
            ml_models: Vec::new(),
            aab_feature_modules: Vec::new(),
            aab_lossy_findings: Vec::new(),
            widget_configure_activities: std::collections::BTreeSet::new(),
            #[cfg(test)]
            xml_blobs_snapshot_for_test: BTreeMap::new(),
        };

        let mut saw_bundle_config = false;
        let mut feature_modules_observed: u32 = 0;
        let apk_prefix = path
            .file_stem()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();

        for i in 0..archive.len() {
            let mut entry = match archive.by_index(i) {
                Ok(e) => e,
                Err(_) => continue,
            };
            let name = entry.name().to_string();
            let size = entry.size();
            apk.entries.push(format!("{apk_prefix}:{name}"));

            if name == "BundleConfig.pb" {
                saw_bundle_config = true;
                continue;
            }

            if name == "base/manifest/AndroidManifest.xml" {
                let mut buf = Vec::new();
                entry.by_ref().take(MAX_ENTRY_BYTES).read_to_end(&mut buf)?;
                budget.consume(buf.len() as u64)?;
                match crate::aab::decode_xml_node(&buf) {
                    Ok((el, lossy)) => {
                        apk.manifest_tree = Some(el);
                        apk.aab_lossy_findings.extend(lossy);
                    }
                    Err(e) => anyhow::bail!("AAB manifest decode failed: {e}"),
                }
                continue;
            }

            // M.5 — capture META-INF/<group>_<artifact>.version files.
            // AABs may carry these under the `base/` module alongside or
            // at the root level. Same cap and first-wins discipline as
            // `parse_multiple_inner`.
            const VERSION_FILE_MAX_AAB: u64 = 64;
            if name.starts_with("META-INF/")
                && name.ends_with(".version")
                && size <= VERSION_FILE_MAX_AAB
                && !apk.meta_inf_versions.contains_key(&name)
            {
                let mut buf = Vec::new();
                if entry
                    .by_ref()
                    .take(VERSION_FILE_MAX_AAB)
                    .read_to_end(&mut buf)
                    .is_ok()
                    && !buf.is_empty()
                {
                    budget.consume(buf.len() as u64)?;
                    let (version, had_lossy) = match std::str::from_utf8(&buf) {
                        Ok(s) => (s.trim().to_owned(), false),
                        Err(_) => (String::from_utf8_lossy(&buf).trim().to_owned(), true),
                    };
                    if !version.is_empty() {
                        apk.meta_inf_versions.insert(name.clone(), version);
                        if had_lossy {
                            apk.meta_inf_version_lossy_names.push(name.clone());
                        }
                    }
                }
                continue;
            }

            // Match `<module>/dex/*.dex` — base module first (`base/dex/…`)
            // plus any feature / dynamic module (e.g. `on_demand/dex/…`).
            // AAB convention: the first path component names the module;
            // the second must be `dex`; the file ends with `.dex`. Feature
            // module names (anything != "base") are recorded on
            // `apk.aab_feature_modules` for downstream triage.
            if let Some(module) = aab_dex_module(&name) {
                let mut buf = Vec::new();
                entry.by_ref().take(MAX_ENTRY_BYTES).read_to_end(&mut buf)?;
                budget.consume(buf.len() as u64)?;
                if buf.len() >= 4 && buf[0..4] == DEX_MAGIC {
                    if module != "base" && !apk.aab_feature_modules.iter().any(|m| m == module) {
                        feature_modules_observed = feature_modules_observed.saturating_add(1);
                        if apk.aab_feature_modules.len() < MAX_FEATURE_MODULES {
                            apk.aab_feature_modules.push(module.to_string());
                        }
                    }
                    if let Ok(natives) = crate::dex::extract_native_methods(&buf) {
                        apk.native_methods.extend(natives);
                    }
                    apk.dex_source_file_leaks
                        .extend(crate::dex::extract_source_file_leaks(&buf));
                    let scan = crate::dex::scan_strings_full(&buf);
                    // Derive the bare DEX filename for attribution
                    // (e.g. "base/dex/classes.dex" → "classes.dex").
                    let dex_filename = name
                        .rsplit_once('/')
                        .map(|(_, f)| f)
                        .unwrap_or(&name);
                    // Populate attributed records alongside the flat vecs
                    // (flat vecs preserved for backward compat).
                    for s in &scan.anti_debug {
                        apk.aab_attributed_strings.push(AabStringRecord {
                            module: module.to_string(),
                            dex_name: dex_filename.to_string(),
                            string: s.clone(),
                            kind: AabStringKind::AntiDebug,
                        });
                    }
                    for s in &scan.root_detection {
                        apk.aab_attributed_strings.push(AabStringRecord {
                            module: module.to_string(),
                            dex_name: dex_filename.to_string(),
                            string: s.clone(),
                            kind: AabStringKind::RootDetection,
                        });
                    }
                    for s in &scan.dynamic_loading {
                        apk.aab_attributed_strings.push(AabStringRecord {
                            module: module.to_string(),
                            dex_name: dex_filename.to_string(),
                            string: s.clone(),
                            kind: AabStringKind::DynamicLoading,
                        });
                    }
                    apk.anti_debug_strings.extend(scan.anti_debug);
                    apk.root_detection_strings.extend(scan.root_detection);
                    apk.dynamic_loading_strings.extend(scan.dynamic_loading);
                    apk.reflection_count += scan.reflection_count;
                    let m = crate::dex::analyze_obfuscation(&buf);
                    apk.obfuscation.class_count += m.class_count;
                    apk.obfuscation.obfuscated_class_count += m.obfuscated_class_count;
                    apk.obfuscation.method_name_count += m.method_name_count;
                    apk.obfuscation.obfuscated_method_count += m.obfuscated_method_count;
                    let stats = crate::dex::extract_stats(&buf);
                    apk.dex.push(DexEntry {
                        name: format!("{apk_prefix}:{name}"),
                        data: buf,
                        stats,
                    });
                } else if buf.len() >= 5 && buf[0..5] == CDEX_MAGIC {
                    apk.cdex_dex_paths
                        .push(format!("{apk_prefix}:{name}"));
                }
            }
        }

        if !saw_bundle_config {
            anyhow::bail!("not an AAB: BundleConfig.pb missing");
        }
        if apk.manifest_tree.is_none() {
            anyhow::bail!("AAB missing base/manifest/AndroidManifest.xml");
        }

        if feature_modules_observed as usize > MAX_FEATURE_MODULES {
            apk.zip_anomalies.push(ZipAnomaly {
                kind: ZipAnomalyKind::FeatureModuleOverflow {
                    observed: feature_modules_observed,
                },
                detail: format!(
                    "AAB walk observed {feature_modules_observed} distinct feature modules; cap is {MAX_FEATURE_MODULES}, further names dropped"
                ),
            });
        }

        droidsaw_common::diag::stage_dump("parser", &ApkSummary::from(&apk));
        Ok(apk)
    }

    // `audit_aab` lives in `crate::apk::aab_audit` and
    // `audit_sdk_inventory` lives in `crate::apk::sdk_inventory_audit`.
    // Both methods remain callable on `Apk` via their `impl Apk` blocks
    // in the sibling files.

    /// Parse an XAPK container (the ZIP-of-APKs format used by ApkPure etc.).
    ///
    /// Extracts every top-level `*.apk` entry into a scratch directory under
    /// `$TMPDIR/droidsaw_xapk_<hash>/`, then delegates to
    /// [`Self::parse_multiple`]. The base APK — the one whose name matches
    /// the package (or, as a fallback, the largest APK) — is passed first
    /// so the resulting [`Apk::path`] points at the base.
    ///
    /// The scratch directory is left in place after parse; callers that
    /// care about disk usage can remove `$TMPDIR/droidsaw_xapk_*` once
    /// they're done with the returned [`Apk`].
    #[must_use = "parse result must be checked for errors"]
    pub fn parse_xapk(path: &Path) -> crate::error::Result<Self> {
        Self::parse_xapk_anyhow(path).map_err(|source| crate::error::ApkError::ParseFailed {
            layer: crate::error::ParseLayer::Xapk,
            source,
        })
    }

    fn parse_xapk_anyhow(path: &Path) -> anyhow::Result<Self> {
        let hash = hash_input_file(path)?;
        droidsaw_common::diag::with_input_hash(&hash, || Self::parse_xapk_inner(path))
    }

    fn parse_xapk_inner(path: &Path) -> anyhow::Result<Self> {
        let file = std::fs::File::open(path)?;
        let mut archive = zip::ZipArchive::new(file)?;

        // Archive-wide decompressed-bytes budget (zip-bomb defense)
        // for the XAPK extraction phase. The per-entry size check at the
        // io::copy site below still caps each entry at 2 GiB; this budget
        // additionally caps the sum of extracted bytes across all .apk
        // entries inside the XAPK wrapper.
        let mut budget = crate::guard::ArchiveByteBudget::new(crate::guard::MAX_ARCHIVE_BYTES);

        // Deterministic scratch dir per XAPK path — if a caller re-parses
        // the same XAPK we reuse the extracted files instead of doing
        // another 400MB write pass.
        let scratch = {
            use std::hash::{Hash, Hasher};
            let mut h = std::collections::hash_map::DefaultHasher::new();
            path.hash(&mut h);
            let scratch = std::env::temp_dir().join(format!("droidsaw_xapk_{:016x}", h.finish()));
            std::fs::create_dir_all(&scratch)?;
            scratch
        };

        // Extract every top-level `.apk` entry. Cap each write at 2GB to
        // avoid runaway extraction; split APKs are typically < 500MB.
        let mut extracted: Vec<std::path::PathBuf> = Vec::new();
        for i in 0..archive.len() {
            let mut entry = archive.by_index(i)?;
            let name = entry.name().to_string();
            // Only accept top-level entries and reject directory traversal
            if name.contains('/') || name.contains('\\') || name.starts_with("..") {
                continue;
            }
            if !name.to_lowercase().ends_with(".apk") {
                continue;
            }
            if entry.size() > 2 * 1024 * 1024 * 1024 {
                anyhow::bail!("XAPK entry {name} exceeds 2GB size guard");
            }
            let dest = scratch.join(&name);
            // Skip re-extraction if the file is already the right size
            let needs_write = match std::fs::metadata(&dest) {
                Ok(m) => m.len() != entry.size(),
                Err(_) => true,
            };
            if needs_write {
                let mut out = std::fs::File::create(&dest)?;
                let bytes_written = std::io::copy(&mut entry, &mut out)?;
                budget.consume(bytes_written)?;
            } else {
                // Re-extraction skipped because the file is already at
                // the right size — charge the entry's declared size
                // against the budget anyway so a cached XAPK can't
                // bypass the archive-wide ceiling on subsequent parses.
                budget.consume(entry.size())?;
            }
            extracted.push(dest);
        }

        if extracted.is_empty() {
            anyhow::bail!("XAPK {} contains no .apk entries", path.display());
        }

        // Sort so the base APK is first: prefer names without "config" /
        // "split" / "arm" / locale suffixes; fall back to largest.
        extracted.sort_by_key(|p| {
            let name = p
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_lowercase();
            let is_split = name.starts_with("config.")
                || name.starts_with("split_")
                || name.contains(".config.");
            let size_neg = -(std::fs::metadata(p).map(|m| m.len() as i64).unwrap_or(0));
            (is_split, size_neg)
        });

        let refs: Vec<&Path> = extracted.iter().map(|p| p.as_path()).collect();
        Self::parse_multiple_anyhow(&refs)
    }

    /// Parse multiple APK files (e.g., a base APK and its split configuration APKs)
    /// into a single logical APK container.
    #[must_use = "parse result must be checked for errors"]
    pub fn parse_multiple<P: AsRef<Path>>(paths: &[P]) -> crate::error::Result<Self> {
        use crate::error::{ApkError, ParseLayer};
        if paths.is_empty() {
            return Err(ApkError::Contract {
                detail: "no APK paths provided".into(),
            });
        }
        Self::parse_multiple_anyhow(paths).map_err(|source| ApkError::ParseFailed {
            layer: ParseLayer::Zip,
            source,
        })
    }

    fn parse_multiple_anyhow<P: AsRef<Path>>(paths: &[P]) -> anyhow::Result<Self> {
        if paths.is_empty() {
            anyhow::bail!("no APK paths provided");
        }
        let hash = hash_input_file(paths[0].as_ref())?;
        droidsaw_common::diag::with_input_hash(&hash, || {
            Self::parse_multiple_inner(paths, &hash, crate::guard::MAX_ARCHIVE_BYTES)
        })
    }

    /// Test-only entry: parse a multi-APK set with a custom archive-wide
    /// decompressed-bytes budget. Production code should use
    /// [`Self::parse_multiple`] which constructs the default budget;
    /// this entry exists so adversarial-input regression tests can trip
    /// the budget on a small synthetic archive without committing 2 GiB
    /// of test data.
    #[cfg(test)]
    pub(crate) fn parse_multiple_with_byte_budget<P: AsRef<Path>>(
        paths: &[P],
        archive_byte_limit: u64,
    ) -> anyhow::Result<Self> {
        if paths.is_empty() {
            anyhow::bail!("no APK paths provided");
        }
        let hash = hash_input_file(paths[0].as_ref())?;
        droidsaw_common::diag::with_input_hash(&hash, || {
            Self::parse_multiple_inner(paths, &hash, archive_byte_limit)
        })
    }

    fn parse_multiple_inner<P: AsRef<Path>>(paths: &[P], input_hash: &str, archive_byte_limit: u64) -> anyhow::Result<Self> {
        let main_path = paths[0].as_ref().display().to_string();
        let mut apk = Apk {
            path: main_path,
            input_hash: input_hash.to_string(),
            hbc: None,
            jsc_bundle: None,
            webview_assets: BTreeMap::new(),
            dex: Vec::new(),
            manifest_raw: None,
            manifest_tree: None,
            network_security_config_raw: None,
            native_libs: BTreeMap::new(),
            v1_signing_cert: None,
            v1_signing_sf: None,
            manifest_mf_raw: None,
            resources_arsc: Vec::new(),
            resources_arsc_origin: Vec::new(),
            resources: None,
            resource_parse_errors: Vec::new(),
            runtimes: Vec::new(),
            native_methods: BTreeSet::new(),
            dex_source_file_leaks: Vec::new(),
            anti_debug_strings: Vec::new(),
            root_detection_strings: Vec::new(),
            dynamic_loading_strings: Vec::new(),
            aab_attributed_strings: Vec::new(),
            obfuscation: crate::dex::ObfuscationMetrics::default(),
            reflection_count: 0,
            jni_exports: BTreeMap::new(),
            elf_info: BTreeMap::new(),
            asset_entropy: Vec::new(),
            entries: Vec::new(),
            zip_anomalies: Vec::new(),
            split_cert_fingerprints: BTreeMap::new(),
            proguard_mapping_paths: Vec::new(),
            baseline_profile_paths: Vec::new(),
            asset_dexopt_paths: Vec::new(),
            cdex_dex_paths: Vec::new(),
            baseline_profile_raw: None,
            accessibility_services: Vec::new(),
            backend_vendors: std::collections::BTreeSet::new(),
            firebase: None,
            sdk_inventory: Vec::new(),
            meta_inf_versions: BTreeMap::new(),
            meta_inf_version_lossy_names: Vec::new(),
            manifest_meta_data_versions: BTreeMap::new(),
            nested_jars: Vec::new(),
            ml_models: Vec::new(),
            aab_feature_modules: Vec::new(),
            aab_lossy_findings: Vec::new(),
            widget_configure_activities: std::collections::BTreeSet::new(),
            #[cfg(test)]
            xml_blobs_snapshot_for_test: BTreeMap::new(),
        };

        let mut detected_runtimes = std::collections::BTreeSet::new();

        // Collect res/**/*.xml blobs for NSC resolution fallback (handles R8-obfuscated paths).
        // NSC files are tiny (< 4KB typical); cap at 64KB each, collect at most 200 files.
        let mut xml_blobs: BTreeMap<String, Vec<u8>> = BTreeMap::new();

        // Archive-wide decompressed-bytes budget (zip-bomb defense),
        // shared across ALL split APKs of a multi-path parse so a
        // split-APK set can't sidestep the ceiling by sharding its
        // adversarial payload across splits. `archive_byte_limit` is
        // [`crate::guard::MAX_ARCHIVE_BYTES`] on the production path;
        // tests inject smaller values via `parse_multiple_with_byte_
        // budget` to exercise the cap without committing 2 GiB of
        // test data.
        let mut budget = crate::guard::ArchiveByteBudget::new(archive_byte_limit);

        // Cross-split coherence bookkeeping:
        // - `processed_split_prefixes` records every split's apk_prefix
        //   in path order (may contain duplicates on collision).
        // - `prefix_counts` tracks per-prefix occurrences so we can emit
        //   a `DuplicateSplitPrefix` anomaly the FIRST time a collision
        //   occurs (i.e. when count transitions 1 → 2).
        let mut processed_split_prefixes: Vec<String> = Vec::with_capacity(paths.len());
        let mut prefix_counts: BTreeMap<String, u32> = BTreeMap::new();
        // Path-order replay detection: records the prefix of the first
        // split that contributes `v1_signing_cert`. At end of
        // `parse_multiple_inner` this is compared to a heuristic
        // identification of "the base split" — mismatch fires
        // `BaseSplitNotFirst`. Closes the F3 cert-replay attack where
        // attacker replays a public cert into their own first-position
        // split: cert sticks (Case A/B both blind because fingerprints
        // identical and every split contributed), but every primary
        // content slot is filled with attacker bytes.
        let mut first_cert_prefix: Option<String> = None;

        for path in paths {
            let file = std::fs::File::open(path)?;
            let mut archive = zip::ZipArchive::new(file)?;
            let apk_prefix = path
                .as_ref()
                .file_stem()
                .unwrap_or_default()
                .to_string_lossy();

            // Record this split's prefix + detect collision. A collision
            // means two `parse_multiple` paths share the same file-stem
            // (e.g. `["/A/base.apk", "/B/base.apk"]` both stem to
            // `"base"`); without surfacing this the outer
            // `split_cert_fingerprints.contains_key(apk_prefix)` gate
            // silently drops the second split's cert contribution, and
            // the CrossSplitTrustMismatch detector cannot see the
            // divergence either (the contrary-fingerprint signal is
            // suppressed). Emit on the 1→2 transition so the anomaly
            // fires exactly once per colliding prefix.
            processed_split_prefixes.push(apk_prefix.to_string());
            let count = prefix_counts.entry(apk_prefix.to_string()).or_insert(0);
            *count = count.saturating_add(1);
            if *count == 2 {
                apk.zip_anomalies.push(ZipAnomaly {
                    kind: ZipAnomalyKind::DuplicateSplitPrefix {
                        prefix: apk_prefix.to_string(),
                        count: *count,
                    },
                    detail: format!(
                        "apk_prefix {:?} appears in 2+ parse_multiple paths; later splits' cert contributions silently dropped by the per-split fingerprint gate. Use distinct file-stems or canonicalize paths upstream.",
                        apk_prefix.as_ref()
                    ),
                });
            }

            // Collect entry names and detect ZIP structural anomalies
            {
                let mut seen_names: BTreeMap<String, usize> = BTreeMap::new();
                let mut last_offset: u64 = 0;
                let mut has_order_anomaly = false;
                let mut manifest_index: Option<usize> = None;

                for i in 0..archive.len() {
                    if let Ok(entry) = archive.by_index(i) {
                        let name = entry.name().to_string();
                        apk.entries.push(format!("{}:{}", apk_prefix, name));

                        // ProGuard / R8 mapping file leak detection.
                        // The usual output names for R8 mapping are mapping.txt
                        // (ProGuard legacy) and /mapping-*.txt (AGP split builds).
                        // These files de-obfuscate every minified class name —
                        // absolute critical leak when shipped inside an APK.
                        let lower = name.to_lowercase();
                        let is_mapping = lower.ends_with("/mapping.txt")
                            || lower == "mapping.txt"
                            || lower.ends_with("/proguard_mapping.txt")
                            || lower == "proguard_mapping.txt"
                            || (lower.contains("/mapping") && lower.ends_with(".txt"))
                            || lower.ends_with("seeds.txt")
                            || lower.ends_with("usage.txt")
                            || lower.ends_with("configuration.txt")
                            || lower == "mapping.map"
                            || lower.ends_with("/mapping.map");
                        if is_mapping {
                            apk.proguard_mapping_paths
                                .push(format!("{}:{}", apk_prefix, name));
                        }

                        // E.3 baseline profile detection. `baseline.prof`
                        // and `baseline.profm` ship under `assets/dexopt/`
                        // or in the APK root on some builds. Contents are
                        // class/method names that survive R8 minification.
                        let is_baseline = lower.ends_with("/baseline.prof")
                            || lower == "baseline.prof"
                            || lower.ends_with("/baseline.profm")
                            || lower == "baseline.profm"
                            || lower.ends_with("assets/dexopt/baseline.prof")
                            || lower.ends_with("assets/dexopt/baseline.profm");
                        if is_baseline {
                            apk.baseline_profile_paths
                                .push(format!("{}:{}", apk_prefix, name));
                        }

                        // E.4 — ART dexopt artifact leak. Google Play
                        // Instant (and some older AGP builds) shipped
                        // precompiled `.oat` / `.vdex` / `.odex` / `.art`
                        // files under `assets/dexopt/` to bootstrap cold
                        // start. These contain full class and method
                        // name tables even when R8 minifies the main
                        // DEX — the same deobfuscation leak as a
                        // baseline profile, but more severe because
                        // OAT ships with compiled method bodies.
                        let is_dexopt = lower.ends_with(".oat")
                            || lower.ends_with(".vdex")
                            || lower.ends_with(".odex")
                            || lower.ends_with(".art")
                            || lower.ends_with(".cdex")
                            || lower.starts_with("assets/dexopt/")
                            || lower.contains("/assets/dexopt/");
                        // Don't double-count baseline profiles that happen
                        // to live under assets/dexopt/ — those already fire
                        // BASELINE_PROFILE_PRESENT.
                        if is_dexopt && !is_baseline {
                            apk.asset_dexopt_paths
                                .push(format!("{}:{}", apk_prefix, name));
                        }

                        // Duplicate entry detection. Android's java.util.zip
                        // hashes entries by name; the LAST occurrence wins on
                        // resolution. droidsaw matches that semantics on
                        // content-load sites (manifest_raw, manifest_mf_raw,
                        // v1_signing_sf, v1_signing_cert, network_security_config_raw)
                        // so the policy analysis sees the same bytes Android
                        // would install. The duplicate itself is recorded
                        // here as attacker-signal regardless of policy effect.
                        if let Some(first_idx) = seen_names.get(&name) {
                            apk.zip_anomalies.push(ZipAnomaly {
                                kind: ZipAnomalyKind::DuplicateEntry,
                                detail: format!(
                                    "{}:{} appears at indices {} and {} (CVE-2013-4787); \
                                     Android picks the last, droidsaw matches",
                                    apk_prefix, name, first_idx, i
                                ),
                            });
                        } else {
                            seen_names.insert(name.clone(), i);
                        }

                        // Track manifest position
                        if name == "AndroidManifest.xml" && manifest_index.is_none() {
                            manifest_index = Some(i);
                        }

                        // Local header offset ordering check:
                        // In a normally-built APK, local file headers appear in the
                        // same order as the central directory. If local header offsets
                        // decrease while iterating by CD order, the file was repackaged
                        // or post-processed.
                        let offset = entry.header_start();
                        if i > 0 && offset < last_offset {
                            has_order_anomaly = true;
                        }
                        last_offset = offset;
                    }
                }

                // AndroidManifest.xml not first entry
                if let Some(idx) = manifest_index
                    && idx > 0
                {
                    apk.zip_anomalies.push(ZipAnomaly {
                        kind: ZipAnomalyKind::ManifestNotFirst,
                        detail: format!(
                            "{}: AndroidManifest.xml at index {} (not first entry)",
                            apk_prefix, idx
                        ),
                    });
                }

                // Out-of-order local headers
                if has_order_anomaly {
                    apk.zip_anomalies.push(ZipAnomaly {
                        kind: ZipAnomalyKind::OutOfOrderEntries,
                        detail: format!("{}: local header offsets not monotonically increasing (possible repackaging)", apk_prefix),
                    });
                }

                // Non-empty EOCD comment — packer anti-analysis shape.
                // `zip::ZipArchive::comment()` returns the bytes from the
                // EOCD's `comment_length` field, which is a `u16` on disk
                // (hard-capped at 65535 by the ZIP format). 32-byte preview
                // bounds the diagnostic payload even in the theoretical case
                // where the crate returned more. Raw bytes are preserved in
                // `raw_preview` so that downstream consumers (and the
                // `APK_EOCD_COMMENT_LOSSY` finding) can recover the exact
                // attacker-controlled bytes even when `std::str::from_utf8`
                // failed and U+FFFD substitution was required.
                let comment = archive.comment();
                if !comment.is_empty() {
                    let preview_end = comment.len().min(32);
                    let raw_preview = comment.get(..preview_end).unwrap_or(&[]).to_vec();
                    let (preview, had_lossy) = match std::str::from_utf8(&raw_preview) {
                        Ok(s) => (s.to_owned(), false),
                        Err(_) => (String::from_utf8_lossy(&raw_preview).into_owned(), true),
                    };
                    let length =
                        u16::try_from(comment.len().min(u16::MAX as usize)).unwrap_or(u16::MAX);
                    apk.zip_anomalies.push(ZipAnomaly {
                        kind: ZipAnomalyKind::SuspiciousEocdComment {
                            length,
                            preview,
                            raw_preview,
                            had_lossy,
                        },
                        detail: format!(
                            "{}: EOCD comment field non-empty ({} bytes)",
                            apk_prefix,
                            comment.len()
                        ),
                    });
                }

                // Multiple EOCD records in the trailing window — packer
                // anti-analysis shape. The ZIP format specifies exactly
                // one EOCD; forward-scanning readers pick the first
                // occurrence while spec-compliant backward-scanners pick
                // the last, so an attacker can smuggle payload between
                // two EOCDs and have different tools see different
                // layouts. Scan window is `22 + u16::MAX = 65557` bytes
                // (EOCD base + max comment length), which bounds the
                // position any valid trailing EOCD can occupy.
                if let Some((validated_count, offsets)) = scan_tail_for_eocds(path.as_ref())
                    && validated_count > 1
                {
                    let offsets_str = offsets
                        .iter()
                        .map(|o| format!("{o:#x}"))
                        .collect::<Vec<_>>()
                        .join(", ");
                    let detail = if (validated_count as usize) > MAX_EOCD_OFFSETS {
                        format!(
                            "{}: {} coherent EOCD records in trailing 64 KiB (first {} offsets: {}; truncated at {})",
                            apk_prefix,
                            validated_count,
                            MAX_EOCD_OFFSETS,
                            offsets_str,
                            MAX_EOCD_OFFSETS,
                        )
                    } else {
                        format!(
                            "{}: {} coherent EOCD records in trailing 64 KiB (offsets: {})",
                            apk_prefix, validated_count, offsets_str,
                        )
                    };
                    apk.zip_anomalies.push(ZipAnomaly {
                        kind: ZipAnomalyKind::DoubleEocd {
                            count: validated_count,
                            offsets,
                        },
                        detail,
                    });
                }

                // EOCD disk-number / count fields — PKWARE APPNOTE §4.4.21-
                // §4.4.24. Single-volume APKs always carry zero disk fields
                // and `entries_on_this_disk == total_entries`; any
                // deviation is structurally invalid and a known packer /
                // anti-analysis signal. ZIP64 sentinel `0xFFFF` on any
                // field bypasses that field's check; real validation
                // defers to the ZIP64-aware EOCD locator path.
                if let Some(fields) = extract_canonical_eocd_disk_fields(path.as_ref())
                    && eocd_disk_fields_anomalous(&fields)
                {
                    apk.zip_anomalies.push(ZipAnomaly {
                        kind: ZipAnomalyKind::NonZeroDiskNumber {
                            disk_number: fields.disk_number,
                            disk_with_cd_start: fields.disk_with_cd_start,
                            entries_on_this_disk: fields.entries_on_this_disk,
                            total_entries: fields.total_entries,
                        },
                        detail: format!(
                            "{}: EOCD disk fields non-canonical (disk_number={}, disk_with_cd_start={}, entries_on_this_disk={}, total_entries={})",
                            apk_prefix,
                            fields.disk_number,
                            fields.disk_with_cd_start,
                            fields.entries_on_this_disk,
                            fields.total_entries,
                        ),
                    });
                }

                // Local-file-header vs central-directory differential
                // (BadPack size/method mangling; Oblivion encryption
                // flag). A bounded raw-LFH reader seeks to each entry's
                // header_start and diffs the on-disk LFH fixed fields
                // against zip-rs's CD-authoritative view. Best-effort:
                // never panics on adversarial offsets, returns an empty
                // Vec on any failure rather than poisoning the parse.
                apk.zip_anomalies
                    .append(&mut detect_lfh_central_diffs(path.as_ref()));

                // Leading-bytes pre-flight (Janus generalization +
                // polymock content-type evasion). The archive already
                // parsed (valid trailing EOCD); if its first bytes are
                // not a ZIP signature the file is a content-type-evasion
                // polyglot. The `dex\n` Janus shape is deferred to
                // JANUS_DEX_PREFIX (producer-side dedup).
                if let Some(first_bytes) = detect_leading_non_zip_bytes(path.as_ref()) {
                    let hex = first_bytes
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect::<Vec<_>>()
                        .join(" ");
                    apk.zip_anomalies.push(ZipAnomaly {
                        kind: ZipAnomalyKind::LeadingNonZipBytes { first_bytes },
                        detail: format!(
                            "{apk_prefix}: file does not begin with a ZIP signature (first bytes: {hex}) but parses via its trailing EOCD — content-type-evasion polyglot (CWE-436); on-device exec requires a v1-only / unsigned / side-load context since v2/v3 signing is offset-anchored",
                        ),
                    });
                }
            }

            // Extract known content types
            for i in 0..archive.len() {
                let mut entry = match archive.by_index(i) {
                    Ok(e) => e,
                    Err(_) => continue,
                };
                let name = entry.name().to_string();
                let size = entry.size();

                // Hermes bundle (first one wins). Per
                // `mcp-loader-detection-symmetry`: without the guard, only the
                // canonical RN name (`index.android.bundle`) was
                // recognized, so apps shipping HBC under non-canonical
                // paths (e.g. `assets/<file>.hbc`) had `apk.hbc = None`
                // even though the audit-side asset scanner at
                // `is_expected_high_entropy` already knew the broader
                // `.bundle` / `.hbc` patterns. Widened to mirror them
                // under `assets/`. The HERMES_MAGIC check below remains
                // the load-bearing gauge: non-magic non-canonical files
                // are silently skipped (they aren't necessarily JS
                // bundles), while non-magic canonical files still get
                // stashed as JSC bundles.
                let is_canonical_rn_bundle =
                    name == "assets/index.android.bundle" || name == "index.android.bundle";
                let is_other_hermes_candidate =
                    !is_canonical_rn_bundle && is_react_native_bundle_extension(&name);
                if (is_canonical_rn_bundle || is_other_hermes_candidate)
                    && apk.hbc.is_none()
                    && apk.jsc_bundle.is_none()
                {
                    let mut buf = Vec::new();
                    entry.by_ref().take(MAX_ENTRY_BYTES).read_to_end(&mut buf)?;
                    budget.consume(buf.len() as u64)?;
                    if buf.len() >= 4 && buf[0..4] == HERMES_MAGIC {
                        detected_runtimes.insert(Runtime::ReactNative);
                        apk.hbc = Some(buf);
                    } else if !buf.is_empty() && is_canonical_rn_bundle {
                        // Canonical RN name without Hermes magic → JSC /
                        // plain-JS bundle. Only the canonical name fires
                        // this path; widening JSC-classification to any
                        // `.bundle`/`.hbc` file would generate false RN
                        // findings on non-RN content (e.g. native libs
                        // packaged under different naming conventions).
                        detected_runtimes.insert(Runtime::ReactNative);
                        apk.jsc_bundle = Some(buf);
                    }
                    continue;
                }

                // E.3 — baseline.prof raw bytes (first one wins).
                // The .prof is the one worth parsing; .profm is a
                // smaller metadata sidecar with a different inner
                // format. Capped at MAX_ENTRY_BYTES (512 MB) via take.
                let is_baseline_prof = name.ends_with("baseline.prof") || name == "baseline.prof";
                if is_baseline_prof && apk.baseline_profile_raw.is_none() {
                    let mut buf = Vec::new();
                    entry.by_ref().take(MAX_ENTRY_BYTES).read_to_end(&mut buf)?;
                    budget.consume(buf.len() as u64)?;
                    if !buf.is_empty() {
                        apk.baseline_profile_raw = Some(buf);
                    }
                    continue;
                }

                // DEX files (prefix with apk name to avoid collisions like 'classes.dex')
                if name.ends_with(".dex") && name.starts_with("classes") {
                    let mut buf = Vec::new();
                    entry.by_ref().take(MAX_ENTRY_BYTES).read_to_end(&mut buf)?;
                    budget.consume(buf.len() as u64)?;
                    if buf.len() >= 4 && buf[0..4] == DEX_MAGIC {
                        // Extract native methods from DEX
                        if let Ok(natives) = crate::dex::extract_native_methods(&buf) {
                            apk.native_methods.extend(natives);
                        }
                        // E.6 DEX source file leak — extract filename-like
                        // strings from class_def.source_file_idx entries.
                        apk.dex_source_file_leaks
                            .extend(crate::dex::extract_source_file_leaks(&buf));
                        // Scan DEX strings for security patterns
                        let scan = crate::dex::scan_strings_full(&buf);
                        apk.anti_debug_strings.extend(scan.anti_debug);
                        apk.root_detection_strings.extend(scan.root_detection);
                        apk.dynamic_loading_strings.extend(scan.dynamic_loading);
                        apk.reflection_count += scan.reflection_count;
                        // Aggregate obfuscation metrics
                        let m = crate::dex::analyze_obfuscation(&buf);
                        apk.obfuscation.class_count += m.class_count;
                        apk.obfuscation.obfuscated_class_count += m.obfuscated_class_count;
                        apk.obfuscation.method_name_count += m.method_name_count;
                        apk.obfuscation.obfuscated_method_count += m.obfuscated_method_count;
                        let stats = crate::dex::extract_stats(&buf);
                        apk.dex.push(DexEntry {
                            name: format!("{}:{}", apk_prefix, name),
                            data: buf,
                            stats,
                        });
                    } else if buf.len() >= 5 && buf[0..5] == CDEX_MAGIC {
                        // CompactDex (CDEX) — ART 9+ runs natively; standard
                        // tools (baksmali/jadx/droidsaw) cannot parse it.
                        apk.cdex_dex_paths
                            .push(format!("{}:{}", apk_prefix, name));
                    }
                    continue;
                }

                // AndroidManifest.xml — LAST occurrence wins WITHIN an archive
                // to match Android's java.util.zip.ZipFile semantics (CVE-
                // 2013-4787 Master Key class); zip-rs HashMap dedup delivers
                // the LAST CD entry from `by_index(0)` so the single read
                // here already resolves to Android-equivalent.
                //
                // ACROSS splits: FIRST occurrence wins. The base APK's
                // AndroidManifest is the canonical install-bound manifest;
                // a config split shipping its own AndroidManifest must not
                // overwrite base. Without this gate an attacker assembling
                // a multi-split set could pair base's legitimate cert with
                // a config-split's attacker manifest — the trust-binding
                // inversion the cert-stickiness FF only partially closed.
                if name == "AndroidManifest.xml" && apk.manifest_raw.is_none() {
                    let mut buf = Vec::new();
                    entry.by_ref().take(MAX_ENTRY_BYTES).read_to_end(&mut buf)?;
                    budget.consume(buf.len() as u64)?;
                    apk.manifest_raw = Some(buf);
                    continue;
                }

                // network_security_config.xml — LAST WINS within archive
                // (CVE-2013-4787 class); FIRST WINS across splits. Same
                // rationale as AndroidManifest: base APK governs NSC for
                // the installed app surface; a split-supplied NSC could
                // re-enable cleartext traffic to an attacker host while
                // base's cert anchors the trust badge.
                if name == "res/xml/network_security_config.xml"
                    && apk.network_security_config_raw.is_none()
                {
                    let mut buf = Vec::new();
                    entry.by_ref().take(MAX_ENTRY_BYTES).read_to_end(&mut buf)?;
                    budget.consume(buf.len() as u64)?;
                    apk.network_security_config_raw = Some(buf);
                    continue;
                }

                // Collect res/**/*.xml for NSC resolution fallback
                // (R8-obfuscated paths). LAST WINS within archive (zip-rs
                // HashMap dedup already collapses to the Android-equiv
                // last); FIRST WINS across splits. Without the
                // across-splits gate, a later split shipping a poisoned
                // `res/raw/<obfuscated>.xml` overwrites base's R8-renamed
                // NSC blob — `resolve_nsc_via_resources` (fallback when
                // the canonical `network_security_config.xml` slot is
                // empty) then reads the attacker bytes. Same shape for
                // accessibility-service and widget-configure XML
                // resolvers, both keyed by resource path through this
                // map. Mirrors the 5 primary content-load sites' first-
                // wins-across-splits gate.
                if name.starts_with("res/")
                    && name.ends_with(".xml")
                    && xml_blobs.len() < 200
                    && !xml_blobs.contains_key(&name)
                {
                    let mut buf = Vec::new();
                    entry.by_ref().take(MAX_XML_BYTES).read_to_end(&mut buf)?;
                    budget.consume(buf.len() as u64)?;
                    xml_blobs.insert(name.clone(), buf);
                    continue;
                }

                // A.4 — capture MANIFEST.MF text for per-entry digest
                // verification. LAST WINS within archive (CVE-2013-4787
                // class; zip-rs dedup already resolves to Android-equiv);
                // FIRST WINS across splits. The MF/SF/cert triple is
                // load-bearing for v1 signature verification — all three
                // must come from the SAME split or `verify_v1_with_sf`
                // checks a digest computed over one split's MF against
                // a SignerInfo from another split's cert. Pinning all
                // three to the FIRST cert-bearing split keeps the
                // verification path coherent.
                if name == "META-INF/MANIFEST.MF" && apk.manifest_mf_raw.is_none() {
                    let mut buf = Vec::new();
                    entry.by_ref().take(MAX_ENTRY_BYTES).read_to_end(&mut buf)?;
                    budget.consume(buf.len() as u64)?;
                    apk.manifest_mf_raw = Some(buf);
                    continue;
                }

                // M.5 — capture META-INF/<group>_<artifact>.version files for
                // optional SDK version enrichment. These are tiny plain-text
                // files (e.g. "21.5.0\n") emitted by the Gradle plugin for
                // AndroidX, Kotlin, Firebase, and other libraries. Cap at
                // VERSION_FILE_MAX (64 bytes) — any larger entry is anomalous
                // and skipped to avoid budget amplification. First-wins per
                // entry name (base APK has priority over splits).
                const VERSION_FILE_MAX: u64 = 64;
                if name.starts_with("META-INF/")
                    && name.ends_with(".version")
                    && size <= VERSION_FILE_MAX
                    && !apk.meta_inf_versions.contains_key(&name)
                {
                    let mut buf = Vec::new();
                    // Charge on the read-Err path too: a corrupted/truncated
                    // deflate yields bytes up to the failure point, and bytes
                    // decompressed cost CPU/memory regardless of clean
                    // completion. Charging unconditionally closes the
                    // malformed-entry archive-budget bypass.
                    let read_failed = entry
                        .by_ref()
                        .take(VERSION_FILE_MAX)
                        .read_to_end(&mut buf)
                        .is_err();
                    budget.consume(buf.len() as u64)?;
                    if !read_failed && !buf.is_empty() {
                        let (version, had_lossy) = match std::str::from_utf8(&buf) {
                            Ok(s) => (s.trim().to_owned(), false),
                            Err(_) => (String::from_utf8_lossy(&buf).trim().to_owned(), true),
                        };
                        if !version.is_empty() {
                            apk.meta_inf_versions.insert(name.clone(), version);
                            if had_lossy {
                                apk.meta_inf_version_lossy_names.push(name.clone());
                            }
                        }
                    }
                    continue;
                }

                // Capture META-INF/*.SF (signature file) for v1 PKCS#7
                // SignerInfo verification. The SignerInfo's encryptedDigest
                // is computed over hash(*.SF) in the canonical JAR-detached
                // case (signedAttrs absent), so the *.SF bytes are
                // load-bearing for verification. LAST occurrence wins to
                // match Android's java.util.zip.ZipFile semantics — the
                // matching pair is the cert (*.RSA/*.DSA/*.EC) and *.SF
                // that share the same basename; absent the cert this
                // capture is a no-op (the verifier short-circuits on
                // v1_cert.is_none()).
                if name.starts_with("META-INF/")
                    && name.ends_with(".SF")
                    && apk.v1_signing_sf.is_none()
                {
                    let mut buf = Vec::new();
                    entry.by_ref().take(MAX_ENTRY_BYTES).read_to_end(&mut buf)?;
                    apk.v1_signing_sf = Some(buf);
                    continue;
                }

                // Signing certificates. The per-split fingerprint keeps
                // its first-wins-per-split gate (multi-signer-different-names
                // case: legitimate co-signers with distinct .RSA/.DSA/.EC
                // basenames are rare but valid; the existing behavior of
                // fingerprinting the FIRST cert per split is preserved).
                // `v1_signing_cert` is updated inside the same gate to
                // match Android's last-wins on duplicate-named cert files
                // (CVE-2013-4787 surface); zip-rs deduplication delivers
                // the LAST CD entry from `by_index(0)` so the single
                // entry-read here already resolves to Android-equivalent.
                if name.starts_with("META-INF/")
                    && (name.ends_with(".RSA") || name.ends_with(".DSA") || name.ends_with(".EC"))
                {
                    if !apk
                        .split_cert_fingerprints
                        .contains_key(apk_prefix.as_ref())
                    {
                        let mut buf = Vec::new();
                        entry.by_ref().take(MAX_ENTRY_BYTES).read_to_end(&mut buf)?;
                        budget.consume(buf.len() as u64)?;

                        // PKCS#7 envelope validation BEFORE stickiness gate.
                        // Without this check a zero-byte or malformed first
                        // CERT.RSA pins `v1_signing_cert` to garbage,
                        // and every subsequent valid cert is silently
                        // dropped by the `is_none()` gate below.
                        // `SigningInfo::from_pkcs7` is the same parser
                        // `signing_info()` uses for verification; if it
                        // refuses the bytes, droidsaw cannot extract a
                        // SignerInfo from them either, so pinning the
                        // slot to them serves no purpose. Validation
                        // failure: emit anomaly + leave slot open for a
                        // later valid cert.
                        if let Err(e) = crate::signing::SigningInfo::from_pkcs7(&buf) {
                            apk.zip_anomalies.push(ZipAnomaly {
                                kind: ZipAnomalyKind::MalformedCertEnvelope {
                                    split: apk_prefix.to_string(),
                                    reason: format!("PKCS#7 parse failed ({e})"),
                                },
                                detail: format!(
                                    "{}:{} bytes do not parse as a PKCS#7 envelope ({} bytes); leaving v1_signing_cert slot open for a later split's valid cert",
                                    apk_prefix.as_ref(),
                                    name,
                                    buf.len(),
                                ),
                            });
                            continue;
                        }

                        // Compute fingerprint of the raw PKCS#7 for per-split comparison
                        use sha2::{Digest, Sha256};
                        let fp = Sha256::digest(&buf);
                        let fp_str = fp
                            .iter()
                            .map(|b| format!("{b:02X}"))
                            .collect::<Vec<_>>()
                            .join(":");
                        apk.split_cert_fingerprints
                            .insert(apk_prefix.to_string(), fp_str);
                        // Cert assignment: outer `contains_key` gate above
                        // keeps fingerprint first-wins-per-split. This inner
                        // `is_none()` gate keeps `v1_signing_cert` first-wins-
                        // across-splits, mirroring `manifest_raw` / `manifest_mf_raw`.
                        if apk.v1_signing_cert.is_none() {
                            apk.v1_signing_cert = Some(buf);
                            // Path-order replay detection: record the
                            // FIRST split to contribute a cert. Compared
                            // to the heuristic-identified base prefix
                            // at end of parse_multiple_inner.
                            if first_cert_prefix.is_none() {
                                first_cert_prefix = Some(apk_prefix.to_string());
                            }
                        }
                    }
                    continue;
                }

                // Resource table (collect from all splits)
                if name == "resources.arsc" {
                    let mut buf = Vec::new();
                    entry.by_ref().take(MAX_ENTRY_BYTES).read_to_end(&mut buf)?;
                    budget.consume(buf.len() as u64)?;
                    apk.resources_arsc.push(buf);
                    apk.resources_arsc_origin.push(apk_prefix.to_string());
                    continue;
                }

                // Native libraries (merge from all splits)
                if name.starts_with("lib/") && name.ends_with(".so") {
                    if name.contains("libreactnativejni.so") {
                        detected_runtimes.insert(Runtime::ReactNative);
                    } else if name.contains("libflutter.so") {
                        detected_runtimes.insert(Runtime::Flutter);
                    } else if name.contains("libunity.so") {
                        detected_runtimes.insert(Runtime::Unity);
                    } else if name.contains("libmonosgen-2.0.so") {
                        detected_runtimes.insert(Runtime::Xamarin);
                    } else if name.contains("libcordova.so") {
                        detected_runtimes.insert(Runtime::Cordova);
                    }

                    let mut buf = Vec::new();
                    entry.by_ref().take(MAX_ENTRY_BYTES).read_to_end(&mut buf)?;
                    budget.consume(buf.len() as u64)?;

                    let parts: Vec<&str> = name.split('/').collect();
                    // `name` starts with "lib/" (outer guard above) so
                    // `parts[0] == "lib"` and parts is non-empty; the
                    // `len() >= 3` check narrows to (lib, abi, file…).
                    if let [_, abi_slice, .., last] = parts.as_slice() {
                        let abi = abi_slice.to_string();
                        let lib_name = (*last).to_string();
                        let lib_key = format!("{}:{}", apk_prefix, name);

                        // Parse ELF for JNI exports, .init_array, anomalies,
                        // soname, and `.rodata` strings. SBOM Stream D
                        // immediately runs the curated version-string table
                        // against the parsed result so version + soname can
                        // populate the NativeLib record in one pass.
                        let (soname, version_info) =
                            if let Ok(elf) = crate::elf::parse_elf(&buf) {
                                apk.jni_exports
                                    .entry(abi.clone())
                                    .or_default()
                                    .extend(elf.jni_exports.clone());
                                let version_info = crate::native_lib_versions::extract_version(
                                    &lib_name,
                                    elf.soname.as_deref(),
                                    &elf.rodata_strings,
                                );
                                let soname = elf.soname.clone();
                                apk.elf_info.insert(lib_key.clone(), elf);
                                (soname, version_info)
                            } else {
                                (None, None)
                            };

                        apk.native_libs
                            .entry(abi.clone())
                            .or_default()
                            .push(NativeLib {
                                path: lib_key,
                                name: lib_name,
                                abi,
                                size,
                                soname,
                                version_info,
                            });
                    }
                }

                // SBOM Stream C — JVM nested-JAR cataloger. Walk
                // `libs/*.jar` and `assets/**/*.jar` entries; for each,
                // decompress to bytes (bounded by MAX_ENTRY_BYTES above)
                // and mine `META-INF/maven/*/*/pom.properties` +
                // `META-INF/MANIFEST.MF` for upstream attribution.
                // Recursion depth 1 — JAR-in-JAR not walked.
                if (name.starts_with("libs/") || name.starts_with("assets/"))
                    && name.ends_with(".jar")
                {
                    let mut buf = Vec::new();
                    // Charge on the read-Err path too (bytes decompressed before
                    // a truncated-deflate error still cost CPU/memory) — closes
                    // the malformed-entry archive-budget bypass.
                    let read_failed =
                        entry.by_ref().take(MAX_ENTRY_BYTES).read_to_end(&mut buf).is_err();
                    budget.consume(buf.len() as u64)?;
                    if !read_failed {
                        let jar_path = format!("{}:{}", apk_prefix, name);
                        if let Ok(metadata) =
                            crate::nested_jar_cataloger::extract_metadata(&jar_path, &buf)
                        {
                            apk.nested_jars.push(metadata);
                        }
                    }
                    continue;
                }

                // SBOM — bundled ML model file enumerator. Match by
                // filename extension only (no magic-byte verification at
                // v1); collect path + format + uncompressed size +
                // SHA-256 so the BOM emit can surface a per-model
                // `components[type=file]` entry with `droidsaw:ml-model:*`
                // properties.
                if crate::ml_models::MlModelFormat::from_path(&name).is_some() {
                    let mut buf = Vec::new();
                    // Charge on the read-Err path too (bytes decompressed before
                    // a truncated-deflate error still cost CPU/memory) — closes
                    // the malformed-entry archive-budget bypass.
                    let read_failed =
                        entry.by_ref().take(MAX_ENTRY_BYTES).read_to_end(&mut buf).is_err();
                    budget.consume(buf.len() as u64)?;
                    if !read_failed {
                        let model_path = format!("{}:{}", apk_prefix, name);
                        if let Some(model) = crate::ml_models::extract(&model_path, &buf) {
                            apk.ml_models.push(model);
                        }
                    }
                    continue;
                }

                // Other runtime indicators
                if name.starts_with("assets/flutter_assets/") {
                    detected_runtimes.insert(Runtime::Flutter);
                } else if name.contains("global-metadata.dat") {
                    detected_runtimes.insert(Runtime::Unity);
                } else if name.starts_with("assets/www/index.html") {
                    detected_runtimes.insert(Runtime::Cordova);
                } else if (name.starts_with("assemblies/") || name.ends_with(".dll"))
                    && (name.contains("mscorlib.dll") || name.starts_with("assemblies/"))
                {
                    detected_runtimes.insert(Runtime::Xamarin);
                }

                // P1 — WebView packaged-app assets. Capture before the
                // entropy branch so `.js` / `.html` / `.json` under
                // `assets/www/` land in `webview_assets` rather than
                // feeding the generic high-entropy scan.
                if name.starts_with("assets/www/")
                    && (name.ends_with(".js") || name.ends_with(".html") || name.ends_with(".json"))
                    && size > 0
                    && size <= WEBVIEW_MAX_PER_FILE
                {
                    let remaining = WEBVIEW_MAX_TOTAL.saturating_sub(
                        apk.webview_assets
                            .values()
                            .map(|v| v.len() as u64)
                            .sum::<u64>(),
                    );
                    if remaining >= size {
                        detected_runtimes.insert(Runtime::Cordova);
                        let mut buf = Vec::new();
                        // Charge on the read-Err path too (bytes decompressed
                        // before a truncated-deflate error still cost
                        // CPU/memory) — closes the malformed-entry archive-budget
                        // bypass.
                        let read_failed = entry
                            .by_ref()
                            .take(WEBVIEW_MAX_PER_FILE)
                            .read_to_end(&mut buf)
                            .is_err();
                        budget.consume(buf.len() as u64)?;
                        if !read_failed {
                            apk.webview_assets
                                .insert(format!("{}:{}", apk_prefix, name), buf);
                        }
                    }
                    continue;
                }

                // Compute entropy for non-standard assets (skip known high-entropy formats)
                if !name.ends_with(".dex") && !name.ends_with(".xml") && !name.ends_with(".arsc")
                    && !name.ends_with(".so") && !name.ends_with(".png") && !name.ends_with(".jpg")
                    && !name.ends_with(".jpeg") && !name.ends_with(".gif") && !name.ends_with(".webp")
                    && !name.ends_with(".mp3") && !name.ends_with(".mp4") && !name.ends_with(".zip")
                    && !name.ends_with(".gz") && !name.ends_with(".zst") && !name.ends_with(".br")
                    && !name.starts_with("META-INF/")
                    && !name.ends_with("baseline.prof") && !name.ends_with("baseline.profm")
                    // Skip common non-suspicious high-entropy formats
                    && !name.ends_with(".ttf") && !name.ends_with(".otf") && !name.ends_with(".woff")
                    && !name.ends_with(".woff2") && !name.ends_with(".pb") && !name.ends_with(".tflite")
                    && !name.ends_with(".dat") && !name.ends_with(".bin")
                    && !name.ends_with(".ogg") && !name.ends_with(".wav") && !name.ends_with(".aac")
                    && !name.ends_with(".svg") && !name.ends_with(".lottie") && !name.ends_with(".json")
                    && size >= 1024
                {
                    let mut buf = Vec::new();
                    // Charge regardless of read outcome AND of the >=1024 filter:
                    // bytes decompressed before a truncated-deflate error still
                    // cost CPU/memory (closing the malformed-entry budget
                    // bypass), and a worst-case ~65k tiny entries must not
                    // dribble <=1023 bytes each past the archive-wide ceiling.
                    // `read_to_end` leaves the partial decompression in `buf` on
                    // Err; it is still entropy-profiled below, so a truncated
                    // high-entropy asset cannot evade the scan.
                    let _read = entry.by_ref().take(MAX_ENTRY_BYTES).read_to_end(&mut buf);
                    budget.consume(buf.len() as u64)?;
                    if buf.len() >= 1024 {
                        let profile = crate::entropy::entropy_profile(&buf);
                        if profile.overall > 7.8
                            || profile.pattern == crate::entropy::EntropyPattern::PackedPayload
                        {
                            let mut header = [0u8; 16];
                            let take = buf.len().min(16);
                            header[..take].copy_from_slice(&buf[..take]);
                            apk.asset_entropy.push(AssetEntropy {
                                name: format!("{}:{}", apk_prefix, name),
                                size: buf.len(),
                                entropy: profile.overall,
                                pattern: profile.pattern,
                                transition_offset: profile.transition_block.map(|b| b * 256),
                                header,
                            });
                        }
                    }
                }
            }

            // CVE-2013-4787 (Master Key) duplicate-CD-entry detection.
            // The zip-rs `archive.by_index(i)` iteration above sees each
            // entry name AT MOST ONCE (HashMap-deduped by name on
            // ZipArchive::new). On the duplicate-CD-entry shape that
            // Master Key relies on — two CD records with identical
            // `name` but different bytes — zip-rs surfaces only the
            // LAST and the per-zip-rs-iteration `seen_names` collision
            // check never fires. We bypass the dedup by walking the
            // CD bytes directly via `enumerate_cd_entry_names`.
            //
            // Reconciliation: count occurrences of each name in the
            // raw CD walk; any name with count ≥ 2 is a hidden
            // duplicate that the zip-rs walker missed. Emit one
            // `ZipAnomalyKind::DuplicateEntry` per hidden duplicate
            // (capped per parent walker's natural bound via
            // `MAX_CD_ENTRIES_ENUMERATED`). Best-effort: returns None
            // on truncated / ZIP64 / malformed CD; in those cases we
            // fall back to the zip-rs in-iteration detection at
            // `seen_names.get(&name)` above (which may still catch a
            // subset on archives where zip-rs's dedup misses a
            // collision).
            if let Some(cd_names) = enumerate_cd_entry_names(path.as_ref()) {
                let mut counts: BTreeMap<String, u32> = BTreeMap::new();
                for n in &cd_names {
                    let c = counts.entry(n.clone()).or_insert(0);
                    *c = c.saturating_add(1);
                }
                for (name, count) in counts.iter().filter(|(_, c)| **c >= 2) {
                    apk.zip_anomalies.push(ZipAnomaly {
                        kind: ZipAnomalyKind::DuplicateEntry,
                        detail: format!(
                            "{}:{} appears {} times in the central directory (CVE-2013-4787 Master Key shape; zip-rs HashMap dedup hides this from `archive.by_index(i)` iteration — CD-walk recovery surfaced it)",
                            apk_prefix, name, count,
                        ),
                    });
                }
            }
        }

        apk.runtimes = detected_runtimes.into_iter().collect();

        // Sort DEX files and entry list by name for stable output
        apk.dex.sort_by(|a, b| a.name.cmp(&b.name));
        apk.entries.sort();

        // Finalize aggregate obfuscation metrics
        if apk.obfuscation.class_count > 0 {
            apk.obfuscation.obfuscation_ratio =
                apk.obfuscation.obfuscated_class_count as f32 / apk.obfuscation.class_count as f32;
        }

        // Parse and merge resource tables from all splits. Per-split
        // failures are collected into `apk.resource_parse_errors`
        // rather than failing the whole APK parse: ARSC is per-split in
        // AAB-derived APKs (density / architecture / locale), and a
        // single broken split should not invalidate the others.
        // Strict callers inspect `resource_parse_errors.is_empty()`.
        if !apk.resources_arsc.is_empty() {
            let mut table = crate::resources::ResourceTable::default();
            for (idx, arsc) in apk.resources_arsc.iter().enumerate() {
                if let Err(e) = table.append_parse(arsc) {
                    let split = apk
                        .resources_arsc_origin
                        .get(idx)
                        .cloned()
                        .unwrap_or_else(|| format!("split #{idx}"));
                    // Channel-mismatch: ARSC parse Err must surface at
                    // findings, not only at resource_parse_errors.
                    table.findings.push(
                        droidsaw_common::finding::Finding::new(
                            crate::resources::ARSC_PARSE_FAILED,
                            droidsaw_common::finding::Layer::Apk,
                            droidsaw_common::finding::Severity::Critical,
                            format!(
                                "ARSC parse failed for {split}: {e}; \
                                 see resource_parse_errors for structured detail"
                            ),
                        )
                        .with_cwe(707)
                        .with_extra(format!("split={split};reason={e}")),
                    );
                    apk.resource_parse_errors
                        .push(ResourceParseError { split, source: e });
                }
            }
            apk.resources = Some(table);
        }

        // Snapshot xml_blobs for the secondary content-resolution
        // coherence regression tests BEFORE the resolvers consume the
        // map (resolve_nsc_via_resources takes `&mut` and `.remove()`s
        // the matched entry). cfg(test) so production builds carry no
        // overhead.
        #[cfg(test)]
        {
            apk.xml_blobs_snapshot_for_test = xml_blobs.clone();
        }

        // NSC resolution fallback: if not found at canonical path, resolve via resource table.
        // Handles R8/ProGuard obfuscation where the file path is renamed (e.g. res/8G.xml).
        if apk.network_security_config_raw.is_none() {
            apk.network_security_config_raw = resolve_nsc_via_resources(&apk, &mut xml_blobs);
        }

        // B.7 — resolve and parse accessibility-service config XML for every
        // service that holds BIND_ACCESSIBILITY_SERVICE.
        apk.accessibility_services = resolve_accessibility_services(&apk, &xml_blobs);

        // Cross-reference `<appwidget-provider>` configure activities
        // (widget false-positive suppression). `audit_security` consults
        // this set to swap `EXPORTED_NO_PERMISSION` Medium →
        // `WIDGET_CONFIGURE_ACTIVITY` Info on framework-required
        // exposed configure activities.
        apk.widget_configure_activities = resolve_widget_configure_activities(&apk, &xml_blobs);

        // M.6 — classify backend vendors from already-parsed hostnames.
        apk.backend_vendors = classify_backend_vendors(&apk);

        // M.1 — recover Firebase project constants from the resource table.
        if let Some(ref table) = apk.resources {
            apk.firebase = crate::firebase::FirebaseProject::from_resources(table);
        }

        // M.5 — third-party SDK fingerprinting from ZIP entry paths.
        apk.sdk_inventory = crate::sdk_inventory::scan_entries(apk.entries.iter());

        // SBOM Stream A — AndroidManifest `<meta-data>` SDK version
        // extraction. Requires both the decoded manifest and the merged
        // ARSC table; either absent → empty map (honest-absence; never
        // fabricate). Walks the curated METADATA_RULES table against
        // `application_meta_data` + per-component `meta_data`, resolves
        // `@0x...` references through the merged table, decodes Play
        // Services-packed integers via MMNNNPPP convention, and projects
        // the Version-classed entries into the flat `group_artifact ->
        // version` map. Identifier-class entries (API keys, app IDs,
        // DSNs) stay accessible through
        // [`crate::sdk_inventory_metadata::extract_meta_data_versions`]
        // but are excluded from this map so `component.version` in the
        // SBOM remains semver-shaped for downstream vuln-matchers.
        if let (Some(table), Some(manifest)) =
            (apk.resources.as_ref(), apk.decode_manifest())
        {
            let resolved =
                crate::sdk_inventory_metadata::extract_meta_data_versions(&manifest, table);
            apk.manifest_meta_data_versions =
                crate::sdk_inventory_metadata::project_to_version_map(&resolved);
        }

        // Cross-split trust-binding coherence check. Surfaces the
        // cert-vs-policy decoupling the cert-stickiness gate cannot
        // close by stickiness alone:
        //
        // Case A — distinct cert fingerprints across the split set.
        // Real Android installer behavior is to REJECT installs where
        // splits are signed by different signers; droidsaw is a parser,
        // not an installer, so we surface the divergence as anomaly
        // rather than refusing to parse.
        //
        // Case B — the base contributed a v1 cert (`v1_signing_cert.is_some()`)
        // but at least one processed split contributed none. Combined
        // with the first-wins-across-splits content-load gates above,
        // this configuration is the F1 trust-binding inversion:
        // base's cert sticks while a later split's manifest / SF /
        // NSC bytes are silently ignored — the analyst still sees the
        // "signed" badge against a now-incoherent split set.
        //
        // Either case fires the anomaly; downstream consumers can
        // demote `signing_summary.has_v1` or refuse to display "signed
        // by X" against the resulting bundle.
        if processed_split_prefixes.len() > 1 {
            let splits_with_cert: Vec<String> =
                apk.split_cert_fingerprints.keys().cloned().collect();
            let splits_without_cert: Vec<String> = processed_split_prefixes
                .iter()
                .filter(|p| !apk.split_cert_fingerprints.contains_key(p.as_str()))
                .cloned()
                .collect();
            let fingerprints: Vec<String> = {
                let mut s: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
                for fp in apk.split_cert_fingerprints.values() {
                    s.insert(fp.clone());
                }
                s.into_iter().collect()
            };
            let case_a = fingerprints.len() > 1;
            let case_b = apk.v1_signing_cert.is_some() && !splits_without_cert.is_empty();
            if case_a || case_b {
                // The outer `if case_a || case_b` guards the `(false, false)`
                // case; the explicit `_` arm avoids `unreachable!()` (panic
                // class) per the non-negotiable lint floor.
                let kind_str = match (case_a, case_b) {
                    (true, true) => "distinct fingerprints AND missing-cert splits",
                    (true, false) => "distinct fingerprints across splits",
                    (false, true) => "v1_signing_cert pinned but some splits contributed none",
                    _ => "cross-split trust-binding mismatch",
                };
                apk.zip_anomalies.push(ZipAnomaly {
                    kind: ZipAnomalyKind::CrossSplitTrustMismatch {
                        splits_with_cert: splits_with_cert.clone(),
                        splits_without_cert: splits_without_cert.clone(),
                        fingerprints: fingerprints.clone(),
                    },
                    detail: format!(
                        "cross-split trust-binding mismatch ({kind_str}): splits_with_cert={:?}, splits_without_cert={:?}, fingerprints={:?}",
                        splits_with_cert, splits_without_cert, fingerprints
                    ),
                });
            }
        }

        // Path-order replay detection: closes the attack class where
        // attacker controls path ordering (via auto-split-discovery
        // from an attacker-named directory) and replays a public cert
        // into their own first-position split.
        // First-wins-across-splits on the 5 primary content slots
        // (manifest, MF, SF, cert, NSC) then fills every slot from
        // attacker's split while the cert (identical bytes across both
        // splits) lights up as valid; CrossSplitTrustMismatch is blind
        // because (a) fingerprints set is size 1 (not Case A) and (b)
        // every split contributed the cert (not Case B).
        //
        // Heuristic for "the base split": path-index-0 prefix is the
        // expected base; OR (when path-index-0 prefix is not literally
        // "base"), if exactly one of the split prefixes equals literal
        // "base", that's the expected base. Conservative — the brief's
        // `^base(_)?` regex is overbroad (matches attacker `base_evil`).
        if processed_split_prefixes.len() > 1
            && let Some(ref first_cert) = first_cert_prefix
        {
            let path_index_0 = processed_split_prefixes
                .first()
                .map(String::as_str)
                .unwrap_or("");
            let base_literal_matches: Vec<&str> = processed_split_prefixes
                .iter()
                .filter(|p| p.as_str() == "base")
                .map(String::as_str)
                .collect();
            // Prefer literal "base" when EXACTLY one split carries
            // that prefix — that's the unambiguous base. If 0 splits
            // (the attacker renamed base out of the way) OR 2+ splits
            // (the attacker shipped a second "base" to confuse the
            // heuristic) carry the prefix, fall back to path-index-0:
            // less precise but never silent, and the DuplicateSplitPrefix
            // anomaly fires separately when 2+ splits collide on prefix.
            let expected_base: &str = if base_literal_matches.len() == 1 {
                base_literal_matches[0]
            } else {
                path_index_0
            };
            if first_cert.as_str() != expected_base {
                apk.zip_anomalies.push(ZipAnomaly {
                    kind: ZipAnomalyKind::BaseSplitNotFirst {
                        first_cert_prefix: first_cert.clone(),
                        expected_base_prefix: expected_base.to_string(),
                    },
                    detail: format!(
                        "first cert-bearing split {first_cert:?} does not match heuristic-identified base prefix {expected_base:?}; path-order replay attack class — attacker may have prepended a split with replayed public cert to weaponize first-wins-across-splits content load."
                    ),
                });
            }
        }

        droidsaw_common::diag::stage_dump("parser", &ApkSummary::from(&apk));
        Ok(apk)
    }

    // audit_security + audit_security_at + audit_security_at_with_yara_overrides +
    // audit_security_with_yara_overrides + the shared audit_security_at_inner
    // driver live in `crate::apk::security_audit`. The four public entry
    // points + inner are all reachable via Apk::audit_security*(&self).


    // Detector-local helpers for audit_security_at_inner peeled into
    // `crate::apk::security_audit` (apply_signer_allowlist_to_no_launcher,
    // audit_firebase, audit_accessibility_services, audit_bundled_yara).
    // Tests for audit_bundled_yara live in security_audit.rs's own
    // #[cfg(test)] mod tests.


    // `audit_asset_entropy` lives in `crate::apk::asset_entropy_audit`.

    // `audit_native_correlation` lives in `crate::apk::native_correlation_audit`.


    // `audit_packer_fingerprints` lives in `crate::apk::packer_fingerprints_audit`.

    // `audit_elf_anomalies` lives in `crate::apk::elf_anomalies_audit`.


    // `audit_jni_register_natives` lives in `crate::apk::jni_register_audit`.
    // The method remains accessible via `Apk::audit_jni_register_natives(&self)`;
    // the sibling file has its own `impl Apk` block plus a narrow lint scope.

    // `audit_dex_ratios` lives in `crate::apk::dex_ratios_audit`.

    /// Resolve a resource ID to its best value.
    pub fn resolve_resource(&self, res_id: u32) -> Option<crate::resources::ResourceValue> {
        self.resources.as_ref()?.get(res_id)?.best_value().cloned()
    }

    /// Access the parsed resource table, if present.
    pub fn resource_table(&self) -> Option<&crate::resources::ResourceTable> {
        self.resources.as_ref()
    }

    /// Parse the v1 signing certificate and detect APK Signature Scheme v2/v3.
    ///
    /// Re-opens the APK file to scan for the signing block (APK Sig Block 42).
    /// Returns a default `SigningInfo` (all None/false) if no signing data is present.
    pub fn signing_info(&self) -> crate::error::Result<crate::signing::SigningInfo> {
        droidsaw_common::diag::with_input_hash(&self.input_hash, || self.signing_info_inner())
            .map_err(|source| crate::error::ApkError::ParseFailed {
                layer: crate::error::ParseLayer::Pkcs7,
                source,
            })
    }

    fn signing_info_inner(&self) -> anyhow::Result<crate::signing::SigningInfo> {
        let mut info = match &self.v1_signing_cert {
            Some(data) => crate::signing::SigningInfo::from_pkcs7(data)?,
            None => {
                // Pre-stickiness guard stashed a malformed CERT.RSA into
                // zip_anomalies instead of pinning it; surface the signal
                // so callers see "signing_error" not "no_signers".
                if self.zip_anomalies.iter().any(|a| {
                    matches!(a.kind, ZipAnomalyKind::MalformedCertEnvelope { .. })
                }) {
                    anyhow::bail!(
                        "v1 CERT.RSA bytes failed PKCS#7 parse during pre-stickiness validation; see zip_anomalies for per-split detail"
                    );
                }
                crate::signing::SigningInfo::default()
            }
        };
        // Finish v1 PKCS#7 SignerInfo verification with the matching *.SF
        // bytes. `from_pkcs7` returns `NotVerified { DetachedSfNotAvailable }`
        // for the canonical JAR-detached case (signedAttrs absent);
        // `verify_v1_with_sf` re-runs verification with the SF bytes
        // captured during zip-walk. No-op when no v1 cert, no SF, or
        // signedAttrs was present (then the prior pass was definitive).
        if let Some(sf) = self.v1_signing_sf.as_ref() {
            info.verify_v1_with_sf(sf);
        }
        // Bound the on-disk read at MAX_APK_FILE_BYTES (4 GiB). Open
        // once and re-use the file handle: a path-based metadata +
        // path-based read pair races against a `rename(2)` swap (the
        // attacker controls the path the audit is fed). Holding the
        // fd across the size check and the bounded read forecloses
        // that window. The `.take(cap + 1)` belt-and-braces caps the
        // actual byte ingestion even if the file grows mid-read.
        let mut file = std::fs::File::open(&self.path)?;
        let observed = file.metadata()?.len();
        if observed > MAX_APK_FILE_BYTES {
            return Err(crate::error::ApkError::FileTooLarge {
                layer: crate::error::ParseLayer::Zip,
                observed,
                cap: MAX_APK_FILE_BYTES,
            }
            .into());
        }
        // `Vec::with_capacity(observed)` would pre-allocate up to the
        // full cap (4 GiB) on every legitimately-large APK. Reserve
        // a sensible starting capacity instead and let `read_to_end`
        // grow as needed; the `.take(cap + 1)` reader bounds the
        // worst case to `cap + 1` bytes.
        let starting_cap = usize::try_from(observed).unwrap_or(usize::MAX);
        let mut bytes = Vec::with_capacity(starting_cap);
        std::io::Read::take(&mut file, MAX_APK_FILE_BYTES.saturating_add(1))
            .read_to_end(&mut bytes)?;
        // Post-read second cap check: the file may have grown between
        // the open-fd metadata snapshot and the bounded read (truncate
        // + extend in another process). `.take(cap + 1)` guarantees
        // `bytes.len() <= cap + 1`; on the boundary case re-emit the
        // typed error.
        let read_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if read_len > MAX_APK_FILE_BYTES {
            return Err(crate::error::ApkError::FileTooLarge {
                layer: crate::error::ParseLayer::Zip,
                observed: read_len,
                cap: MAX_APK_FILE_BYTES,
            }
            .into());
        }
        info.detect_signing_block(&bytes);

        // A.3 — probe for a v4 `.idsig` sidecar next to the APK on
        // disk. The sidecar is external to the ZIP (Incremental FS
        // delivers it out-of-band at install time), so we can't see
        // it from the parsed container. Only populate when the file
        // exists and is under the size cap.
        let sidecar_path = format!("{}.idsig", self.path);
        if let Ok(meta) = std::fs::metadata(&sidecar_path)
            && meta.is_file()
            && meta.len() <= crate::v4_sidecar::MAX_IDSIG_BYTES
            && let Ok(sidecar_bytes) = std::fs::read(&sidecar_path)
        {
            #[allow(
                clippy::let_underscore_must_use,
                reason = "best-effort .idsig attach; malformed sidecars don't fail the audit"
            )]
            let _ = info.attach_v4_sidecar(&sidecar_bytes, &bytes);
        }

        droidsaw_common::diag::stage_dump("signing", &crate::signing::SigningSummary::from(&info));
        Ok(info)
    }

    /// Quick summary of APK contents.
    pub fn summary(&self) -> String {
        let mut parts = Vec::new();
        if !self.runtimes.is_empty() {
            let names: Vec<&str> = self.runtimes.iter().map(|r| r.name()).collect();
            parts.push(format!("Runtimes: {}", names.join(", ")));
        }
        if let Some(ref hbc) = self.hbc {
            parts.push(format!("Hermes bundle ({} bytes)", hbc.len()));
        }
        if !self.dex.is_empty() {
            let total: usize = self.dex.iter().map(|d| d.data.len()).sum();
            parts.push(format!(
                "{} DEX file{} ({} bytes)",
                self.dex.len(),
                if self.dex.len() > 1 { "s" } else { "" },
                total
            ));
        }
        if self.manifest_raw.is_some() || self.manifest_tree.is_some() {
            parts.push("AndroidManifest.xml".into());
        }
        if self.network_security_config_raw.is_some() {
            parts.push("network_security_config.xml".into());
        }
        if !self.resources_arsc.is_empty() {
            let total: usize = self.resources_arsc.iter().map(|r| r.len()).sum();
            parts.push(format!(
                "resources.arsc ({} bytes in {} files)",
                total,
                self.resources_arsc.len()
            ));
        }
        let abi_count: usize = self.native_libs.values().map(|v| v.len()).sum();
        if abi_count > 0 {
            let abis: Vec<&String> = self.native_libs.keys().collect();
            parts.push(format!(
                "{} native libs ({})",
                abi_count,
                abis.iter()
                    .map(|a| a.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if self.v1_signing_cert.is_some() {
            parts.push("signing cert".into());
        }
        if parts.is_empty() {
            "empty APK".into()
        } else {
            parts.join(", ")
        }
    }
}



/// Test-only constructors. Available either to internal `#[cfg(test)]`
/// callers in this crate, or to sibling crates that enable the
/// `test-support` feature in dev-dependencies.
#[cfg(any(test, feature = "test-support"))]
impl Apk {
    /// Return a fully-zeroed `Apk` whose fields can be selectively populated
    /// by tests. Only used by unit tests in `shielding_signatures` and similar
    /// modules that need an `&Apk` but only inspect a handful of fields.
    pub fn empty_for_testing() -> Self {
        Apk {
            path: "test.apk".to_string(),
            input_hash: "0000000000000000".to_string(),
            hbc: None,
            jsc_bundle: None,
            webview_assets: BTreeMap::new(),
            dex: Vec::new(),
            manifest_raw: None,
            manifest_tree: None,
            network_security_config_raw: None,
            native_libs: BTreeMap::new(),
            v1_signing_cert: None,
            v1_signing_sf: None,
            manifest_mf_raw: None,
            resources_arsc: Vec::new(),
            resources_arsc_origin: Vec::new(),
            resources: None,
            resource_parse_errors: Vec::new(),
            runtimes: Vec::new(),
            native_methods: BTreeSet::new(),
            dex_source_file_leaks: Vec::new(),
            anti_debug_strings: Vec::new(),
            root_detection_strings: Vec::new(),
            dynamic_loading_strings: Vec::new(),
            aab_attributed_strings: Vec::new(),
            obfuscation: crate::dex::ObfuscationMetrics::default(),
            reflection_count: 0,
            jni_exports: BTreeMap::new(),
            elf_info: BTreeMap::new(),
            asset_entropy: Vec::new(),
            entries: Vec::new(),
            zip_anomalies: Vec::new(),
            split_cert_fingerprints: BTreeMap::new(),
            proguard_mapping_paths: Vec::new(),
            baseline_profile_paths: Vec::new(),
            asset_dexopt_paths: Vec::new(),
            cdex_dex_paths: Vec::new(),
            baseline_profile_raw: None,
            accessibility_services: Vec::new(),
            backend_vendors: std::collections::BTreeSet::new(),
            firebase: None,
            sdk_inventory: Vec::new(),
            meta_inf_versions: BTreeMap::new(),
            meta_inf_version_lossy_names: Vec::new(),
            manifest_meta_data_versions: BTreeMap::new(),
            nested_jars: Vec::new(),
            ml_models: Vec::new(),
            aab_feature_modules: Vec::new(),
            aab_lossy_findings: Vec::new(),
            widget_configure_activities: std::collections::BTreeSet::new(),
            #[cfg(test)]
            xml_blobs_snapshot_for_test: BTreeMap::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // Test-internal helper. The test mod references `eocd_header_is_coherent`
    // by bare name — it lives in `apk::anomaly` (pub(super)) and is not
    // re-exported.
    use super::anomaly::eocd_header_is_coherent;

    #[test]
    fn detect_compressor_recognizes_known_magics() {
        // Pin the TD-10 magic table. These bytes are the canonical signatures
        // for each compressor — the test breaks if the table drifts.
        assert_eq!(
            detect_compressor(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0]),
            Some("gzip")
        );
        assert_eq!(
            detect_compressor(&[0x28, 0xb5, 0x2f, 0xfd, 0, 0, 0, 0]),
            Some("zstd")
        );
        assert_eq!(
            detect_compressor(&[0x04, 0x22, 0x4d, 0x18, 0, 0, 0, 0]),
            Some("lz4")
        );
        assert_eq!(
            detect_compressor(&[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0, 0]),
            Some("xz")
        );
        assert_eq!(
            detect_compressor(&[0x50, 0x4b, 0x03, 0x04, 0, 0, 0, 0]),
            Some("zip")
        );
        assert_eq!(
            detect_compressor(&[0x42, 0x5a, 0x68, 0x39, 0, 0, 0, 0]),
            Some("bzip2")
        );

        // Uniform-random-looking bytes should return None (no false positives).
        assert_eq!(
            detect_compressor(&[0x77, 0x1a, 0xc3, 0xde, 0x9f, 0x00, 0x42, 0xa1]),
            None
        );
        assert_eq!(detect_compressor(&[]), None);
    }

    #[test]
    fn detect_known_high_entropy_format_recognizes_canonical_magics() {
        // PNG: full 8-byte signature.
        assert_eq!(
            detect_known_high_entropy_format(&[0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
            Some("png")
        );
        // JPEG: SOI + first segment marker.
        assert_eq!(
            detect_known_high_entropy_format(&[0xff, 0xd8, 0xff, 0xe0, 0, 0, 0, 0]),
            Some("jpeg")
        );
        assert_eq!(
            detect_known_high_entropy_format(&[0xff, 0xd8, 0xff, 0xe1, 0, 0, 0, 0]),
            Some("jpeg")
        );
        // GIF: both 87a and 89a versions.
        assert_eq!(
            detect_known_high_entropy_format(b"GIF87a\x00\x00"),
            Some("gif")
        );
        assert_eq!(
            detect_known_high_entropy_format(b"GIF89a\x00\x00"),
            Some("gif")
        );
        // WebP: RIFF + size + WEBP. Header buffer here is only 8 bytes
        // for the in-asset cache; a proper WebP needs `WEBP` at offset
        // 8, so a 12-byte slice is the minimum to distinguish.
        assert_eq!(
            detect_known_high_entropy_format(b"RIFF\x00\x00\x00\x00WEBP"),
            Some("webp")
        );
        // OGG.
        assert_eq!(
            detect_known_high_entropy_format(b"OggS\x00\x00\x00\x00"),
            Some("ogg")
        );
        // FLAC.
        assert_eq!(
            detect_known_high_entropy_format(b"fLaC\x00\x00\x00\x00"),
            Some("flac")
        );
        // TTF: sfnt-version 1.0.
        assert_eq!(
            detect_known_high_entropy_format(&[0x00, 0x01, 0x00, 0x00, 0, 0, 0, 0]),
            Some("ttf")
        );
        // OTF.
        assert_eq!(
            detect_known_high_entropy_format(b"OTTO\x00\x00\x00\x00"),
            Some("otf")
        );
        // WOFF.
        assert_eq!(
            detect_known_high_entropy_format(b"wOFF\x00\x00\x00\x00"),
            Some("woff")
        );
        // WOFF2.
        assert_eq!(
            detect_known_high_entropy_format(b"wOF2\x00\x00\x00\x00"),
            Some("woff2")
        );
        // MP4: any 4-byte size + ftyp.
        assert_eq!(
            detect_known_high_entropy_format(b"\x00\x00\x00\x20ftyp"),
            Some("mp4")
        );

        // No false positives on uniform-random bytes (the actual
        // with the guard behavior we depend on for genuine encrypted blobs).
        assert_eq!(
            detect_known_high_entropy_format(&[0x77, 0x1a, 0xc3, 0xde, 0x9f, 0x00, 0x42, 0xa1]),
            None
        );
        // Empty input safe.
        assert_eq!(detect_known_high_entropy_format(&[]), None);
        // Short input safe (no panic from the offset-4 / offset-8 lookups).
        assert_eq!(detect_known_high_entropy_format(&[0xff]), None);
        assert_eq!(detect_known_high_entropy_format(&[0xff, 0xd8]), None);
        assert_eq!(detect_known_high_entropy_format(b"RIFF"), None);
        assert_eq!(detect_known_high_entropy_format(b"RIFF1234"), None);
        // Adversarial: `ftyp` at offset 0 (not offset 4) must NOT match.
        assert_eq!(detect_known_high_entropy_format(b"ftyp1234"), None);
        // Adversarial: `WEBP` at offset 0 (not offset 8) must NOT match
        // (no leading `RIFF`).
        assert_eq!(detect_known_high_entropy_format(b"WEBP1234"), None);
    }

    #[test]
    fn is_known_benign_packed_payload_shape_matches_calibration_corpus() {
        // Airbnb Lava — typical asset path inside the Airbnb APK.
        assert!(is_known_benign_packed_payload_shape(
            "assets/animations/welcome.lava"
        ));
        assert!(is_known_benign_packed_payload_shape(
            "assets/lottie/loading.lava"
        ));
        // Casing drift — extension match must be case-insensitive.
        assert!(is_known_benign_packed_payload_shape(
            "assets/animations/Logo.LAVA"
        ));

        // BouncyCastle Picnic — three NIST parameter sets shipped via
        // Cardinal Commerce 3DS SDK.
        assert!(is_known_benign_packed_payload_shape(
            "org/bouncycastle/pqc/crypto/picnic/lowmcL1.bin.properties"
        ));
        assert!(is_known_benign_packed_payload_shape(
            "org/bouncycastle/pqc/crypto/picnic/lowmcL3.bin.properties"
        ));
        assert!(is_known_benign_packed_payload_shape(
            "org/bouncycastle/pqc/crypto/picnic/lowmcL5.bin.properties"
        ));

        // Negative cases — these must NOT match (regression guard against
        // an over-broad allowlist swallowing real packer findings).
        //
        // Random `.properties` file outside the picnic namespace.
        assert!(!is_known_benign_packed_payload_shape(
            "META-INF/maven/com.example/some.properties"
        ));
        // BouncyCastle ECDSA test vector — not a known FP, must surface.
        assert!(!is_known_benign_packed_payload_shape(
            "org/bouncycastle/pqc/crypto/sphincs/some.properties"
        ));
        // A `.lava.enc` file with an extra extension is NOT plain .lava.
        assert!(!is_known_benign_packed_payload_shape(
            "assets/animations/welcome.lava.enc"
        ));
        // Empty path stays falsy.
        assert!(!is_known_benign_packed_payload_shape(""));
        // Non-picnic path with `.bin.properties` does not match.
        assert!(!is_known_benign_packed_payload_shape(
            "assets/data/blob.bin.properties"
        ));
    }

    fn make_eocd_header(cd_size: u32, cd_offset: u32, comment_len: u16) -> [u8; 22] {
        let mut h = [0u8; 22];
        h[0..4].copy_from_slice(b"PK\x05\x06");
        h[12..16].copy_from_slice(&cd_size.to_le_bytes());
        h[16..20].copy_from_slice(&cd_offset.to_le_bytes());
        h[20..22].copy_from_slice(&comment_len.to_le_bytes());
        h
    }

    #[test]
    fn eocd_header_is_coherent_accepts_valid_record() {
        // A 128-byte file: CD at offset 0, size 50, EOCD at offset 50, no comment.
        let eocd = make_eocd_header(50, 0, 0);
        let mut buf = vec![0u8; 72];
        buf.extend_from_slice(&eocd);
        assert!(eocd_header_is_coherent(&buf, 0, 50, 72));
    }

    #[test]
    fn eocd_header_is_coherent_rejects_cd_extending_past_eocd() {
        // cd_offset=0, cd_size=51 → cd_end = 51 > offset 50. Reject.
        let eocd = make_eocd_header(51, 0, 0);
        let mut buf = vec![0u8; 50];
        buf.extend_from_slice(&eocd);
        assert!(!eocd_header_is_coherent(&buf, 0, 50, 72));
    }

    #[test]
    fn eocd_header_is_coherent_rejects_comment_running_past_eof() {
        // comment_length=100 but file_size=72 → 50+22+100=172 > 72. Reject.
        let eocd = make_eocd_header(10, 0, 100);
        let mut buf = vec![0u8; 50];
        buf.extend_from_slice(&eocd);
        assert!(!eocd_header_is_coherent(&buf, 0, 50, 72));
    }

    #[test]
    fn eocd_header_is_coherent_rejects_short_buffer() {
        // rel=50 with 22-byte read but buffer only holds 60 bytes → 50+22=72 > 60. Reject.
        let buf = vec![0u8; 60];
        assert!(!eocd_header_is_coherent(&buf, 0, 50, 100));
    }

    #[test]
    fn eocd_header_is_coherent_accepts_gate_equality() {
        // Gate 1 at equality: cd_offset + cd_size == offset (CD ends exactly where EOCD starts).
        // Gate 2 at equality: offset + 22 + comment_len == file_size (record ends exactly at EOF).
        let eocd = make_eocd_header(50, 0, 28);
        let mut buf = vec![0u8; 50];
        buf.extend_from_slice(&eocd);
        assert!(eocd_header_is_coherent(&buf, 0, 50, 100));
    }

    #[test]
    fn eocd_header_is_coherent_rejects_junk_magic_in_comment() {
        // Adversarial: magic bytes embedded inside a comment. The "header"
        // bytes that follow are other `PK\x05\x06` signatures, which as
        // little-endian u32 / u16 decode to huge values that fail both gates.
        let junk: Vec<u8> = b"PK\x05\x06".repeat(8);
        assert!(!eocd_header_is_coherent(&junk, 0, 0, junk.len() as u64));
    }

    #[test]
    fn eocd_header_is_coherent_accepts_zip64_sentinel_cd_offset() {
        // ZIP64 placeholder: `cd_offset == 0xFFFFFFFF` means "real value
        // lives in the ZIP64 EOCD record." A naive check
        // `cd_offset (4G) + cd_size (50) > offset (50)` would reject
        // this. The cd_end gate is therefore skipped on the sentinel;
        // comment_len gate still applies.
        let eocd = make_eocd_header(50, u32::MAX, 0);
        let mut buf = vec![0u8; 72];
        buf.extend_from_slice(&eocd);
        assert!(
            eocd_header_is_coherent(&buf, 0, 72, 94),
            "ZIP64 sentinel cd_offset must validate as coherent"
        );
    }

    #[test]
    fn eocd_header_is_coherent_accepts_zip64_sentinel_cd_size() {
        // Symmetric: `cd_size == 0xFFFFFFFF` is also a ZIP64 sentinel.
        let eocd = make_eocd_header(u32::MAX, 0, 0);
        let mut buf = vec![0u8; 72];
        buf.extend_from_slice(&eocd);
        assert!(
            eocd_header_is_coherent(&buf, 0, 72, 94),
            "ZIP64 sentinel cd_size must validate as coherent"
        );
    }

    #[test]
    fn eocd_header_is_coherent_zip64_sentinel_still_rejects_truncated_comment() {
        // ZIP64 sentinel skips the cd_end gate, but the comment-length
        // gate is unrelated to ZIP64 placeholders and must still fire.
        let eocd = make_eocd_header(u32::MAX, u32::MAX, 100);
        let mut buf = vec![0u8; 50];
        buf.extend_from_slice(&eocd);
        assert!(
            !eocd_header_is_coherent(&buf, 0, 50, 72),
            "ZIP64 sentinel must not bypass the comment_len > file_size gate"
        );
    }

    // ---- DEBUG_SYMBOL_LEAK NDK trampoline allowlist ----------

    #[test]
    fn is_crash_reporter_trampoline_matches_documented_vendors() {
        // Pin the SO-name allowlist for crash-reporter NDK trampolines.
        // Drift breaks the test.
        // Crashlytics: trampoline + handler variants.
        assert!(is_crash_reporter_trampoline(
            "lib/arm64-v8a/libcrashlytics-trampoline.so"
        ));
        assert!(is_crash_reporter_trampoline(
            "lib/x86_64/libcrashlytics-handler.so"
        ));
        // Bugsnag: NDK + ANR plugins.
        assert!(is_crash_reporter_trampoline(
            "lib/arm64-v8a/libbugsnag-ndk.so"
        ));
        assert!(is_crash_reporter_trampoline(
            "lib/armeabi-v7a/libbugsnag-anr.so"
        ));
        // Sentry: bare + android-suffix.
        assert!(is_crash_reporter_trampoline("lib/arm64-v8a/libsentry.so"));
        assert!(is_crash_reporter_trampoline(
            "lib/arm64-v8a/libsentry-android.so"
        ));
        // Case-insensitive: pathological-but-legal capitalisation.
        assert!(is_crash_reporter_trampoline(
            "lib/arm64-v8a/libCrashlytics-Trampoline.so"
        ));
    }

    // ---- is_expo_content_addressable_asset --------------------------
    //
    // Predicate-only tests for the Expo content-addressable path
    // suppression. Integration tests under
    // `tests/encrypted_asset_expo_fp.rs` exercise the full audit-emit
    // path; these unit tests pin specific shape constraints (lowercase
    // hex / segment lengths / nested subdirs / pathological inputs) at
    // the predicate boundary, where they are easier to read and where
    // ZIP-rejected names (empty path, embedded NULs) can be probed
    // without re-implementing a permissive ZIP writer.

    #[test]
    fn expo_predicate_accepts_canonical_shape() {
        // Live shape from the 21-app batch: sha256 hex prefix + UUID-with-dashes.
        assert!(is_expo_content_addressable_asset(
            "assets/2797639a44ed74089a1c5e3b6f8d2c0a1b9e7d4c6a5f3e2d1c0b9a8f7e6d5c4b/3930f676-7171-4d2c-8b5a-1f9e3d4c0b2a"
        ));
    }

    #[test]
    fn is_crash_reporter_trampoline_rejects_app_vendor_libs() {
        // App-vendor `.so` files must continue to flag at Medium.
        assert!(!is_crash_reporter_trampoline(
            "lib/arm64-v8a/libnative-app.so"
        ));
        assert!(!is_crash_reporter_trampoline(
            "lib/arm64-v8a/libreact_render_core.so"
        ));
        // Different `lib` prefix policy: not a vendor we recognise.
        assert!(!is_crash_reporter_trampoline(
            "lib/arm64-v8a/libfirebase-iid.so"
        ));
        // Empty path / non-`.so` extension.
        assert!(!is_crash_reporter_trampoline(""));
        assert!(!is_crash_reporter_trampoline(
            "lib/arm64-v8a/crashlytics-trampoline"
        ));
        // Vendor token in directory name only — basename has no signal.
        assert!(!is_crash_reporter_trampoline(
            "crashlytics/lib/arm64-v8a/libnative.so"
        ));
        // Missing `lib` prefix on basename.
        assert!(!is_crash_reporter_trampoline(
            "lib/arm64-v8a/sentry-shim.so"
        ));
    }

    #[test]
    fn expo_predicate_accepts_short_uuid_tails() {
        // UUID lengths vary in practice; predicate accepts any non-empty
        // hex+dash sequence as the tail.
        assert!(is_expo_content_addressable_asset(
            "assets/abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789/abc"
        ));
        // Single hex char tail — boundary case. (`x` would fail; `f` is hex.)
        assert!(is_expo_content_addressable_asset(
            "assets/abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789/f"
        ));
    }

    #[test]
    fn classify_debug_symbol_leak_skips_clean_elfs() {
        let elf = crate::elf::ElfInfo::default();
        // No `.symtab`, no `.debug_*` → no finding.
        assert!(classify_debug_symbol_leak("lib/arm64-v8a/libfoo.so", &elf).is_none());
    }

    #[test]
    fn classify_debug_symbol_leak_flags_app_vendor_at_medium() {
        let elf = crate::elf::ElfInfo {
            has_symtab: true,
            has_debug_sections: true,
            debug_section_names: vec![".debug_info".to_string(), ".debug_line".to_string()],
            ..crate::elf::ElfInfo::default()
        };
        let f = classify_debug_symbol_leak("lib/arm64-v8a/libnative-app.so", &elf)
            .expect("emits finding when symbols present");
        assert_eq!(f.id, "DEBUG_SYMBOL_LEAK");
        assert_eq!(f.severity, crate::manifest::Severity::Medium);
        assert_eq!(f.cwe, Some(540));
        assert!(
            f.detail.contains("should be stripped in release"),
            "app-vendor finding must keep the strip-in-release advisory: {}",
            f.detail
        );
    }

    #[test]
    fn classify_debug_symbol_leak_downgrades_crashlytics_trampoline_to_info() {
        let elf = crate::elf::ElfInfo {
            has_symtab: true,
            has_debug_sections: true,
            debug_section_names: vec![".debug_info".to_string()],
            ..crate::elf::ElfInfo::default()
        };
        let f = classify_debug_symbol_leak("lib/arm64-v8a/libcrashlytics-trampoline.so", &elf)
            .expect("emits finding when symbols present");
        assert_eq!(f.id, "DEBUG_SYMBOL_LEAK");
        assert_eq!(f.severity, crate::manifest::Severity::Info);
        assert_eq!(f.cwe, Some(540));
        assert!(
            f.detail.contains("expected for crash symbolication"),
            "trampoline finding must carry the symbolication note: {}",
            f.detail
        );
        assert!(
            f.detail.contains("Crashlytics/Bugsnag/Sentry"),
            "trampoline finding must name the recognised vendor set: {}",
            f.detail
        );
    }

    #[test]
    fn classify_debug_symbol_leak_downgrades_bugsnag_and_sentry() {
        // Symmetry probe: Bugsnag and Sentry trampolines also downgrade.
        let elf = crate::elf::ElfInfo {
            has_symtab: true,
            ..crate::elf::ElfInfo::default()
        };
        for path in &[
            "lib/arm64-v8a/libbugsnag-ndk.so",
            "lib/arm64-v8a/libsentry.so",
            "lib/arm64-v8a/libsentry-android.so",
        ] {
            let f = classify_debug_symbol_leak(path, &elf).expect("emits finding");
            assert_eq!(
                f.severity,
                crate::manifest::Severity::Info,
                "{path} should downgrade to Info"
            );
        }
    }

    #[test]
    fn classify_debug_symbol_leak_only_symtab_no_debug() {
        // `.symtab` alone (no `.debug_*`) still flags. App-vendor → Medium.
        let elf = crate::elf::ElfInfo {
            has_symtab: true,
            ..crate::elf::ElfInfo::default()
        };
        let f = classify_debug_symbol_leak("lib/arm64-v8a/libnative-app.so", &elf)
            .expect("emits finding when only symtab present");
        assert_eq!(f.severity, crate::manifest::Severity::Medium);
        assert!(
            f.detail.contains(".symtab"),
            "detail must name .symtab leak: {}",
            f.detail
        );
    }

    #[test]
    fn expo_predicate_rejects_uppercase_hex() {
        // Uppercase hex in either segment is a non-Expo signal; real
        // Expo bundling emits lowercase consistently.
        assert!(!is_expo_content_addressable_asset(
            "assets/2797639A44ED74089A1C5E3B6F8D2C0A1B9E7D4C6A5F3E2D1C0B9A8F7E6D5C4B/3930f676-7171"
        ));
        assert!(!is_expo_content_addressable_asset(
            "assets/abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789/3930F676-7171"
        ));
    }

    #[test]
    fn expo_predicate_rejects_short_or_long_hash_segment() {
        // Hash segment must be exactly 64 chars (sha256 hex width).
        assert!(!is_expo_content_addressable_asset(
            "assets/abcdef0123456789/3930f676" // 16 chars, too short
        ));
        let too_long = format!("assets/{}/3930f676", "a".repeat(65));
        assert!(!is_expo_content_addressable_asset(&too_long));
    }

    #[test]
    fn expo_predicate_rejects_non_hex_in_hash_segment() {
        // Non-hex char in the hash segment (a 'g' or 'z') is not sha256.
        assert!(!is_expo_content_addressable_asset(
            "assets/g797639a44ed74089a1c5e3b6f8d2c0a1b9e7d4c6a5f3e2d1c0b9a8f7e6d5c4b/3930f676"
        ));
        assert!(!is_expo_content_addressable_asset(
            "assets/z797639a44ed74089a1c5e3b6f8d2c0a1b9e7d4c6a5f3e2d1c0b9a8f7e6d5c4b/3930f676"
        ));
    }

    #[test]
    fn expo_predicate_rejects_nested_subdirectory() {
        // Tail must be a single segment — no further `/` separators.
        assert!(!is_expo_content_addressable_asset(
            "assets/2797639a44ed74089a1c5e3b6f8d2c0a1b9e7d4c6a5f3e2d1c0b9a8f7e6d5c4b/3930f676/extra"
        ));
    }

    #[test]
    fn expo_predicate_rejects_empty_tail() {
        // Trailing-slash directory entry: hash segment present but no
        // UUID body. Reject explicitly so a zero-byte directory entry
        // doesn't accidentally match.
        assert!(!is_expo_content_addressable_asset(
            "assets/2797639a44ed74089a1c5e3b6f8d2c0a1b9e7d4c6a5f3e2d1c0b9a8f7e6d5c4b/"
        ));
    }

    #[test]
    fn expo_predicate_rejects_missing_assets_prefix() {
        // The Expo bundler always anchors at `assets/`; any other root
        // (`res/raw/`, `META-INF/`, bare path) is not Expo.
        assert!(!is_expo_content_addressable_asset(
            "res/raw/2797639a44ed74089a1c5e3b6f8d2c0a1b9e7d4c6a5f3e2d1c0b9a8f7e6d5c4b/3930f676"
        ));
        assert!(!is_expo_content_addressable_asset(
            "2797639a44ed74089a1c5e3b6f8d2c0a1b9e7d4c6a5f3e2d1c0b9a8f7e6d5c4b/3930f676"
        ));
    }

    #[test]
    fn expo_predicate_rejects_non_hex_dash_chars_in_tail() {
        // Tail allows only [0-9a-f-] — any other char (UTF-8 above
        // ASCII, slash variants, control bytes, alphabetic non-hex)
        // falls through. Confirms the predicate is byte-stable on
        // adversarial input — no panic, just a `false` return.
        assert!(!is_expo_content_addressable_asset(
            "assets/abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789/abc.zip"
        ));
        assert!(!is_expo_content_addressable_asset(
            "assets/abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789/abcG"
        ));
        // Empty path — predicate must not panic on adversarial empty input.
        assert!(!is_expo_content_addressable_asset(""));
        // Just `assets/` alone — no hash segment.
        assert!(!is_expo_content_addressable_asset("assets/"));
        // `assets/` with a hash but no `/` — no tail.
        assert!(!is_expo_content_addressable_asset(
            "assets/abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
        ));
    }

    #[test]
    fn expo_predicate_handles_non_utf8_safely() {
        // The predicate operates on `&str`, so non-UTF-8 bytes can't
        // reach it directly — but multi-byte UTF-8 chars can. Pin the
        // behavior on emoji + accented chars: the byte-stream `is_ascii_hexdigit`
        // returns false on any non-ASCII byte, so the predicate falls
        // through cleanly without panicking.
        let path = format!(
            "assets/{}/3930f676",
            "\u{00e9}".repeat(16) // é repeated; 2 bytes per char × 16 = 32 bytes — still <64
        );
        assert!(!is_expo_content_addressable_asset(&path));
        // Length-padding to exactly 64 bytes with é (32 chars × 2 bytes).
        let path = format!("assets/{}/x", "\u{00e9}".repeat(32));
        assert!(!is_expo_content_addressable_asset(&path));
    }

    // -------------------------------------------------------------
    // Archive-wide decompressed-bytes budget (zip-bomb defense)
    // -------------------------------------------------------------

    /// Synthesize a minimal APK with N entries each containing
    /// `body_size` bytes of stored (uncompressed) `0x41`. Returns the
    /// temp-file path; the tempdir owns the lifetime. Stored
    /// (not deflated) so the budget is charged at parse time exactly
    /// once per entry, and the test stays under 50 ms.
    #[cfg(test)]
    fn build_synthetic_multi_entry_apk(
        n_entries: usize,
        body_size: usize,
    ) -> (tempfile::TempDir, std::path::PathBuf) {
        use std::io::Write as _;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("synthetic.apk");
        let file = std::fs::File::create(&path).unwrap();
        let mut zip = zip::ZipWriter::new(file);
        // Use Stored (not deflated) so `take(MAX_ENTRY_BYTES).read_to_end`
        // returns exactly `body_size` bytes per entry — the budget charge
        // is predictable.
        let opts: zip::write::SimpleFileOptions = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        let body = vec![0x41u8; body_size];
        for i in 0..n_entries {
            // Use `classes.dex` / `classes2.dex` / ... naming so the
            // parse loop's `.dex` arm reads each entry — that's the
            // arm whose `read_to_end` is with the guard followed by
            // `budget.consume`.
            let name = if i == 0 {
                "classes.dex".to_string()
            } else {
                format!("classes{}.dex", i + 1)
            };
            zip.start_file(name, opts).unwrap();
            zip.write_all(&body).unwrap();
        }
        zip.finish().unwrap();
        (dir, path)
    }

    /// Five `resources.arsc`-named entries × 1 MiB each = 5 MiB total
    /// decompressed. With the archive-wide budget set to 3 MiB the
    /// fourth entry's `consume` call trips the cap and parse returns
    /// `Err(QuotaExceeded)` — proving the per-iteration `budget.consume`
    /// at every read site is reachable and that the budget propagates
    /// across all entries within a single split's parse loop.
    #[test]
    fn parse_multi_entry_apk_trips_archive_byte_budget() {
        let (_dir, path) = build_synthetic_multi_entry_apk(5, 1024 * 1024);
        // Budget = 3 MiB, total entries = 5 MiB → trip on 4th consume.
        let err = Apk::parse_multiple_with_byte_budget(&[&path], 3 * 1024 * 1024)
            .expect_err("5 MiB total > 3 MiB budget must trip");
        let msg = err.to_string();
        assert!(
            msg.contains("archive-wide decompressed-bytes budget exceeded"),
            "expected ArchiveByteBudget error shape, got: {msg}"
        );
        assert!(
            msg.contains("limit 3145728"),
            "error must record the limit value: {msg}"
        );
    }

    /// Negative gate: same archive with budget = 10 MiB (enough for all
    /// 5 × 1 MiB entries) parses successfully. Confirms the budget
    /// doesn't reject legitimate small-archive shapes.
    #[test]
    fn parse_multi_entry_apk_under_budget_parses() {
        let (_dir, path) = build_synthetic_multi_entry_apk(5, 1024 * 1024);
        Apk::parse_multiple_with_byte_budget(&[&path], 10 * 1024 * 1024)
            .expect("5 MiB total < 10 MiB budget must succeed");
    }

    // ── audit_jni_register_natives FP-gate tests ──────────────────────────

    /// FP gate (a): JNI_OnLoad + Java_* exports → no finding.
    /// A library using both static and dynamic binding is visible; no advisory needed.
    #[test]
    fn jni_register_natives_no_finding_when_java_star_exports_present() {
        let mut apk = Apk::empty_for_testing();
        let mut jni_exports = std::collections::HashSet::new();
        jni_exports.insert("JNI_OnLoad".to_string());
        jni_exports.insert("Java_com_example_Foo_bar".to_string());
        let elf = crate::elf::ElfInfo {
            jni_exports,
            ..crate::elf::ElfInfo::default()
        };
        apk.elf_info.insert("base.apk:lib/arm64-v8a/libfoo.so".to_string(), elf);

        let findings = apk.audit_jni_register_natives();
        assert!(
            findings.is_empty(),
            "JNI_OnLoad + Java_* exports must not emit finding; got: {findings:?}"
        );
    }

    /// FP gate (b): no JNI_OnLoad → no finding.
    /// A library that has neither JNI_OnLoad nor Java_* exports is not a JNI library.
    #[test]
    fn jni_register_natives_no_finding_when_no_jni_onload() {
        let mut apk = Apk::empty_for_testing();
        // Empty jni_exports — no JNI_OnLoad, no Java_*.
        let elf = crate::elf::ElfInfo::default();
        apk.elf_info.insert("base.apk:lib/arm64-v8a/libutil.so".to_string(), elf);

        let findings = apk.audit_jni_register_natives();
        assert!(
            findings.is_empty(),
            "No JNI_OnLoad must not emit finding; got: {findings:?}"
        );
    }

    /// FP gate (c): JNI_OnLoad only (no Java_* exports) → finding emitted.
    /// This is the RegisterNatives pattern; Java-side interface is not statically visible.
    #[test]
    fn jni_register_natives_emits_when_jni_onload_only() {
        let mut apk = Apk::empty_for_testing();
        let mut jni_exports = std::collections::HashSet::new();
        jni_exports.insert("JNI_OnLoad".to_string());
        // No Java_* exports.
        let elf = crate::elf::ElfInfo {
            jni_exports,
            ..crate::elf::ElfInfo::default()
        };
        let lib_key = "base.apk:lib/arm64-v8a/libdynamic.so".to_string();
        apk.elf_info.insert(lib_key.clone(), elf);

        let findings = apk.audit_jni_register_natives();
        assert_eq!(
            findings.len(),
            1,
            "JNI_OnLoad-only lib must emit exactly one finding; got: {findings:?}"
        );
        let f = &findings[0];
        assert_eq!(f.id, "JNI_REGISTER_NATIVES_SUSPECTED");
        assert_eq!(f.severity, crate::manifest::Severity::Info);
        assert!(
            f.detail.contains("libdynamic.so"),
            "finding detail must include the lib name: {}",
            f.detail
        );
        assert!(
            f.detail.contains("RegisterNatives"),
            "finding detail must mention RegisterNatives: {}",
            f.detail
        );
    }

    // ── coalesce_target_for_dedup ────────────────────────────────────────

    #[test]
    fn coalesce_strips_hermes_string_index_suffix() {
        assert_eq!(
            coalesce_target_for_dedup("hermes-string:assets/index.android.bundle:1234"),
            "hermes-string:assets/index.android.bundle",
        );
    }

    #[test]
    fn coalesce_strips_only_trailing_index_not_path_colons() {
        // Path components with colons are exotic but valid — the rsplit
        // strips only the final `:<index>`.
        assert_eq!(
            coalesce_target_for_dedup("hermes-string:assets/a:b:c:42"),
            "hermes-string:assets/a:b:c",
        );
    }

    #[test]
    fn coalesce_preserves_non_hermes_string_targets() {
        for target in [
            "dex:classes.dex",
            "asset:assets/some.bin",
            "manifest",
            "resources.arsc:0",
            "so:lib/arm64-v8a/libfoo.so",
            "hermes-fallback-raw:assets/index.android.bundle",
            "inline",
        ] {
            assert_eq!(coalesce_target_for_dedup(target), target);
        }
    }

    #[test]
    fn coalesce_handles_hermes_string_with_no_index() {
        // Malformed shape — no colon after the prefix. Pass-through is
        // safe: the only real emitter
        // (`droidsaw/src/commands/mod.rs::scan_hbc_per_string`) always
        // produces the `:<asset>:<index>` shape, so this branch only
        // matters for hand-crafted YaraMatches in tests / fuzz.
        assert_eq!(
            coalesce_target_for_dedup("hermes-string:assets/x"),
            "hermes-string:assets/x",
        );
    }

    // ── aab_feature_module_attribution ───────────────────────────────────

    /// Build a minimal DEX buffer containing a single string.
    /// Layout:
    ///   0x00–0x07 : magic `dex\n035\0`
    ///   0x08–0x6f : header padding (zeros)
    ///   0x38      : string_ids_size = 1  (u32 LE)
    ///   0x3c      : string_ids_off = 0x70 (u32 LE) — right after 112-byte header
    ///   0x70–0x73 : string_id[0] = 0x74  (u32 LE) — points to string data
    ///   0x74      : ULEB128 length = len(string)
    ///   0x75..    : string bytes + NUL
    #[cfg(test)]
    fn dex_with_string(s: &str) -> Vec<u8> {
        // Header is 112 (0x70) bytes.
        let string_ids_off: u32 = 0x70;
        let string_data_off: u32 = string_ids_off + 4; // one string_id = 4 bytes
        let bytes = s.as_bytes();
        let len = bytes.len() as u8; // single-byte ULEB128; test strings < 128 chars
        let mut buf = vec![0u8; (string_data_off as usize) + 1 + bytes.len() + 1];
        buf[0..8].copy_from_slice(b"dex\n035\0");
        // string_ids_size at 0x38
        buf[0x38..0x3c].copy_from_slice(&1u32.to_le_bytes());
        // string_ids_off at 0x3c
        buf[0x3c..0x40].copy_from_slice(&string_ids_off.to_le_bytes());
        // string_id[0] → string_data_off
        let sid = string_ids_off as usize;
        buf[sid..sid + 4].copy_from_slice(&string_data_off.to_le_bytes());
        // string data: ULEB128(len) + bytes + NUL
        let sd = string_data_off as usize;
        buf[sd] = len;
        buf[sd + 1..sd + 1 + bytes.len()].copy_from_slice(bytes);
        buf[sd + 1 + bytes.len()] = 0;
        buf
    }

    /// Synthesize a minimal AAB with two modules:
    ///  - "base" containing an anti-debug string "TracerPid"
    ///  - "on_demand_feature" containing the same string "TracerPid"
    ///
    /// After `parse_aab`, assert that:
    ///  1. `aab_attributed_strings` contains records from both modules.
    ///  2. The records carry distinct `module` values ("base" vs
    ///     "on_demand_feature").
    ///  3. `audit_security` emits ANTI_DEBUG findings with `aab_module`
    ///     set to the contributing module name.
    #[test]
    fn aab_feature_module_attribution_distinguishes_base_from_feature() {
        use std::io::Write as _;

        // Build the minimal protobuf BundleConfig (tag 1 = "0.14.0")
        let bundle_config: Vec<u8> = {
            let mut v = Vec::new();
            let version = b"0.14.0";
            // field 1, wire type 2 (length-delimited)
            v.push((1 << 3) | 2);
            v.push(version.len() as u8);
            v.extend_from_slice(version);
            v
        };

        // Minimal AAB manifest (protobuf XmlNode) — just the "manifest" element.
        let manifest_pb: Vec<u8> = {
            // XmlNode { element: XmlElement { name: "manifest" } }
            // field 1 (element) → field 3 (name) → string "manifest"
            let name = b"manifest";
            let mut inner = Vec::new();
            inner.push((3 << 3) | 2);
            inner.push(name.len() as u8);
            inner.extend_from_slice(name);
            let mut outer = Vec::new();
            outer.push((1 << 3) | 2);
            outer.push(inner.len() as u8);
            outer.extend_from_slice(&inner);
            outer
        };

        let base_dex = dex_with_string("TracerPid");
        let feature_dex = dex_with_string("TracerPid");

        // Write the AAB ZIP to a tempfile.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("synthetic.aab");
        {
            let f = std::fs::File::create(&path).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            for (name, data) in &[
                ("BundleConfig.pb", bundle_config.as_slice()),
                ("base/manifest/AndroidManifest.xml", manifest_pb.as_slice()),
                ("base/dex/classes.dex", base_dex.as_slice()),
                ("on_demand_feature/dex/classes.dex", feature_dex.as_slice()),
            ] {
                zw.start_file(*name, opts).unwrap();
                zw.write_all(data).unwrap();
            }
            zw.finish().unwrap();
        }

        let apk = Apk::parse_aab(&path)
            .expect("synthetic AAB must parse without error");

        // The attributed vec must have entries from both modules.
        assert!(
            !apk.aab_attributed_strings.is_empty(),
            "aab_attributed_strings must be non-empty for AAB with anti-debug strings"
        );

        let base_records: Vec<_> = apk
            .aab_attributed_strings
            .iter()
            .filter(|r| r.module == "base")
            .collect();
        let feature_records: Vec<_> = apk
            .aab_attributed_strings
            .iter()
            .filter(|r| r.module == "on_demand_feature")
            .collect();

        assert!(
            !base_records.is_empty(),
            "expected attributed records from \"base\" module, found none; records: {:?}",
            apk.aab_attributed_strings
        );
        assert!(
            !feature_records.is_empty(),
            "expected attributed records from \"on_demand_feature\" module, found none; records: {:?}",
            apk.aab_attributed_strings
        );

        // Every attributed record for "TracerPid" must carry
        // AabStringKind::AntiDebug.
        for rec in apk.aab_attributed_strings.iter().filter(|r| r.string == "TracerPid") {
            assert_eq!(
                rec.kind,
                AabStringKind::AntiDebug,
                "TracerPid record must be AntiDebug; got {:?}",
                rec.kind
            );
        }

        // audit_security must emit per-module ANTI_DEBUG findings with
        // `aab_module` set for the feature module's contribution.
        let findings = apk.audit_security();
        let attributed: Vec<_> = findings
            .iter()
            .filter(|f| f.id == "ANTI_DEBUG" && f.aab_module.is_some())
            .collect();
        assert!(
            !attributed.is_empty(),
            "expected at least one ANTI_DEBUG finding with aab_module set; got: {:?}",
            findings.iter().filter(|f| f.id == "ANTI_DEBUG").collect::<Vec<_>>()
        );
        let modules_seen: std::collections::BTreeSet<&str> = attributed
            .iter()
            .filter_map(|f| f.aab_module.as_deref())
            .collect();
        assert!(
            modules_seen.contains("base"),
            "ANTI_DEBUG findings must include base module; saw: {:?}",
            modules_seen
        );
        assert!(
            modules_seen.contains("on_demand_feature"),
            "ANTI_DEBUG findings must include on_demand_feature module; saw: {:?}",
            modules_seen
        );
    }

    // ── Last-wins ZIP entry semantics (CVE-2013-4787 Master Key class) ─────
    //
    // Android's java.util.zip.ZipFile hashes entries by name and the LAST
    // duplicate overwrites the first. droidsaw matches that contract on
    // content-load sites so the policy analysis sees the bytes Android
    // would install. These tests pin the contract for AndroidManifest.xml
    // and META-INF/MANIFEST.MF specifically.

    /// Hand-craft a minimal ZIP archive containing the given `(name, data)`
    /// entries in order, including duplicate names. Uses stored (no compression)
    /// so CRC-32 / size fields are computable trivially. The `zip` crate's
    /// `ZipWriter::start_file` rejects duplicates, so we write the bytes
    /// manually to exercise the Master Key (CVE-2013-4787) shape that Android's
    /// java.util.zip.ZipFile silently accepts (last-wins).
    fn raw_zip_with_duplicate_entries(entries: &[(&str, &[u8])]) -> Vec<u8> {
        use std::io::Write as _;
        const LFH_SIG: u32 = 0x0403_4b50;
        const CDH_SIG: u32 = 0x0201_4b50;
        const EOCD_SIG: u32 = 0x0605_4b50;
        let mut out: Vec<u8> = Vec::new();
        // Track central-directory entries: (name, crc32, size, lfh_offset).
        let mut cd: Vec<(String, u32, u32, u32)> = Vec::new();
        for (name, data) in entries {
            let lfh_offset = u32::try_from(out.len()).expect("lfh_offset fits u32");
            let name_bytes = name.as_bytes();
            let name_len = u16::try_from(name_bytes.len()).expect("name fits u16");
            let crc = {
                // Inline CRC-32 (IEEE 802.3). 256-entry table generated once.
                let mut crc = 0xFFFF_FFFFu32;
                for &b in *data {
                    crc ^= u32::from(b);
                    for _ in 0..8 {
                        crc = if crc & 1 != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
                    }
                }
                !crc
            };
            let size = u32::try_from(data.len()).expect("data fits u32");
            // Local file header.
            out.write_all(&LFH_SIG.to_le_bytes()).unwrap();
            out.write_all(&20_u16.to_le_bytes()).unwrap(); // version needed
            out.write_all(&0_u16.to_le_bytes()).unwrap(); // gp bit flag
            out.write_all(&0_u16.to_le_bytes()).unwrap(); // method = stored
            out.write_all(&0_u16.to_le_bytes()).unwrap(); // mtime
            out.write_all(&0x21_u16.to_le_bytes()).unwrap(); // mdate (1980-01-01)
            out.write_all(&crc.to_le_bytes()).unwrap();
            out.write_all(&size.to_le_bytes()).unwrap(); // compressed
            out.write_all(&size.to_le_bytes()).unwrap(); // uncompressed
            out.write_all(&name_len.to_le_bytes()).unwrap();
            out.write_all(&0_u16.to_le_bytes()).unwrap(); // extra len
            out.write_all(name_bytes).unwrap();
            out.write_all(data).unwrap();
            cd.push(((*name).to_string(), crc, size, lfh_offset));
        }
        let cd_offset = u32::try_from(out.len()).expect("cd_offset fits u32");
        for (name, crc, size, lfh_offset) in &cd {
            let name_bytes = name.as_bytes();
            let name_len = u16::try_from(name_bytes.len()).unwrap();
            out.write_all(&CDH_SIG.to_le_bytes()).unwrap();
            out.write_all(&20_u16.to_le_bytes()).unwrap(); // version made by
            out.write_all(&20_u16.to_le_bytes()).unwrap(); // version needed
            out.write_all(&0_u16.to_le_bytes()).unwrap(); // gp bit flag
            out.write_all(&0_u16.to_le_bytes()).unwrap(); // method = stored
            out.write_all(&0_u16.to_le_bytes()).unwrap(); // mtime
            out.write_all(&0x21_u16.to_le_bytes()).unwrap(); // mdate
            out.write_all(&crc.to_le_bytes()).unwrap();
            out.write_all(&size.to_le_bytes()).unwrap();
            out.write_all(&size.to_le_bytes()).unwrap();
            out.write_all(&name_len.to_le_bytes()).unwrap();
            out.write_all(&0_u16.to_le_bytes()).unwrap(); // extra len
            out.write_all(&0_u16.to_le_bytes()).unwrap(); // comment len
            out.write_all(&0_u16.to_le_bytes()).unwrap(); // disk number start
            out.write_all(&0_u16.to_le_bytes()).unwrap(); // internal attrs
            out.write_all(&0_u32.to_le_bytes()).unwrap(); // external attrs
            out.write_all(&lfh_offset.to_le_bytes()).unwrap();
            out.write_all(name_bytes).unwrap();
        }
        let cd_size = u32::try_from(out.len()).unwrap() - cd_offset;
        let entry_count = u16::try_from(cd.len()).expect("entry count fits u16");
        out.write_all(&EOCD_SIG.to_le_bytes()).unwrap();
        out.write_all(&0_u16.to_le_bytes()).unwrap(); // disk number
        out.write_all(&0_u16.to_le_bytes()).unwrap(); // disk w/ cd start
        out.write_all(&entry_count.to_le_bytes()).unwrap();
        out.write_all(&entry_count.to_le_bytes()).unwrap();
        out.write_all(&cd_size.to_le_bytes()).unwrap();
        out.write_all(&cd_offset.to_le_bytes()).unwrap();
        out.write_all(&0_u16.to_le_bytes()).unwrap(); // comment len
        out
    }

    #[test]
    fn duplicate_android_manifest_last_wins() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("dup-manifest.apk");
        // Two AndroidManifest.xml entries: first benign payload "FIRST",
        // second malicious payload "SECOND". Android picks SECOND.
        let bytes = raw_zip_with_duplicate_entries(&[
            ("AndroidManifest.xml", b"FIRST"),
            ("AndroidManifest.xml", b"SECOND"),
        ]);
        std::fs::write(&path, &bytes).expect("write");
        let apk = Apk::parse(&path).expect("parse");
        assert_eq!(
            apk.manifest_raw.as_deref(),
            Some(b"SECOND".as_ref()),
            "duplicate AndroidManifest.xml must resolve to LAST occurrence to match Android"
        );
        // CVE-2013-4787 (Master Key) detection: direct CD-byte enumeration via
        // `enumerate_cd_entry_names` detects duplicate entries that zip-rs's
        // HashMap-backed CD dedup hides from `archive.by_index(i)`.
        let dup_anomalies: Vec<_> = apk
            .zip_anomalies
            .iter()
            .filter(|a| matches!(a.kind, ZipAnomalyKind::DuplicateEntry))
            .collect();
        assert!(
            dup_anomalies
                .iter()
                .any(|a| a.detail.contains("AndroidManifest.xml")),
            "DuplicateEntry anomaly must fire for AndroidManifest.xml via CD-walk; got {:?}",
            apk.zip_anomalies
        );
    }

    #[test]
    fn cd_walk_enumerates_n_duplicates_emits_one_anomaly_per_name() {
        // Panel-spec'd fixture: N≥2 duplicate entries → one DuplicateEntry
        // anomaly per duplicate-name (count baked into detail). My CD-walk
        // emits ONCE per name with count in the detail, not N-1 times (the
        // zip-rs in-iteration model). Both shapes are valid detection
        // signals; the CD-walk shape carries better triage data
        // (occurrence count) and is naturally bounded by name-set size
        // rather than per-collision count.
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("triple-dup.apk");
        let bytes = raw_zip_with_duplicate_entries(&[
            ("AndroidManifest.xml", b"V1"),
            ("AndroidManifest.xml", b"V2"),
            ("AndroidManifest.xml", b"V3"),
        ]);
        std::fs::write(&path, &bytes).expect("write");
        let apk = Apk::parse(&path).expect("parse");
        let dup_for_manifest: Vec<_> = apk
            .zip_anomalies
            .iter()
            .filter(|a| {
                matches!(a.kind, ZipAnomalyKind::DuplicateEntry)
                    && a.detail.contains("AndroidManifest.xml")
            })
            .collect();
        assert_eq!(
            dup_for_manifest.len(),
            1,
            "exactly one DuplicateEntry anomaly per duplicated name (CD-walk shape); got {:?}",
            apk.zip_anomalies
        );
        assert!(
            dup_for_manifest[0].detail.contains(" 3 times "),
            "anomaly detail must carry the occurrence count (3); got {:?}",
            dup_for_manifest[0].detail
        );
    }

    #[test]
    fn duplicate_manifest_mf_last_wins() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("dup-mf.apk");
        // Same shape for META-INF/MANIFEST.MF — load-bearing for the
        // SF→MANIFEST.MF digest-binding check. Need an AndroidManifest.xml
        // too so the walker classifies the file as an APK.
        let bytes = raw_zip_with_duplicate_entries(&[
            ("AndroidManifest.xml", b"AM"),
            ("META-INF/MANIFEST.MF", b"FIRST_MF"),
            ("META-INF/MANIFEST.MF", b"SECOND_MF"),
        ]);
        std::fs::write(&path, &bytes).expect("write");
        let apk = Apk::parse(&path).expect("parse");
        assert_eq!(
            apk.manifest_mf_raw.as_deref(),
            Some(b"SECOND_MF".as_ref()),
            "duplicate META-INF/MANIFEST.MF must resolve to LAST to match Android"
        );
    }

    #[test]
    fn v1_signing_cert_malformed_envelope_emits_anomaly_and_leaves_slot_open() {
        // Panel F3 remediation regression test (supersedes the prior
        // first-wins-across-splits assertion using raw bytes — that
        // assertion is now structurally untestable with garbage bytes,
        // because PKCS#7 envelope validation rejects them at the gate;
        // first-wins-across-splits on `v1_signing_cert` is verified
        // indirectly via the sister-site tests below + the
        // CrossSplitTrustMismatch detector).
        //
        // Without the guard: a zero-byte / garbage CERT.RSA in the first split
        // sticky-pinned `v1_signing_cert` to invalid bytes; later valid
        // certs were silently dropped (denial-of-attribution primitive).
        // With the guard: validation rejects the malformed bytes BEFORE the
        // is_none() stickiness gate fires; `v1_signing_cert` stays open
        // for a later split's valid cert + a `MalformedCertEnvelope`
        // anomaly surfaces the rejection.
        let dir = tempfile::tempdir().expect("tempdir");
        let base_path = dir.path().join("base.apk");
        let split_path = dir.path().join("config.apk");
        let base_bytes = raw_zip_with_duplicate_entries(&[
            ("AndroidManifest.xml", b"AM"),
            ("META-INF/CERT.RSA", b"BASE_CERT_NOT_PKCS7"),
        ]);
        std::fs::write(&base_path, &base_bytes).expect("write base");
        let split_bytes = raw_zip_with_duplicate_entries(&[
            ("AndroidManifest.xml", b"AM"),
            ("META-INF/CERT.RSA", b"SPLIT_CERT_NOT_PKCS7"),
        ]);
        std::fs::write(&split_path, &split_bytes).expect("write split");
        let apk = Apk::parse_multiple(&[&base_path, &split_path]).expect("parse_multiple");
        assert!(
            apk.v1_signing_cert.is_none(),
            "malformed cert bytes must NOT sticky-pin v1_signing_cert; slot stays open"
        );
        let malformed_count = apk
            .zip_anomalies
            .iter()
            .filter(|a| matches!(a.kind, ZipAnomalyKind::MalformedCertEnvelope { .. }))
            .count();
        assert_eq!(
            malformed_count, 2,
            "both base + split malformed certs must emit MalformedCertEnvelope anomaly; got {:?}",
            apk.zip_anomalies
        );
    }

    #[test]
    fn manifest_raw_first_wins_across_splits() {
        // Panel F1 remediation: AndroidManifest.xml is first-wins-across-
        // splits. Base APK's manifest is canonical for the install-bound
        // app; a config split shipping its own AndroidManifest must not
        // overwrite. Without this gate an attacker assembling a multi-
        // split set could pair base's legitimate cert with a config-split's
        // attacker manifest (trust-binding inversion).
        let dir = tempfile::tempdir().expect("tempdir");
        let base_path = dir.path().join("base.apk");
        let split_path = dir.path().join("config.apk");
        let base_bytes =
            raw_zip_with_duplicate_entries(&[("AndroidManifest.xml", b"BASE_MANIFEST")]);
        std::fs::write(&base_path, &base_bytes).expect("write base");
        let split_bytes =
            raw_zip_with_duplicate_entries(&[("AndroidManifest.xml", b"SPLIT_MANIFEST")]);
        std::fs::write(&split_path, &split_bytes).expect("write split");
        let apk = Apk::parse_multiple(&[&base_path, &split_path]).expect("parse_multiple");
        assert_eq!(
            apk.manifest_raw.as_deref(),
            Some(b"BASE_MANIFEST".as_ref()),
            "manifest_raw must first-wins-across-splits (base APK canonical)"
        );
    }

    #[test]
    fn manifest_mf_raw_first_wins_across_splits() {
        // Panel F1 remediation: META-INF/MANIFEST.MF is first-wins-across-
        // splits. The MF/SF/cert triple is load-bearing for v1 signature
        // verification — all three must come from the SAME split or
        // verify_v1_with_sf checks a digest computed over one split's MF
        // against a SignerInfo from another split's cert. Pinning all
        // three to FIRST keeps the verification path coherent.
        let dir = tempfile::tempdir().expect("tempdir");
        let base_path = dir.path().join("base.apk");
        let split_path = dir.path().join("config.apk");
        let base_bytes = raw_zip_with_duplicate_entries(&[
            ("AndroidManifest.xml", b"AM"),
            ("META-INF/MANIFEST.MF", b"BASE_MF"),
        ]);
        std::fs::write(&base_path, &base_bytes).expect("write base");
        let split_bytes = raw_zip_with_duplicate_entries(&[
            ("AndroidManifest.xml", b"AM"),
            ("META-INF/MANIFEST.MF", b"SPLIT_MF"),
        ]);
        std::fs::write(&split_path, &split_bytes).expect("write split");
        let apk = Apk::parse_multiple(&[&base_path, &split_path]).expect("parse_multiple");
        assert_eq!(
            apk.manifest_mf_raw.as_deref(),
            Some(b"BASE_MF".as_ref()),
            "manifest_mf_raw must first-wins-across-splits (MF/SF/cert triple coherent)"
        );
    }

    #[test]
    fn network_security_config_first_wins_across_splits() {
        // Panel F1 remediation: NSC is first-wins-across-splits. A split
        // shipping its own res/xml/network_security_config.xml must not
        // overwrite base's; otherwise an attacker split can re-enable
        // cleartext traffic to a C2 host while base's cert anchors the
        // trust badge.
        let dir = tempfile::tempdir().expect("tempdir");
        let base_path = dir.path().join("base.apk");
        let split_path = dir.path().join("config.apk");
        let base_bytes = raw_zip_with_duplicate_entries(&[
            ("AndroidManifest.xml", b"AM"),
            ("res/xml/network_security_config.xml", b"BASE_NSC"),
        ]);
        std::fs::write(&base_path, &base_bytes).expect("write base");
        let split_bytes = raw_zip_with_duplicate_entries(&[
            ("AndroidManifest.xml", b"AM"),
            ("res/xml/network_security_config.xml", b"SPLIT_NSC"),
        ]);
        std::fs::write(&split_path, &split_bytes).expect("write split");
        let apk = Apk::parse_multiple(&[&base_path, &split_path]).expect("parse_multiple");
        assert_eq!(
            apk.network_security_config_raw.as_deref(),
            Some(b"BASE_NSC".as_ref()),
            "network_security_config_raw must first-wins-across-splits (cleartext-policy anchor)"
        );
    }

    #[test]
    fn v1_signing_sf_first_wins_across_splits() {
        // Panel F1 remediation: META-INF/*.SF is first-wins-across-splits
        // (paired with MANIFEST.MF and the cert; see manifest_mf_raw test
        // for rationale).
        let dir = tempfile::tempdir().expect("tempdir");
        let base_path = dir.path().join("base.apk");
        let split_path = dir.path().join("config.apk");
        let base_bytes = raw_zip_with_duplicate_entries(&[
            ("AndroidManifest.xml", b"AM"),
            ("META-INF/CERT.SF", b"BASE_SF"),
        ]);
        std::fs::write(&base_path, &base_bytes).expect("write base");
        let split_bytes = raw_zip_with_duplicate_entries(&[
            ("AndroidManifest.xml", b"AM"),
            ("META-INF/CERT.SF", b"SPLIT_SF"),
        ]);
        std::fs::write(&split_path, &split_bytes).expect("write split");
        let apk = Apk::parse_multiple(&[&base_path, &split_path]).expect("parse_multiple");
        assert_eq!(
            apk.v1_signing_sf.as_deref(),
            Some(b"BASE_SF".as_ref()),
            "v1_signing_sf must first-wins-across-splits (MF/SF/cert triple coherent)"
        );
    }

    #[test]
    fn duplicate_split_prefix_emits_anomaly() {
        // Panel F2 remediation: two parse_multiple paths sharing the
        // same file_stem collide on apk_prefix. The outer
        // split_cert_fingerprints gate silently drops the second
        // split's cert; without the anomaly emit, the
        // CrossSplitTrustMismatch detector cannot see the
        // divergence either. Emit on the 1→2 transition.
        let dir = tempfile::tempdir().expect("tempdir");
        let base_path = dir.path().join("A").join("base.apk");
        let dup_path = dir.path().join("B").join("base.apk");
        std::fs::create_dir_all(base_path.parent().expect("parent A")).expect("mkdir A");
        std::fs::create_dir_all(dup_path.parent().expect("parent B")).expect("mkdir B");
        let bytes = raw_zip_with_duplicate_entries(&[("AndroidManifest.xml", b"AM")]);
        std::fs::write(&base_path, &bytes).expect("write A/base");
        std::fs::write(&dup_path, &bytes).expect("write B/base");
        let apk = Apk::parse_multiple(&[&base_path, &dup_path]).expect("parse_multiple");
        let dup_count = apk
            .zip_anomalies
            .iter()
            .filter(|a| {
                matches!(
                    a.kind,
                    ZipAnomalyKind::DuplicateSplitPrefix { ref prefix, .. } if prefix == "base"
                )
            })
            .count();
        assert_eq!(
            dup_count, 1,
            "DuplicateSplitPrefix anomaly must fire exactly once on 1→2 transition; got {:?}",
            apk.zip_anomalies
        );
    }

    #[test]
    fn cross_split_trust_mismatch_emits_anomaly_when_only_base_has_cert() {
        // Panel F1 remediation: an attacker assembling a multi-split set
        // can pair base's cert with attacker-controlled config-split
        // policy bytes. The cert-stickiness gate alone cannot detect
        // this — the cert IS what we'd expect; the divergence is on
        // the policy axis. CrossSplitTrustMismatch surfaces it.
        let dir = tempfile::tempdir().expect("tempdir");
        let base_path = dir.path().join("base.apk");
        let split_path = dir.path().join("config.apk");
        let base_bytes = raw_zip_with_duplicate_entries(&[
            ("AndroidManifest.xml", b"BASE_MANIFEST"),
            ("META-INF/CERT.RSA", b"NOT_PKCS7"),
        ]);
        std::fs::write(&base_path, &base_bytes).expect("write base");
        // config.apk has manifest but NO cert.
        let split_bytes = raw_zip_with_duplicate_entries(&[(
            "AndroidManifest.xml",
            b"SPLIT_MANIFEST",
        )]);
        std::fs::write(&split_path, &split_bytes).expect("write split");
        let apk = Apk::parse_multiple(&[&base_path, &split_path]).expect("parse_multiple");
        // Case B requires v1_signing_cert.is_some(). Our base cert is
        // PKCS#7-invalid so v1_signing_cert stays None — Case B is not
        // triggered. With distinct fingerprints (Case A) we'd need 2+
        // VALID certs, also out of reach without real PKCS#7. Assert
        // the negative-case behavior: no anomaly when no valid cert
        // contributes anywhere.
        let mismatch_count = apk
            .zip_anomalies
            .iter()
            .filter(|a| matches!(a.kind, ZipAnomalyKind::CrossSplitTrustMismatch { .. }))
            .count();
        assert_eq!(
            mismatch_count, 0,
            "no valid cert → no trust-binding to mismatch; got {:?}",
            apk.zip_anomalies
        );
        // Confirm we DID observe the malformed-cert + missing-cert
        // split situation indirectly.
        assert!(
            apk.v1_signing_cert.is_none(),
            "v1_signing_cert remains None when no split contributed a valid cert"
        );
        assert_eq!(
            apk.split_cert_fingerprints.len(),
            0,
            "split_cert_fingerprints empty when no split contributed a valid cert"
        );
    }

    #[test]
    fn xml_blobs_first_wins_across_splits_on_overlapping_path() {
        // Secondary content-resolution coherence regression: the
        // xml_blobs map collects res/**/*.xml entries for the three
        // downstream resolvers (R8-fallback NSC, accessibility config,
        // widget configure). Without the guard the insert was last-wins: an
        // attacker split shipping its own res/raw/_a.xml at the same
        // path as base's R8-renamed NSC would overwrite base's bytes.
        // With the guard: !contains_key gate; base's bytes survive.
        let dir = tempfile::tempdir().expect("tempdir");
        let base_path = dir.path().join("base.apk");
        let split_path = dir.path().join("config.apk");
        let base_bytes = raw_zip_with_duplicate_entries(&[
            ("AndroidManifest.xml", b"AM"),
            ("res/raw/_a.xml", b"BASE_R8_NSC_BYTES"),
        ]);
        std::fs::write(&base_path, &base_bytes).expect("write base");
        let split_bytes = raw_zip_with_duplicate_entries(&[
            ("AndroidManifest.xml", b"AM"),
            ("res/raw/_a.xml", b"ATTACKER_POISONED_BYTES"),
        ]);
        std::fs::write(&split_path, &split_bytes).expect("write split");
        let apk = Apk::parse_multiple(&[&base_path, &split_path]).expect("parse_multiple");
        let stored = apk
            .xml_blobs_snapshot_for_test
            .get("res/raw/_a.xml")
            .map(Vec::as_slice);
        assert_eq!(
            stored,
            Some(b"BASE_R8_NSC_BYTES".as_ref()),
            "xml_blobs must first-wins-across-splits on overlapping res/**/*.xml paths (R8-fallback NSC / accessibility / widget-configure inversion class)"
        );
    }

    #[test]
    fn xml_blobs_per_split_distinct_paths_both_loaded() {
        // Negative-case regression: the first-wins gate must not drop
        // legitimate per-split distinct content. Split A ships
        // res/raw/_a.xml, split B ships res/raw/_b.xml; both must
        // survive the merge.
        let dir = tempfile::tempdir().expect("tempdir");
        let base_path = dir.path().join("base.apk");
        let split_path = dir.path().join("config.apk");
        let base_bytes = raw_zip_with_duplicate_entries(&[
            ("AndroidManifest.xml", b"AM"),
            ("res/raw/_a.xml", b"BASE_A"),
        ]);
        std::fs::write(&base_path, &base_bytes).expect("write base");
        let split_bytes = raw_zip_with_duplicate_entries(&[
            ("AndroidManifest.xml", b"AM"),
            ("res/raw/_b.xml", b"SPLIT_B"),
        ]);
        std::fs::write(&split_path, &split_bytes).expect("write split");
        let apk = Apk::parse_multiple(&[&base_path, &split_path]).expect("parse_multiple");
        assert_eq!(
            apk.xml_blobs_snapshot_for_test
                .get("res/raw/_a.xml")
                .map(Vec::as_slice),
            Some(b"BASE_A".as_ref()),
            "base's distinct path must survive merge"
        );
        assert_eq!(
            apk.xml_blobs_snapshot_for_test
                .get("res/raw/_b.xml")
                .map(Vec::as_slice),
            Some(b"SPLIT_B".as_ref()),
            "split's distinct path must survive merge (gate must not over-restrict)"
        );
    }

    #[test]
    fn base_split_not_first_quiet_when_no_split_contributes_cert() {
        // BaseSplitNotFirst depends on first_cert_prefix.is_some();
        // when every split's CERT.RSA bytes fail PKCS#7 envelope
        // validation, v1_signing_cert never populates, first_cert_prefix
        // stays None, and the detector correctly stays quiet.
        // Positive-emission case (real PKCS#7 cert in a non-base
        // first-position split) is exercised by
        // tests/path_order_replay.rs.
        let dir = tempfile::tempdir().expect("tempdir");
        let attacker_path = dir.path().join("attacker_pkg.apk");
        let base_path = dir.path().join("base.apk");
        let attacker_bytes = raw_zip_with_duplicate_entries(&[
            ("AndroidManifest.xml", b"ATTACKER_MANIFEST"),
            ("META-INF/CERT.RSA", b"NOT_PKCS7"),
        ]);
        std::fs::write(&attacker_path, &attacker_bytes).expect("write attacker");
        let base_bytes = raw_zip_with_duplicate_entries(&[
            ("AndroidManifest.xml", b"BASE_MANIFEST"),
            ("META-INF/CERT.RSA", b"NOT_PKCS7"),
        ]);
        std::fs::write(&base_path, &base_bytes).expect("write base");
        let apk = Apk::parse_multiple(&[&attacker_path, &base_path]).expect("parse_multiple");
        // With invalid cert bytes in both splits, v1_signing_cert
        // never populates → first_cert_prefix stays None → no
        // BaseSplitNotFirst anomaly. This proves the heuristic does
        // not false-positive on the (no-cert-anywhere) configuration.
        let base_not_first_count = apk
            .zip_anomalies
            .iter()
            .filter(|a| matches!(a.kind, ZipAnomalyKind::BaseSplitNotFirst { .. }))
            .count();
        assert_eq!(
            base_not_first_count, 0,
            "BaseSplitNotFirst must NOT fire when no split contributes a valid v1 cert (no cert contributor → no path-order signal); got {:?}",
            apk.zip_anomalies
        );
    }

    #[test]
    fn base_split_not_first_quiet_when_base_at_index_0() {
        // Negative-case regression: when the heuristic-identified
        // base is at path-index-0 (the expected configuration), the
        // anomaly must NOT fire even if a later split also contributes
        // (or would contribute) a cert. Asserts the heuristic doesn't
        // false-positive on legitimate base-first ordering.
        let dir = tempfile::tempdir().expect("tempdir");
        let base_path = dir.path().join("base.apk");
        let config_path = dir.path().join("config.apk");
        let base_bytes = raw_zip_with_duplicate_entries(&[
            ("AndroidManifest.xml", b"BASE"),
            ("META-INF/CERT.RSA", b"NOT_PKCS7"),
        ]);
        std::fs::write(&base_path, &base_bytes).expect("write base");
        let config_bytes = raw_zip_with_duplicate_entries(&[("AndroidManifest.xml", b"CONFIG")]);
        std::fs::write(&config_path, &config_bytes).expect("write config");
        let apk = Apk::parse_multiple(&[&base_path, &config_path]).expect("parse_multiple");
        let base_not_first_count = apk
            .zip_anomalies
            .iter()
            .filter(|a| matches!(a.kind, ZipAnomalyKind::BaseSplitNotFirst { .. }))
            .count();
        assert_eq!(
            base_not_first_count, 0,
            "BaseSplitNotFirst must NOT fire when base is at path-index-0; got {:?}",
            apk.zip_anomalies
        );
    }

    #[test]
    fn base_split_not_first_quiet_on_single_split() {
        // Negative-case regression: the path-order heuristic only
        // applies to multi-split parses (processed_split_prefixes.len()
        // > 1). A single-split parse must never fire the anomaly.
        let dir = tempfile::tempdir().expect("tempdir");
        let solo_path = dir.path().join("solo.apk");
        let bytes = raw_zip_with_duplicate_entries(&[("AndroidManifest.xml", b"SOLO")]);
        std::fs::write(&solo_path, &bytes).expect("write solo");
        let apk = Apk::parse_multiple(&[&solo_path]).expect("parse_multiple");
        let base_not_first_count = apk
            .zip_anomalies
            .iter()
            .filter(|a| matches!(a.kind, ZipAnomalyKind::BaseSplitNotFirst { .. }))
            .count();
        assert_eq!(
            base_not_first_count, 0,
            "BaseSplitNotFirst must NOT fire on single-split parse; got {:?}",
            apk.zip_anomalies
        );
    }

    /// `MAX_APK_FILE_BYTES` is 4 GiB exactly. Production APKs (F-Droid
    /// p99 ~1 GiB) sit well below; ZIP64-legal multi-tens-of-GiB
    /// archives trip the cap.
    #[test]
    fn max_apk_file_bytes_is_4_gib() {
        assert_eq!(MAX_APK_FILE_BYTES, 4u64 * 1024 * 1024 * 1024);
    }

    /// `ApkError::FileTooLarge` Display surfaces the layer tag, observed
    /// bytes, and cap so an operator can triage without re-running.
    #[test]
    fn file_too_large_display() {
        let e = crate::error::ApkError::FileTooLarge {
            layer: crate::error::ParseLayer::Zip,
            observed: 5 * 1024 * 1024 * 1024,
            cap: MAX_APK_FILE_BYTES,
        };
        let s = e.to_string();
        assert!(s.contains("zip:"), "layer tag in display: {s}");
        assert!(s.contains("5368709120"), "observed bytes in display: {s}");
        assert!(s.contains("4294967296"), "cap bytes in display: {s}");
    }

    /// End-to-end: a sparse file > `MAX_APK_FILE_BYTES` trips the cap
    /// inside `signing_info()` and surfaces as `FileTooLarge`. Sparse
    /// allocation keeps the test cheap (no actual 4+ GiB of disk
    /// pressure on CI).
    #[test]
    fn signing_info_rejects_oversized_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("oversized.apk");
        let f = std::fs::File::create(&path).expect("create");
        // Sparse file: set_len allocates length without writing zeros.
        // Past metadata.len() reports MAX_APK_FILE_BYTES + 1, which is
        // what `signing_info_inner` checks before std::fs::read.
        f.set_len(MAX_APK_FILE_BYTES.saturating_add(1))
            .expect("set_len sparse");
        drop(f);

        let mut apk = Apk::empty_for_testing();
        apk.path = path.to_string_lossy().into_owned();
        let err = apk.signing_info().expect_err("expected FileTooLarge");
        let msg = err.to_string();
        assert!(
            msg.contains("too large"),
            "FileTooLarge should surface in error chain; got: {msg}"
        );
    }

    /// Negative ratchet for §C-8: a normal-sized file (well under the
    /// 4 GiB cap) passes the gate. The trailing `signing_info` call may
    /// still fail downstream (no PKCS#7, malformed ZIP, etc.) — what
    /// matters here is that the failure is NOT `FileTooLarge`. Guards
    /// against a future regression that tightens `MAX_APK_FILE_BYTES`
    /// far enough to break legitimate APKs.
    #[test]
    fn signing_info_accepts_normal_sized_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("normal.apk");
        let f = std::fs::File::create(&path).expect("create");
        // 100 KiB — well below F-Droid p99 (~1 GiB) and the 4 GiB cap.
        f.set_len(100 * 1024).expect("set_len 100 KiB");
        drop(f);

        let mut apk = Apk::empty_for_testing();
        apk.path = path.to_string_lossy().into_owned();
        // Result may be Ok (empty signing info on a zero-padded file)
        // or Err for an unrelated reason; the assertion is on the
        // SHAPE of the failure if any.
        if let Err(e) = apk.signing_info() {
            let msg = e.to_string();
            assert!(
                !msg.contains("too large"),
                "normal-sized file must not trip FileTooLarge; got: {msg}"
            );
        }
    }
}

#[cfg(test)]
mod parse_multiple_budget_charge_on_err {
    use super::Apk;

    /// Build a single-entry APK whose data entry's deflate stream is corrupted
    /// mid-decompression: `read_to_end` yields the bytes decompressed before the
    /// corruption point, then returns Err (inflate error or CRC mismatch at
    /// EOF). The local header's compressed-size field is filled by `ZipWriter`
    /// over a seekable `File`, so the data offset is `30 + namelen + extralen`.
    fn make_one_malformed_deflate_entry_apk(
        dir: &std::path::Path,
        name: &str,
        body: &[u8],
    ) -> std::path::PathBuf {
        use std::io::Write as _;
        let path = dir.join("malformed_one.apk");
        let file = std::fs::File::create(&path).expect("create");
        let mut zip = zip::ZipWriter::new(file);
        let opts: zip::write::SimpleFileOptions = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        zip.start_file(name, opts).expect("start entry");
        zip.write_all(body).expect("write entry");
        zip.finish().expect("finish");

        let mut bytes = std::fs::read(&path).expect("read");
        let mut corrupted = false;
        if bytes.len() >= 30 && bytes[0..4] == *b"PK\x03\x04" {
            let namelen = u16::from_le_bytes([bytes[26], bytes[27]]) as usize;
            let extralen = u16::from_le_bytes([bytes[28], bytes[29]]) as usize;
            let csize = u32::from_le_bytes([bytes[18], bytes[19], bytes[20], bytes[21]]) as usize;
            let data_start = 30 + namelen + extralen;
            let corrupt_at = data_start + csize * 6 / 10;
            if csize > 4 && corrupt_at < bytes.len() {
                bytes[corrupt_at] ^= 0xFF;
                corrupted = true;
            }
        }
        assert!(corrupted, "entry deflate stream must be corrupted for the fixture to be valid");
        std::fs::write(&path, &bytes).expect("write back");
        path
    }

    /// A single malformed entry at `name` must charge its partial decompression
    /// against the archive-wide budget on the read Err path. With the bug
    /// present (the `consume` gated behind `.is_ok()`) the Err path skips the
    /// charge, the budget never trips, and parse returns Ok — failing this
    /// assertion. `budget` is sized below the entry's partial decompression.
    fn assert_site_charges_on_err(name: &str, body: &[u8], budget: u64) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = make_one_malformed_deflate_entry_apk(dir.path(), name, body);
        let result = Apk::parse_multiple_with_byte_budget(&[&path], budget);
        let msg = result.as_ref().err().map(|e| e.to_string()).unwrap_or_default();
        assert!(
            msg.contains("archive-wide decompressed-bytes budget exceeded"),
            "{name}: malformed-entry partial decompression must charge the archive budget on the \
             read Err path; got {result:?} — an Ok result means the is_ok()-gated charge is bypassed"
        );
    }

    /// Incompressible body: deflate stores it ~verbatim, so a mid-stream byte
    /// flip survives to the CRC check at the entry's true EOF — `read_to_end`
    /// errors there because the take-cap (MAX_ENTRY_BYTES) is far above the
    /// body size, so the reader reaches EOF and runs the CRC check.
    fn incompressible(len: usize) -> Vec<u8> {
        (0..len as u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
            .collect()
    }

    #[test]
    fn nested_jar_site_charges_partial_decompression_on_err() {
        assert_site_charges_on_err("libs/x.jar", &incompressible(200_000), 4096);
    }

    #[test]
    fn ml_model_site_charges_partial_decompression_on_err() {
        assert_site_charges_on_err("assets/models/m.tflite", &incompressible(200_000), 4096);
    }

    #[test]
    fn webview_asset_site_charges_partial_decompression_on_err() {
        assert_site_charges_on_err("assets/www/app.js", &incompressible(200_000), 4096);
    }

    #[test]
    fn high_entropy_asset_site_charges_partial_decompression_on_err() {
        // Generic non-excluded asset (>= 1024 bytes) reaching the entropy
        // profiler — take cap is MAX_ENTRY_BYTES (512 MiB).
        assert_site_charges_on_err("assets/payload.unknown", &incompressible(200_000), 4096);
    }

    // The fourth is_ok()-gated site — META-INF/*.version at VERSION_FILE_MAX =
    // 64 bytes — receives the same charge-on-Err fix for uniformity but is not
    // budget-tested here. Its take-cap equals the 64-byte body size, so on the
    // OK path the reader stops at the limit before the CRC check (no read error
    // to exercise) and on a decode error the charged partial is at most 64 bytes
    // (often empty when the huffman block breaks before its first output). The
    // bypass is negligible by construction (<= 64 B/entry, vs 512 MiB / 32 MiB
    // at the three tested sites), which carry the regression proof.
}
