//! Multi-signal vendor-shielding signature rules for the 5 new
//! [`KnownVendor`] variants introduced by `vendor-fingerprint-kv-extension`.
//!
//! Each rule combines two or more of: asset-path pattern, JNI-export prefix,
//! ELF import-set, and DEX class-prefix. Single-signal filename matching lives
//! in `crate::obfuscation::NATIVE_LIB_FINGERPRINTS`; this module handles the
//! multi-signal cases that need cross-layer data.
//!
//! ## Confidence levels
//!
//! - **HIGH** — structurally unique to one vendor's build pipeline; not
//!   expected in benign non-vendor APKs. ELF import-set matches (Promon SHIELD,
//!   Chromium crazy_linker) fall here: `memfd_create` + `mmap` + `mprotect` +
//!   `__open_2` together is not coincidence, and `crazy_library_open_in_memory`
//!   is not a POSIX symbol.
//!
//! - **MEDIUM** — fires on default-config vendor builds but could appear in a
//!   non-vendor context (class prefix renaming, asset-path collision). All
//!   class-prefix and JNI-prefix matches carry MEDIUM confidence; defeated by
//!   any obfuscation pass that renames the runtime.
//!
//! ## Calibration invariance
//!
//! Before landing each rule the stream ran the calibration invariance probe:
//! "does the rule fire on a known-negative APK?" The negative-test assertions
//! in the `#[cfg(test)]` block are those probes.
#![allow(missing_docs, reason = "internal module; public items re-exported via obfuscation")]

use droidsaw_dex::obfuscation_features::{DexObfuscationFeatures, KnownVendor};

// ── Confidence ────────────────────────────────────────────────────────────────

/// Confidence level for a [`VendorSignalHit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confidence {
    /// Structurally unique signal; not expected on benign non-vendor APKs.
    /// ELF import-set matches fall here.
    High,
    /// Default-config signal; defeated by runtime renaming or custom builds.
    /// Class-prefix, JNI-export-prefix, and asset-path matches fall here.
    Medium,
}

// ── VendorSignal ──────────────────────────────────────────────────────────────

/// The specific signal that fired in a [`VendorSignalHit`].
#[derive(Debug, Clone, PartialEq)]
pub enum VendorSignal {
    /// One or more APK entry paths matched the given prefix.
    /// MEDIUM confidence.
    AssetPathPrefix {
        /// The required path prefix (e.g. `"assets/com/apiguard3/"`).
        prefix: &'static str,
        /// A representative matching path from the APK.
        example_path: String,
    },
    /// A JNI-export symbol matched the given prefix.
    /// MEDIUM confidence.
    JniExportPrefix {
        /// The required symbol prefix (e.g. `"Java_com_apiguard3_"`).
        prefix: &'static str,
        /// The matching symbol.
        matched_symbol: String,
    },
    /// All required ELF imported symbols were found in at least one native lib.
    /// HIGH confidence.
    ElfImportSet {
        /// The library path that contained all required symbols.
        lib_path: String,
        /// The symbols that were required and found.
        matched_symbols: Vec<String>,
    },
    /// DEX runtime class-name prefix matched a known vendor's default namespace.
    /// MEDIUM confidence. Sourced from the DEX feature scanner's
    /// `runtime_prefix_hits`.
    DexClassPrefix {
        /// The class-name prefix (e.g. `"com.apiguard3."`).
        prefix: &'static str,
        /// Hit count from the DEX scanner.
        hit_count: u32,
    },
}

// ── VendorSignalHit ───────────────────────────────────────────────────────────

/// A single multi-signal rule that fired for a specific vendor.
#[derive(Debug, Clone, PartialEq)]
pub struct VendorSignalHit {
    pub vendor: KnownVendor,
    pub signal: VendorSignal,
    pub confidence: Confidence,
}

// ── Entry point ───────────────────────────────────────────────────────────────

/// Run all multi-signal vendor-shielding rules.
///
/// `apk` provides asset paths, JNI exports, and ELF import sets.
/// `dex_features` provides the DEX runtime class-prefix hits.
///
/// Returns one [`VendorSignalHit`] per rule per vendor. A vendor may produce
/// multiple hits (one per signal that fires) — callers fold them into
/// attribution evidence. Pure read; never panics.
pub fn run_shielding_rules(
    apk: &crate::apk::Apk,
    dex_features: &DexObfuscationFeatures,
) -> Vec<VendorSignalHit> {
    let mut hits = Vec::new();
    run_akamai_apiguard3(apk, dex_features, &mut hits);
    run_zimperium_maps(dex_features, &mut hits);
    run_promon_shield(apk, &mut hits);
    run_appsealing(dex_features, &mut hits);
    run_chromium_crazy_linker(apk, &mut hits);
    hits
}

// ── Akamai ApiGuard3 ─────────────────────────────────────────────────────────
//
// Signals (all MEDIUM confidence — defeated by build-time rename):
//   1. Asset path contains prefix `assets/com/apiguard3/`
//   2. JNI export has prefix `Java_com_apiguard3_`
//   3. DEX class prefix `com.apiguard3.` from runtime_prefix_hits

fn run_akamai_apiguard3(
    apk: &crate::apk::Apk,
    dex_features: &DexObfuscationFeatures,
    hits: &mut Vec<VendorSignalHit>,
) {
    const ASSET_PREFIX: &str = "assets/com/apiguard3/";
    const JNI_PREFIX: &str = "Java_com_apiguard3_";
    const CLASS_PREFIX: &str = "com.apiguard3.";

    // Signal 1: asset-path prefix — MEDIUM
    if let Some(path) = apk.entries.iter().find(|e| e.contains(ASSET_PREFIX)) {
        hits.push(VendorSignalHit {
            vendor: KnownVendor::AkamaiApiGuard3,
            signal: VendorSignal::AssetPathPrefix {
                prefix: ASSET_PREFIX,
                example_path: path.clone(),
            },
            confidence: Confidence::Medium,
        });
    }

    // Signal 2: JNI export prefix — MEDIUM
    // jni_exports is BTreeMap<abi, BTreeSet<symbol>>
    if let Some(sym) = apk
        .jni_exports
        .values()
        .flat_map(|syms| syms.iter())
        .find(|s| s.starts_with(JNI_PREFIX))
    {
        hits.push(VendorSignalHit {
            vendor: KnownVendor::AkamaiApiGuard3,
            signal: VendorSignal::JniExportPrefix {
                prefix: JNI_PREFIX,
                matched_symbol: sym.clone(),
            },
            confidence: Confidence::Medium,
        });
    }

    // Signal 3: DEX class prefix — MEDIUM
    for (vendor, count) in &dex_features.runtime_prefix_hits {
        if matches!(vendor, KnownVendor::AkamaiApiGuard3) {
            hits.push(VendorSignalHit {
                vendor: KnownVendor::AkamaiApiGuard3,
                signal: VendorSignal::DexClassPrefix {
                    prefix: CLASS_PREFIX,
                    hit_count: *count,
                },
                confidence: Confidence::Medium,
            });
            break;
        }
    }
}

// ── Zimperium MAPS ────────────────────────────────────────────────────────────
//
// Signals (MEDIUM confidence):
//   1. DEX class prefix `com.zimperium.`
//
// The `gts.zimperium.com` attestation endpoint is a .rodata string constant —
// not a .dynsym UND entry — so it does not appear in ElfInfo.imported_symbols.
// A full ELF string scan is deferred. Filename matching in
// NATIVE_LIB_FINGERPRINTS (libzimperium.so, libZDefend.so) covers the
// native-lib side at equal medium confidence.

fn run_zimperium_maps(dex_features: &DexObfuscationFeatures, hits: &mut Vec<VendorSignalHit>) {
    const CLASS_PREFIX: &str = "com.zimperium.";

    for (vendor, count) in &dex_features.runtime_prefix_hits {
        if matches!(vendor, KnownVendor::ZimperiumMaps) {
            hits.push(VendorSignalHit {
                vendor: KnownVendor::ZimperiumMaps,
                signal: VendorSignal::DexClassPrefix {
                    prefix: CLASS_PREFIX,
                    hit_count: *count,
                },
                confidence: Confidence::Medium,
            });
            break;
        }
    }
}

// ── Promon SHIELD ─────────────────────────────────────────────────────────────
//
// Signal A: ELF import-set — HIGH confidence
//   Required: memfd_create + mmap + mprotect + __open_2
//
// Rationale: this combination (memfd_create for in-memory payload extraction,
// mmap + mprotect for RWX page setup, __open_2 as an obfuscation-aware
// open(2) wrapper) is unique to the SHIELD loader. Any three of the four is
// insufficient as a discriminator; all four together is the high-confidence
// gate. mmap and mprotect alone appear in many legitimate native libraries;
// memfd_create + __open_2 is the narrowing condition.
//
// Note: "high-entropy encrypted asset" detection is not actionable via
// current data without per-asset decryption and threshold calibration against
// non-SHIELD high-entropy assets (e.g., Unity resource bundles). Deferred.

const PROMON_REQUIRED_IMPORTS: &[&str] = &[
    "memfd_create",
    "mmap",
    "mprotect",
    "__open_2",
];

fn run_promon_shield(apk: &crate::apk::Apk, hits: &mut Vec<VendorSignalHit>) {
    for (lib_path, elf) in &apk.elf_info {
        let imported: std::collections::HashSet<&str> =
            elf.imported_symbols.iter().map(String::as_str).collect();
        let matched: Vec<String> = PROMON_REQUIRED_IMPORTS
            .iter()
            .filter(|&&req| imported.contains(req))
            .map(|s| (*s).to_owned())
            .collect();
        if matched.len() == PROMON_REQUIRED_IMPORTS.len() {
            hits.push(VendorSignalHit {
                vendor: KnownVendor::PromonShield,
                signal: VendorSignal::ElfImportSet {
                    lib_path: lib_path.clone(),
                    matched_symbols: matched,
                },
                confidence: Confidence::High,
            });
            // Continue: a multi-ABI bundle may have this in multiple .so files.
        }
    }
}

// ── AppSealing (Inka Entworks) ────────────────────────────────────────────────
//
// Signals (MEDIUM confidence):
//   1. DEX class prefix `com.iankw.`
//
// No stable JNI export prefix or ELF import-set signature is documented for
// default-config AppSealing builds. Filename matching in NATIVE_LIB_FINGERPRINTS
// (libAppSealing.so) covers the native-lib side. Class prefix is the only
// additional DEX-side signal.

fn run_appsealing(dex_features: &DexObfuscationFeatures, hits: &mut Vec<VendorSignalHit>) {
    const CLASS_PREFIX: &str = "com.iankw.";

    for (vendor, count) in &dex_features.runtime_prefix_hits {
        if matches!(vendor, KnownVendor::AppSealing) {
            hits.push(VendorSignalHit {
                vendor: KnownVendor::AppSealing,
                signal: VendorSignal::DexClassPrefix {
                    prefix: CLASS_PREFIX,
                    hit_count: *count,
                },
                confidence: Confidence::Medium,
            });
            break;
        }
    }
}

// ── Chromium crazy_linker ─────────────────────────────────────────────────────
//
// Signal A: ELF import-set — HIGH confidence
//   Required: crazy_library_open_in_memory + crazy_library_find_symbol
//
// Rationale: these are not POSIX symbols; they are exports from the Chromium
// crazy_linker source (chromium/src/base/android/crazy_linker/). Their
// presence in an APK's .dynsym UND section means the containing .so imports
// the crazy_linker shim. Two of two required; a single symbol is not
// sufficient as a discriminator (namespace collision risk).
//
// Note: the crazy_linker library itself exports these symbols (DEFINED, not
// UND), so it will NOT appear in imported_symbols (which captures UND-binding
// only). Consumer libraries that call the shim will have them as UND. This is
// the correct detection surface: the consumer proves the shim is loaded.

const CRAZY_LINKER_REQUIRED_IMPORTS: &[&str] = &[
    "crazy_library_open_in_memory",
    "crazy_library_find_symbol",
];

fn run_chromium_crazy_linker(apk: &crate::apk::Apk, hits: &mut Vec<VendorSignalHit>) {
    for (lib_path, elf) in &apk.elf_info {
        let imported: std::collections::HashSet<&str> =
            elf.imported_symbols.iter().map(String::as_str).collect();
        let matched: Vec<String> = CRAZY_LINKER_REQUIRED_IMPORTS
            .iter()
            .filter(|&&req| imported.contains(req))
            .map(|s| (*s).to_owned())
            .collect();
        if matched.len() == CRAZY_LINKER_REQUIRED_IMPORTS.len() {
            hits.push(VendorSignalHit {
                vendor: KnownVendor::ChromiumCrazyLinker,
                signal: VendorSignal::ElfImportSet {
                    lib_path: lib_path.clone(),
                    matched_symbols: matched,
                },
                confidence: Confidence::High,
            });
        }
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use droidsaw_dex::obfuscation_features::DexHeaderAnomalies;
    use std::collections::{BTreeMap, BTreeSet};

    use crate::elf::ElfInfo;

    fn empty_dex_features() -> DexObfuscationFeatures {
        DexObfuscationFeatures {
            class_count: 0,
            obfuscated_class_count: 0,
            name_order_tau: None,
            likely_r8: false,
            non_ascii_class_name_count: 0,
            runtime_prefix_hits: Vec::new(),
            avg_class_name_len: 0.0,
            avg_method_name_len: 0.0,
            method_name_count: 0,
            obfuscated_method_count: 0,
            jumbo_string_count: 0,
            high_entropy_string_pct: 0.0,
            string_pool_entropy_bimodality: 0.0,
            dex_header_anomalies: DexHeaderAnomalies::default(),
            main_package_class_count: None,
        }
    }

    /// Minimal `Apk` with only the fields inspected by `run_shielding_rules`.
    /// Uses `Default` on `ElfInfo` and `Apk` to avoid listing every field.
    fn minimal_apk_with(
        entries: Vec<String>,
        jni_exports: BTreeMap<String, BTreeSet<String>>,
        elf_info: BTreeMap<String, ElfInfo>,
    ) -> crate::apk::Apk {
        let mut apk = crate::apk::Apk::empty_for_testing();
        apk.entries = entries;
        apk.jni_exports = jni_exports;
        apk.elf_info = elf_info;
        apk
    }

    fn elf_with_imports(symbols: &[&str]) -> ElfInfo {
        let mut elf = ElfInfo::default();
        for &s in symbols {
            elf.imported_symbols.push(s.to_string());
        }
        elf
    }

    // ── AkamaiApiGuard3 ───────────────────────────────────────────────────────

    /// Positive: asset-path prefix fires.
    #[test]
    fn akamai_asset_path_fires_on_match() {
        let apk = minimal_apk_with(
            vec!["assets/com/apiguard3/runtime.jar".to_string()],
            BTreeMap::new(),
            BTreeMap::new(),
        );
        let hits = run_shielding_rules(&apk, &empty_dex_features());
        assert!(
            hits.iter().any(|h| h.vendor == KnownVendor::AkamaiApiGuard3
                && matches!(h.signal, VendorSignal::AssetPathPrefix { .. })
                && h.confidence == Confidence::Medium),
            "AkamaiApiGuard3 asset-path rule must fire on matching entry"
        );
    }

    /// Negative (calibration invariance): rule must NOT fire when entry absent.
    #[test]
    fn akamai_asset_path_does_not_fire_on_absent_entry() {
        let apk = minimal_apk_with(
            vec!["assets/com/other/runtime.jar".to_string()],
            BTreeMap::new(),
            BTreeMap::new(),
        );
        let hits = run_shielding_rules(&apk, &empty_dex_features());
        assert!(
            !hits.iter().any(|h| h.vendor == KnownVendor::AkamaiApiGuard3
                && matches!(h.signal, VendorSignal::AssetPathPrefix { .. })),
            "AkamaiApiGuard3 asset-path rule must NOT fire on non-matching entry"
        );
    }

    /// Positive: JNI export prefix fires.
    #[test]
    fn akamai_jni_export_prefix_fires_on_match() {
        let mut jni = BTreeMap::new();
        let mut syms = BTreeSet::new();
        syms.insert("Java_com_apiguard3_Runtime_init".to_string());
        jni.insert("arm64-v8a".to_string(), syms);
        let apk = minimal_apk_with(Vec::new(), jni, BTreeMap::new());
        let hits = run_shielding_rules(&apk, &empty_dex_features());
        assert!(
            hits.iter().any(|h| h.vendor == KnownVendor::AkamaiApiGuard3
                && matches!(h.signal, VendorSignal::JniExportPrefix { .. })
                && h.confidence == Confidence::Medium),
            "AkamaiApiGuard3 JNI-export-prefix rule must fire"
        );
    }

    /// Negative (FP gate): `Java_com_apiguard_` (missing '3') must NOT fire.
    #[test]
    fn akamai_jni_prefix_does_not_fire_on_prefix_mismatch() {
        let mut jni = BTreeMap::new();
        let mut syms = BTreeSet::new();
        syms.insert("Java_com_apiguard_Runtime_init".to_string()); // no '3'
        jni.insert("arm64-v8a".to_string(), syms);
        let apk = minimal_apk_with(Vec::new(), jni, BTreeMap::new());
        let hits = run_shielding_rules(&apk, &empty_dex_features());
        assert!(
            !hits.iter().any(|h| h.vendor == KnownVendor::AkamaiApiGuard3
                && matches!(h.signal, VendorSignal::JniExportPrefix { .. })),
            "FP: JNI prefix without '3' must NOT fire AkamaiApiGuard3"
        );
    }

    /// Positive: DEX class prefix fires (via dex_features).
    #[test]
    fn akamai_dex_class_prefix_fires_on_match() {
        let mut dex = empty_dex_features();
        dex.runtime_prefix_hits.push((KnownVendor::AkamaiApiGuard3, 4));
        let apk = minimal_apk_with(Vec::new(), BTreeMap::new(), BTreeMap::new());
        let hits = run_shielding_rules(&apk, &dex);
        assert!(
            hits.iter().any(|h| h.vendor == KnownVendor::AkamaiApiGuard3
                && matches!(h.signal, VendorSignal::DexClassPrefix { .. })
                && h.confidence == Confidence::Medium),
            "AkamaiApiGuard3 DEX class-prefix rule must fire"
        );
    }

    /// Negative (FP gate): no matching DEX hits must NOT fire.
    #[test]
    fn akamai_dex_prefix_does_not_fire_on_empty_hits() {
        let apk = minimal_apk_with(Vec::new(), BTreeMap::new(), BTreeMap::new());
        let hits = run_shielding_rules(&apk, &empty_dex_features());
        assert!(
            !hits.iter().any(|h| h.vendor == KnownVendor::AkamaiApiGuard3
                && matches!(h.signal, VendorSignal::DexClassPrefix { .. })),
            "AkamaiApiGuard3 DEX rule must NOT fire on empty prefix hits"
        );
    }

    // ── ZimperiumMaps ─────────────────────────────────────────────────────────

    /// Positive: DEX class prefix fires.
    #[test]
    fn zimperium_dex_class_prefix_fires_on_match() {
        let mut dex = empty_dex_features();
        dex.runtime_prefix_hits.push((KnownVendor::ZimperiumMaps, 3));
        let apk = minimal_apk_with(Vec::new(), BTreeMap::new(), BTreeMap::new());
        let hits = run_shielding_rules(&apk, &dex);
        assert!(
            hits.iter().any(|h| h.vendor == KnownVendor::ZimperiumMaps
                && matches!(h.signal, VendorSignal::DexClassPrefix { .. })
                && h.confidence == Confidence::Medium),
            "ZimperiumMaps DEX class-prefix rule must fire"
        );
    }

    /// Negative (FP gate): empty DEX hits must NOT fire.
    #[test]
    fn zimperium_dex_prefix_does_not_fire_on_empty_hits() {
        let apk = minimal_apk_with(Vec::new(), BTreeMap::new(), BTreeMap::new());
        let hits = run_shielding_rules(&apk, &empty_dex_features());
        assert!(
            !hits.iter().any(|h| h.vendor == KnownVendor::ZimperiumMaps),
            "ZimperiumMaps must NOT fire on APK with no Zimperium DEX hits"
        );
    }

    // ── PromonShield ──────────────────────────────────────────────────────────

    /// Positive: all four required imports fire.
    #[test]
    fn promon_elf_import_set_fires_on_full_match() {
        let elf = elf_with_imports(PROMON_REQUIRED_IMPORTS);
        let mut elf_info = BTreeMap::new();
        elf_info.insert("lib/arm64-v8a/libpromon.so".to_string(), elf);
        let apk = minimal_apk_with(Vec::new(), BTreeMap::new(), elf_info);
        let hits = run_shielding_rules(&apk, &empty_dex_features());
        let hit = hits.iter().find(|h| h.vendor == KnownVendor::PromonShield
            && matches!(h.signal, VendorSignal::ElfImportSet { .. }));
        assert!(hit.is_some(), "PromonShield ELF import-set rule must fire on full match");
        assert_eq!(hit.unwrap().confidence, Confidence::High);
    }

    /// Negative (FP gate): 3/4 imports must NOT fire.
    #[test]
    fn promon_elf_import_set_does_not_fire_on_partial_match() {
        // Omit "__open_2" — three out of four is insufficient.
        let elf = elf_with_imports(&["memfd_create", "mmap", "mprotect"]);
        let mut elf_info = BTreeMap::new();
        elf_info.insert("lib/arm64-v8a/libpromon.so".to_string(), elf);
        let apk = minimal_apk_with(Vec::new(), BTreeMap::new(), elf_info);
        let hits = run_shielding_rules(&apk, &empty_dex_features());
        assert!(
            !hits.iter().any(|h| h.vendor == KnownVendor::PromonShield),
            "PromonShield must NOT fire on 3/4 required symbols"
        );
    }

    /// Negative (FP gate): common libc imports only must NOT fire.
    #[test]
    fn promon_elf_import_set_does_not_fire_on_unrelated_imports() {
        let elf = elf_with_imports(&["pthread_create", "dlopen", "free"]);
        let mut elf_info = BTreeMap::new();
        elf_info.insert("lib/arm64-v8a/libunrelated.so".to_string(), elf);
        let apk = minimal_apk_with(Vec::new(), BTreeMap::new(), elf_info);
        let hits = run_shielding_rules(&apk, &empty_dex_features());
        assert!(
            !hits.iter().any(|h| h.vendor == KnownVendor::PromonShield),
            "PromonShield must NOT fire on unrelated libc imports"
        );
    }

    // ── AppSealing ────────────────────────────────────────────────────────────

    /// Positive: DEX class prefix fires.
    #[test]
    fn appsealing_dex_class_prefix_fires_on_match() {
        let mut dex = empty_dex_features();
        dex.runtime_prefix_hits.push((KnownVendor::AppSealing, 2));
        let apk = minimal_apk_with(Vec::new(), BTreeMap::new(), BTreeMap::new());
        let hits = run_shielding_rules(&apk, &dex);
        assert!(
            hits.iter().any(|h| h.vendor == KnownVendor::AppSealing
                && matches!(h.signal, VendorSignal::DexClassPrefix { .. })
                && h.confidence == Confidence::Medium),
            "AppSealing DEX class-prefix rule must fire"
        );
    }

    /// Negative (FP gate): empty DEX hits must NOT fire.
    #[test]
    fn appsealing_dex_prefix_does_not_fire_on_empty_hits() {
        let apk = minimal_apk_with(Vec::new(), BTreeMap::new(), BTreeMap::new());
        let hits = run_shielding_rules(&apk, &empty_dex_features());
        assert!(
            !hits.iter().any(|h| h.vendor == KnownVendor::AppSealing),
            "AppSealing must NOT fire on APK with no AppSealing DEX hits"
        );
    }

    // ── ChromiumCrazyLinker ───────────────────────────────────────────────────

    /// Positive: both required imports fire.
    #[test]
    fn crazy_linker_elf_import_set_fires_on_full_match() {
        let elf = elf_with_imports(CRAZY_LINKER_REQUIRED_IMPORTS);
        let mut elf_info = BTreeMap::new();
        elf_info.insert("lib/arm64-v8a/libchrome.so".to_string(), elf);
        let apk = minimal_apk_with(Vec::new(), BTreeMap::new(), elf_info);
        let hits = run_shielding_rules(&apk, &empty_dex_features());
        let hit = hits.iter().find(|h| h.vendor == KnownVendor::ChromiumCrazyLinker
            && matches!(h.signal, VendorSignal::ElfImportSet { .. }));
        assert!(hit.is_some(), "ChromiumCrazyLinker ELF import-set rule must fire");
        assert_eq!(hit.unwrap().confidence, Confidence::High);
    }

    /// Negative (FP gate): 1/2 imports must NOT fire.
    #[test]
    fn crazy_linker_does_not_fire_on_partial_match() {
        // Only one of the two required symbols.
        let elf = elf_with_imports(&["crazy_library_open_in_memory"]);
        let mut elf_info = BTreeMap::new();
        elf_info.insert("lib/arm64-v8a/libchrome.so".to_string(), elf);
        let apk = minimal_apk_with(Vec::new(), BTreeMap::new(), elf_info);
        let hits = run_shielding_rules(&apk, &empty_dex_features());
        assert!(
            !hits.iter().any(|h| h.vendor == KnownVendor::ChromiumCrazyLinker),
            "ChromiumCrazyLinker must NOT fire on 1/2 required symbols"
        );
    }

    /// Negative (FP gate): generic dynamic linker imports must NOT fire.
    #[test]
    fn crazy_linker_does_not_fire_on_unrelated_imports() {
        let elf = elf_with_imports(&["dlopen", "dlsym", "dlclose"]);
        let mut elf_info = BTreeMap::new();
        elf_info.insert("lib/arm64-v8a/libother.so".to_string(), elf);
        let apk = minimal_apk_with(Vec::new(), BTreeMap::new(), elf_info);
        let hits = run_shielding_rules(&apk, &empty_dex_features());
        assert!(
            !hits.iter().any(|h| h.vendor == KnownVendor::ChromiumCrazyLinker),
            "ChromiumCrazyLinker must NOT fire on generic dlopen/dlsym imports"
        );
    }
}
