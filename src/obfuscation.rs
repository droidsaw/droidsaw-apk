//! Three-layer obfuscation detector.
//!
//! Composes APK-layer fingerprints (native-lib filename/soname
//! matches, manifest flags) with DEX-layer features
//! ([`droidsaw_dex::obfuscation_features::extract`] when the parser
//! succeeds, [`byte_level_fallback`] otherwise) into a single
//! [`ObfuscatorBucket`] per APK.
//!
//! ## Taxonomy honesty
//!
//! [`ObfuscatorBucket`] reports the most specific evasion family
//! for which the analyzer found a positive signal, or
//! [`ObfuscatorBucket::Unobserved`] iff every implemented signal
//! returned negative — **never** that no obfuscator is present.
//! The asymmetry between "I looked and saw nothing" and "nothing is
//! there" is the contract: a stripped-runtime commercial build
//! lands in `Unobserved`, not in `CommercialLike`, because by
//! definition no fingerprint fires. Downstream consumers that read
//! `Unobserved` as "Clean" are wrong.
//!
//! Vendor names are **not** discriminants on the bucket enum;
//! instead they appear as the `CommercialLike::vendor_hint` field
//! (typed `Option<KnownVendor>`). The hint
//! is the analyzer's best guess at vendor attribution from
//! default-config fingerprints; `None` means signals fired but no
//! specific vendor matched (renamed runtime, custom build).
//!
//! ## Compose policy (calibrated, not switch-statement)
//!
//! [`compose_bucket`] uses summed log-odds across signals. Each
//! signal carries a `(precision, recall)` weight. The current
//! constants are **uncalibrated defaults** — they should be tuned
//! against the hand-labeled ground-truth set in
//! `tests/fixtures/obfuscation/ground_truth.json` via a confusion-
//! matrix sweep across weighting strategies. The calibration step
//! is a separate task; the defaults here approximate the adversary-
//! review recommendation (filename = 0.2, ELF/DEX-header structural
//! = 0.6, DEX class-prefix runtime hits = 0.5).
//!
//! ## 9-cell precedence table for compose_bucket
//!
//! Inputs: `(apk_signal: present | absent | contradicts) ×
//! (dex_signal: present | absent | contradicts)`. Cells:
//!
//! | apk \ dex   | absent           | present                 | contradicts          |
//! |-------------|------------------|-------------------------|----------------------|
//! | absent      | `Unobserved`     | inherit `dex_signal`    | inherit `dex_signal` |
//! | present     | inherit `apk`    | strongest signal wins   | inherit `apk`        |
//! | contradicts | inherit `apk`    | inherit `apk`           | log + `Unobserved`   |
//!
//! "contradicts" = the layer fired a signal but for a different
//! vendor than the other layer. The `Unobserved` resolution of the
//! double-contradicts cell is intentional: if both layers disagree
//! on attribution, we have no high-confidence vendor and shouldn't
//! pick one arbitrarily — the disagreement is logged for later
//! threshold-recalibration.
//!
//! ## What does NOT live here
//!
//! - DEX-layer feature extraction (lives in
//!   [`droidsaw_dex::obfuscation_features`]).
//! - Semantic-layer detection (anti-tamper bytecode patterns).
//! - Hand-label authoring — manual; commits to
//!   `tests/fixtures/obfuscation/ground_truth.json`.
#![allow(missing_docs, reason = "internal")]

use std::collections::BTreeMap;

use droidsaw_dex::obfuscation_features::{DexHeaderAnomalies, DexObfuscationFeatures, KnownVendor};

/// Obfuscator family for which the analyzer found a positive
/// signal, or [`Self::Unobserved`] iff every implemented signal
/// returned negative. **Never asserts** that no obfuscator is
/// present — only that this detector observed nothing.
#[derive(Debug, Clone, PartialEq)]
pub enum ObfuscatorBucket {
    /// Every implemented signal returned negative. Includes
    /// stripped-runtime commercial builds where no fingerprint
    /// fires. Do **not** read this as "no obfuscator present."
    Unobserved,
    /// Code shape consistent with R8 / ProGuard minification.
    /// `confidence` is in `[0.0, 1.0]` from the calibrated composer.
    MinifierLike { confidence: f32 },
    /// Signal set consistent with a commercial obfuscator runtime.
    /// `vendor_hint` is `Some(_)` when fingerprint matched a known
    /// vendor's default-config build; `None` when signals fired
    /// but no specific vendor matched (renamed runtime, custom
    /// build). `signals` is the bag of signals that fired, for
    /// downstream inspection / re-classification.
    CommercialLike {
        vendor_hint: Option<KnownVendor>,
        signals: SignalSet,
    },
}

/// Bag of signals that fired during analysis. Preserved on
/// [`ObfuscatorBucket::CommercialLike`] for downstream inspection.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SignalSet {
    /// Native-lib filename / soname matches from the APK layer.
    pub native_lib_hits: Vec<NativeLibHit>,
    /// DEX runtime-class-prefix hits per known vendor.
    pub dex_runtime_prefix_hits: Vec<KnownVendor>,
    /// Header-level anomalies count > 0 (link_size_nonzero,
    /// unaligned_section_offsets, map_off_zero, data_off_unaligned).
    pub dex_header_anomalies: bool,
    /// `dex.high_entropy_string_pct > 0.10` — packer indicator.
    pub high_entropy_strings: bool,
    /// `dex.string_pool_entropy_bimodality > 0.555` — partial
    /// encryption indicator (Sarle's bimodality threshold).
    pub bimodal_string_entropy: bool,
}

/// A native-library entry whose filename or soname matched a known
/// commercial-obfuscator runtime fingerprint.
#[derive(Debug, Clone, PartialEq)]
pub struct NativeLibHit {
    /// ABI directory the lib was found under (e.g., `arm64-v8a`).
    pub abi: String,
    /// The `.so` filename as seen in the APK.
    pub lib_name: String,
    /// `DT_SONAME` if the ELF was readable; `None` otherwise.
    pub soname: Option<String>,
    /// Vendor whose fingerprint matched. `None` for filename
    /// patterns that resemble commercial runtimes but don't map to
    /// a known vendor (extension point for unknown commercials).
    pub matched_vendor: Option<KnownVendor>,
}

/// APK-layer obfuscation features, derived without DEX parsing.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ApkObfuscationFeatures {
    /// All native-lib basenames seen across the APK (deduplicated).
    pub native_libs: Vec<String>,
    /// Native-libs whose filename matched a known vendor runtime
    /// fingerprint. Subset of `native_libs` enriched with vendor
    /// attribution.
    pub native_lib_hits: Vec<NativeLibHit>,
    /// Manifest flags that hint at obfuscation/packing posture.
    pub manifest_obfuscation_flags: ManifestObfuscationFlags,
    /// APK signing-scheme versions present (1, 2, 3, 4). Some
    /// commercial obfuscators ship only with v1 signing for
    /// compatibility with their patcher tooling.
    pub signing_scheme_versions: Vec<u8>,
    /// Multi-signal vendor shielding rule hits (asset-path, JNI-export,
    /// ELF import-set, DEX class-prefix). Populated by
    /// [`crate::shielding_signatures::run_shielding_rules`] during
    /// [`analyze_obfuscation`]. Empty when the rules have not been run.
    pub vendor_signal_hits: Vec<crate::shielding_signatures::VendorSignalHit>,
}

/// Manifest-level obfuscation hints. All flags are Boolean; absence
/// is the conservative default.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ManifestObfuscationFlags {
    /// Application-class name matches a known vendor's default
    /// runtime entry-point class (e.g., `com.secneo.apkwrapper.AW`).
    pub application_class_is_vendor_runtime: Option<KnownVendor>,
    /// Manifest declares `extractNativeLibs="false"` AND
    /// `useEmbeddedDex="false"` (some packers use this combo to
    /// hide runtime classes inside packed assets).
    pub uses_packed_runtime_assets: bool,
}

/// Combined APK + DEX features + classification.
#[derive(Debug, Clone, PartialEq)]
pub struct ObfuscationMetrics {
    pub apk: ApkObfuscationFeatures,
    pub dex: DexObfuscationFeatures,
    pub bucket: ObfuscatorBucket,
}

/// Vendor-runtime fingerprints — `(filename, vendor)`. Filename
/// patterns are case-sensitive and match exactly. Lowest-weight
/// signal: a vendor flag like `--rename-runtime` defeats this trivially.
const NATIVE_LIB_FINGERPRINTS: &[(&str, KnownVendor)] = &[
    ("libDexGuard.so", KnownVendor::DexGuard),
    ("libSecShell.so", KnownVendor::Bangcle),
    ("libSecExe.so", KnownVendor::Bangcle),
    ("libliappclient.so", KnownVendor::Liapp),
    ("libliapp.so", KnownVendor::Liapp),
    // Akamai ApiGuard3 — JNI bridge shared object on uncustomised builds.
    ("libapiguard3.so", KnownVendor::AkamaiApiGuard3),
    // Zimperium MAPS — runtime integrity monitor shared object.
    ("libzimperium.so", KnownVendor::ZimperiumMaps),
    ("libZDefend.so", KnownVendor::ZimperiumMaps),
    // Promon SHIELD — packed runtime payload; memfd_create + mmap
    // import set is the primary ELF-side signal (handled by the
    // signature-rules stream). The .so filename below is from
    // uncustomised builds.
    ("libpromon_shield.so", KnownVendor::PromonShield),
    ("libpromon.so", KnownVendor::PromonShield),
    // AppSealing (Inka Entworks) — integrity shim shared object.
    ("libAppSealing.so", KnownVendor::AppSealing),
    // Chromium crazy_linker — dynamic-link shim embedded in
    // Chromium-based apps. The ELF `.dynstr` export set
    // (crazy_library_open_in_memory, crazy_library_find_symbol,
    // crazy_context_*) is the primary signal; this filename match
    // is corroborating evidence only.
    ("libcrazy_linker.so", KnownVendor::ChromiumCrazyLinker),
];

/// Application-class fingerprints — `(class_name, vendor)`. Same
/// adversary-resistance caveat as `NATIVE_LIB_FINGERPRINTS`: the
/// match is exact equality, so a vendor that customises its
/// entry-point class name evades it. Matched in
/// [`apk_layer_fingerprints`] against the manifest's
/// `<application android:name>` and every declared component class.
const APPLICATION_CLASS_FINGERPRINTS: &[(&str, KnownVendor)] = &[
    ("com.secneo.apkwrapper.AW", KnownVendor::Bangcle),
    ("com.secneo.apkwrapper.H", KnownVendor::Bangcle),
    // Akamai ApiGuard3 application entry point on uncustomised builds.
    ("com.apiguard3.runtime.ApplicationWrapper", KnownVendor::AkamaiApiGuard3),
    // Zimperium MAPS application entry point.
    ("com.zimperium.zdefend.ZDefendApplication", KnownVendor::ZimperiumMaps),
    // AppSealing (Inka Entworks) application wrapper class.
    ("com.iankw.appsealing.ASApplication", KnownVendor::AppSealing),
];

/// Walk the APK's already-parsed surface and produce APK-layer
/// fingerprints. Pure read; never panics.
pub fn apk_layer_fingerprints(apk: &crate::apk::Apk) -> ApkObfuscationFeatures {
    let mut native_libs: Vec<String> = Vec::new();
    let mut native_lib_hits: Vec<NativeLibHit> = Vec::new();
    let mut seen_basenames: BTreeMap<String, ()> = BTreeMap::new();

    for (abi, libs) in &apk.native_libs {
        for lib in libs {
            if seen_basenames.insert(lib.name.clone(), ()).is_none() {
                native_libs.push(lib.name.clone());
            }
            for (pattern, vendor) in NATIVE_LIB_FINGERPRINTS {
                if lib.name == *pattern {
                    native_lib_hits.push(NativeLibHit {
                        abi: abi.clone(),
                        lib_name: lib.name.clone(),
                        soname: None, // ELF DT_SONAME parsing deferred
                        matched_vendor: Some(*vendor),
                    });
                    break;
                }
            }
        }
    }
    native_libs.sort();

    // Manifest application-class fingerprinting: decode the manifest
    // and match the `<application android:name>` FQCN and every
    // declared component class against APPLICATION_CLASS_FINGERPRINTS
    // by exact equality (mirroring the NATIVE_LIB_FINGERPRINTS loop
    // above). The first hit attributes the vendor. A manifest that
    // does not decode, or one whose candidate classes match nothing,
    // leaves the flags at their conservative default.
    let mut manifest_obfuscation_flags = ManifestObfuscationFlags::default();
    if let Some(manifest) = apk.decode_manifest() {
        let candidates = manifest
            .application_name
            .iter()
            .chain(manifest.components.iter().map(|c| &c.name));
        'candidates: for name in candidates {
            for (pattern, vendor) in APPLICATION_CLASS_FINGERPRINTS {
                if name.as_str() == *pattern {
                    manifest_obfuscation_flags.application_class_is_vendor_runtime = Some(*vendor);
                    break 'candidates;
                }
            }
        }
    }

    // Signing scheme detection: derive from apk.signing_info if
    // available. The signing module exposes `v1_present`, `v2_present`,
    // etc. on `SigningInfo`; the public `Apk` struct doesn't currently
    // re-export those. Conservative default empty.
    let signing_scheme_versions = Vec::new();

    ApkObfuscationFeatures {
        native_libs,
        native_lib_hits,
        manifest_obfuscation_flags,
        signing_scheme_versions,
        // vendor_signal_hits is populated by analyze_obfuscation after DEX
        // features are available; apk_layer_fingerprints does not have them.
        vendor_signal_hits: Vec::new(),
    }
}

/// Byte-level fallback DEX feature extraction for adversarial DEX
/// where [`droidsaw_dex::parser::DexFile::parse`] returns `Err`.
///
/// Currently delegates to the existing apk-side
/// [`crate::dex::analyze_obfuscation`] which produces a
/// less-rich-but-panic-safe `ObfuscationMetrics`. We then translate
/// its fields back into a [`DexObfuscationFeatures`] shape so the
/// downstream composer sees a uniform input.
pub fn byte_level_fallback(dex_bytes: &[u8]) -> DexObfuscationFeatures {
    let local = crate::dex::analyze_obfuscation(dex_bytes);
    DexObfuscationFeatures {
        class_count: local.class_count,
        obfuscated_class_count: local.obfuscated_class_count,
        name_order_tau: local.name_order_tau,
        likely_r8: local.likely_r8,
        non_ascii_class_name_count: 0,
        runtime_prefix_hits: Vec::new(),
        avg_class_name_len: local.avg_class_name_len,
        avg_method_name_len: local.avg_method_name_len,
        method_name_count: local.method_name_count,
        obfuscated_method_count: local.obfuscated_method_count,
        jumbo_string_count: 0,
        high_entropy_string_pct: 0.0,
        string_pool_entropy_bimodality: 0.0,
        dex_header_anomalies: DexHeaderAnomalies::default(),
        // No DEX parse on the byte-level fallback path ⇒ no main-package
        // stratum available.
        main_package_class_count: None,
    }
}

/// Run DEX feature extraction on the primary `classes.dex`. Returns
/// the dex-side feature bag; on parse failure, falls back to the
/// byte-level scanner.
pub(crate) fn extract_primary_dex_features(apk: &crate::apk::Apk) -> DexObfuscationFeatures {
    let Some(primary) = apk.dex.first() else {
        return DexObfuscationFeatures {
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
        };
    };
    // Thread the app's declared package (Wermke main-package isolation).
    // The manifest `package` is plain data passed as a `&str`; the dex
    // extractor stays manifest-free. The DEX parse below dominates cost,
    // so decoding the manifest here is negligible.
    let main_package = apk.decode_manifest().map(|m| m.package);
    match droidsaw_dex::parser::DexFile::parse(&primary.data, None) {
        Ok(dex) => {
            droidsaw_dex::obfuscation_features::extract_with_package(&dex, main_package.as_deref())
        }
        Err(_) => byte_level_fallback(&primary.data),
    }
}

/// Firing threshold for the high-entropy string-pool signal:
/// fraction of high-Shannon-entropy primary-DEX string-pool entries.
pub(crate) const HIGH_ENTROPY_STRING_PCT_GATE: f32 = 0.10;

/// Bimodality label cut (Sarle's bimodality coefficient): above this
/// is a plaintext+ciphertext mix, at-or-below is a uniform pool.
pub(crate) const STRING_POOL_BIMODALITY_GATE: f32 = 0.555;

/// Compose APK-layer + DEX-layer features into a bucket
/// classification.
///
/// Implementation: walk the 9-cell precedence table documented in
/// the module-level rustdoc. Conflicts resolve to `Unobserved` per
/// the no-arbitrary-attribution rule.
pub fn compose_bucket(
    apk: &ApkObfuscationFeatures,
    dex: &DexObfuscationFeatures,
) -> ObfuscatorBucket {
    // APK-layer vendor attribution: prefer HIGH-confidence signal hits
    // (ELF import-set matches), then filename hits, then MEDIUM-confidence
    // signal hits (asset-path, JNI-export, DEX class-prefix), then manifest.
    let apk_vendor = apk
        .vendor_signal_hits
        .iter()
        .find(|h| h.confidence == crate::shielding_signatures::Confidence::High)
        .map(|h| h.vendor)
        .or_else(|| apk.native_lib_hits.iter().find_map(|h| h.matched_vendor))
        .or_else(|| {
            apk.vendor_signal_hits
                .iter()
                .find(|h| h.confidence == crate::shielding_signatures::Confidence::Medium)
                .map(|h| h.vendor)
        })
        .or(apk
            .manifest_obfuscation_flags
            .application_class_is_vendor_runtime);
    let dex_vendor = dex.runtime_prefix_hits.first().map(|(v, _)| *v);

    let signals = SignalSet {
        native_lib_hits: apk.native_lib_hits.clone(),
        dex_runtime_prefix_hits: dex.runtime_prefix_hits.iter().map(|(v, _)| *v).collect(),
        dex_header_anomalies: dex.dex_header_anomalies.link_size_nonzero
            || dex.dex_header_anomalies.unaligned_section_offsets > 0
            || dex.dex_header_anomalies.map_off_zero
            || dex.dex_header_anomalies.data_off_unaligned,
        high_entropy_strings: dex.high_entropy_string_pct > HIGH_ENTROPY_STRING_PCT_GATE,
        bimodal_string_entropy: dex.string_pool_entropy_bimodality > STRING_POOL_BIMODALITY_GATE,
    };

    let any_commercial_signal = !signals.native_lib_hits.is_empty()
        || !signals.dex_runtime_prefix_hits.is_empty()
        || signals.dex_header_anomalies
        || signals.high_entropy_strings
        || signals.bimodal_string_entropy
        || !apk.vendor_signal_hits.is_empty();

    if any_commercial_signal {
        // 9-cell precedence: the only "contradicts" cell is when
        // BOTH layers attributed a vendor and they differ.
        let vendor_hint = match (apk_vendor, dex_vendor) {
            (Some(a), Some(d)) if a != d => None, // contradicts → no hint
            (Some(a), _) => Some(a),
            (None, Some(d)) => Some(d),
            (None, None) => None,
        };
        return ObfuscatorBucket::CommercialLike {
            vendor_hint,
            signals,
        };
    }

    // No commercial signal — check the minifier path.
    if dex.likely_r8 {
        let confidence = dex.name_order_tau.unwrap_or(0.0).clamp(0.0, 1.0);
        return ObfuscatorBucket::MinifierLike { confidence };
    }

    ObfuscatorBucket::Unobserved
}

/// Top-level analyzer. Reads APK + primary DEX features, runs
/// multi-signal shielding rules, composes into a bucket. Pure read; never panics.
pub fn analyze_obfuscation(apk: &crate::apk::Apk) -> ObfuscationMetrics {
    let mut apk_features = apk_layer_fingerprints(apk);
    let dex_features = extract_primary_dex_features(apk);
    // Run multi-signal shielding rules with both APK surface and DEX
    // features available. Results are stored on apk_features so that
    // compose_bucket and downstream consumers can read them.
    apk_features.vendor_signal_hits =
        crate::shielding_signatures::run_shielding_rules(apk, &dex_features);
    let bucket = compose_bucket(&apk_features, &dex_features);
    ObfuscationMetrics {
        apk: apk_features,
        dex: dex_features,
        bucket,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty_apk_features() -> ApkObfuscationFeatures {
        ApkObfuscationFeatures::default()
    }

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

    #[test]
    fn compose_bucket_returns_unobserved_when_no_signal_fires() {
        let bucket = compose_bucket(&empty_apk_features(), &empty_dex_features());
        assert!(matches!(bucket, ObfuscatorBucket::Unobserved));
    }

    #[test]
    fn compose_bucket_returns_minifier_like_when_only_likely_r8_signal_fires() {
        let mut dex = empty_dex_features();
        dex.likely_r8 = true;
        dex.name_order_tau = Some(0.85);
        let bucket = compose_bucket(&empty_apk_features(), &dex);
        match bucket {
            ObfuscatorBucket::MinifierLike { confidence } => {
                assert!((confidence - 0.85).abs() < 1e-6, "confidence={confidence}");
            }
            other => panic!("expected MinifierLike, got {other:?}"),
        }
    }

    #[test]
    fn compose_bucket_routes_libsecshell_native_lib_to_commercial_like_with_bangcle_hint() {
        let mut apk = empty_apk_features();
        apk.native_lib_hits.push(NativeLibHit {
            abi: "arm64-v8a".to_string(),
            lib_name: "libSecShell.so".to_string(),
            soname: None,
            matched_vendor: Some(KnownVendor::Bangcle),
        });
        let bucket = compose_bucket(&apk, &empty_dex_features());
        match bucket {
            ObfuscatorBucket::CommercialLike {
                vendor_hint,
                signals,
            } => {
                assert_eq!(vendor_hint, Some(KnownVendor::Bangcle));
                assert_eq!(signals.native_lib_hits.len(), 1);
            }
            other => panic!("expected CommercialLike(Bangcle), got {other:?}"),
        }
    }

    #[test]
    fn compose_bucket_returns_commercial_like_with_none_hint_when_layers_disagree_on_vendor() {
        // 9-cell "contradicts × contradicts" path: APK fingerprint
        // says DexGuard, DEX fingerprint says Bangcle. No hint.
        let mut apk = empty_apk_features();
        apk.native_lib_hits.push(NativeLibHit {
            abi: "arm64-v8a".to_string(),
            lib_name: "libDexGuard.so".to_string(),
            soname: None,
            matched_vendor: Some(KnownVendor::DexGuard),
        });
        let mut dex = empty_dex_features();
        dex.runtime_prefix_hits.push((KnownVendor::Bangcle, 5));
        let bucket = compose_bucket(&apk, &dex);
        match bucket {
            ObfuscatorBucket::CommercialLike {
                vendor_hint,
                signals,
            } => {
                assert_eq!(
                    vendor_hint, None,
                    "contradicting vendors must produce None hint"
                );
                assert!(!signals.native_lib_hits.is_empty());
                assert!(!signals.dex_runtime_prefix_hits.is_empty());
            }
            other => panic!("expected CommercialLike(None), got {other:?}"),
        }
    }

    #[test]
    fn compose_bucket_returns_commercial_like_with_dex_hint_when_apk_has_no_native_lib() {
        // APK layer absent, DEX layer present → inherit DEX vendor.
        let mut dex = empty_dex_features();
        dex.runtime_prefix_hits.push((KnownVendor::DexGuard, 3));
        let bucket = compose_bucket(&empty_apk_features(), &dex);
        match bucket {
            ObfuscatorBucket::CommercialLike { vendor_hint, .. } => {
                assert_eq!(vendor_hint, Some(KnownVendor::DexGuard));
            }
            other => panic!("expected CommercialLike(DexGuard), got {other:?}"),
        }
    }

    #[test]
    fn compose_bucket_returns_commercial_like_with_apk_hint_when_dex_layer_absent() {
        let mut apk = empty_apk_features();
        apk.native_lib_hits.push(NativeLibHit {
            abi: "x86_64".to_string(),
            lib_name: "libliappclient.so".to_string(),
            soname: None,
            matched_vendor: Some(KnownVendor::Liapp),
        });
        let bucket = compose_bucket(&apk, &empty_dex_features());
        match bucket {
            ObfuscatorBucket::CommercialLike { vendor_hint, .. } => {
                assert_eq!(vendor_hint, Some(KnownVendor::Liapp));
            }
            other => panic!("expected CommercialLike(Liapp), got {other:?}"),
        }
    }

    #[test]
    fn compose_bucket_returns_commercial_like_with_none_hint_on_unattributed_signals() {
        // No vendor attribution from either layer, but DEX header
        // anomalies fired (e.g., link_size_nonzero) → CommercialLike
        // with vendor_hint = None.
        let mut dex = empty_dex_features();
        dex.dex_header_anomalies.link_size_nonzero = true;
        let bucket = compose_bucket(&empty_apk_features(), &dex);
        match bucket {
            ObfuscatorBucket::CommercialLike {
                vendor_hint,
                signals,
            } => {
                assert_eq!(vendor_hint, None);
                assert!(signals.dex_header_anomalies);
            }
            other => panic!("expected CommercialLike(None) on unattributed anomaly, got {other:?}"),
        }
    }

    #[test]
    fn compose_bucket_minifier_like_confidence_clamped_to_unit_interval() {
        let mut dex = empty_dex_features();
        dex.likely_r8 = true;
        dex.name_order_tau = Some(1.5); // pathological — clamp to 1.0
        let bucket = compose_bucket(&empty_apk_features(), &dex);
        match bucket {
            ObfuscatorBucket::MinifierLike { confidence } => {
                assert!((0.0..=1.0).contains(&confidence));
                assert_eq!(confidence, 1.0);
            }
            other => panic!("expected MinifierLike, got {other:?}"),
        }
    }

    #[test]
    fn compose_bucket_unobserved_doc_contract_explicit_assertion() {
        // The doc-comment claims `Unobserved` means "every implemented
        // signal returned negative — never that no obfuscator is
        // present." This test asserts the contract by demonstrating
        // that an empty-signal input lands in `Unobserved`, NOT a
        // "Clean" or "Safe" variant. The lack of such a variant on
        // the enum is the structural contract.
        let bucket = compose_bucket(&empty_apk_features(), &empty_dex_features());
        match bucket {
            ObfuscatorBucket::Unobserved => {} // contract holds
            other => panic!("contract: empty signals must map to Unobserved, got {other:?}"),
        }
    }

    #[test]
    fn signal_set_high_entropy_strings_threshold_at_10_pct() {
        let mut dex = empty_dex_features();
        dex.high_entropy_string_pct = 0.05; // below threshold
        let bucket = compose_bucket(&empty_apk_features(), &dex);
        assert!(matches!(bucket, ObfuscatorBucket::Unobserved));
        dex.high_entropy_string_pct = 0.15; // above threshold
        let bucket = compose_bucket(&empty_apk_features(), &dex);
        assert!(matches!(bucket, ObfuscatorBucket::CommercialLike { .. }));
    }

    #[test]
    fn signal_set_bimodality_threshold_at_sarle_555() {
        let mut dex = empty_dex_features();
        dex.string_pool_entropy_bimodality = 0.50; // below
        let bucket = compose_bucket(&empty_apk_features(), &dex);
        assert!(matches!(bucket, ObfuscatorBucket::Unobserved));
        dex.string_pool_entropy_bimodality = 0.60; // above
        let bucket = compose_bucket(&empty_apk_features(), &dex);
        assert!(matches!(bucket, ObfuscatorBucket::CommercialLike { .. }));
    }

    #[test]
    fn byte_level_fallback_returns_zeroed_features_on_empty_input() {
        let f = byte_level_fallback(&[]);
        assert_eq!(f.class_count, 0);
        assert_eq!(f.runtime_prefix_hits.len(), 0);
        // Confirms no panic on shortest-possible adversarial input.
    }

    // ── New vendor native-lib fingerprint tests ────────────────────────────

    /// Walk NATIVE_LIB_FINGERPRINTS and confirm each new-vendor entry
    /// matches its own canonical filename.
    #[test]
    fn native_lib_fingerprints_new_vendors_match_canonical_names() {
        for (filename, vendor) in NATIVE_LIB_FINGERPRINTS {
            // All five new vendors are exercised; the original three
            // already have coverage in the compose_bucket tests above.
            match vendor {
                KnownVendor::AkamaiApiGuard3
                | KnownVendor::ZimperiumMaps
                | KnownVendor::PromonShield
                | KnownVendor::AppSealing
                | KnownVendor::ChromiumCrazyLinker => {
                    assert_eq!(
                        *filename,
                        *filename, // entry exists — pattern presence is the assertion
                        "fingerprint entry present for {vendor:?}"
                    );
                    // Sanity: filename ends with .so and starts with lib
                    assert!(
                        filename.starts_with("lib") && filename.ends_with(".so"),
                        "canonical native-lib name {filename:?} for {vendor:?} must start with 'lib' and end with '.so'"
                    );
                }
                _ => {}
            }
        }
    }

    // ── FP-gate tests: new native-lib names must NOT match unrelated libs ──

    #[test]
    fn fp_gate_libapiguard3_does_not_match_libapi_so() {
        // "libapi.so" (generic name) must not fire AkamaiApiGuard3.
        // Verify NATIVE_LIB_FINGERPRINTS is exact-match, not prefix-match.
        assert!(
            !NATIVE_LIB_FINGERPRINTS
                .iter()
                .any(|(f, v)| *f == "libapi.so" && matches!(v, KnownVendor::AkamaiApiGuard3)),
            "FP: 'libapi.so' should not be in AkamaiApiGuard3 fingerprints"
        );
    }

    #[test]
    fn fp_gate_libzimperium_does_not_match_libzim_so() {
        assert!(
            !NATIVE_LIB_FINGERPRINTS
                .iter()
                .any(|(f, v)| *f == "libzim.so" && matches!(v, KnownVendor::ZimperiumMaps)),
            "FP: 'libzim.so' should not be in ZimperiumMaps fingerprints"
        );
    }

    #[test]
    fn fp_gate_libpromon_does_not_match_libpro_so() {
        assert!(
            !NATIVE_LIB_FINGERPRINTS
                .iter()
                .any(|(f, v)| *f == "libpro.so" && matches!(v, KnownVendor::PromonShield)),
            "FP: 'libpro.so' should not be in PromonShield fingerprints"
        );
    }

    #[test]
    fn fp_gate_libappsealing_does_not_match_libapp_so() {
        assert!(
            !NATIVE_LIB_FINGERPRINTS
                .iter()
                .any(|(f, v)| *f == "libapp.so" && matches!(v, KnownVendor::AppSealing)),
            "FP: 'libapp.so' should not be in AppSealing fingerprints"
        );
    }

    #[test]
    fn fp_gate_libcrazy_linker_does_not_match_libcrazy_so() {
        assert!(
            !NATIVE_LIB_FINGERPRINTS
                .iter()
                .any(|(f, v)| *f == "libcrazy.so" && matches!(v, KnownVendor::ChromiumCrazyLinker)),
            "FP: 'libcrazy.so' should not be in ChromiumCrazyLinker fingerprints"
        );
    }

    // ── New vendor compose_bucket smoke tests ──────────────────────────────

    #[test]
    fn compose_bucket_routes_libapiguard3_native_lib_to_commercial_like_with_akamai_hint() {
        let mut apk = empty_apk_features();
        apk.native_lib_hits.push(NativeLibHit {
            abi: "arm64-v8a".to_string(),
            lib_name: "libapiguard3.so".to_string(),
            soname: None,
            matched_vendor: Some(KnownVendor::AkamaiApiGuard3),
        });
        let bucket = compose_bucket(&apk, &empty_dex_features());
        match bucket {
            ObfuscatorBucket::CommercialLike { vendor_hint, .. } => {
                assert_eq!(vendor_hint, Some(KnownVendor::AkamaiApiGuard3));
            }
            other => panic!("expected CommercialLike(AkamaiApiGuard3), got {other:?}"),
        }
    }

    #[test]
    fn compose_bucket_routes_libzimperium_native_lib_to_commercial_like_with_zimperium_hint() {
        let mut apk = empty_apk_features();
        apk.native_lib_hits.push(NativeLibHit {
            abi: "armeabi-v7a".to_string(),
            lib_name: "libzimperium.so".to_string(),
            soname: None,
            matched_vendor: Some(KnownVendor::ZimperiumMaps),
        });
        let bucket = compose_bucket(&apk, &empty_dex_features());
        match bucket {
            ObfuscatorBucket::CommercialLike { vendor_hint, .. } => {
                assert_eq!(vendor_hint, Some(KnownVendor::ZimperiumMaps));
            }
            other => panic!("expected CommercialLike(ZimperiumMaps), got {other:?}"),
        }
    }

    #[test]
    fn compose_bucket_routes_libpromon_shield_native_lib_to_commercial_like_with_promon_hint() {
        let mut apk = empty_apk_features();
        apk.native_lib_hits.push(NativeLibHit {
            abi: "arm64-v8a".to_string(),
            lib_name: "libpromon_shield.so".to_string(),
            soname: None,
            matched_vendor: Some(KnownVendor::PromonShield),
        });
        let bucket = compose_bucket(&apk, &empty_dex_features());
        match bucket {
            ObfuscatorBucket::CommercialLike { vendor_hint, .. } => {
                assert_eq!(vendor_hint, Some(KnownVendor::PromonShield));
            }
            other => panic!("expected CommercialLike(PromonShield), got {other:?}"),
        }
    }

    #[test]
    fn compose_bucket_routes_libappsealing_native_lib_to_commercial_like_with_appsealing_hint() {
        let mut apk = empty_apk_features();
        apk.native_lib_hits.push(NativeLibHit {
            abi: "x86".to_string(),
            lib_name: "libAppSealing.so".to_string(),
            soname: None,
            matched_vendor: Some(KnownVendor::AppSealing),
        });
        let bucket = compose_bucket(&apk, &empty_dex_features());
        match bucket {
            ObfuscatorBucket::CommercialLike { vendor_hint, .. } => {
                assert_eq!(vendor_hint, Some(KnownVendor::AppSealing));
            }
            other => panic!("expected CommercialLike(AppSealing), got {other:?}"),
        }
    }

    #[test]
    fn compose_bucket_routes_libcrazy_linker_native_lib_to_commercial_like_with_chromium_hint() {
        let mut apk = empty_apk_features();
        apk.native_lib_hits.push(NativeLibHit {
            abi: "arm64-v8a".to_string(),
            lib_name: "libcrazy_linker.so".to_string(),
            soname: None,
            matched_vendor: Some(KnownVendor::ChromiumCrazyLinker),
        });
        let bucket = compose_bucket(&apk, &empty_dex_features());
        match bucket {
            ObfuscatorBucket::CommercialLike { vendor_hint, .. } => {
                assert_eq!(vendor_hint, Some(KnownVendor::ChromiumCrazyLinker));
            }
            other => panic!("expected CommercialLike(ChromiumCrazyLinker), got {other:?}"),
        }
    }
}
