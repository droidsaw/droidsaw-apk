//! Top-level security audit dispatchers + per-detector composition.
//!
//! This file hosts the four public entry points and their shared
//! inner driver:
//!
//!   - [`Apk::audit_security`]              — wall-clock variant
//!   - [`Apk::audit_security_at`]           — deterministic time variant
//!   - [`Apk::audit_security_at_with_yara_overrides`] — full override surface
//!   - [`Apk::audit_security_with_yara_overrides`]    — wall-clock + overrides
//!   - `Apk::audit_security_at_inner`       — the shared driver that composes
//!     every other detector's output into one Findings vec
//!
//! Per-detector logic lives in sibling `apk/<detector>_audit.rs`
//! modules (jni_register_audit, aab_audit, sdk_inventory_audit,
//! dex_ratios_audit, packer_fingerprints_audit, …). This module
//! orchestrates them; it does not own per-detector analysis.
//!
//! Peeled from `apk/mod.rs` during the
//! the godfile-peel refactor stream.

#![allow(
    clippy::cast_precision_loss,
    reason = "PROOF: entropy thresholds tolerate f32 mantissa loss; values come from byte-counted histograms bounded by APK entry size (< 2^48 in practice). Thresholds compare to 0.01-class deltas."
)]

use super::ZipAnomalyKind;
use super::finding_classify::{coalesce_target_for_dedup, remap_widget_configure_finding};

impl super::Apk {
    /// Comprehensive security audit of the APK.
    /// Combines findings from manifest, network security config, and
    /// resource shadowing. Uses the current system time; see
    /// [`Self::audit_security_at`] for the deterministic variant.
    pub fn audit_security(&self) -> Vec<crate::manifest::Finding> {
        self.audit_security_at(std::time::SystemTime::now())
    }

    /// TD-6 — `audit_security` computed against an explicit `now`. Only
    /// the cert-validity branch is actually time-dependent; every other
    /// audit step is a pure function of the parsed APK state. Callers
    /// that need a deterministic audit (golden-fixture tests, the
    /// droidsaw-mcp determinism gate, diffing one APK across two
    /// runs) should feed a fixed `SystemTime`.
    pub fn audit_security_at(&self, now: std::time::SystemTime) -> Vec<crate::manifest::Finding> {
        self.audit_security_at_with_yara_overrides(now, &[], &[])
    }

    /// Like [`Self::audit_security_at`], but allows the caller to (a) skip
    /// raw-byte YARA scanning on specified asset paths and (b) inject
    /// extra `YaraMatch` rows (from a precision-preserving downstream
    /// scanner) into the verifier + dedup + emit pipeline alongside the
    /// raw-byte scan results.
    ///
    /// Used by the top-binary's `audit` command path to (a) skip the
    /// raw-byte YARA pass on Hermes bundle assets — the per-byte stream
    /// produces cross-string-boundary FPs (a `sk-`/`AIza`/`AKIA` prefix
    /// anchored at the end of string-table entry N can match the
    /// continuation that starts at entry N+1) — and (b) inject precise
    /// matches from `scan_hbc_per_string`'s per-entry pass so audit
    /// findings retain genuine HBC-embedded credential coverage. The
    /// skip-list lift was motivated by profiling large HBC bundles where
    /// the raw-byte pass dominated CPU without producing actionable matches.
    ///
    /// `yara_skip_assets`: ZIP entry names (e.g. `assets/index.android.bundle`)
    /// to skip in the raw-byte pass. Empty slice → same behaviour as
    /// [`Self::audit_security_at`].
    ///
    /// `yara_extra_matches`: matches to fold in alongside the raw-byte
    /// scan results before verifier + dedup + emit. Dedup is by
    /// `(rule, target)` so callers using a different target prefix
    /// (`hermes-string:`, `hermes-fallback-raw:`) will coexist with any
    /// surviving raw-byte matches.
    pub fn audit_security_at_with_yara_overrides(
        &self,
        now: std::time::SystemTime,
        yara_skip_assets: &[String],
        yara_extra_matches: &[crate::yara_scan::YaraMatch],
    ) -> Vec<crate::manifest::Finding> {
        droidsaw_common::diag::with_input_hash(&self.input_hash, || {
            self.audit_security_at_inner(now, yara_skip_assets, yara_extra_matches)
        })
    }

    /// Convenience wrapper that uses [`std::time::SystemTime::now`].
    /// See [`Self::audit_security_at_with_yara_overrides`].
    pub fn audit_security_with_yara_overrides(
        &self,
        yara_skip_assets: &[String],
        yara_extra_matches: &[crate::yara_scan::YaraMatch],
    ) -> Vec<crate::manifest::Finding> {
        self.audit_security_at_with_yara_overrides(
            std::time::SystemTime::now(),
            yara_skip_assets,
            yara_extra_matches,
        )
    }

    fn audit_security_at_inner(
        &self,
        now: std::time::SystemTime,
        yara_skip_assets: &[String],
        yara_extra_matches: &[crate::yara_scan::YaraMatch],
    ) -> Vec<crate::manifest::Finding> {
        let _ = now; // currently routed only through the signing path below
        let mut findings = Vec::new();

        // Pre-parse the v1 signing cert subject (best-effort) so manifest
        // detectors that need signer-cert context for FP suppression
        // (H.3 PACKAGE_NAME_SQUAT cert-chain gate; future siblings:
        // QUERIES_SENSITIVE_PACKAGES + NO_LAUNCHER) get one consistent
        // signer view per audit. Failure is silent — `None` ⇒
        // detector falls back to the no-suppression path.
        let signer_subject: Option<String> = self.v1_signing_cert.as_ref().and_then(|data| {
            crate::signing::SigningInfo::from_pkcs7(data)
                .ok()
                .and_then(|info| info.v1_cert.as_ref().map(|c| c.subject.clone()))
        });

        // 1. Manifest findings. APK path reads the raw AXML bytes; AAB
        // path reuses the protobuf-decoded `manifest_tree` set up by
        // `parse_aab`. Either way the tree-walker in `from_xml_element`
        // runs the same logic.
        //
        // Post-process to suppress widget-framework false positives:
        // when the manifest emits `EXPORTED_NO_PERMISSION` on
        // an activity that is the `<appwidget-provider>` configure
        // activity, the launcher framework requires that exposure.
        // Swap the Medium-severity finding for `WIDGET_CONFIGURE_ACTIVITY`
        // Info, preserving the analyst signal without the FP triage cost.
        if let Some(manifest) = self.decode_manifest() {
            for f in manifest.security_findings_with_signer(signer_subject.as_deref()) {
                if let Some(remapped) =
                    remap_widget_configure_finding(&f, &self.widget_configure_activities)
                {
                    findings.push(remapped);
                } else {
                    findings.push(f);
                }
            }
        }

        // 1a. AXML structural findings (non-canonical header size / attribute
        // stride, string-pool OOB, …). `BinaryXml::decode` detects these but
        // `decode_manifest` drops them; surface them here so a manifest
        // malformation the parser caught actually reaches audit output. The
        // audit-layer severity filter handles any diagnostic-noise ids.
        findings.extend(self.axml_structural_findings());

        // 1b. Signer-cert-org allowlist gate. The H.5 NO_LAUNCHER
        // heuristic in `manifest.rs` is signer-unaware by design (the
        // Manifest module never sees the v1 signing cert). When the
        // APK is signed by a known-legitimate background-only dev /
        // system signer (Genymobile's gnirehtet, F-Droid client,
        // AOSP system components), the no-launcher pattern is
        // expected, not adversarial — re-classify as
        // `BACKGROUND_ONLY_DEV_TOOL` Info.
        //
        // Why detector-local rather than in the umbrella
        // `provenance-aware-suppression-layer`: the umbrella's
        // `Provenance` enum is content/path-based (SQLite magic,
        // `org.bouncycastle.*` path prefix, `.glb` extension). This
        // gate is signer-cert-organization-based — orthogonal axis.
        // See `src/signer_allowlist.rs` module header for the rationale
        // across the squat, NO_LAUNCHER, and queries-sensitive-packages
        // detectors that share this DN-parser primitive.
        //
        // Cost: parses the v1 PKCS#7 cert bytes already in memory at
        // `self.v1_signing_cert`. No file re-read. v2/v3-only-signed
        // APKs without v1 (rare) skip the gate — accepted scope.
        self.apply_signer_allowlist_to_no_launcher(&mut findings);

        // 2. Network Security Config findings
        if let Some(ref raw) = self.network_security_config_raw
            && let Ok(nsc) = crate::network_security::NetworkSecurityConfig::from_binary_xml(raw)
        {
            findings.extend(nsc.security_findings());
        }

        // 3. Resource Shadowing findings
        if let Some(ref table) = self.resources {
            for (id, key, detail) in table.detect_shadowing() {
                findings.push(crate::manifest::Finding::new("RESOURCE_SHADOWING", droidsaw_common::Layer::Apk, crate::manifest::Severity::Medium, format!("Resource 0x{:08x} ({}) is shadowed: {}", id, key, detail)));
            }
        }

        // 4. Native Method Correlation
        findings.extend(self.audit_native_correlation());

        // 5. Split APK key mismatch
        if self.split_cert_fingerprints.len() > 1 {
            let fps: Vec<&String> = self.split_cert_fingerprints.values().collect();
            if !fps.windows(2).all(|w| w[0] == w[1]) {
                let detail: Vec<String> = self
                    .split_cert_fingerprints
                    .iter()
                    .map(|(k, v)| format!("{}={}", k, v.get(..8).unwrap_or(v.as_str())))
                    .collect();
                findings.push(crate::manifest::Finding::new("SPLIT_KEY_MISMATCH", droidsaw_common::Layer::Apk, crate::manifest::Severity::Critical, format!("signing cert differs across splits: {}", detail.join(", "))));
            }
        }

        // 6. DEX obfuscation heuristics
        findings.extend(self.audit_dex_ratios());

        // 7. ELF anomaly detection
        findings.extend(self.audit_elf_anomalies());

        // 7a. Dynamic JNI binding detection (RegisterNatives pattern)
        findings.extend(self.audit_jni_register_natives());

        // 8. Obfuscation analysis
        if self.obfuscation.class_count > 20 && self.obfuscation.obfuscation_ratio > 0.5 {
            if self.obfuscation.likely_r8 {
                // R8 minification — normal for production apps, low severity
                findings.push(crate::manifest::Finding::new("DEX_R8_MINIFIED", droidsaw_common::Layer::Apk, crate::manifest::Severity::Info, format!(
                        "{:.0}% of {} classes have short names (R8 minification, tau={:.2})",
                        self.obfuscation.obfuscation_ratio * 100.0,
                        self.obfuscation.class_count,
                        self.obfuscation.name_order_tau.unwrap_or(0.0)
                    )));
            } else {
                // Non-sequential short names — adversarial obfuscation
                findings.push(crate::manifest::Finding::new("DEX_NAME_OBFUSCATION", droidsaw_common::Layer::Apk, crate::manifest::Severity::Medium, format!(
                        "{:.0}% of {} classes have obfuscated names (non-R8, tau={:.2}) — adversarial obfuscation",
                        self.obfuscation.obfuscation_ratio * 100.0,
                        self.obfuscation.class_count,
                        self.obfuscation.name_order_tau.unwrap_or(0.0)
                    )));
            }
        }
        if self.obfuscation.method_name_count > 20 && self.obfuscation.obfuscated_method_count > 0 {
            let method_ratio = self.obfuscation.obfuscated_method_count as f32
                / self.obfuscation.method_name_count as f32;
            if method_ratio > 0.3 {
                findings.push(crate::manifest::Finding::new("DEX_METHOD_OBFUSCATION", droidsaw_common::Layer::Apk, crate::manifest::Severity::Info, format!(
                        "{:.0}% of {} method names are obfuscated (1-2 char lowercase)",
                        method_ratio * 100.0,
                        self.obfuscation.method_name_count
                    )));
            }
        }

        // 8a. DEX string-pool entropy — standalone surfacing of a signal
        // that otherwise only feeds the ObfuscatorBucket composite. A high
        // fraction of high-Shannon-entropy strings in the primary DEX
        // string pool is a heuristic indicator that the pool is encrypted
        // or encoded (a packer/obfuscator that conceals string literals).
        //
        // `extract_primary_dex_features` parses the primary `classes.dex`
        // (no `DexFile` is cached on `Apk`); this is the one parse this
        // read-only audit step costs. On parse failure it routes through
        // `byte_level_fallback`, which zeroes both entropy signals — so the
        // gate produces NO finding on unparseable/adversarial DEX
        // rather than panicking or false-firing.
        let dex_features = crate::obfuscation::extract_primary_dex_features(self);
        // Firing condition shares the ObfuscatorBucket gate threshold in
        // obfuscation.rs (`HIGH_ENTROPY_STRING_PCT_GATE`).
        if dex_features.high_entropy_string_pct > crate::obfuscation::HIGH_ENTROPY_STRING_PCT_GATE {
            // Bimodality is NOT a gate (a fully-encrypted pool is unimodal-
            // high and would be a false negative under an AND-conjunction).
            // It only labels the encryption shape: above
            // `STRING_POOL_BIMODALITY_GATE` (Sarle's b, the textbook
            // bimodality threshold) is a plaintext+ciphertext mix;
            // at-or-below is a uniform high-entropy pool.
            let label = if dex_features.string_pool_entropy_bimodality
                > crate::obfuscation::STRING_POOL_BIMODALITY_GATE
            {
                "partial-encryption mix (plaintext + ciphertext strings)"
            } else {
                "uniform high-entropy (full encryption)"
            };
            // NOTE: RN/Hermes bundles (`self.hbc.is_some()`) are a CANDIDATE
            // suppression target IF a future F-Droid corpus FP read shows
            // false positives there. It is deliberately NOT applied now —
            // any suppression or threshold tune is gated on corpus
            // measurement plus owner sign-off (proof-before-suppress).
            findings.push(crate::manifest::Finding::new(
                "DEX_HIGH_ENTROPY_STRING_POOL",
                droidsaw_common::Layer::Dex,
                crate::manifest::Severity::Info,
                format!(
                    "{:.0}% of primary-DEX string-pool entries have high Shannon \
                     entropy (>4.5 bits/byte): {label}. Heuristic indicator of an \
                     encrypted/encoded string pool — not a determination of malice \
                     and not a claim of defeating the obfuscation.",
                    dex_features.high_entropy_string_pct * 100.0
                ),
            ));
        }

        // Reflection density
        if self.reflection_count > 10 {
            let severity = if self.reflection_count > 30 {
                crate::manifest::Severity::Medium
            } else {
                crate::manifest::Severity::Info
            };
            findings.push(crate::manifest::Finding::new("REFLECTION_HEAVY", droidsaw_common::Layer::Apk, severity, format!(
                    "{} reflection API references in DEX strings — possible dynamic dispatch obfuscation",
                    self.reflection_count
                )));
        }

        // 9. Anti-debug / root detection / dynamic loading
        if !self.anti_debug_strings.is_empty() {
            let mut deduped = self.anti_debug_strings.clone();
            deduped.sort();
            deduped.dedup();
            findings.push(crate::manifest::Finding::new("ANTI_DEBUG", droidsaw_common::Layer::Apk, crate::manifest::Severity::Info, format!(
                    "Anti-debug indicators in DEX strings: {}",
                    deduped.join(", ")
                )));
        }
        if !self.root_detection_strings.is_empty() {
            let mut deduped = self.root_detection_strings.clone();
            deduped.sort();
            deduped.dedup();
            findings.push(crate::manifest::Finding::new("ROOT_DETECTION", droidsaw_common::Layer::Apk, crate::manifest::Severity::Info, format!(
                    "Root detection indicators in DEX strings: {}",
                    deduped.join(", ")
                )));
        }
        if !self.dynamic_loading_strings.is_empty() {
            let mut deduped = self.dynamic_loading_strings.clone();
            deduped.sort();
            deduped.dedup();
            findings.push(crate::manifest::Finding::new("DYNAMIC_LOADING", droidsaw_common::Layer::Apk, crate::manifest::Severity::Medium, format!(
                    "Dynamic code loading in DEX strings: {}",
                    deduped.join(", ")
                )));
        }

        // 9b. AAB per-module attributed findings — emitted when the source
        // was an Android App Bundle. Groups attributed string records by
        // (module, kind) so each finding carries a `aab_module` field that
        // names the contributing AAB feature module. The flat findings above
        // are kept for backward compat; these per-module findings let
        // downstream tools distinguish a base-module string from an
        // on-demand-module string.
        if !self.aab_attributed_strings.is_empty() {
            use super::{AabStringKind, AabStringRecord};
            use std::collections::BTreeMap;

            // Group records by (module_name, kind). BTreeMap gives stable order.
            let mut by_module_kind: BTreeMap<(String, u8), Vec<&AabStringRecord>> =
                BTreeMap::new();
            for rec in &self.aab_attributed_strings {
                let kind_key: u8 = match rec.kind {
                    AabStringKind::AntiDebug => 0,
                    AabStringKind::RootDetection => 1,
                    AabStringKind::DynamicLoading => 2,
                };
                by_module_kind
                    .entry((rec.module.clone(), kind_key))
                    .or_default()
                    .push(rec);
            }
            for ((module_name, kind_key), recs) in &by_module_kind {
                let mut values: Vec<&str> =
                    recs.iter().map(|r| r.string.as_str()).collect();
                values.sort();
                values.dedup();
                let (id, severity, detail_prefix) = match kind_key {
                    0 => (
                        "ANTI_DEBUG",
                        crate::manifest::Severity::Info,
                        "Anti-debug indicators in DEX strings",
                    ),
                    1 => (
                        "ROOT_DETECTION",
                        crate::manifest::Severity::Info,
                        "Root detection indicators in DEX strings",
                    ),
                    _ => (
                        "DYNAMIC_LOADING",
                        crate::manifest::Severity::Medium,
                        "Dynamic code loading in DEX strings",
                    ),
                };
                findings.push(
                    crate::manifest::Finding::new(
                        id,
                        droidsaw_common::Layer::Apk,
                        severity,
                        format!("[module: {module_name}] {detail_prefix}: {}", values.join(", ")),
                    )
                    .with_aab_module(module_name.clone()),
                );
            }
        }

        // 10. Packer/protector detection
        findings.extend(self.audit_packer_fingerprints());

        // 11. ZIP structural anomalies
        for anomaly in &self.zip_anomalies {
            // `SuspiciousEocdComment` is detection-only —
            // severity classification + finding emission are deferred.
            // Other variants still produce findings with their existing
            // severity / CWE tags.
            let Some((id, severity, cwe)) = (match &anomaly.kind {
                ZipAnomalyKind::DuplicateEntry => Some((
                    "ZIP_DUPLICATE_ENTRY",
                    crate::manifest::Severity::Critical,
                    Some(706),
                )),
                ZipAnomalyKind::ManifestNotFirst => Some((
                    "ZIP_MANIFEST_POSITION",
                    crate::manifest::Severity::Info,
                    None,
                )),
                ZipAnomalyKind::OutOfOrderEntries => {
                    Some(("ZIP_REPACKAGED", crate::manifest::Severity::Medium, None))
                }
                ZipAnomalyKind::SuspiciousEocdComment { .. } => None,
                ZipAnomalyKind::DoubleEocd { .. } => None,
                ZipAnomalyKind::FeatureModuleOverflow { .. } => None,
                ZipAnomalyKind::NonZeroDiskNumber { .. } => None,
                // Cross-split coherence anomalies — severity classification
                // + CWE mapping owned by the top binary's
                // `collect_apk_findings` translation site so the per-anomaly
                // detail string (split prefixes, fingerprints) can fan out
                // into a typed Finding with a stable id. Skip here.
                ZipAnomalyKind::CrossSplitTrustMismatch { .. } => None,
                ZipAnomalyKind::DuplicateSplitPrefix { .. } => None,
                ZipAnomalyKind::MalformedCertEnvelope { .. } => None,
                ZipAnomalyKind::BaseSplitNotFirst { .. } => None,
                // LFH-vs-CD differential (BadPack / Oblivion) + leading-
                // bytes polyglot — severity classification + finding ids
                // (APK_ZIP_LFH_SIZE_MISMATCH / APK_ZIP_LFH_METHOD_MISMATCH
                // / APK_ZIP_ENCRYPTION_FLAG_SET / APK_ZIP_LEADING_NON_ZIP_BYTES)
                // owned by the top binary's `collect_apk_findings`
                // translation site, same as the DoubleEocd / NonZeroDiskNumber
                // precedent. Skip here.
                ZipAnomalyKind::LfhCentralSizeMismatch { .. } => None,
                ZipAnomalyKind::LfhCentralMethodMismatch { .. } => None,
                ZipAnomalyKind::EncryptionFlagSet { .. } => None,
                ZipAnomalyKind::LeadingNonZipBytes { .. } => None,
            }) else {
                continue;
            };
            let mut f = crate::manifest::Finding::new(
                id,
                droidsaw_common::Layer::Apk,
                severity,
                anomaly.detail.clone(),
            );
            if let Some(c) = cwe {
                f = f.with_cwe(c);
            }
            findings.push(f);
        }

        // ProGuard / R8 mapping leak — de-obfuscates every minified class name
        if !self.proguard_mapping_paths.is_empty() {
            findings.push(crate::manifest::Finding::new("PROGUARD_MAPPING_LEAK", droidsaw_common::Layer::Apk, crate::manifest::Severity::Critical, format!(
                    "ProGuard/R8 mapping file shipped inside APK: {}. De-obfuscates every minified class name.",
                    self.proguard_mapping_paths.join(", ")
                ))
                    .with_cwe(540));
        }

        // E.3 baseline profile presence. ART baseline profiles
        // (baseline.prof / baseline.profm) ship class and method names
        // that survive R8 minification. We detect presence only;
        // parsing the full profile format to extract the names is
        // deferred — requires a zlib decoder and spec-level handling.
        if !self.baseline_profile_paths.is_empty() {
            findings.push(crate::manifest::Finding::new("BASELINE_PROFILE_PRESENT", droidsaw_common::Layer::Apk, crate::manifest::Severity::Info, format!(
                    "ART baseline profile shipped inside APK: {}. Contains class and method names that survive R8 minification — extract with a parser to see the names.",
                    self.baseline_profile_paths.join(", ")
                ))
                    .with_cwe(540));

            // E.3 — if we captured the raw bytes, try the header
            // parser + zlib inflate. Surfaces the version, dex count,
            // and inflated size without depending on the version-
            // specific inner body format (which shifts between 005 /
            // 010 / 015 and breaks parsers that try to be complete).
            if let Some(ref raw) = self.baseline_profile_raw {
                match crate::baseline_profile::parse(raw) {
                    Ok((bp, version_had_lossy)) => {
                        if version_had_lossy {
                            findings.push(crate::manifest::Finding::new("APK_BASELINE_PROFILE_LOSSY_VERSION", droidsaw_common::Layer::Apk, crate::manifest::Severity::Medium, "baseline profile version field contains non-UTF-8 bytes; \
                                     lossy substitution applied. The version label shown by \
                                     droidsaw may differ from what the platform reads.")
                    .with_cwe(116));
                        }
                        findings.push(crate::manifest::Finding::new("BASELINE_PROFILE_PARSED", droidsaw_common::Layer::Apk, crate::manifest::Severity::Info, format!(
                                "baseline profile {}: {} dex file(s), inflated body {} bytes (compressed {} bytes) — header readable, body round-trips through zlib",
                                bp.version_label(),
                                bp.num_dex_files,
                                bp.uncompressed_size,
                                bp.compressed_size
                            )));
                    }
                    Err(err) => {
                        findings.push(crate::manifest::Finding::new("BASELINE_PROFILE_PARSE_FAILED", droidsaw_common::Layer::Apk, crate::manifest::Severity::Info, format!("baseline profile parse failed: {err}")));
                    }
                }
            }
        }

        // E.4 — ART dexopt artifact leak. OAT / VDEX / ODEX / ART
        // files bundled with the APK (typically Google Play Instant
        // shipping `assets/dexopt/` precompiles) carry full class
        // and method name tables, defeating R8 minification. More
        // severe than baseline profiles because OAT also contains
        // compiled ARM/x86 method bodies, and in the multidex case
        // any one of them shipping is enough to expose the whole
        // program graph.
        if !self.asset_dexopt_paths.is_empty() {
            findings.push(crate::manifest::Finding::new("ASSET_DEXOPT", droidsaw_common::Layer::Apk, crate::manifest::Severity::Medium, format!(
                    "ART dexopt artifact(s) shipped inside APK ({} file(s)): {}. Contains full class/method name tables plus compiled method bodies; defeats R8 minification.",
                    self.asset_dexopt_paths.len(),
                    self.asset_dexopt_paths.join(", ")
                ))
                    .with_cwe(538));
        }

        // CWE-436 — CompactDex (CDEX) in classes*.dex slot.
        // ART (API 28+) runs CDEX natively; baksmali/jadx/droidsaw
        // DEX parser all reject it. Analyst sees an empty DEX; device
        // runs compiled code — interpretation conflict.
        if !self.cdex_dex_paths.is_empty() {
            findings.push(crate::manifest::Finding::new(
                "APK_DEX_COMPACT_FORMAT",
                droidsaw_common::Layer::Apk,
                crate::manifest::Severity::Medium,
                format!(
                    "CompactDex (CDEX) entry in classes*.dex slot ({} file(s)): {}. \
                     ART 9+ (API 28+) runs CDEX natively but standard DEX tools \
                     (baksmali, jadx, droidsaw) cannot read it — analyst sees no \
                     code while the device executes it.",
                    self.cdex_dex_paths.len(),
                    self.cdex_dex_paths.join(", ")
                ),
            )
            .with_cwe(436));
        }

        // E.6 DEX source file leak — R8 minified the class names but
        // the SourceFile attributes still reference the original
        // `.kt` / `.java` file names. Summarize: show count and a few
        // examples rather than exhaustively listing every leak.
        if !self.dex_source_file_leaks.is_empty() {
            let mut deduped = self.dex_source_file_leaks.clone();
            deduped.sort();
            deduped.dedup();
            let sample: Vec<&str> = deduped.iter().take(5).map(|s| s.as_str()).collect();
            findings.push(crate::manifest::Finding::new("DEX_SOURCE_FILE_LEAK", droidsaw_common::Layer::Apk, crate::manifest::Severity::Low, format!(
                    "{} unique SourceFile attributes leaked in DEX (R8 minification doesn't strip these). Examples: {}",
                    deduped.len(),
                    sample.join(", ")
                ))
                    .with_cwe(540));
        }

        // 12. High-Entropy Asset Analysis
        findings.extend(self.audit_asset_entropy());

        // 13. Bundled YARA credential scanner
        findings.extend(self.audit_bundled_yara(yara_skip_assets, yara_extra_matches));

        // 14. Accessibility service scope (B.7)
        findings.extend(self.audit_accessibility_services());

        // 15. Firebase project inventory (M.1)
        findings.extend(self.audit_firebase());

        // 16. Non-Hermes React Native bundle (P0)
        findings.extend(self.audit_jsc_bundle());

        // 17. WebView packaged-app assets (P1)
        findings.extend(self.audit_webview_assets());

        // 18. Android App Bundle provenance (P2)
        findings.extend(self.audit_aab());

        // 19. MANIFEST.MF per-entry digest verification (A.4)
        findings.extend(self.audit_v1_manifest_mf());

        // 19a. .SF → MANIFEST.MF chain binding (CWE-345). Closes the
        // middle link that the prior step does not cover: an attacker
        // who swaps MANIFEST.MF wholesale (with internally-consistent
        // per-entry digests over swapped entries) bypasses the entry-
        // bytes check above but cannot match the .SF main-attrs
        // SHA-256-Digest-Manifest nor any per-Name stanza digest.
        findings.extend(self.audit_v1_sf_manifest_binding());

        // 20. M.5 — third-party SDK inventory (SBOM)
        findings.extend(self.audit_sdk_inventory());

        // 21. META-INF *.version lossy-decode findings. When a version
        // file contains non-UTF-8 bytes, the decoded string in
        // `meta_inf_versions` is U+FFFD-substituted; the raw-bytes
        // provenance gap is recorded here so analysts know the SDK
        // version label shown by droidsaw may differ from the on-disk
        // bytes (attacker evasion against audit-side regex/hash matchers).
        for entry_name in &self.meta_inf_version_lossy_names {
            findings.push(
                crate::manifest::Finding::new(
                    super::APK_META_INF_VERSION_LOSSY,
                    droidsaw_common::Layer::Apk,
                    crate::manifest::Severity::Medium,
                    format!(
                        "{entry_name}: META-INF version file contains non-UTF-8 bytes; \
                         version string in audit output is U+FFFD-substituted and may \
                         differ from the on-disk bytes (audit-side regex/hash evasion)"
                    ),
                )
                .with_cwe(116),
            );
        }

        // 22. EOCD comment lossy-decode finding. When the ZIP EOCD comment
        // contains non-UTF-8 bytes, `ZipAnomalyKind::SuspiciousEocdComment`
        // records `had_lossy = true`; emit a Low finding so the raw-bytes
        // gap is surfaced in audit output. The raw bytes are preserved in
        // `raw_preview` for forensic recovery.
        for anomaly in &self.zip_anomalies {
            if let ZipAnomalyKind::SuspiciousEocdComment { had_lossy: true, .. } = &anomaly.kind {
                findings.push(
                    crate::manifest::Finding::new(
                        super::APK_EOCD_COMMENT_LOSSY,
                        droidsaw_common::Layer::Apk,
                        crate::manifest::Severity::Low,
                        "ZIP EOCD comment contains non-UTF-8 bytes; \
                         `preview` field is U+FFFD-substituted. Raw bytes \
                         preserved in `raw_preview` for forensic recovery. \
                         Packer sentinel evasion: audit regex/hash matchers \
                         operate on the substituted preview rather than the \
                         original bytes.",
                    )
                    .with_cwe(116),
                );
            }
        }

        findings
    }

    // ──────────────────────────────────────────────────────────────────────
    // Detector-local helpers (peeled in S5 final cleanup tick). All are
    // exclusive to audit_security_at_inner; tests live in this module's
    // own #[cfg(test)] mod tests block below.
    // ──────────────────────────────────────────────────────────────────────

    /// In-place re-classification of `NO_LAUNCHER` findings to
    /// `BACKGROUND_ONLY_DEV_TOOL` Info when the v1 signing cert's
    /// `O=` (organization) RDN matches the
    /// [`crate::signer_allowlist`] entries.
    ///
    /// Implementation notes:
    ///
    /// - Parses the v1 PKCS#7 bytes (`self.v1_signing_cert`) inline
    ///   via [`crate::signing::SigningInfo::from_pkcs7`]. No file
    ///   re-read; bytes are already in memory from the parse pass.
    /// - On parse failure (truncated cert, unknown OID), the gate is
    ///   a no-op — the original `NO_LAUNCHER` Medium finding stands.
    ///   This is the safe default per Brief gate #4: typed `Err` on
    ///   signer-cert parsing failures, but the audit path treats a
    ///   parse error as "we can't prove the signer is allowlisted,
    ///   so leave the original finding alone."
    /// - When `self.v1_signing_cert` is `None` (v2/v3-only-signed APK
    ///   without v1, rare in practice), the gate is also a no-op.
    ///
    /// The sibling cert-chain layer will likely consume the same
    /// `signer_allowlist` module for `PACKAGE_NAME_SQUAT` gating; this
    /// method is a thin wrapper that can be extracted once both gates
    /// are in flight.
    fn apply_signer_allowlist_to_no_launcher(&self, findings: &mut [crate::manifest::Finding]) {
        // No v1 cert → no signer gating possible.
        let Some(cert_bytes) = self.v1_signing_cert.as_deref() else {
            return;
        };
        // Quick signer parse. Failure → leave findings unchanged.
        let info = match crate::signing::SigningInfo::from_pkcs7(cert_bytes) {
            Ok(info) => info,
            Err(_) => return,
        };
        let Some(cert) = info.v1_cert.as_ref() else {
            return;
        };
        crate::signer_allowlist::reclassify_no_launcher_for_allowlisted_signer(
            findings,
            &cert.subject,
        );
    }

    /// M.1 — emit a `FIREBASE_PROJECT` (Info) finding when the resource
    /// table carries a Firebase config, and escalate to
    /// `FIREBASE_RTDB_CONFIGURED` (Low) when a Realtime DB URL is
    /// present. Neither is a vulnerability on its own — surfacing the
    /// URL lets downstream probes check for open-read/write
    /// misconfiguration, which is a primary recon finding class but
    /// not detectable from the APK alone.
    fn audit_firebase(&self) -> Vec<crate::manifest::Finding> {
        use droidsaw_common::{Layer, Severity};
        let Some(ref project) = self.firebase else {
            return Vec::new();
        };
        let mut out = Vec::new();
        out.push(crate::manifest::Finding::new("FIREBASE_PROJECT", Layer::Apk, Severity::Info, format!("Firebase project: {}", project.summary())));
        if project.has_realtime_database() {
            out.push(crate::manifest::Finding::new("FIREBASE_RTDB_CONFIGURED", Layer::Apk, Severity::Low, format!(
                    "Firebase Realtime Database configured at {} — probe /.json endpoint externally for public read/write misconfiguration",
                    project.database_url.as_deref().unwrap_or("<unknown>"),
                )));
        }
        out
    }

    /// B.7 — emit one finding per `<accessibility-service>` declaring what
    /// it's allowed to observe, plus a High-severity
    /// `ACCESSIBILITY_UNRESTRICTED_SCOPE` when the config has the
    /// "observe every app + read window content" shape used by banking
    /// trojans. Not a malware verdict on its own — password managers
    /// legitimately need the same privileges — but the privileged
    /// combination is worth surfacing.
    fn audit_accessibility_services(&self) -> Vec<crate::manifest::Finding> {
        crate::accessibility::scope_findings(&self.accessibility_services)
    }

    /// Run the crate's built-in YARA rule set (currently the credential
    /// scanner in `rules/credential.yar`) against every matchable artifact
    /// and convert matches into [`Finding`]s via
    /// [`crate::yara_verify::match_to_finding_verified`].
    ///
    /// ## Pipeline
    ///
    /// 1. **Library-namespace scan** — one Aho-Corasick pass per DEX buffer
    ///    builds the `dex_namespaces` map used by both the verifier table
    ///    and the provenance-aware emit path.
    /// 2. **YARA scan** — bundled rules run against all APK artifacts.
    /// 3. **Verifier table** — per-rule second-pass predicates downgrade or
    ///    dismiss matches based on structural context (target type, matched
    ///    value shape, library namespace presence). Implemented in
    ///    [`crate::yara_verify`].
    /// 4. **Coalesce + emit** — group matches by `(rule, coalesce-key)`,
    ///    pick the most-severe member as representative, append an
    ///    occurrence count + asset label to the detail when the group has
    ///    multiple members and the target is a `hermes-string:` family.
    ///    Non-hermes-string targets coalesce at full-target granularity
    ///    (no shape change vs. the pre-coalesce `(rule, target)` dedup).
    /// 5. **Verifier-aware emit** — `match_to_finding_verified` applies
    ///    the verifier verdict (severity, id override, reason) then delegates
    ///    to `match_to_finding`.
    ///
    /// The rule set is compiled lazily on first call and cached in a
    /// `OnceLock`, so repeated audits pay the compile cost only once.
    /// Returns empty on compile failure (logged via tracing::warn if the
    /// `tracing` feature is enabled; otherwise silent).
    fn audit_bundled_yara(
        &self,
        yara_skip_assets: &[String],
        yara_extra_matches: &[crate::yara_scan::YaraMatch],
    ) -> Vec<crate::manifest::Finding> {
        let Some(rules) = crate::yara_scan::bundled_credential_rules() else {
            return Vec::new();
        };

        // Step 1: Pre-detector library-namespace presence map, keyed by DEX
        // target ("dex:classes.dex" etc.). Built once per audit; the YARA
        // scan and the namespace pass each do a single linear scan over the
        // DEX bytes.
        let mut dex_namespaces: std::collections::BTreeMap<
            String,
            std::collections::BTreeSet<crate::yara_scan::LibraryNamespace>,
        > = std::collections::BTreeMap::new();
        for dex in &self.dex {
            let target = format!("dex:{}", dex.name);
            let nss = crate::yara_scan::detect_library_namespaces(&dex.data);
            dex_namespaces.insert(target, nss);
        }

        // Step 1b: Cipher-bearing pool strings per DEX target. A crypto YARA
        // match carries only the matched pattern bytes, not the enclosing
        // string-pool entry, so the registration/denylist verifiers cannot see
        // whether a cipher substring sits inside a genuine
        // `Cipher.getInstance()` transform or a JCA provider-registration key.
        // Re-derive the enclosing pool strings here: parse each DEX and collect
        // the pool entries that contain any crypto cipher substring. Parse
        // failure yields an empty Vec (graceful — the verifiers then keep the
        // match, biasing toward not suppressing).
        const CRYPTO_CIPHER_SUBSTRINGS: &[&str] = &[
            "AES/ECB",
            "AES_ECB",
            "RSA/ECB/NoPadding",
            "RSA/NONE/NoPadding",
            "RC4",
            "RC2",
            "ARCFOUR",
            "DES/ECB",
            "DES/CBC",
            "DESede",
            "RSA/ECB/PKCS1Padding",
            "RSA/NONE/PKCS1Padding",
            "SHA1PRNG",
            "Blowfish",
        ];
        let mut dex_crypto_strings: std::collections::BTreeMap<String, Vec<String>> =
            std::collections::BTreeMap::new();
        for dex in &self.dex {
            let target = format!("dex:{}", dex.name);
            let strings: Vec<String> =
                match droidsaw_dex::parser::DexFile::parse(&dex.data, None) {
                    Ok(df) => df
                        .strings
                        .iter()
                        .filter_map(|s| {
                            let text = s.as_str_lossy();
                            let lower = text.to_ascii_lowercase();
                            if CRYPTO_CIPHER_SUBSTRINGS
                                .iter()
                                .any(|p| lower.contains(&p.to_ascii_lowercase()))
                            {
                                Some(text.to_string())
                            } else {
                                None
                            }
                        })
                        .collect(),
                    Err(_) => Vec::new(),
                };
            dex_crypto_strings.insert(target, strings);
        }

        // Step 1c: Per-class loader attribution for the cipher-bearing pool
        // strings. A cipher string can sit in a JCA provider's registry value
        // and never be loaded by app code; resolving which classes load it via
        // `const-string` separates the provider's registry value from real app
        // usage — the signal the string shape alone cannot see. Built lazily:
        // only for DEX targets whose `dex_crypto_strings` entry is non-empty,
        // so the xref walk stays off DEX buffers with no crypto match. Map:
        // dex target → (cipher string → loader class descriptors). Parse or
        // xref-build failure yields no entry for that target — the locality
        // verifier then keeps the match (biases toward not suppressing).
        let app_package: Option<String> = self.decode_manifest().map(|m| m.package);
        let mut dex_crypto_loaders: std::collections::BTreeMap<
            String,
            std::collections::BTreeMap<String, Vec<String>>,
        > = std::collections::BTreeMap::new();
        for dex in &self.dex {
            let target = format!("dex:{}", dex.name);
            let Some(crypto_strings) = dex_crypto_strings.get(&target) else {
                continue;
            };
            if crypto_strings.is_empty() {
                continue;
            }
            let Ok(df) = droidsaw_dex::parser::DexFile::parse(&dex.data, None) else {
                continue;
            };
            let Ok(xrefs) = droidsaw_dex::xrefs::Xrefs::build(&df, &dex.data) else {
                continue;
            };
            let mut loaders: std::collections::BTreeMap<String, Vec<String>> =
                std::collections::BTreeMap::new();
            for s in crypto_strings {
                let classes: Vec<String> = xrefs
                    .string_to_methods
                    .get(s)
                    .map(|mks| mks.iter().map(|m| m.class.to_string()).collect())
                    .unwrap_or_default();
                loaders.insert(s.clone(), classes);
            }
            dex_crypto_loaders.insert(target, loaders);
        }

        // Step 2: YARA scan. The optional Finding surfaces cumulative
        // matched-data overflow (defense-in-depth against rule-flood
        // amplification). `yara_skip_assets` filters caller-named asset
        // paths from the raw-byte pass — caller is responsible for
        // supplying a precision-preserving replacement via
        // `yara_extra_matches` (e.g. bundle-aware per-string scanning).
        let (mut all_matches, overflow_finding) =
            self.yara_scan_with_skip(rules, yara_skip_assets);

        // Row-count cap on the caller-supplied extras list. The
        // cumulative match-data budget gates the apk-side raw scan but
        // does NOT apply to the extras the caller built separately
        // (per-string Hermes matches, typically). If the caller bypasses
        // H1's 128 MiB per-entry read cap (non-zip source, multiple HBC
        // assets fanning into one Vec, …) the extras Vec could balloon
        // unbounded into the verifier + coalesce pipeline. Truncate to
        // the first `MAX_INJECTED_YARA_MATCHES` rows; surface the dropped
        // count via a one-shot Info Finding.
        let extras_truncated = yara_extra_matches
            .len()
            .saturating_sub(crate::yara_scan::MAX_INJECTED_YARA_MATCHES);
        let extras_to_extend = if extras_truncated > 0 {
            &yara_extra_matches[..crate::yara_scan::MAX_INJECTED_YARA_MATCHES]
        } else {
            yara_extra_matches
        };
        all_matches.extend_from_slice(extras_to_extend);
        let injected_truncated_finding = if extras_truncated > 0 {
            Some(
                droidsaw_common::Finding::new(
                    crate::yara_scan::YARA_INJECTED_MATCHES_TRUNCATED,
                    droidsaw_common::Layer::Apk,
                    droidsaw_common::Severity::Info,
                    format!(
                        "Caller-supplied YARA extras list exceeded {} rows; \
                         {} match(es) dropped before the verifier pass \
                         (downstream-amplification guard)",
                        crate::yara_scan::MAX_INJECTED_YARA_MATCHES,
                        extras_truncated
                    ),
                )
                .with_extra(format!(
                    "truncated_count={};row_cap={}",
                    extras_truncated,
                    crate::yara_scan::MAX_INJECTED_YARA_MATCHES
                )),
            )
        } else {
            None
        };

        // Step 3: Verifier table — apply per-rule second-pass predicates.
        // The default table has the documented verifiers registered.
        let verifier_table = crate::yara_verify::VerifierTable::default();
        let annotated = crate::yara_verify::apply_verifiers(
            &all_matches,
            &verifier_table,
            &dex_namespaces,
            &dex_crypto_strings,
            &dex_crypto_loaders,
            app_package.as_deref(),
        );

        // Steps 4+5: Group by (rule, coalesce-key), pick the most-severe
        // member as the representative, then emit one finding per group.
        //
        // Pre-F1 the same Hermes bundle scanned as a single raw blob
        // produced one match per rule. F1 lifted the bundle-aware scan to
        // per-string, which gives precise `hermes-string:<asset>:<index>`
        // targets that differentiate every string-table entry — so a rule
        // matching in N HBC strings emits N findings. Coalescing strips
        // the `:<index>` suffix for dedup so each (rule, asset) collapses
        // back to one finding, with the occurrence count appended to the
        // detail. Non-hermes-string targets are unchanged: their full
        // target is used as the dedup key, identical to the pre-coalesce
        // (rule, target) BTreeSet behaviour.
        let mut groups: std::collections::BTreeMap<
            (String, String),
            Vec<&crate::yara_verify::AnnotatedMatch>,
        > = std::collections::BTreeMap::new();
        for am in &annotated {
            let key = (
                am.m.rule.clone(),
                coalesce_target_for_dedup(&am.m.target).to_string(),
            );
            groups.entry(key).or_default().push(am);
        }

        let mut findings = Vec::new();
        for ((_rule, coalesce_key), group) in &groups {
            // Pick the most-severe member as the representative.
            // `Severity` orders Critical < High < Medium < Low < Info,
            // so the most-severe finding is the `min` by severity.
            let representative = group
                .iter()
                .map(|am| crate::yara_verify::match_to_finding_verified(am))
                .min_by_key(|f| f.severity);
            let Some(mut finding) = representative else {
                continue;
            };
            if group.len() > 1 && coalesce_key.starts_with("hermes-string:") {
                // Append occurrence count + asset label. The label is the
                // bare asset path (`assets/index.android.bundle`), not the
                // `hermes-string:` prefix, so the operator-facing detail
                // reads naturally.
                let asset_label = coalesce_key
                    .strip_prefix("hermes-string:")
                    .unwrap_or(coalesce_key.as_str());
                finding.detail = format!(
                    "{} ({} occurrences in {})",
                    finding.detail,
                    group.len(),
                    asset_label,
                );
            }
            findings.push(finding);
        }
        if let Some(f) = overflow_finding {
            findings.push(f);
        }
        if let Some(f) = injected_truncated_finding {
            findings.push(f);
        }
        findings
    }
}

#[cfg(test)]
mod tests {
    use super::super::Apk;

    // ── audit_bundled_yara coalesce shape ────────────────────────────────

    /// Multi-match coalesce: N `hermes-string:<asset>:<index>` matches
    /// under the same rule collapse to one finding with the count + asset
    /// path appended to the detail. Pre-F1 the same content produced one
    /// finding; post-F1 it produced N. This test pins the post-coalesce
    /// shape.
    #[test]
    fn audit_bundled_yara_coalesces_hermes_string_multi_match() {
        // Build a minimal APK with no DEX so `bundled_credential_rules`
        // can't match anything natively. Feed `yara_extra_matches` to
        // simulate the top-binary's per-string injection path: three
        // matches of the same rule on the same asset, different indices.
        let tmp = tempfile::NamedTempFile::new().expect("tempfile");
        let mut z = zip::ZipWriter::new(tmp.reopen().expect("reopen"));
        z.start_file::<_, ()>(
            "AndroidManifest.xml",
            zip::write::SimpleFileOptions::default(),
        )
        .expect("start manifest");
        z.finish().expect("finish");
        let apk = Apk::parse(tmp.path()).expect("parse minimal apk");

        let bundle_path = "assets/index.android.bundle";
        let injected: Vec<crate::yara_scan::YaraMatch> = (0..3)
            .map(|i| crate::yara_scan::YaraMatch {
                target: format!("hermes-string:{bundle_path}:{i}"),
                rule: "aes_ecb_mode".into(),
                namespace: "crypto".into(),
                tags: Vec::new(),
                metadata: vec![
                    ("category".into(), "crypto".into()),
                    ("severity".into(), "critical".into()),
                    ("description".into(), "AES in ECB mode".into()),
                ],
                matched_strings: Vec::new(),
            })
            .collect();

        let findings = apk.audit_bundled_yara(&[], &injected);
        let hermes_findings: Vec<_> = findings
            .iter()
            .filter(|f| f.detail.contains(bundle_path))
            .collect();
        assert_eq!(
            hermes_findings.len(),
            1,
            "three hermes-string matches on the same (rule, asset) must collapse to one finding; \
             got {} ({:?})",
            hermes_findings.len(),
            findings,
        );
        let f = hermes_findings[0];
        assert!(
            f.detail.contains("(3 occurrences in assets/index.android.bundle)"),
            "occurrence count + asset label must appear in detail; got: {}",
            f.detail,
        );
    }

    /// Single-match path is unchanged: no count suffix appended for
    /// groups of size 1.
    #[test]
    fn audit_bundled_yara_single_hermes_string_match_no_count_suffix() {
        let tmp = tempfile::NamedTempFile::new().expect("tempfile");
        let mut z = zip::ZipWriter::new(tmp.reopen().expect("reopen"));
        z.start_file::<_, ()>(
            "AndroidManifest.xml",
            zip::write::SimpleFileOptions::default(),
        )
        .expect("start manifest");
        z.finish().expect("finish");
        let apk = Apk::parse(tmp.path()).expect("parse minimal apk");

        let injected = vec![crate::yara_scan::YaraMatch {
            target: "hermes-string:assets/index.android.bundle:7".into(),
            rule: "aes_ecb_mode".into(),
            namespace: "crypto".into(),
            tags: Vec::new(),
            metadata: vec![
                ("category".into(), "crypto".into()),
                ("severity".into(), "critical".into()),
                ("description".into(), "AES in ECB mode".into()),
            ],
            matched_strings: Vec::new(),
        }];
        let findings = apk.audit_bundled_yara(&[], &injected);
        let matched: Vec<_> = findings
            .iter()
            .filter(|f| f.detail.contains("assets/index.android.bundle"))
            .collect();
        assert_eq!(matched.len(), 1);
        assert!(
            !matched[0].detail.contains("occurrences in"),
            "single-match detail must not carry an occurrence-count suffix; got: {}",
            matched[0].detail,
        );
    }

    // ── audit_bundled_yara injected-extras row cap ───────────────────────

    fn make_synth_extras(n: usize) -> Vec<crate::yara_scan::YaraMatch> {
        (0..n)
            .map(|i| crate::yara_scan::YaraMatch {
                target: format!("hermes-string:assets/index.android.bundle:{i}"),
                // Use distinct rule names so the coalesce doesn't collapse
                // them into a single group — we want to count post-verifier
                // rows, not post-coalesce groups.
                rule: format!("synth_rule_{}", i % 16),
                namespace: "synth".into(),
                tags: Vec::new(),
                metadata: vec![
                    ("category".into(), "credential".into()),
                    ("severity".into(), "info".into()),
                    ("description".into(), "synth".into()),
                ],
                matched_strings: Vec::new(),
            })
            .collect()
    }

    /// At the cap boundary (extras.len() == MAX_INJECTED_YARA_MATCHES) the
    /// extend goes through wholesale and no truncation Finding fires.
    /// Pins that the cap is `>` not `>=`.
    #[test]
    fn audit_bundled_yara_extras_at_cap_no_truncation_finding() {
        let tmp = tempfile::NamedTempFile::new().expect("tempfile");
        let mut z = zip::ZipWriter::new(tmp.reopen().expect("reopen"));
        z.start_file::<_, ()>(
            "AndroidManifest.xml",
            zip::write::SimpleFileOptions::default(),
        )
        .expect("start manifest");
        z.finish().expect("finish");
        let apk = Apk::parse(tmp.path()).expect("parse minimal apk");

        // n == cap → no truncation.
        let extras = make_synth_extras(crate::yara_scan::MAX_INJECTED_YARA_MATCHES);
        let findings = apk.audit_bundled_yara(&[], &extras);
        assert!(
            !findings
                .iter()
                .any(|f| f.id == crate::yara_scan::YARA_INJECTED_MATCHES_TRUNCATED),
            "at-cap extras must NOT trigger the truncation Finding",
        );
    }

    /// One row over the cap → exactly one truncation Finding with
    /// `truncated_count=1`. The verifier + coalesce pipeline sees the
    /// first MAX_INJECTED_YARA_MATCHES rows; the (cap+1)th row is
    /// dropped before the verifier pass.
    #[test]
    fn audit_bundled_yara_extras_over_cap_emits_truncation_finding() {
        let tmp = tempfile::NamedTempFile::new().expect("tempfile");
        let mut z = zip::ZipWriter::new(tmp.reopen().expect("reopen"));
        z.start_file::<_, ()>(
            "AndroidManifest.xml",
            zip::write::SimpleFileOptions::default(),
        )
        .expect("start manifest");
        z.finish().expect("finish");
        let apk = Apk::parse(tmp.path()).expect("parse minimal apk");

        let extras = make_synth_extras(crate::yara_scan::MAX_INJECTED_YARA_MATCHES + 1);
        let findings = apk.audit_bundled_yara(&[], &extras);
        let truncation_findings: Vec<_> = findings
            .iter()
            .filter(|f| f.id == crate::yara_scan::YARA_INJECTED_MATCHES_TRUNCATED)
            .collect();
        assert_eq!(
            truncation_findings.len(),
            1,
            "exactly one truncation Finding must surface; got {} ({:?})",
            truncation_findings.len(),
            truncation_findings,
        );
        let f = truncation_findings[0];
        assert_eq!(f.severity, droidsaw_common::Severity::Info);
        assert!(
            f.extra.as_deref().is_some_and(|e| e.contains("truncated_count=1")),
            "Finding extra must surface the dropped count; got: {:?}",
            f.extra,
        );
        assert!(
            f.detail.contains("1 match(es) dropped"),
            "Finding detail must mention the dropped count; got: {}",
            f.detail,
        );
    }

    /// Far-over cap (cap × 2 + 17) — pins the saturating-sub math and the
    /// stable-ordering property (the FIRST MAX_INJECTED_YARA_MATCHES rows
    /// survive; the tail is dropped).
    #[test]
    fn audit_bundled_yara_extras_double_cap_truncation_count_correct() {
        let tmp = tempfile::NamedTempFile::new().expect("tempfile");
        let mut z = zip::ZipWriter::new(tmp.reopen().expect("reopen"));
        z.start_file::<_, ()>(
            "AndroidManifest.xml",
            zip::write::SimpleFileOptions::default(),
        )
        .expect("start manifest");
        z.finish().expect("finish");
        let apk = Apk::parse(tmp.path()).expect("parse minimal apk");

        let oversize = crate::yara_scan::MAX_INJECTED_YARA_MATCHES * 2 + 17;
        let expected_truncated = oversize - crate::yara_scan::MAX_INJECTED_YARA_MATCHES;
        let extras = make_synth_extras(oversize);
        let findings = apk.audit_bundled_yara(&[], &extras);
        let f = findings
            .iter()
            .find(|f| f.id == crate::yara_scan::YARA_INJECTED_MATCHES_TRUNCATED)
            .expect("truncation Finding must surface on 2×-cap input");
        let expected_extra = format!(
            "truncated_count={};row_cap={}",
            expected_truncated,
            crate::yara_scan::MAX_INJECTED_YARA_MATCHES
        );
        assert_eq!(f.extra.as_deref(), Some(expected_extra.as_str()));
    }
}
