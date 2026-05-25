//! Audit: discrepancies between DEX native methods and ELF JNI exports.
//!
//! Cross-references the per-class native-method declarations in DEX
//! against the actual `Java_*` and `JNI_OnLoad` exports in the
//! shipped ELF libraries. Surfaces three classes of finding:
//!   - Orphan DEX native methods (declared but no matching JNI export).
//!   - Orphan ELF JNI exports (no matching DEX declaration — surfaces
//!     as `NATIVE_HIDDEN` Info finding).
//!   - Multi-DEX correlation gaps where a class with native methods
//!     spreads across multiple DEX files but its native exports are
//!     only in one.
//!
//! All cross-references operate on parser-validated DEX + ELF data
//! already held on the Apk struct; no fresh I/O.
//!
//! Peeled from `apk/mod.rs` during the
//! the godfile-peel refactor stream.

use std::collections::{BTreeMap, BTreeSet};

impl super::Apk {

    /// Audit discrepancies between DEX native methods and ELF JNI exports.
    pub fn audit_native_correlation(&self) -> Vec<crate::manifest::Finding> {
        let mut findings = Vec::new();

        if self.native_methods.is_empty() {
            return findings;
        }

        // Find primary ABI (usually the first one with libraries)
        let primary_abi = self.native_libs.keys().next();
        let empty_set: BTreeSet<String> = BTreeSet::new();
        let exports = primary_abi
            .and_then(|abi| self.jni_exports.get(abi))
            .unwrap_or(&empty_set);

        // If no native libs were found (e.g., split APK without the arch split),
        // skip correlation — we can't compare DEX declarations against nothing
        if self.native_libs.is_empty() {
            return findings;
        }

        let has_jni_onload = exports.contains("JNI_OnLoad");

        // Aggregate orphans by class to avoid flooding output
        let mut orphans_by_class: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        let mut matched_count = 0usize;

        for method in &self.native_methods {
            let jni_names = method.jni_names();
            let found = jni_names.iter().any(|name| exports.contains(name));
            if found {
                matched_count += 1;
            } else {
                orphans_by_class
                    .entry(&method.class_name)
                    .or_default()
                    .push(&method.method_name);
            }
        }

        let total_orphans: usize = orphans_by_class.values().map(|v| v.len()).sum();

        if total_orphans > 0 {
            // Summary finding
            let top_classes: Vec<String> = orphans_by_class
                .iter()
                .take(5)
                .map(|(cls, methods)| format!("{} ({})", cls, methods.len()))
                .collect();

            if has_jni_onload {
                // JNI_OnLoad present — dynamic registration is the expected mechanism
                findings.push(crate::manifest::Finding::new(
                    "NATIVE_DYNAMIC_REGISTRATION",
                    droidsaw_common::Layer::Apk,
                    crate::manifest::Severity::Info,
                    format!(
                        "{} native methods use dynamic RegisterNatives ({} matched static exports). Top classes: {}",
                        total_orphans, matched_count, top_classes.join(", ")
                    ),
                ));
            } else {
                // No JNI_OnLoad — orphan methods with no registration mechanism is suspicious
                findings.push(crate::manifest::Finding::new(
                    "NATIVE_ORPHAN",
                    droidsaw_common::Layer::Apk,
                    crate::manifest::Severity::High,
                    format!(
                        "{} native methods declared in DEX but not found in ELF exports (no JNI_OnLoad). Top classes: {}",
                        total_orphans, top_classes.join(", ")
                    ),
                ));
            }

            // Correlate with .init_array presence
            let init_array_libs: Vec<&String> = self
                .elf_info
                .iter()
                .filter(|(_, elf)| !elf.init_array_addrs.is_empty())
                .map(|(path, _)| path)
                .collect();

            if has_jni_onload && !init_array_libs.is_empty() && total_orphans > 10 {
                findings.push(crate::manifest::Finding::new(
                    "DYNAMIC_REGISTRATION",
                    droidsaw_common::Layer::Apk,
                    crate::manifest::Severity::Info,
                    format!(
                        "JNI_OnLoad + .init_array in {} — expected for frameworks using RegisterNatives (React Native, MMKV, etc.)",
                        init_array_libs.iter().take(3).map(|s| s.as_str()).collect::<Vec<_>>().join(", ")
                    ),
                ));
            }
        }

        // Check for "Hidden" native logic (exports that don't match any DEX declaration)
        // Note: JNI_OnLoad is always legitimate. `exports` iterates in sorted
        // order because it's a BTreeSet (TD-6 purity), so the `examples.join`
        // below is deterministic without an explicit sort.
        let dex_jni_names: BTreeSet<String> = self
            .native_methods
            .iter()
            .flat_map(|m| m.jni_names())
            .collect();

        let hidden_exports: Vec<&String> = exports
            .iter()
            .filter(|e| *e != "JNI_OnLoad" && !dex_jni_names.contains(e.as_str()))
            .collect();

        if !hidden_exports.is_empty() {
            let examples: Vec<&str> = hidden_exports.iter().take(5).map(|s| s.as_str()).collect();
            findings.push(crate::manifest::Finding::new(
                "NATIVE_HIDDEN",
                droidsaw_common::Layer::Apk,
                crate::manifest::Severity::Info,
                format!(
                    "{} JNI symbols exported by native libraries without matching DEX declarations (e.g., {})",
                    hidden_exports.len(),
                    examples.join(", ")
                ),
            ));
        }

        // Multi-DEX correlation: detect classes with native methods split across DEX files
        if self.dex.len() > 1 {
            // Build per-DEX class→has_natives maps
            let mut class_native_dex: BTreeMap<String, Vec<String>> = BTreeMap::new();
            let mut class_all_dex: BTreeMap<String, Vec<String>> = BTreeMap::new();

            for dex_entry in &self.dex {
                let native_classes = crate::dex::classes_with_natives(&dex_entry.data);
                let all_classes = crate::dex::extract_class_names(&dex_entry.data);

                for class in &native_classes {
                    class_native_dex
                        .entry(class.clone())
                        .or_default()
                        .push(dex_entry.name.clone());
                }
                for class in &all_classes {
                    class_all_dex
                        .entry(class.clone())
                        .or_default()
                        .push(dex_entry.name.clone());
                }
            }

            for (class, native_dexes) in &class_native_dex {
                if let Some(all_dexes) = class_all_dex.get(class)
                    && all_dexes.len() > native_dexes.len()
                {
                    findings.push(crate::manifest::Finding::new(
                        "MULTIDEX_NATIVE_SPLIT",
                        droidsaw_common::Layer::Apk,
                        crate::manifest::Severity::Medium,
                        format!(
                            "{} has native methods in {} but appears in {} DEX files — possible obfuscation split",
                            class,
                            native_dexes.join(", "),
                            all_dexes.len()
                        ),
                    ));
                }
            }
        }

        findings
    }
}
