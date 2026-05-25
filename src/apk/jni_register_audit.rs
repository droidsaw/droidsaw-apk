//! Audit for JNI `RegisterNatives` dynamic-binding pattern.
//!
//! Surfaces ELF libraries that export `JNI_OnLoad` but no `Java_*`
//! symbols — a strong indicator the native interface is bound at
//! runtime via `RegisterNatives`, making the Java-side surface
//! invisible to static analysis. Detector-local helpers (if any
//! grow over time) belong in this file.
//!
//! Peeled from `apk/mod.rs` during the
//! the godfile-peel refactor stream.

impl super::Apk {
    /// Audit ELF libraries for JNI `RegisterNatives` dynamic-binding
    /// patterns. Returns an Info-severity finding per library that
    /// exports `JNI_OnLoad` without any `Java_*` symbols.
    pub fn audit_jni_register_natives(&self) -> Vec<crate::manifest::Finding> {
        let mut findings = Vec::new();

        for (lib_path, elf) in &self.elf_info {
            let has_jni_onload = elf.jni_exports.contains("JNI_OnLoad");
            let has_java_star = elf.jni_exports.iter().any(|s| s.starts_with("Java_"));

            if has_jni_onload && !has_java_star {
                findings.push(crate::manifest::Finding::new(
                    "JNI_REGISTER_NATIVES_SUSPECTED",
                    droidsaw_common::Layer::Apk,
                    crate::manifest::Severity::Info,
                    format!(
                        "{lib_path}: JNI_OnLoad exported; no Java_* exports detected. \
                         Dynamic JNI binding via RegisterNatives — \
                         Java-side interface is not statically visible."
                    ),
                ));
            }
        }

        findings
    }
}
