//! Audit for AAB (Android App Bundle) container shape.
//!
//! Emits an Info-severity `AAB_BUNDLE` finding when the parser
//! successfully decoded a protobuf manifest (i.e., the input is an
//! AAB rather than a plain APK). Bundle shape itself is not a
//! finding; this is provenance for downstream analysts.
//!
//! Peeled from `apk/mod.rs` during the
//! the godfile-peel refactor stream.

impl super::Apk {
    /// M.4 — Emit one `AAB_BUNDLE` (Info) finding when the loaded
    /// container is an Android App Bundle (decoded protobuf manifest
    /// present). Plain APKs emit zero findings.
    ///
    /// Also emits any [`crate::aab::AAB_LOSSY_ATTRIBUTE_NAME`] findings
    /// collected during protobuf manifest parsing — one per string field
    /// that contained non-UTF-8 bytes (parser-oracle desync with aapt2
    /// and the AOSP runtime). Well-formed AABs produce zero additional
    /// findings.
    pub fn audit_aab(&self) -> Vec<crate::manifest::Finding> {
        if self.manifest_tree.is_none() {
            return Vec::new();
        }
        let mut findings = vec![crate::manifest::Finding::new(
            "AAB_BUNDLE",
            droidsaw_common::Layer::Apk,
            crate::manifest::Severity::Info,
            format!(
                "Android App Bundle ({} DEX, manifest decoded from protobuf)",
                self.dex.len()
            ),
        )];
        findings.extend(self.aab_lossy_findings.iter().cloned());
        findings
    }
}
