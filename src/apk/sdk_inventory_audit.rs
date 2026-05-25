//! Audit driver for the SDK inventory accumulator.
//!
//! Delegates per-marker rendering to `crate::sdk_inventory::to_finding`,
//! enriching with `meta_inf_versions` where available. The detector
//! itself is a thin map/collect over `self.sdk_inventory`; the
//! per-marker rendering logic lives in `crate::sdk_inventory`.
//!
//! Peeled from `apk/mod.rs` during the
//! the godfile-peel refactor stream.

impl super::Apk {
    /// M.5 — Emit one `SDK_DETECTED` (Info) finding per entry in
    /// `self.sdk_inventory`. Optional version enrichment from
    /// `self.meta_inf_versions` is included when a matching
    /// `META-INF/<group>_<artifact>.version` file was captured at parse
    /// time. An APK with zero SDK markers emits zero findings.
    pub fn audit_sdk_inventory(&self) -> Vec<crate::manifest::Finding> {
        self.sdk_inventory
            .iter()
            .map(|marker| {
                crate::sdk_inventory::to_finding(marker, &self.meta_inf_versions)
            })
            .collect()
    }
}
