//! Audit: React Native with JSC / plain-JS `index.android.bundle`.
//!
//! Fires when the bundle exists but is NOT Hermes bytecode. One Info
//! finding for the non-Hermes shape itself; an optional Info
//! follow-up when the bundle's Shannon entropy suggests the JS has
//! been minified or obfuscated beyond what plain source code would
//! show.
//!
//! Peeled from `apk/mod.rs` during the
//! the godfile-peel refactor stream.

impl super::Apk {
    /// P0 — React Native with JSC / plain-JS `index.android.bundle`.
    /// Fires when the bundle exists but is NOT Hermes bytecode. One Info
    /// finding for the non-Hermes shape itself; an optional Info follow-up
    /// when the bundle's Shannon entropy suggests the JS has been minified
    /// or obfuscated beyond what plain source code would show.
    pub fn audit_jsc_bundle(&self) -> Vec<crate::manifest::Finding> {
        let mut findings = Vec::new();
        let Some(bundle) = self.jsc_bundle.as_ref() else {
            return findings;
        };

        findings.push(crate::manifest::Finding::new(
            "RN_NON_HERMES",
            droidsaw_common::Layer::Apk,
            crate::manifest::Severity::Info,
            format!(
                "React Native app ships a non-Hermes (JSC / plain-JS) index.android.bundle ({} bytes)",
                bundle.len()
            ),
        ));

        // Plain English source text lands around 4.0–5.5 bits/byte; a
        // minified / obfuscated JS blob climbs well past 6. The threshold
        // is intentionally loose — we only want to flag bundles that are
        // clearly not human-readable.
        let entropy = crate::entropy::shannon_entropy(bundle);
        if entropy > 6.0 {
            findings.push(crate::manifest::Finding::new(
                "RN_BUNDLE_OBFUSCATED",
                droidsaw_common::Layer::Apk,
                crate::manifest::Severity::Info,
                format!(
                    "JSC bundle entropy {:.2} bits/byte — minified or obfuscated",
                    entropy
                ),
            ));
        }

        findings
    }
}
