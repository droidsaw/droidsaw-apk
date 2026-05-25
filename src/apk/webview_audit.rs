//! Audit for packaged-WebView (Cordova / Capacitor / Ionic) assets.
//!
//! Two findings shapes:
//!   - `WEBVIEW_PACKAGED_APP` (Info) — fires when `assets/www/`
//!     contains any captured `.js` / `.html` / `.json`. Surfaces the
//!     packaging-platform shape itself.
//!   - `WEBVIEW_HIGH_ENTROPY_ASSET` (Info) — per-asset, fires when
//!     Shannon entropy > 7.0 on a ≥1 KiB bundle (packer / crypto
//!     territory; plain-text JS lands ~4.5–6.0 bits/byte).
//!
//! No keyword matching — keyword/credential scanning is external
//! tooling's job. This detector surfaces SHAPE only.
//!
//! Peeled from `apk/mod.rs` during the
//! the godfile-peel refactor stream.

impl super::Apk {
    /// Surface packaged-WebView (Cordova/Capacitor/Ionic) shape + per-asset
    /// entropy. Emits a `WEBVIEW_PACKAGED_APP` (Info) summary finding when
    /// `assets/www/` carries any captured `.js` / `.html` / `.json`, plus
    /// per-asset `WEBVIEW_HIGH_ENTROPY_ASSET` findings for bundles whose
    /// Shannon entropy suggests the JS has been obfuscated beyond what
    /// minification alone produces. No keyword matching — that's external
    /// tooling's job.
    pub fn audit_webview_assets(&self) -> Vec<crate::manifest::Finding> {
        let mut findings = Vec::new();
        if self.webview_assets.is_empty() {
            return findings;
        }

        let total_bytes: usize = self.webview_assets.values().map(|v| v.len()).sum();
        findings.push(crate::manifest::Finding::new(
            "WEBVIEW_PACKAGED_APP",
            droidsaw_common::Layer::Apk,
            crate::manifest::Severity::Info,
            format!(
                "Cordova/Capacitor/Ionic: {} webview asset(s) under assets/www/ ({} bytes total)",
                self.webview_assets.len(),
                total_bytes
            ),
        ));

        // Plain-text JS / HTML / JSON lands around 4.0–5.5 bits/byte;
        // minified JS climbs to ~6. Anything above 7.0 is packer / crypto
        // territory and worth a hand-off to trufflehog / semgrep.
        for (path, bytes) in &self.webview_assets {
            if bytes.len() < 1024 {
                continue;
            }
            let entropy = crate::entropy::shannon_entropy(bytes);
            if entropy > 7.0 {
                findings.push(crate::manifest::Finding::new(
                    "WEBVIEW_HIGH_ENTROPY_ASSET",
                    droidsaw_common::Layer::Apk,
                    crate::manifest::Severity::Info,
                    format!(
                        "'{}' ({} bytes) webview asset entropy {:.2} — packed or obfuscated",
                        path,
                        bytes.len(),
                        entropy
                    ),
                ));
            }
        }

        findings
    }
}
