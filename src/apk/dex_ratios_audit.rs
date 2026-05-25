//! Audit for DEX class/method ratios indicating obfuscation patterns.
//!
//! Two findings shapes:
//!   - `DEX_ABNORMAL_RATIO` (Medium) — `method_ids_count / class_defs_count > 50`
//!     fires on obfuscators that flatten classes into mega-classes.
//!   - `DEX_LOW_STRING_RATIO` (Medium) — `string_ids_count / method_ids_count`
//!     below the threshold `DEX_LOW_STRING_RATIO_THRESHOLD`. Fires on string
//!     encryption patterns where literal strings are replaced by
//!     runtime-decrypted blobs.
//!
//! Peeled from `apk/mod.rs` during the
//! the godfile-peel refactor stream.

use super::{DEX_LOW_STRING_RATIO_MIN_METHOD_COUNT, DEX_LOW_STRING_RATIO_THRESHOLD};

impl super::Apk {
    /// Audit DEX files for abnormal class/method ratios indicating obfuscation.
    pub fn audit_dex_ratios(&self) -> Vec<crate::manifest::Finding> {
        let mut findings = Vec::new();

        for dex in &self.dex {
            let stats = match dex.stats {
                Some(s) => s,
                None => continue,
            };
            if stats.class_defs_count == 0 {
                continue;
            }

            let ratio = f64::from(stats.method_ids_count) / f64::from(stats.class_defs_count);

            // Normal apps: 5-15 methods per class. Obfuscators that flatten
            // classes into mega-classes push this above 50.
            if ratio > 50.0 {
                findings.push(crate::manifest::Finding::new(
                    "DEX_ABNORMAL_RATIO",
                    droidsaw_common::Layer::Apk,
                    crate::manifest::Severity::Medium,
                    format!(
                        "{}: {:.0} methods/class ({} methods, {} classes) — possible obfuscation",
                        dex.name, ratio, stats.method_ids_count, stats.class_defs_count
                    ),
                ));
            }

            // Very low string count relative to methods suggests string
            // encryption. See `DEX_LOW_STRING_RATIO_THRESHOLD` doc-comment
            // for calibration details.
            if stats.method_ids_count > DEX_LOW_STRING_RATIO_MIN_METHOD_COUNT
                && stats.string_ids_count > 0
            {
                let str_ratio = f64::from(stats.string_ids_count) / f64::from(stats.method_ids_count);
                if str_ratio < DEX_LOW_STRING_RATIO_THRESHOLD {
                    findings.push(crate::manifest::Finding::new(
                        "DEX_LOW_STRING_RATIO",
                        droidsaw_common::Layer::Apk,
                        crate::manifest::Severity::Medium,
                        format!(
                            "{}: {:.2} strings/method ({} strings, {} methods, threshold {:.2}) — possible string encryption",
                            dex.name,
                            str_ratio,
                            stats.string_ids_count,
                            stats.method_ids_count,
                            DEX_LOW_STRING_RATIO_THRESHOLD,
                        ),
                    ));
                }
            }
        }

        findings
    }
}
