//! Audit non-standard assets for high entropy (potential packed
//! / encrypted payloads).
//!
//! Uses pre-computed entropy profiles from the initial parse pass
//! (no ZIP re-open). Emits findings for assets whose entropy
//! suggests compression / encryption / packed payloads that don't
//! match known-benign asset shapes.
//!
//! Detector composes per-asset gates from the
//! `super::classifier` (allowlist predicates) and
//! `super::entropy_detect` (compressor + format detector) siblings.
//!
//! Peeled from `apk/mod.rs` during the
//! the godfile-peel refactor stream.

use super::classifier::{
    is_expected_high_entropy, is_expo_content_addressable_asset,
    is_known_benign_packed_payload_shape, is_sdk_vendor_encrypted_asset,
};
use super::entropy_detect::{detect_compressor, detect_known_high_entropy_format};

impl super::Apk {
    /// Audit non-standard assets for high entropy (potential packed/encrypted payloads).
    /// Uses pre-computed entropy profiles from the initial parse (no ZIP re-open).
    pub fn audit_asset_entropy(&self) -> Vec<crate::manifest::Finding> {
        let mut findings = Vec::new();

        for asset in &self.asset_entropy {
            if asset.entropy <= 7.8
                && asset.pattern != crate::entropy::EntropyPattern::PackedPayload
            {
                continue;
            }

            // Skip assets where high entropy is expected based on content type
            let base_name = asset.name.rsplit(':').next().unwrap_or(&asset.name);
            if is_expected_high_entropy(base_name)
                && asset.pattern != crate::entropy::EntropyPattern::PackedPayload
            {
                continue;
            }

            // Magic-byte gate: already-compressed media / font / container
            // formats whose payload entropy is uniform-high *by virtue of
            // the container's own compression*, not encryption. R8's
            // resource minifier strips file extensions on minified
            // resources (Dunkin' v11.21.0.381 → 247 distinct short-named
            // PNG / WebP files like `n`, `m`, `bD` with no extension), so
            // the suffix-driven `is_expected_high_entropy` allowlist
            // misses them. The header-bytes gate inspects actual content
            // and is robust to extension stripping. Detector-local per R5
            // (signal source = asset bytes, not cross-detector
            // provenance) and orthogonal to the `is_expo_content_addressable_asset`
            // path-shape gate below (different mechanism, different
            // invariants).
            //
            // Skip applies to plain Encrypted / High-entropy classifications;
            // PackedPayload retains its own filter chain (a packer-stub
            // shape with a media-magic header is still a PackedPayload
            // signal worth surfacing — the existing
            // `is_known_benign_packed_payload_shape` predicate handles
            // those FPs explicitly).
            if asset.pattern != crate::entropy::EntropyPattern::PackedPayload
                && detect_known_high_entropy_format(&asset.header).is_some()
            {
                continue;
            }

            // FP-suppression: known-benign asset shapes that trip the
            // PackedPayload classifier (low-entropy header + high-entropy
            // payload at offset N) but are not packer output. Path-pattern
            // allowlist; see `is_known_benign_packed_payload_shape` for the
            // current calibration corpus (Airbnb `.lava` animations,
            // BouncyCastle Picnic post-quantum test vectors).
            //
            // The provenance-aware-suppression umbrella will absorb this
            // suppression as a pre-detector gate; this predicate then
            // becomes a thin wrapper over `Provenance::Asset { Lava |
            // BouncyCastlePqcTest }`. R5-mitigation: detector-local because
            // the suppression knob is path-pattern-specific to the
            // PACKED_ASSET heuristic's FP set, not cross-detector provenance.
            if asset.pattern == crate::entropy::EntropyPattern::PackedPayload
                && is_known_benign_packed_payload_shape(base_name)
            {
                continue;
            }
            // SDK-vendor by-design encrypted asset suppression. Vendor
            // SDKs (F5 APIGuard3, AppsFlyer, FingerprintJS Pro,
            // barcode-scanning ML model packs, Flutter NOTICES.Z) ship
            // assets that are by design high-entropy because the SDK
            // vendor encrypts / packs / gzips them. The app team
            // cannot remediate vendor-internal encryption, so the
            // High-severity `ENCRYPTED_ASSET` classification is pure
            // noise. SDK-vendor allowlist: route to
            // `SDK_ENCRYPTED_ASSET` at Info severity with the SDK
            // vendor named in the detail. Path-pattern match on
            // the full `asset.name` (which includes the zip-entry
            // path), not on the base-name (vendor prefixes are path-
            // anchored). Detector-local; suppression logic may be refined
            // in future versions.
            let sdk_vendor = is_sdk_vendor_encrypted_asset(&asset.name);

            // Expo content-addressable asset suppression. Expo bundles
            // key application assets by content-hash directory + UUID
            // filename (`assets/<sha256>/<uuid>`); the resulting paths
            // are intrinsically high-entropy *path strings* over
            // hash-keyed *content*, not encrypted output. Detector-local
            // path-pattern allowlist for the Expo content-addressable
            // shape (Expo shape is detector-specific knowledge, not a
            // cross-detector
            // provenance class — `provenance-aware-suppression-layer`
            // owns the latter and explicitly references this detector
            // gate as #4 in its plan). Emit Info-severity
            // `EXPO_CONTENT_ADDRESSABLE_ASSET` so analysts can see the
            // recognition decision rather than a silent skip — symmetric
            // with the `COMPRESSED_ASSET` corroborator branch below.
            let expo_addressable = is_expo_content_addressable_asset(base_name);

            // TD-10: structural corroborator. If the asset begins with a
            // known compression-format magic, high entropy is explained by
            // the compressor — downgrade to Info and rename the finding so
            // analysts can cleanly distinguish "compressed bundle" from
            // "genuinely encrypted blob". Only applies to the plain
            // high-entropy path; Encrypted / PackedPayload classifications
            // already carry their own meaning and should not be rewritten.
            let compressor = detect_compressor(&asset.header);
            let corroborator = compressor.filter(|_| {
                !expo_addressable
                    && sdk_vendor.is_none()
                    && asset.pattern != crate::entropy::EntropyPattern::Encrypted
                    && asset.pattern != crate::entropy::EntropyPattern::PackedPayload
            });
            let corroborated = corroborator.is_some();

            let detail = if let Some(vendor) = sdk_vendor {
                format!(
                    "'{}' ({} bytes) high entropy ({:.2}) — {} SDK by-design encrypted asset; not actionable",
                    asset.name, asset.size, asset.entropy, vendor
                )
            } else if expo_addressable {
                format!(
                    "'{}' ({} bytes) high entropy ({:.2}) — Expo content-addressable asset (sha256 + UUID); not encrypted output",
                    asset.name, asset.size, asset.entropy
                )
            } else if let Some(corr) = corroborator {
                format!(
                    "'{}' ({} bytes) high entropy ({:.2}) — {} compressed payload (magic matched)",
                    asset.name, asset.size, asset.entropy, corr
                )
            } else {
                match asset.pattern {
                    crate::entropy::EntropyPattern::Encrypted => format!(
                        "'{}' ({} bytes) uniform high entropy ({:.2}) — likely encrypted",
                        asset.name, asset.size, asset.entropy
                    ),
                    crate::entropy::EntropyPattern::PackedPayload => format!(
                        "'{}' ({} bytes) packer stub detected — low entropy header, high entropy payload at offset {}",
                        asset.name,
                        asset.size,
                        asset.transition_offset.unwrap_or(0)
                    ),
                    _ => format!(
                        "'{}' ({} bytes) high entropy ({:.2}) — {}",
                        asset.name,
                        asset.size,
                        asset.entropy,
                        asset.pattern.label()
                    ),
                }
            };

            let id = if sdk_vendor.is_some() {
                "SDK_ENCRYPTED_ASSET"
            } else if expo_addressable {
                "EXPO_CONTENT_ADDRESSABLE_ASSET"
            } else if corroborated {
                "COMPRESSED_ASSET"
            } else {
                match asset.pattern {
                    crate::entropy::EntropyPattern::Encrypted => "ENCRYPTED_ASSET",
                    crate::entropy::EntropyPattern::PackedPayload => "PACKED_ASSET",
                    _ => "HIGH_ENTROPY_ASSET",
                }
            };

            let severity = if sdk_vendor.is_some() || expo_addressable || corroborated {
                crate::manifest::Severity::Info
            } else {
                crate::manifest::Severity::High
            };

            findings.push(crate::manifest::Finding::new(
                id,
                droidsaw_common::Layer::Apk,
                severity,
                detail,
            ));
        }

        findings
    }
}
