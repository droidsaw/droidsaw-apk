//! File / path classifier predicates that route ZIP entries and entire
//! containers through the appropriate APK / AAB / XAPK / RN bundle code
//! path. Each helper is a pure predicate over path strings or magic bytes
//! — no side effects, no parser state.

use std::path::Path;

/// Detect whether a file is an XAPK (ZIP-of-APKs wrapper, as distributed by
/// ApkPure and similar mirrors). Accepts the file if:
///
/// - The file extension is `.xapk`, **or**
/// - The file parses as a ZIP containing a top-level `manifest.json` entry
///   **and** at least one top-level `*.apk` entry.
///
/// Non-ZIP files and plain APKs return `Ok(false)`. I/O errors propagate.
pub(super) fn is_xapk(path: &Path) -> anyhow::Result<bool> {
    if path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.eq_ignore_ascii_case("xapk"))
        .unwrap_or(false)
    {
        return Ok(true);
    }
    // Cheap shape check: open as ZIP and look for manifest.json + *.apk.
    let Ok(file) = std::fs::File::open(path) else {
        return Ok(false);
    };
    let Ok(mut archive) = zip::ZipArchive::new(file) else {
        return Ok(false);
    };
    let mut has_manifest_json = false;
    let mut has_apk = false;
    for i in 0..archive.len() {
        let Ok(entry) = archive.by_index(i) else {
            continue;
        };
        let name = entry.name();
        if name.contains('/') {
            continue;
        }
        if name == "manifest.json" {
            has_manifest_json = true;
        }
        if name.to_lowercase().ends_with(".apk") {
            has_apk = true;
        }
        if has_manifest_json && has_apk {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Detect Android App Bundle (`.aab`) containers.
///
/// Accepts if the extension is `.aab` OR the ZIP has a top-level
/// `BundleConfig.pb` entry. Plain APKs and other ZIPs return `Ok(false)`.
pub(super) fn is_aab(path: &Path) -> anyhow::Result<bool> {
    if path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.eq_ignore_ascii_case("aab"))
        .unwrap_or(false)
    {
        return Ok(true);
    }
    let Ok(file) = std::fs::File::open(path) else {
        return Ok(false);
    };
    let Ok(mut archive) = zip::ZipArchive::new(file) else {
        return Ok(false);
    };
    for i in 0..archive.len() {
        let Ok(entry) = archive.by_index(i) else {
            continue;
        };
        if entry.name() == "BundleConfig.pb" {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether a zip-entry path is a candidate React Native bundle by
/// extension. Mirrors the broader `.bundle` / `.hbc` patterns already
/// recognized by [`is_expected_high_entropy`] so the loader's
/// `apk.hbc`-population path agrees with the audit-side asset scanner
/// (per `mcp-loader-detection-symmetry`).
///
/// Restricted to direct children of `assets/` (no nested
/// `assets/sub/...` paths) to avoid false matches on splits or vendor
/// blobs that happen to share an extension.
///
/// The HERMES_MAGIC check at the call site remains the load-bearing
/// gauge — this predicate widens the candidate pool, but only
/// magic-matching entries land in `apk.hbc`.
pub(super) fn is_react_native_bundle_extension(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("assets/") else {
        return false;
    };
    if rest.contains('/') {
        return false;
    }
    let lower = rest.to_lowercase();
    lower.ends_with(".bundle") || lower.ends_with(".hbc")
}

/// Whether a path matches a known-benign shape that the entropy
/// classifier mis-identifies as a packer payload (low-entropy header,
/// high-entropy body at offset N). These are *not* general high-entropy
/// formats — `is_expected_high_entropy` already covers compressed
/// bundles, ML models, certificates, etc. This list is reserved for
/// path patterns whose internal layout coincidentally matches a packer
/// stub but whose origin is a documented file format or a stable
/// upstream test corpus.
///
/// Current calibration corpus (21-app batch):
///
/// - **Airbnb Lava** (`assets/.../*.lava`) — Airbnb's Lottie-shaped
///   animation format. Header carries format metadata at low entropy;
///   compressed payload follows. Confirmed FP on the Airbnb 6-APK core
///   batch.
/// - **BouncyCastle Picnic post-quantum test vectors**
///   (`org/bouncycastle/pqc/crypto/picnic/lowmcL{1,3,5}.bin.properties`)
///   — deterministic NIST-spec test data shipped through Cardinal
///   Commerce 3DS SDK. The `.bin.properties` extension hides a binary
///   blob (LowMC LFSR vectors) inside a resource named for a Java
///   `.properties` file. Confirmed FP across multiple consumers of the
///   3DS SDK in the 21-app extended batch.
///
/// **R5:** A future provenance-aware-suppression layer (pre-detector
/// gate + `AssetFormat` enum with `Lava`, `BouncyCastlePqcTest`) will
/// absorb this allowlist; this predicate is the detector-local interim.
///
/// Path-only test — no slice indexing, no allocation beyond
/// `to_lowercase` for the extension check (bounded by input length).
pub(super) fn is_known_benign_packed_payload_shape(path: &str) -> bool {
    // Airbnb Lava animation files. Match anywhere under the asset path
    // (typically `assets/animations/*.lava` but the exact subdirectory
    // varies across Airbnb's bundle layout). Lowercase the extension
    // check to absorb upstream casing drift.
    let lower = path.to_lowercase();
    if lower.ends_with(".lava") {
        return true;
    }

    // BouncyCastle Picnic post-quantum test vectors. The path is stable
    // (NIST spec defines the parameter sets `L1` / `L3` / `L5`) and the
    // `.bin.properties` suffix is the literal upstream filename.
    // Using path-prefix to anchor on the namespace — avoids matching
    // unrelated `.properties` files elsewhere in the APK.
    if path.starts_with("org/bouncycastle/pqc/crypto/picnic/") && lower.ends_with(".bin.properties")
    {
        return true;
    }

    false
}

/// Whether a zip-entry path matches Expo's content-addressable asset
/// shape: `assets/<sha256-hex-64>/<uuid-hex-with-dashes>`. Expo bundles
/// key application assets by content hash + a per-instance UUID, so a
/// directory of files keyed `assets/2797639a44ed7408…/3930f676-7171-…`
/// is normal application content, not encrypted output.
///
/// The predicate is detector-local (Expo-specific knowledge consumed
/// only by `audit_asset_entropy`) per `provenance-aware-suppression-layer`
/// R5 carve-out: the umbrella owns *cross-detector* provenance classes,
/// and the Expo content-addressable shape is intrinsic to one detector's
/// path interpretation, not a class signal that other detectors would
/// reuse.
///
/// Shape constraints:
/// - First segment exactly `assets/`.
/// - Middle segment exactly 64 lowercase hex chars (sha256).
/// - Trailing segment composed of lowercase hex + `-` (UUID-like). At
///   least one char.
/// - No further nested segments.
pub(super) fn is_expo_content_addressable_asset(path: &str) -> bool {
    let Some(rest) = path.strip_prefix("assets/") else {
        return false;
    };
    let Some((hash_seg, tail_seg)) = rest.split_once('/') else {
        return false;
    };
    if tail_seg.contains('/') {
        return false;
    }
    if hash_seg.len() != 64 {
        return false;
    }
    if !hash_seg
        .bytes()
        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return false;
    }
    if tail_seg.is_empty() {
        return false;
    }
    tail_seg
        .bytes()
        .all(|b| (b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) || b == b'-')
}

/// Whether a zip-entry path is a known SDK-vendor's by-design encrypted
/// asset. Returns `Some(vendor_label)` if matched, `None` otherwise. The
/// audit routes matches to `SDK_ENCRYPTED_ASSET` at `Info` severity (the
/// app team cannot remediate vendor-internal encryption; the
/// `ENCRYPTED_ASSET` High-severity classification is noise on these
/// paths).
///
/// Field-corpus evidence per entry — each path prefix was observed
/// firing `ENCRYPTED_ASSET` on real-world APKs containing the named SDK,
/// and was confirmed by inspecting the SDK's published asset layout:
///
/// - `assets/com/apiguard3/internal/<sha-prefix>` — F5 Shape APIGuard3
/// - `assets/com/appsflyer/internal/<sha-prefix>` — AppsFlyer SDK
/// - `assets/com/fingerprintjs/android/fpjs_pro_internal/<sha-prefix>` — FingerprintJS Pro
/// - `assets/barcode_<name>_default_model` — barcode-scanning ML model packs
/// - `assets/flutter_assets/NOTICES.Z` — Flutter (gzipped notices; high
///   entropy from compression, not encryption)
///
/// **Microblink BlinkID `.rtttl` model files NOT covered here.** The
/// `.rtttl` extension can appear in non-Microblink apps, so path alone
/// is insufficient — Microblink suppression requires DEX-class
/// co-location with `com.microblink.*` and is deferred to a follow-up
/// sub-stream (the `audit_asset_entropy` consumer would need DEX class
/// access, which the current asset-only signature doesn't carry).
///
/// Path-only test; no allocation beyond `to_lowercase` for the suffix
/// match on `NOTICES.Z`.
pub(super) fn is_sdk_vendor_encrypted_asset(path: &str) -> Option<&'static str> {
    // Path-prefix patterns (case-sensitive — these vendors emit
    // canonical lowercase paths).
    const PREFIXES: &[(&str, &str)] = &[
        ("assets/com/apiguard3/internal/", "F5 Shape APIGuard3"),
        ("assets/com/appsflyer/internal/", "AppsFlyer"),
        (
            "assets/com/fingerprintjs/android/fpjs_pro_internal/",
            "FingerprintJS Pro",
        ),
    ];
    for &(prefix, label) in PREFIXES {
        if path.starts_with(prefix) {
            return Some(label);
        }
    }
    // Barcode-scanning ML model packs: `assets/barcode_<vendor>_default_model[.<ext>]`.
    if path.starts_with("assets/barcode_") && path.contains("_default_model") {
        return Some("Barcode-scanning SDK");
    }
    // Flutter gzipped notices file — fixed path.
    if path == "assets/flutter_assets/NOTICES.Z" {
        return Some("Flutter");
    }
    None
}

/// Whether a file path is expected to have high entropy (compiled/binary content).
/// These are not suspicious even at entropy > 7.8.
pub(super) fn is_expected_high_entropy(path: &str) -> bool {
    let lower = path.to_lowercase();
    // Compiled code / bytecode
    lower.ends_with(".bundle") // Hermes bytecode bundles
        || lower.ends_with(".hbc")
        || lower.ends_with(".dex")
        // ML models
        || lower.ends_with(".tflite")
        || lower.ends_with(".onnx")
        || lower.ends_with(".mnn")
        || lower.ends_with(".pt")
        // Compiled resources / serialized data
        || lower.ends_with(".protobuf")
        || lower.ends_with(".flatbuf")
        || lower.ends_with(".sqlite")
        || lower.ends_with(".db")
        || lower.ends_with(".realm")
        // Certificates / keystores
        || lower.ends_with(".bks")
        || lower.ends_with(".p12")
        || lower.ends_with(".pfx")
        || lower.ends_with(".cer")
        || lower.ends_with(".crt")
        || lower.ends_with(".pem")
        // Compressed archives (should be filtered by extension already but belt-and-suspenders)
        || lower.ends_with(".tar")
        || lower.ends_with(".xz")
        // Misc binary formats
        || lower.ends_with(".wasm")
        || lower.ends_with(".dylib")
        || lower.contains("index.android.bundle")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sdk_vendor_encrypted_asset_apiguard3() {
        assert_eq!(
            is_sdk_vendor_encrypted_asset(
                "assets/com/apiguard3/internal/abc123def456"
            ),
            Some("F5 Shape APIGuard3")
        );
    }

    #[test]
    fn sdk_vendor_encrypted_asset_appsflyer() {
        assert_eq!(
            is_sdk_vendor_encrypted_asset("assets/com/appsflyer/internal/abcd1234"),
            Some("AppsFlyer")
        );
    }

    #[test]
    fn sdk_vendor_encrypted_asset_fingerprintjs() {
        assert_eq!(
            is_sdk_vendor_encrypted_asset(
                "assets/com/fingerprintjs/android/fpjs_pro_internal/payload"
            ),
            Some("FingerprintJS Pro")
        );
    }

    #[test]
    fn sdk_vendor_encrypted_asset_barcode_model() {
        assert_eq!(
            is_sdk_vendor_encrypted_asset("assets/barcode_zxing_default_model"),
            Some("Barcode-scanning SDK")
        );
        assert_eq!(
            is_sdk_vendor_encrypted_asset("assets/barcode_mlkit_default_model.bin"),
            Some("Barcode-scanning SDK")
        );
    }

    #[test]
    fn sdk_vendor_encrypted_asset_flutter_notices() {
        assert_eq!(
            is_sdk_vendor_encrypted_asset("assets/flutter_assets/NOTICES.Z"),
            Some("Flutter")
        );
    }

    #[test]
    fn sdk_vendor_encrypted_asset_non_matches() {
        // Unrelated paths must NOT match — verifies we don't over-suppress.
        assert_eq!(is_sdk_vendor_encrypted_asset("assets/foo/bar"), None);
        assert_eq!(is_sdk_vendor_encrypted_asset("res/raw/encrypted.bin"), None);
        // Almost-match: barcode without `_default_model`
        assert_eq!(is_sdk_vendor_encrypted_asset("assets/barcode_init.txt"), None);
        // Almost-match: appsflyer path NOT under internal/
        assert_eq!(is_sdk_vendor_encrypted_asset("assets/com/appsflyer/keys.json"), None);
        // Flutter notices but at a non-canonical path
        assert_eq!(is_sdk_vendor_encrypted_asset("NOTICES.Z"), None);
    }
}
