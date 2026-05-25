//! Path-pattern classification for mobile-app asset formats.
//!
//! Mobile-app asset path conventions (Flutter NOTICES, Expo
//! content-addressable storage, glTF / Lottie / Microblink extensions)
//! are bundle-domain knowledge — the encyclopedia of "which path shape
//! identifies which asset" belongs in the bundle crate that ships
//! inside APKs, not in [`droidsaw_common`]. The cross-layer
//! [`AssetFormat`] enum stays in common (it's a Finding-payload type
//! consumed by the deferred `provenance-aware-suppression-layer`
//! stream); the **table** of path → format moves here.
//!
//! Mirrors the
//! "common hosts algorithms, bundles host instructions" rule.
//!
//! **Scope**: pattern-match only. No file-content I/O, no parsing.

use droidsaw_common::provenance::AssetFormat;

/// Classify a ZIP-entry path or filename into an [`AssetFormat`].
///
/// Pattern-match only — checks (in order):
/// 1. Hard-coded path equalities (Flutter `NOTICES.Z`).
/// 2. Expo content-addressable shape (`assets/<64-hex>/<uuid-shaped>`).
/// 3. Extension-based lookup ([`classify_extension`]).
///
/// Returns `None` for paths that don't match any known shape.
///
/// # Examples
///
/// ```
/// use droidsaw_apk::asset_format::classify_path;
/// use droidsaw_common::provenance::AssetFormat;
///
/// assert_eq!(classify_path("assets/models/figure.glb"), Some(AssetFormat::Glb));
/// assert_eq!(classify_path("assets/anim/intro.lava"), Some(AssetFormat::Lava));
/// assert_eq!(
///     classify_path("assets/abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789/abcd1234-ef56-7890-abcd-ef1234567890"),
///     Some(AssetFormat::ExpoContentAddressable),
/// );
/// assert_eq!(classify_path("foo/bar.unknownext"), None);
/// ```
#[must_use]
pub fn classify_path(path: &str) -> Option<AssetFormat> {
    // Hard-coded path equalities first (most specific).
    if path == "assets/flutter_assets/NOTICES.Z"
        || path.ends_with("/flutter_assets/NOTICES.Z")
    {
        return Some(AssetFormat::FlutterNotices);
    }

    // Expo content-addressable: `assets/<64-hex>/<uuid-shaped>`.
    let after_assets = path.strip_prefix("assets/").unwrap_or(path);
    if let Some(idx) = after_assets.find('/') {
        let head = after_assets.get(..idx).unwrap_or("");
        let tail = after_assets
            .get(idx.saturating_add(1)..)
            .unwrap_or("");
        if head.len() == 64
            && head.bytes().all(|b| b.is_ascii_hexdigit())
            && is_uuid_shaped(tail)
        {
            return Some(AssetFormat::ExpoContentAddressable);
        }
    }

    // Extension-based lookup.
    classify_extension(path)
}

/// Classify by file extension only.
///
/// Recognized:
/// - `.lava` → [`AssetFormat::Lava`]
/// - `.glb` / `.gltf` → [`AssetFormat::Glb`]
/// - `.rtttl` → [`AssetFormat::Rtttl`]
/// - `.usdc` / `.usdz` / `.fbx` → [`AssetFormat::Other`]
///
/// Pure pattern-match; no parsing.
///
/// # Examples
///
/// ```
/// use droidsaw_apk::asset_format::classify_extension;
/// use droidsaw_common::provenance::AssetFormat;
///
/// assert_eq!(classify_extension("foo/bar.glb"), Some(AssetFormat::Glb));
/// assert_eq!(classify_extension("anim.lava"), Some(AssetFormat::Lava));
/// assert_eq!(classify_extension("model.fbx"), Some(AssetFormat::Other));
/// assert_eq!(classify_extension("README"), None);
/// ```
#[must_use]
pub fn classify_extension(path: &str) -> Option<AssetFormat> {
    if !path.contains('.') {
        return None;
    }
    let ext = path.rsplit('.').next()?;
    match ext {
        "lava" => Some(AssetFormat::Lava),
        "glb" | "gltf" => Some(AssetFormat::Glb),
        "rtttl" => Some(AssetFormat::Rtttl),
        "usdc" | "usdz" | "fbx" => Some(AssetFormat::Other),
        _ => None,
    }
}

/// Shape-check a UUID-like string. Accepts canonical 8-4-4-4-12 hex
/// with `-` separators OR a 32-hex run with no separators (Expo's
/// observed asset-key shape varies).
fn is_uuid_shaped(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() == 36
        && bytes.get(8) == Some(&b'-')
        && bytes.get(13) == Some(&b'-')
        && bytes.get(18) == Some(&b'-')
        && bytes.get(23) == Some(&b'-')
    {
        return s
            .bytes()
            .all(|b| b == b'-' || b.is_ascii_hexdigit());
    }
    if bytes.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flutter_notices_match_at_root() {
        assert_eq!(
            classify_path("assets/flutter_assets/NOTICES.Z"),
            Some(AssetFormat::FlutterNotices),
        );
    }

    #[test]
    fn flutter_notices_match_nested() {
        assert_eq!(
            classify_path("base/flutter_assets/NOTICES.Z"),
            Some(AssetFormat::FlutterNotices),
        );
    }

    #[test]
    fn expo_content_addressable_with_canonical_uuid() {
        let path = "assets/abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789/12345678-1234-1234-1234-123456789012";
        assert_eq!(classify_path(path), Some(AssetFormat::ExpoContentAddressable));
    }

    #[test]
    fn expo_content_addressable_with_32hex_uuid() {
        let path = "assets/abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789/abcdef0123456789abcdef0123456789";
        assert_eq!(classify_path(path), Some(AssetFormat::ExpoContentAddressable));
    }

    #[test]
    fn expo_content_addressable_rejects_short_hash() {
        let path = "assets/short/12345678-1234-1234-1234-123456789012";
        assert_eq!(classify_path(path), None);
    }

    #[test]
    fn extension_glb() {
        assert_eq!(classify_extension("foo/bar.glb"), Some(AssetFormat::Glb));
    }

    #[test]
    fn extension_gltf_maps_to_glb() {
        assert_eq!(classify_extension("foo.gltf"), Some(AssetFormat::Glb));
    }

    #[test]
    fn extension_lava() {
        assert_eq!(classify_extension("anim.lava"), Some(AssetFormat::Lava));
    }

    #[test]
    fn extension_rtttl() {
        assert_eq!(classify_extension("ring.rtttl"), Some(AssetFormat::Rtttl));
    }

    #[test]
    fn extension_usdz_maps_to_other() {
        assert_eq!(classify_extension("model.usdz"), Some(AssetFormat::Other));
    }

    #[test]
    fn extension_fbx_maps_to_other() {
        assert_eq!(classify_extension("model.fbx"), Some(AssetFormat::Other));
    }

    #[test]
    fn extension_unknown_returns_none() {
        assert_eq!(classify_extension("foo.unknown"), None);
    }

    #[test]
    fn extensionless_returns_none() {
        assert_eq!(classify_extension("README"), None);
    }

    #[test]
    fn classify_path_falls_through_to_extension() {
        assert_eq!(
            classify_path("assets/anim/intro.lava"),
            Some(AssetFormat::Lava),
        );
    }

    #[test]
    fn classify_path_unknown_returns_none() {
        assert_eq!(classify_path("assets/anim/intro"), None);
    }

    #[test]
    fn is_uuid_shaped_canonical_36() {
        assert!(is_uuid_shaped("12345678-1234-1234-1234-123456789012"));
    }

    #[test]
    fn is_uuid_shaped_32hex_run() {
        assert!(is_uuid_shaped("abcdef0123456789abcdef0123456789"));
    }

    #[test]
    fn is_uuid_shaped_rejects_non_hex_in_canonical() {
        assert!(!is_uuid_shaped("12345678-1234-1234-1234-12345678zzzz"));
    }
}
