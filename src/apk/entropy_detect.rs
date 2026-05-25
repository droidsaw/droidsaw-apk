//! Entropy-based asset classifiers and compressor magic-byte detection.
//! Used by the APK parser to label non-standard high-entropy assets
//! and corroborate packer-vs-benign-compressed payload distinctions.

/// Pre-computed entropy analysis for a non-standard asset.
#[derive(Debug)]
pub struct AssetEntropy {
    pub name: String,
    pub size: usize,
    pub entropy: f32,
    pub pattern: crate::entropy::EntropyPattern,
    /// Block index where low→high entropy transition occurs (packer stub detection)
    pub transition_offset: Option<usize>,
    /// First 16 bytes of the asset, for TD-10 compression-magic
    /// corroboration ([`detect_compressor`]) and the extensionless-media
    /// magic-byte gate ([`detect_known_high_entropy_format`]). 16 bytes
    /// is the minimum width that covers every magic in the gate's table —
    /// notably WebP needs `WEBP` at offset 8-11 and MP4 needs `ftyp` at
    /// offset 4-7. Widening from 8 → 16 bytes adds 8 bytes per
    /// already-flagged asset; the collection is bounded by the entropy
    /// 7.8 threshold to a small fraction of total entries.
    pub header: [u8; 16],
}

/// Detect a known compression format from the leading bytes of an asset.
/// When this returns `Some`, a high-entropy asset is almost certainly just
/// a compressed blob (Flutter AOT, asset bundle) rather than an encrypted
/// or packer-generated payload.
pub fn detect_compressor(header: &[u8]) -> Option<&'static str> {
    if header.starts_with(&[0x1f, 0x8b]) {
        return Some("gzip");
    }
    if header.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        return Some("zstd");
    }
    if header.starts_with(&[0x04, 0x22, 0x4d, 0x18]) {
        return Some("lz4");
    }
    if header.starts_with(&[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]) {
        return Some("xz");
    }
    if header.starts_with(&[0x50, 0x4b, 0x03, 0x04]) {
        return Some("zip");
    }
    if header.starts_with(&[0x42, 0x5a, 0x68]) {
        return Some("bzip2");
    }
    None
}

/// Detect a known already-compressed media or font format from the
/// leading bytes of an asset. When this returns `Some`, a high-entropy
/// asset is genuine compressed media content (PNG / JPEG / OGG / ...)
/// whose payload bytes are uniform-distributed by virtue of the
/// container's own compression — *not* encrypted output.
///
/// This predicate exists because R8's resource minifier strips file
/// extensions on minified resources (Dunkin' v11.21.0.381 ships 1296
/// short-named files like `n`, `m`, `bD` with no `.png` / `.webp`
/// suffix), so the suffix-driven private `is_expected_high_entropy` allowlist
/// cannot recognize them. The magic-byte gate inspects the actual
/// content bytes and is therefore robust to extension stripping.
///
/// Detector-local justification (R5): the signal source is the asset's
/// own header bytes, not cross-detector provenance metadata. Magic-byte
/// content classification is intrinsic to one detector's payload
/// interpretation. The umbrella `provenance-aware-suppression-layer`
/// owns *cross-detector* provenance classes (SDK-vendor path prefixes,
/// signer-cert organization); this gate is a sibling of
/// [`detect_compressor`], not part of that umbrella.
///
/// Format coverage:
/// - **Image**: PNG, JPEG, GIF (87a/89a), WebP (RIFF/WEBP).
/// - **Audio**: OGG, FLAC.
/// - **Font**: TTF (`00 01 00 00`), OTF (`OTTO`), WOFF, WOFF2.
/// - **Video / container**: MP4 / 3GP / MOV (any `ftyp` brand at offset 4).
///
/// Magic offsets are explicit so an adversarial header that *contains*
/// these bytes at a non-anchored offset still emits — only the
/// canonical container-anchored signature suppresses.
///
/// Pure function over `header: &[u8]`. No allocation, no slice indexing
/// (all checks via `starts_with` or `get(..)`-bounded comparison). Safe
/// on any-length input including the empty slice.
pub fn detect_known_high_entropy_format(header: &[u8]) -> Option<&'static str> {
    // PNG: `89 50 4e 47 0d 0a 1a 0a` — full 8-byte signature.
    if header.starts_with(&[0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]) {
        return Some("png");
    }
    // JPEG: `ff d8 ff` — start-of-image marker; 4th byte is the next
    // segment marker (e0 = JFIF, e1 = EXIF, db = quant table, ...).
    if header.starts_with(&[0xff, 0xd8, 0xff]) {
        return Some("jpeg");
    }
    // GIF: `GIF87a` or `GIF89a` — 6-byte version-tagged signature.
    if header.starts_with(b"GIF87a") || header.starts_with(b"GIF89a") {
        return Some("gif");
    }
    // WebP: `RIFF` at offset 0, file-size u32, `WEBP` at offset 8.
    // The size field varies per file, so check anchors directly.
    if header.starts_with(b"RIFF") && header.get(8..12) == Some(b"WEBP") {
        return Some("webp");
    }
    // OGG: `OggS` — Ogg page-start capture pattern.
    if header.starts_with(b"OggS") {
        return Some("ogg");
    }
    // FLAC: `fLaC` — stream marker.
    if header.starts_with(b"fLaC") {
        return Some("flac");
    }
    // TTF: `00 01 00 00` — sfnt-version for TrueType outlines.
    if header.starts_with(&[0x00, 0x01, 0x00, 0x00]) {
        return Some("ttf");
    }
    // OTF: `OTTO` — sfnt-version for CFF outlines.
    if header.starts_with(b"OTTO") {
        return Some("otf");
    }
    // WOFF: `wOFF` — Web Open Font Format v1.
    if header.starts_with(b"wOFF") {
        return Some("woff");
    }
    // WOFF2: `wOF2` — Web Open Font Format v2.
    if header.starts_with(b"wOF2") {
        return Some("woff2");
    }
    // MP4 / 3GP / MOV: ISO Base Media File Format. The first 4 bytes
    // are the box size (u32 BE), followed by `ftyp` at offset 4. The
    // size value varies per file, so anchor on the `ftyp` brand
    // location, not the leading byte.
    if header.get(4..8) == Some(b"ftyp") {
        return Some("mp4");
    }
    None
}
