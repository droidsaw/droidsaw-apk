//! ART baseline profile (`baseline.prof` / `baseline.profm`) header
//! parser and body decompression.
//!
//! # Format
//!
//! Baseline profiles are written by `androidx.profileinstaller`
//! ([`ProfileTranscoder`]) and consumed by the platform `ProfileInstaller`
//! to seed AOT compilation of hot classes and methods at install time.
//! The file starts with a fixed 8-byte header:
//!
//! ```text
//! [0..4]  magic             b"pro\0"   (or b"prm\0" for metadata files)
//! [4..8]  version           b"010\0"   (or "005\0", "015\0", …)
//! [8]     num_dex_files     u8
//! [9..13] uncompressed_size u32 LE
//! [13..17] compressed_size  u32 LE
//! [17..]  zlib body         DEFLATE stream, `compressed_size` bytes
//! ```
//!
//! The zlib body, once inflated to `uncompressed_size` bytes, holds a
//! per-dex table (profile keys, class index sets, hot-method region,
//! method bitmap). The exact inner layout varies across format versions
//! — we intentionally do **not** parse it here. Surfacing the header
//! fields (version, dex count, inflated size) and confirming the body
//! round-trips through DEFLATE is already a meaningful upgrade over
//! the presence-only detection we shipped earlier, and sidesteps the
//! version-skew bugs that would come with a partial inner-body parser.
//!
//! Per-class name extraction is deferred; when it lands, it'll hang
//! off `parse` as a second-stage walker over the `inflated_body`.
//!
//! [`ProfileTranscoder`]: https://cs.android.com/androidx/platform/frameworks/support/+/androidx-main:profileinstaller/profileinstaller/src/main/java/androidx/profileinstaller/ProfileTranscoder.java

#![allow(
    clippy::cast_possible_truncation,
    clippy::as_conversions,
    reason = "PROOF: ART baseline-profile binary-format parsing. Offsets/counts/lengths are read via bounds-checked `.get()` slices; cast back to usize/u32 is widening on 64-bit and bounded by the slice cap on 32-bit (which `.get()` re-checks). as_conversions (10 sites) joins this bulk allow because the cast taxonomy is fully described above; bulk-cluster allow."
)]

use std::borrow::Cow;
use std::io::Read;

use crate::error::{ApkError, ParseLayer, Result};

/// Parsed baseline profile header + inflated body.
#[derive(Debug, Clone)]
pub struct BaselineProfile {
    /// Magic bytes: `"pro\0"` for real profiles, `"prm\0"` for metadata.
    pub magic: [u8; 4],
    /// Version bytes as an ASCII string without the trailing NUL
    /// (e.g. `"010"`, `"015"`, `"002"` for `.profm`).
    pub version: String,
    /// Number of DEX files the profile targets (u8 in the header).
    pub num_dex_files: u8,
    /// `uncompressed_size` field from the header.
    pub uncompressed_size: u32,
    /// `compressed_size` field from the header — the zlib body length.
    pub compressed_size: u32,
    /// DEFLATE-decompressed body. Guaranteed to be exactly
    /// `uncompressed_size` bytes when parsing succeeds; shorter means
    /// the declared size lied and the caller should treat the profile
    /// as malformed.
    pub inflated_body: Vec<u8>,
}

impl BaselineProfile {
    /// Whether this is a `baseline.prof` (the actual profile) rather
    /// than a `baseline.profm` (metadata sidecar).
    pub fn is_profile(&self) -> bool {
        &self.magic == b"pro\0"
    }

    /// Human-readable version label for findings rendering.
    pub fn version_label(&self) -> String {
        if self.is_profile() {
            format!("v{}", self.version)
        } else {
            format!("profm v{}", self.version)
        }
    }
}

/// Parse a baseline profile from raw bytes. Validates the magic (`pro\0`
/// or `prm\0`), reads the 17-byte header, and inflates the body with
/// zlib. Returns a typed [`ApkError`] tagged with
/// [`ParseLayer::BaselineProfile`] on any parse failure — callers
/// typically downcast on the variant + layer to surface a finding.
///
/// The second element of the `Ok` tuple is `true` when the version bytes
/// were not valid UTF-8 and lossy substitution was applied. Although the
/// version label has near-zero security impact, the tracking maintains
/// discipline consistency: callers can emit `APK_BASELINE_PROFILE_LOSSY_VERSION`
/// so any non-ASCII byte in the header is flagged rather than silently swallowed.
pub fn parse(data: &[u8]) -> Result<(BaselineProfile, bool)> {
    const LAYER: ParseLayer = ParseLayer::BaselineProfile;
    const HEADER_SIZE: usize = 17;

    // Path 1: header truncation. Bounds-check before any read.
    let header = data.get(..HEADER_SIZE).ok_or(ApkError::Truncated {
        layer: LAYER,
        need: HEADER_SIZE as u64,
        have: data.len() as u64,
        offset: 0,
    })?;

    // SAFETY OF SLICING `header`: every slice index below derives from
    // const offsets into a `data.get(..17)` result. The bounds-check
    // above guarantees `header.len() == 17`; const offsets ≤ 17 are
    // therefore in-range by construction. `.try_into()` on a const-
    // length slice cannot fail at runtime — the unwrap_or below is
    // structurally unreachable on a 17-byte input.
    #[allow(
        clippy::indexing_slicing,
        reason = "header is a 17-byte slice from data.get(..17); const offsets ≤17 in-range by construction"
    )]
    let magic: [u8; 4] = header[0..4].try_into().unwrap_or([0; 4]);

    // Path 2: dual-magic check. `BadMagic.expected` is `&'static [u8]`
    // (single canonical) but baseline-profile accepts two magics, so we
    // use `Structural` with the detail string naming both accepted
    // values. Precedent (`binary_xml.rs:352`) uses single-canonical
    // `BadMagic`; this is the first dual-magic case in apk.
    if &magic != b"pro\0" && &magic != b"prm\0" {
        return Err(ApkError::Structural {
            layer: LAYER,
            detail: Cow::Owned(format!(
                "neither pro\\0 nor prm\\0 magic matched: got {magic:02x?}"
            )),
        });
    }

    // Version is an ASCII-decimal triplet followed by NUL, e.g. "010\0".
    #[allow(
        clippy::indexing_slicing,
        reason = "header is a 17-byte slice; offsets 4..8 in-range by construction"
    )]
    let raw_version = &header[4..8];
    let version_end = raw_version
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(raw_version.len());
    #[allow(
        clippy::indexing_slicing,
        reason = "version_end ≤ raw_version.len() by position-or-len bound above"
    )]
    let version_bytes = &raw_version[..version_end];
    let (version, version_had_lossy) = match std::str::from_utf8(version_bytes) {
        Ok(s) => (s.to_owned(), false),
        Err(_) => (String::from_utf8_lossy(version_bytes).into_owned(), true),
    };
    // Path 3: empty version.
    if version.is_empty() {
        return Err(ApkError::Structural {
            layer: LAYER,
            detail: Cow::Borrowed("version field is empty"),
        });
    }

    #[allow(
        clippy::indexing_slicing,
        reason = "header is a 17-byte slice; offsets 8/9..13/13..17 in-range by construction"
    )]
    let num_dex_files = header[8];
    #[allow(
        clippy::indexing_slicing,
        reason = "header is a 17-byte slice; offset 9..13 in-range by construction"
    )]
    let uncompressed_size = u32::from_le_bytes(
        header[9..13]
            .try_into()
            .unwrap_or([0; 4]),
    );
    #[allow(
        clippy::indexing_slicing,
        reason = "header is a 17-byte slice; offset 13..17 in-range by construction"
    )]
    let compressed_size = u32::from_le_bytes(
        header[13..17]
            .try_into()
            .unwrap_or([0; 4]),
    );

    // Cap at 64 MB — real profiles are well under 1 MB inflated and
    // the biggest I've seen is ~400 KB. This cap is on the DECLARED
    // header values; the bounded-inflate path below also caps the
    // ACTUAL decompressed stream against the same ceiling so a zlib
    // bomb (declared small, decompresses to many GB) cannot overrun.
    const MAX_SIZE: u32 = 64 * 1024 * 1024;
    // Path 4: declared sizes exceed the 64 MiB cap.
    if uncompressed_size > MAX_SIZE || compressed_size > MAX_SIZE {
        return Err(ApkError::QuotaExceeded {
            layer: LAYER,
            detail: Cow::Owned(format!(
                "declared sizes exceed cap: compressed={compressed_size} uncompressed={uncompressed_size} (cap {MAX_SIZE})"
            )),
        });
    }
    // Pre-allocation ceiling. Real profiles are well under 1 MB and the
    // largest observed is ~400 KB; 8 MiB is generous enough to avoid a
    // realloc on the legitimate path. The minimum-of-declared-and-cap
    // shape lets the attacker pick the smaller of the two — capping the
    // initial heap commitment to 8 MiB even if a future raise of
    // MAX_SIZE lets a multi-GB declared value through.
    const MAX_BASELINE_INIT_BYTES: u32 = 8 * 1024 * 1024;

    let body_start: usize = HEADER_SIZE;
    // Path 5: `body_start + compressed_size` overflow. Structurally
    // unreachable today (Path 4's 64 MiB cap fires first on
    // compressed_size > 64 MiB, and body_start = 17, so the sum is
    // bounded ≤ 64 MiB + 17), but kept as defense-in-depth so a future
    // raise of MAX_SIZE doesn't expose an overflow window.
    let body_end = body_start.checked_add(compressed_size as usize).ok_or(
        ApkError::ArithmeticOverflow {
            layer: LAYER,
            context: "header_offset_17 + compressed_size",
        },
    )?;
    // Path 6: compressed body overruns the buffer.
    if body_end > data.len() {
        return Err(ApkError::Truncated {
            layer: LAYER,
            need: u64::from(compressed_size),
            have: data.len().saturating_sub(body_start) as u64,
            offset: body_start as u64,
        });
    }
    let compressed = data.get(body_start..body_end).ok_or(ApkError::Truncated {
        layer: LAYER,
        need: u64::from(compressed_size),
        have: data.len().saturating_sub(body_start) as u64,
        offset: body_start as u64,
    })?;

    // Inflate with zlib (default ZlibDecoder reads the `78 xx` header;
    // real baseline profiles ship the header, as confirmed against a
    // large social app reference sample — `78 01` at body offset 0).
    //
    // Bounded-inflate cap (zip-bomb defense). An unbounded read with
    // `Vec::with_capacity(uncompressed_size)` + `read_to_end` fires the
    // size-equality check only AFTER inflate completed. An attacker who
    // declares `uncompressed_size` within the 64 MiB cap but ships a
    // zlib body that decompresses to many GB would get the full bomb
    // materialized in a Vec before the defensive post-loop check ran.
    //
    // The guarded form below: pre-allocation is capped at `MAX_BASELINE_INIT_BYTES`
    // (8 MiB — generous for real profiles, small enough that a
    // declared 64 MiB doesn't commit 64 MiB up-front). The decoder
    // output is bounded via `take(uncompressed_size as u64 + 1)` —
    // one byte past the declared ceiling so an over-inflate produces
    // exactly one extra byte and the post-loop check fires cleanly
    // without running the bomb to completion. Reference pattern:
    // tokio-tar/src/entry.rs:335,347 (`cmp::min` capping of allocation
    // before decompression).
    let init_capacity = uncompressed_size.min(MAX_BASELINE_INIT_BYTES) as usize;
    let mut inflated = Vec::with_capacity(init_capacity);
    let decoder = flate2::read::ZlibDecoder::new(compressed);
    let inflate_limit = u64::from(uncompressed_size);
    // Path 7: zlib inflate fault (corrupt body, header mismatch, etc.).
    std::io::copy(&mut decoder.take(inflate_limit.saturating_add(1)), &mut inflated)
        .map_err(|e| ApkError::Structural {
            layer: LAYER,
            detail: Cow::Owned(format!("zlib inflate failed: {e}")),
        })?;

    // Path 8: zlib bomb — output exceeded declared uncompressed_size.
    if inflated.len() as u64 > inflate_limit {
        return Err(ApkError::QuotaExceeded {
            layer: LAYER,
            detail: Cow::Owned(format!(
                "inflated body exceeded declared uncompressed_size {uncompressed_size} (zlib bomb detected; inflation halted at the cap)"
            )),
        });
    }
    // Path 9: declared-vs-actual size mismatch (declared too large; the
    // compressed body decompressed to fewer bytes than the header said).
    if inflated.len() != uncompressed_size as usize {
        return Err(ApkError::Structural {
            layer: LAYER,
            detail: Cow::Owned(format!(
                "inflated size {} != declared uncompressed_size {}",
                inflated.len(),
                uncompressed_size
            )),
        });
    }

    Ok((
        BaselineProfile {
            magic,
            version,
            num_dex_files,
            uncompressed_size,
            compressed_size,
            inflated_body: inflated,
        },
        version_had_lossy,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::ZlibEncoder;
    use std::io::Write;

    fn synth_profile(magic: &[u8; 4], version: &[u8; 4], num_dex: u8, body: &[u8]) -> Vec<u8> {
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(body).unwrap();
        let compressed = encoder.finish().unwrap();

        let mut out = Vec::new();
        out.extend_from_slice(magic);
        out.extend_from_slice(version);
        out.push(num_dex);
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        out.extend_from_slice(&compressed);
        out
    }

    #[test]
    fn parses_synthetic_v010_profile_round_trip() {
        let body = b"this-would-be-dex-profile-data".repeat(100);
        let raw = synth_profile(b"pro\0", b"010\0", 3, &body);

        let (bp, had_lossy) = parse(&raw).expect("parse");
        assert!(!had_lossy, "clean ASCII version must not set had_lossy");
        assert_eq!(&bp.magic, b"pro\0");
        assert_eq!(bp.version, "010");
        assert_eq!(bp.num_dex_files, 3);
        assert_eq!(bp.uncompressed_size as usize, body.len());
        assert_eq!(bp.inflated_body, body);
        assert!(bp.is_profile());
        assert_eq!(bp.version_label(), "v010");
    }

    #[test]
    fn parses_profm_metadata_variant() {
        let body = b"metadata-body".to_vec();
        let raw = synth_profile(b"prm\0", b"002\0", 1, &body);
        let (bp, _) = parse(&raw).expect("parse");
        assert!(!bp.is_profile());
        assert_eq!(bp.version, "002");
        assert_eq!(bp.version_label(), "profm v002");
    }

    #[test]
    fn rejects_bad_magic() {
        let mut raw = synth_profile(b"pro\0", b"010\0", 1, b"body");
        raw[0] = b'X';
        let err = parse(&raw).map(|(bp, _)| bp).unwrap_err();
        match err {
            ApkError::Structural { layer, detail } => {
                assert_eq!(layer, ParseLayer::BaselineProfile);
                assert!(
                    detail.contains("neither pro\\0 nor prm\\0 magic matched"),
                    "unexpected detail: {detail}"
                );
            }
            other => panic!("expected Structural{{BaselineProfile}}, got {other:?}"),
        }
    }

    #[test]
    fn rejects_truncated_header() {
        // Every cut 0..17 must surface as Truncated{BaselineProfile}
        // with `need == 17` and `have == cut`. The previous test only
        // checked "is_err()" — that admitted a non-discriminating Err
        // shape; the typed assertion below pins the variant + layer.
        for cut in 0..17 {
            let raw = vec![0u8; cut];
            let err = parse(&raw).map(|(bp, _)| bp).expect_err("cut header must Err");
            match err {
                ApkError::Truncated { layer, need, have, offset } => {
                    assert_eq!(layer, ParseLayer::BaselineProfile, "cut={cut}");
                    assert_eq!(need, 17, "cut={cut}");
                    assert_eq!(have, cut as u64, "cut={cut}");
                    assert_eq!(offset, 0, "cut={cut}");
                }
                other => panic!("cut={cut}: expected Truncated{{BaselineProfile}}, got {other:?}"),
            }
        }
    }

    #[test]
    fn rejects_truncated_body() {
        let raw = synth_profile(b"pro\0", b"010\0", 1, b"some body data");
        // Drop the last 10 bytes of the compressed body.
        let truncated = &raw[..raw.len() - 10];
        let err = parse(truncated).map(|(bp, _)| bp).expect_err("truncated body must Err");
        match err {
            ApkError::Truncated { layer, offset, .. } => {
                assert_eq!(layer, ParseLayer::BaselineProfile);
                assert_eq!(offset, 17, "truncation reported at body_start (post-header)");
            }
            other => panic!("expected Truncated{{BaselineProfile}}, got {other:?}"),
        }
    }

    #[test]
    fn rejects_size_mismatch() {
        let body = b"aaaa".repeat(50);
        let mut raw = synth_profile(b"pro\0", b"010\0", 1, &body);
        // Overwrite declared uncompressed_size with a too-small value.
        // Per the post-zlib-bomb-cap behavior, declared < actual fires
        // the bomb-detection error (QuotaExceeded), not the post-loop
        // "!= declared" mismatch. Either typed variant is a correct
        // rejection of the same input; the bomb error is the
        // semantically-tighter response.
        raw[9..13].copy_from_slice(&10u32.to_le_bytes());
        let err = parse(&raw).map(|(bp, _)| bp).unwrap_err();
        match err {
            ApkError::QuotaExceeded { layer, detail } => {
                assert_eq!(layer, ParseLayer::BaselineProfile);
                assert!(
                    detail.contains("zlib bomb")
                        || detail.contains("exceeded declared uncompressed_size"),
                    "unexpected detail: {detail}"
                );
            }
            ApkError::Structural { layer, detail } => {
                assert_eq!(layer, ParseLayer::BaselineProfile);
                assert!(
                    detail.contains("!= declared uncompressed_size"),
                    "unexpected detail: {detail}"
                );
            }
            other => panic!(
                "expected QuotaExceeded or Structural on BaselineProfile, got {other:?}"
            ),
        }
    }

    #[test]
    fn rejects_inflate_overflow_at_take_cap() {
        // Zlib-bomb shape: declared uncompressed_size = 10 bytes, but
        // the compressed body actually inflates to 200 bytes. The
        // bounded-inflate `take(declared + 1)` halts after reading
        // 11 bytes (`declared + 1`), and the post-loop check fires the
        // bomb-rejection error. An unbounded `read_to_end` would
        // allocate the full 200 bytes before checking size.
        let body = b"aaaa".repeat(50); // 200 bytes
        let mut raw = synth_profile(b"pro\0", b"010\0", 1, &body);
        raw[9..13].copy_from_slice(&10u32.to_le_bytes());
        let err = parse(&raw).map(|(bp, _)| bp).expect_err("zlib over-inflate must Err");
        match err {
            ApkError::QuotaExceeded { layer, detail } => {
                assert_eq!(layer, ParseLayer::BaselineProfile);
                assert!(
                    detail.contains("exceeded declared uncompressed_size 10"),
                    "expected bomb-cap detail, got: {detail}"
                );
            }
            other => panic!("expected QuotaExceeded{{BaselineProfile}}, got {other:?}"),
        }
    }

    #[test]
    fn rejects_empty_version_field() {
        // Path 3 in the parse() enumeration: version bytes are all
        // NUL, so the position-of-NUL skip produces an empty string.
        // Was untested pre-migration; the typed-Err migration adds the
        // explicit assertion.
        let raw = synth_profile(b"pro\0", b"\0\0\0\0", 0, b"x");
        let err = parse(&raw).map(|(bp, _)| bp).expect_err("empty version must Err");
        match err {
            ApkError::Structural { layer, detail } => {
                assert_eq!(layer, ParseLayer::BaselineProfile);
                assert!(
                    detail.contains("version field is empty"),
                    "unexpected detail: {detail}"
                );
            }
            other => panic!("expected Structural{{BaselineProfile}}, got {other:?}"),
        }
    }

    #[test]
    fn rejects_corrupt_zlib_body() {
        // Path 7 in the parse() enumeration: declared sizes valid, but
        // the compressed bytes are not a valid zlib stream. Was
        // untested pre-migration; build a header with valid magic + a
        // body that's bytes-of-zeros (which zlib will reject because
        // 0x00 isn't a valid zlib header byte combination).
        let raw = synth_profile(b"pro\0", b"010\0", 0, b"some body");
        // Replace the compressed bytes with random non-zlib garbage
        // while keeping the declared compressed_size matching the
        // payload-region length.
        let mut tampered = raw.clone();
        let body_start = 17usize;
        // Overwrite the entire compressed region with non-zlib bytes.
        for byte in &mut tampered[body_start..] {
            *byte = 0xFF;
        }
        let err = parse(&tampered).map(|(bp, _)| bp).expect_err("corrupt zlib body must Err");
        match err {
            ApkError::Structural { layer, detail } => {
                assert_eq!(layer, ParseLayer::BaselineProfile);
                assert!(
                    detail.contains("zlib inflate failed"),
                    "unexpected detail: {detail}"
                );
            }
            other => panic!("expected Structural{{BaselineProfile}}, got {other:?}"),
        }
    }

    #[test]
    fn typed_err_carries_baseline_profile_layer() {
        // Gauge invariant for the typed-Err migration: every error
        // path returns an ApkError with `layer == BaselineProfile`
        // (or no layer for variants that don't carry one — `Contract`
        // / `Io` / etc. None of those paths fire from baseline_profile
        // parse). Calling parse on a 0-byte input is enough to walk
        // ONE error path; the per-path tests above cover the rest.
        let err = parse(&[]).map(|(bp, _)| bp).unwrap_err();
        match err {
            ApkError::Truncated { layer, .. }
            | ApkError::Structural { layer, .. }
            | ApkError::QuotaExceeded { layer, .. }
            | ApkError::ArithmeticOverflow { layer, .. }
            | ApkError::BadMagic { layer, .. } => {
                assert_eq!(
                    layer,
                    ParseLayer::BaselineProfile,
                    "every layered ApkError from baseline_profile::parse must carry ParseLayer::BaselineProfile"
                );
            }
            other => panic!("baseline_profile parse must return a layered variant; got {other:?}"),
        }
    }

    #[test]
    fn preallocation_capped_at_max_baseline_init_bytes() {
        // Exercises the pre-allocation cap on the declared-above-cap
        // path. Body is 10 MiB of zeros (~10 KiB compressed by zlib);
        // declared `uncompressed_size = 10 MiB` is above the
        // MAX_BASELINE_INIT_BYTES = 8 MiB pre-allocation ceiling but
        // below the 64 MiB MAX_SIZE cap. Without the cap, the parser
        // would commit 10 MiB up-front via `Vec::with_capacity(10 MiB)`.
        // With the cap, the initial commit is bounded at 8 MiB (the
        // `.min` arm picks MAX_BASELINE_INIT_BYTES), and the buffer
        // grows to 10 MiB via realloc as inflate proceeds. Parse-
        // success on this shape proves the cap doesn't reject
        // legitimate profiles whose declared size exceeds 8 MiB.
        let body = vec![0u8; 10 * 1024 * 1024]; // 10 MiB highly-compressible
        let raw = synth_profile(b"pro\0", b"010\0", 1, &body);
        // synth_profile emits the actual body.len() as declared
        // uncompressed_size; that's 10 MiB, which is exactly the case
        // we want (declared 10 MiB > MAX_BASELINE_INIT_BYTES 8 MiB).
        let declared = u32::from_le_bytes([raw[9], raw[10], raw[11], raw[12]]);
        assert_eq!(declared, body.len() as u32);
        assert!(declared > 8 * 1024 * 1024, "test invariant: declared must exceed the 8 MiB pre-allocation cap to exercise the .min() arm");
        let (bp, _) = parse(&raw).expect("legitimate 10 MiB profile must parse with the new init cap");
        assert_eq!(bp.inflated_body.len(), body.len());
    }

    /// Adversarial: a baseline profile whose version bytes contain 0xFF.
    /// parse() must:
    /// 1. Return `Ok((bp, true))` — parse succeeds, `had_lossy` is set.
    /// 2. The `version` field contains the lossy substitution (U+FFFD).
    #[test]
    fn non_utf8_version_bytes_set_had_lossy() {
        // Build a profile with version = [0xFF, b'1', b'0', 0] — the 0xFF
        // is not valid UTF-8, triggering lossy substitution.
        let body = b"test-body";
        let raw = synth_profile(b"pro\0", &[0xFF, b'1', b'0', 0], 1, body);

        let (bp, had_lossy) = parse(&raw).expect("non-UTF-8 version must parse (lossy)");
        assert!(had_lossy, "0xFF in version field must set had_lossy");
        // The version string contains U+FFFD (replacement character for 0xFF).
        assert!(
            bp.version.contains('\u{FFFD}'),
            "version must contain U+FFFD replacement for 0xFF byte"
        );
    }
}
