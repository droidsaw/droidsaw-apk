//! ZIP structural anomaly detection: anomaly types and the trailing
//! EOCD-window tail scanner that surfaces double-EOCD / oversized-EOCD-
//! comment patterns used by packers to smuggle payload past naive
//! readers.

use std::path::Path;

use super::MAX_EOCD_OFFSETS;

/// A ZIP structural anomaly.
#[derive(Debug)]
pub struct ZipAnomaly {
    pub kind: ZipAnomalyKind,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZipAnomalyKind {
    /// Same entry name appears more than once (master key attack vector)
    DuplicateEntry,
    /// AndroidManifest.xml is not the first entry
    ManifestNotFirst,
    /// Local header offsets are not monotonically increasing (repackaging indicator)
    OutOfOrderEntries,
    /// Non-empty ZIP End-of-Central-Directory comment field — packer
    /// anti-analysis pattern that smuggles metadata past naive ZIP
    /// readers (signing tools, forensic scanners). Legitimate Android
    /// build toolchains emit zero-length EOCD comments, so any
    /// non-zero length is suspicious. `length` is the EOCD's
    /// `comment_length` field (bounded at `u16::MAX = 65535` by the
    /// on-disk format); `preview` is the first 32 bytes of the
    /// comment, lossy-UTF-8-decoded for diagnostic display;
    /// `raw_preview` preserves the same bytes before any U+FFFD
    /// substitution; `had_lossy` is true when `std::str::from_utf8`
    /// rejected those bytes (attacker-controlled non-UTF-8 sentinel
    /// evasion — the `preview` string is then substituted while the
    /// raw bytes are recoverable via `raw_preview`). Severity
    /// classification + finding id (`APK_ZIP_SUSPICIOUS_EOCD_COMMENT`
    /// Medium) live in the top binary's `collect_apk_findings`
    /// translation site.
    SuspiciousEocdComment {
        length: u16,
        preview: String,
        raw_preview: Vec<u8>,
        had_lossy: bool,
    },
    /// Multiple ZIP End-of-Central-Directory records appear in the
    /// trailing 64 KiB. Well-formed ZIPs carry exactly one EOCD; a
    /// second occurrence is a packer anti-analysis pattern — naive
    /// readers that scan forward for the first `PK\x05\x06` signature
    /// see an earlier central directory, while spec-compliant readers
    /// (which scan backward from EOF) see the trailing one, letting an
    /// attacker smuggle payload between the two. `count` is the number
    /// of EOCD signatures observed in the bounded window; `offsets`
    /// carries their file-absolute positions (oldest first). Severity
    /// classification + finding id (`APK_ZIP_DOUBLE_EOCD` High) live
    /// in the top binary's `collect_apk_findings` translation site.
    DoubleEocd { count: u16, offsets: Vec<u64> },
    /// AAB `<module>/dex/*.dex` walk observed more than
    /// `MAX_FEATURE_MODULES` distinct feature-module names. Bounds the
    /// `aab_feature_modules` field to prevent unbounded allocation on
    /// crafted AAB input. `observed` is the distinct-module count
    /// saturated at `u32::MAX`. Severity classification + finding id
    /// (`APK_ZIP_FEATURE_MODULE_OVERFLOW` Low) live in the top
    /// binary's `collect_apk_findings` translation site.
    FeatureModuleOverflow { observed: u32 },
    /// EOCD disk-number / count fields are non-canonical for a single-
    /// volume APK. Per PKWARE APPNOTE §4.4.21-§4.4.24 the four `u16`
    /// fields at EOCD offsets 4-12 are:
    /// disk number, disk-with-CD-start, entries-on-this-disk,
    /// total-entries. Android build toolchains (apksigner / aapt2 /
    /// bundletool) always emit `0` for the two disk-number fields and
    /// `entries_on_this_disk == total_entries` for the count pair. A
    /// deviation is structurally invalid (multi-volume ZIPs are nonsense
    /// for APKs) and a known packer/anti-analysis signal. ZIP64
    /// sentinel `u16::MAX = 0xFFFF` on any field bypasses that field's
    /// check (the real value lives in the ZIP64 EOCD locator, parsed
    /// separately by the ZIP64-aware EOCD locator path). Severity
    /// classification + finding id (`APK_ZIP_NON_ZERO_DISK_NUMBER`
    /// Medium) live in the top binary's `collect_apk_findings`
    /// translation site.
    NonZeroDiskNumber {
        disk_number: u16,
        disk_with_cd_start: u16,
        entries_on_this_disk: u16,
        total_entries: u16,
    },
    /// `Apk::parse_multiple` observed inconsistent v1-signing certificates
    /// across the split set: either `split_cert_fingerprints` contains
    /// two or more distinct fingerprints, or `v1_signing_cert` is
    /// populated (i.e. the base contributed a cert) yet at least one
    /// processed split contributed none. Both cases break the
    /// trust-binding invariant — droidsaw's `signing_info()` would
    /// otherwise report the FIRST split's cert as "the cert" for the
    /// install set while a later split's manifest / SF / NSC bytes are
    /// what `verify_v1_with_sf` actually digests. Surfaces the
    /// cert-vs-policy decoupling the cert-stickiness FF closes the slot
    /// for but cannot detect by stickiness alone. `splits_with_cert` /
    /// `splits_without_cert` carry per-split prefix lists for triage;
    /// `fingerprints` lists every distinct SHA-256 fingerprint observed.
    CrossSplitTrustMismatch {
        splits_with_cert: Vec<String>,
        splits_without_cert: Vec<String>,
        fingerprints: Vec<String>,
    },
    /// `Apk::parse_multiple` was passed two or more paths whose
    /// `apk_prefix` derivations collide. The prefix-keyed
    /// `split_cert_fingerprints` would otherwise silently drop the
    /// second split's cert contribution: the outer
    /// `contains_key(apk_prefix)` gate sees the first split's entry and
    /// skips the second's cert read entirely, leaving no
    /// `split_cert_fingerprints` divergence record for the
    /// `CrossSplitTrustMismatch` detector to surface. Attacker
    /// primitive: pass `parse_multiple(&["/A/base.apk",
    /// "/B/base.apk"])`; both stem to `"base"` and split B's cert is
    /// invisible to droidsaw. `prefix` is the colliding prefix string;
    /// `count` is the total number of splits sharing it (≥ 2).
    DuplicateSplitPrefix { prefix: String, count: u32 },
    /// `Apk::parse_multiple` loaded a `META-INF/*.RSA`/`.DSA`/`.EC` entry
    /// whose bytes do not parse as a PKCS#7 envelope. Without this
    /// check the cert-stickiness gate pins `v1_signing_cert` to the
    /// garbage bytes and silently drops every subsequent valid cert
    /// contribution. `split` is the prefix of the offending split;
    /// `reason` is a short class label (e.g. "envelope length 0",
    /// "malformed ASN.1") suitable for stderr surfacing.
    MalformedCertEnvelope { split: String, reason: String },
    /// `Apk::parse_multiple` observed the first cert-bearing split at a
    /// path position other than the heuristic-identified base. The
    /// base APK governs install-set primary content (manifest, MF, SF,
    /// cert, NSC); a non-base split appearing first weaponizes the
    /// first-wins-across-splits gates — attacker replays a legitimate
    /// public cert into their own first-position split and the cert
    /// sticks while every primary content slot is filled with attacker
    /// bytes (`AndroidManifest.xml`, `MANIFEST.MF`, `CERT.SF`,
    /// `network_security_config.xml`). The
    /// [`CrossSplitTrustMismatch`](Self::CrossSplitTrustMismatch)
    /// detector is blind to this because (a) the cert is identical
    /// across splits (same fingerprint set → not Case A) and (b) every
    /// split contributed the same cert (no missing-cert splits → not
    /// Case B). Heuristic for "the base split": path-index-0 prefix OR
    /// the splits include exactly one prefix equal to literal `"base"`.
    /// `first_cert_prefix` is the prefix of the split that contributed
    /// `v1_signing_cert` (i.e. the first split to provide a cert);
    /// `expected_base_prefix` is the heuristic-identified base prefix.
    /// Severity classification + finding id (`APK_BASE_SPLIT_NOT_FIRST`
    /// High) live in the top binary's `collect_apk_findings` translation
    /// site. Aggressive response policy (clearing `v1_signing_cert` on
    /// emit) deferred to v1.x once downstream consumers are wired to
    /// demote on the anomaly.
    BaseSplitNotFirst {
        first_cert_prefix: String,
        expected_base_prefix: String,
    },
}

/// Scan the trailing `min(file_size, 65557)` bytes of `path` for the
/// ZIP End-of-Central-Directory signature `PK\x05\x06` and return
/// file-absolute offsets (oldest first) of every occurrence. Bound is
/// EOCD-base (22) + max-comment (`u16::MAX = 65535`) — no valid EOCD
/// can sit outside this window. Returns `None` on I/O error rather
/// than propagating — anomaly detection is best-effort and must not
/// poison the parse path (caller's existing `?` on `std::fs::File::open`
/// already handled the real error at the top of `parse_multiple_inner`).
pub(super) fn scan_tail_for_eocds(path: &Path) -> Option<(u16, Vec<u64>)> {
    use std::io::{Read, Seek, SeekFrom};
    const WINDOW: u64 = 22 + u16::MAX as u64;
    let mut file = std::fs::File::open(path).ok()?;
    let file_size = file.metadata().ok()?.len();
    let read_size = file_size.min(WINDOW);
    let start = file_size - read_size;
    file.seek(SeekFrom::Start(start)).ok()?;
    let mut buf = vec![0u8; usize::try_from(read_size).ok()?];
    file.read_exact(&mut buf).ok()?;
    Some(scan_tail_bytes(&buf, start, file_size))
}

/// Core EOCD-scan logic over a caller-supplied tail buffer. Extracted
/// from `scan_tail_for_eocds` so fuzz targets can drive arbitrary byte
/// sequences through the same structural-validation path without the
/// file-I/O envelope. Returns `(validated_count, offsets)`:
///
/// - `validated_count: u16` — number of structurally coherent EOCDs
///   observed, saturated at `u16::MAX`.
/// - `offsets: Vec<u64>` — file-absolute positions of the first
///   `MAX_EOCD_OFFSETS` coherent EOCDs (oldest first).
///
/// For fuzz usage set `start = 0` and `file_size = buf.len() as u64`.
/// For real tail scans `start` is the file-absolute offset of `buf[0]`
/// and `file_size` is the full file length.
pub fn scan_tail_bytes(buf: &[u8], start: u64, file_size: u64) -> (u16, Vec<u64>) {
    const EOCD_SIG: &[u8; 4] = b"PK\x05\x06";
    let mut validated_count: u16 = 0;
    let mut offsets = Vec::new();
    for (i, w) in buf.windows(4).enumerate() {
        if w != EOCD_SIG {
            continue;
        }
        let offset = start + i as u64;
        if !eocd_header_is_coherent(buf, start, offset, file_size) {
            continue;
        }
        validated_count = validated_count.saturating_add(1);
        if offsets.len() < MAX_EOCD_OFFSETS {
            offsets.push(offset);
        }
    }
    (validated_count, offsets)
}

/// Structural validation for a candidate EOCD position. Gates out
/// `PK\x05\x06` magic occurrences that are **not** coherent End-of-
/// Central-Directory records — inside EOCD comments, inside compressed
/// streams, or in adversarial tail floods. Two gates per ZIP spec:
///
/// 1. `central_directory_offset + central_directory_size <= offset` —
///    the central directory must lie before the EOCD record it ends.
/// 2. `offset + 22 + comment_length <= file_size` — the 22-byte fixed
///    header plus the declared comment must fit within the file.
///
/// Both reads use `.get()` slicing; any out-of-bounds or parse failure
/// returns `false` rather than propagating.
pub(super) fn eocd_header_is_coherent(buf: &[u8], start: u64, offset: u64, file_size: u64) -> bool {
    let rel = match usize::try_from(offset.saturating_sub(start)) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let Some(header) = buf.get(rel..rel.saturating_add(22)) else {
        return false;
    };
    let Some(cd_size_bytes) = header.get(12..16).and_then(|s| s.try_into().ok()) else {
        return false;
    };
    let Some(cd_offset_bytes) = header.get(16..20).and_then(|s| s.try_into().ok()) else {
        return false;
    };
    let Some(comment_len_bytes) = header.get(20..22).and_then(|s| s.try_into().ok()) else {
        return false;
    };
    let cd_size = u32::from_le_bytes(cd_size_bytes);
    let cd_offset = u32::from_le_bytes(cd_offset_bytes);
    let comment_len = u16::from_le_bytes(comment_len_bytes);
    // ZIP64 sentinel handling: `0xFFFFFFFF` in either cd_offset or
    // cd_size means "the real value lives in the ZIP64 EOCD record,
    // not this 22-byte EOCD." Skip the cd_end ≤ offset gate when
    // either field is sentinel — we cannot validate it from this
    // record alone, and rejecting on a parsed sentinel would
    // false-negative every ZIP64 APK. Defer real validation to a
    // ZIP64 EOCD locator parse (out of scope here per the
    // ZIP64-aware EOCD locator brief).
    let cd_offset_is_sentinel = cd_offset == u32::MAX;
    let cd_size_is_sentinel = cd_size == u32::MAX;
    if !cd_offset_is_sentinel && !cd_size_is_sentinel {
        let cd_end = match u64::from(cd_offset).checked_add(u64::from(cd_size)) {
            Some(v) => v,
            None => return false,
        };
        if cd_end > offset {
            return false;
        }
    }
    let record_end = match offset
        .checked_add(22)
        .and_then(|e| e.checked_add(u64::from(comment_len)))
    {
        Some(v) => v,
        None => return false,
    };
    if record_end > file_size {
        return false;
    }
    true
}

/// The four `u16` disk-number / entry-count fields from an EOCD header
/// (PKWARE APPNOTE §4.4.21-§4.4.24, offsets 4-12). Plain data; the
/// classification decision lives in [`eocd_disk_fields_anomalous`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EocdDiskFields {
    pub disk_number: u16,
    pub disk_with_cd_start: u16,
    pub entries_on_this_disk: u16,
    pub total_entries: u16,
}

/// Parse the four disk-number / entry-count fields out of a 22-byte
/// EOCD header starting at `buf[rel]`. Returns `None` if the slice
/// doesn't cover the 22-byte header. Every access is bounds-checked;
/// the parser never panics on truncated input.
pub fn parse_eocd_disk_fields(buf: &[u8], rel: usize) -> Option<EocdDiskFields> {
    let header = buf.get(rel..rel.saturating_add(22))?;
    let disk_number = u16::from_le_bytes(header.get(4..6)?.try_into().ok()?);
    let disk_with_cd_start = u16::from_le_bytes(header.get(6..8)?.try_into().ok()?);
    let entries_on_this_disk = u16::from_le_bytes(header.get(8..10)?.try_into().ok()?);
    let total_entries = u16::from_le_bytes(header.get(10..12)?.try_into().ok()?);
    Some(EocdDiskFields {
        disk_number,
        disk_with_cd_start,
        entries_on_this_disk,
        total_entries,
    })
}

/// Whether the EOCD disk fields are structurally invalid for a single-
/// volume APK per PKWARE APPNOTE §4.4.21-§4.4.24:
///
/// 1. `disk_number != 0`, OR
/// 2. `disk_with_cd_start != 0`, OR
/// 3. `entries_on_this_disk != total_entries`.
///
/// ZIP64 sentinel `u16::MAX = 0xFFFF` on any field bypasses that
/// field's check — the real value lives in the ZIP64 EOCD locator, out
/// of scope here (owned by the ZIP64-aware EOCD locator path). If both
/// entry-count fields are sentinel, the count comparison is also
/// skipped (both must be sentinel together; mixing is ill-defined per
/// APPNOTE 4.5.3).
pub fn eocd_disk_fields_anomalous(fields: &EocdDiskFields) -> bool {
    let disk_number_bad = fields.disk_number != 0 && fields.disk_number != u16::MAX;
    let disk_with_cd_bad =
        fields.disk_with_cd_start != 0 && fields.disk_with_cd_start != u16::MAX;
    let counts_bad = fields.entries_on_this_disk != fields.total_entries
        && fields.entries_on_this_disk != u16::MAX
        && fields.total_entries != u16::MAX;
    disk_number_bad || disk_with_cd_bad || counts_bad
}

/// Extract the disk fields of the canonical (spec-compliant backward-
/// scan winner — last coherent EOCD in the trailing 64 KiB window)
/// EOCD record on disk. Mirrors the file-I/O envelope of
/// [`scan_tail_for_eocds`]; returns `None` on I/O error or when no
/// coherent EOCD is found (anomaly detection is best-effort).
pub(super) fn extract_canonical_eocd_disk_fields(path: &Path) -> Option<EocdDiskFields> {
    use std::io::{Read, Seek, SeekFrom};
    const WINDOW: u64 = 22 + u16::MAX as u64;
    let mut file = std::fs::File::open(path).ok()?;
    let file_size = file.metadata().ok()?.len();
    let read_size = file_size.min(WINDOW);
    let start = file_size.checked_sub(read_size)?;
    file.seek(SeekFrom::Start(start)).ok()?;
    let mut buf = vec![0u8; usize::try_from(read_size).ok()?];
    file.read_exact(&mut buf).ok()?;
    let (_, offsets) = scan_tail_bytes(&buf, start, file_size);
    let last_offset = *offsets.last()?;
    let rel = usize::try_from(last_offset.checked_sub(start)?).ok()?;
    parse_eocd_disk_fields(&buf, rel)
}

/// PKWARE APPNOTE §4.3.12 — Central Directory file header signature.
pub(super) const CD_FILE_HEADER_SIGNATURE: u32 = 0x0201_4b50;

/// Maximum entries enumerated from the central directory walk. PKWARE
/// APPNOTE limits a non-ZIP64 archive to `u16::MAX = 65535` entries via
/// the EoCD count fields; ZIP64 extends to `u64::MAX`. We cap at 2×u16
/// (130k) to absorb the duplicate-amplification attack class while
/// still admitting legitimate ZIP64 archives that stay below the cap.
/// Past this cap the walker returns `None` to signal "untrusted CD
/// layout"; consumers fall back to zip-rs's deduped enumeration only.
pub(super) const MAX_CD_ENTRIES_ENUMERATED: usize = 130_000;

/// Maximum CD bytes to read for the walker. Defends against lossy-decode
/// 3× memory amplification: u32 cd_size is theoretically 4 GB; with
/// worst-case non-UTF-8 name payloads the post-decode `Vec<String>` can
/// balloon to ~12 GB resident on a single archive. 256 MB is well above
/// legitimate APK CD sizes (typical APK CD: tens of KB; largest
/// observed in large corpora: ~10 MB) but small enough to keep
/// worst-case resident under 1 GB. Past this cap the walker returns
/// `None`; consumers fall back to zip-rs's deduped view.
pub(super) const MAX_CD_BYTES_WALKED: u32 = 256 * 1024 * 1024;

/// Walk the central directory bytes directly to enumerate ALL entry
/// names (including duplicates that zip-rs's internal `HashMap` dedup
/// hides from `archive.by_index(i)`).
///
/// **Why this exists.** zip-rs builds an entry-name-keyed HashMap when
/// `ZipArchive::new` parses the CD, surfacing only the LAST CD entry
/// for any given name via `archive.by_index(i)`. droidsaw's
/// parse-multiple anomaly walker iterates `archive.by_index` and uses
/// a name-collision check to fire `ZipAnomalyKind::DuplicateEntry` —
/// but zip-rs's dedup means the collision check NEVER FIRES on the
/// duplicate-CD shape that CVE-2013-4787 (Master Key) attacks rely on.
/// This walker bypasses the dedup by reading CD bytes verbatim.
///
/// **Layout enforced (PKWARE APPNOTE §4.3.12).** Each CD file header
/// is at least 46 bytes:
/// - bytes 0-3: signature `0x02014b50`
/// - bytes 28-29: file name length (`n`)
/// - bytes 30-31: extra field length (`m`)
/// - bytes 32-33: file comment length (`k`)
/// - bytes 46..46+n: file name (raw bytes; this walker returns the
///   raw bytes losslessly via `String::from_utf8_lossy` — non-UTF8
///   names are tolerated)
/// - bytes 46+n..46+n+m: extra field
/// - bytes 46+n+m..46+n+m+k: file comment
///
/// **Bounds.** Returns `None` on any read failure or coherence
/// violation: missing EoCD, CD offset past file size, CD size +
/// offset > file size, walk consumed `MAX_CD_ENTRIES_ENUMERATED`
/// entries, header at the walk cursor doesn't begin with the
/// signature (truncated / malformed CD). Anomaly detection is
/// best-effort and must not poison the parse path.
pub(super) fn enumerate_cd_entry_names(path: &Path) -> Option<Vec<String>> {
    use std::io::{Read, Seek, SeekFrom};

    let mut file = std::fs::File::open(path).ok()?;
    let file_size = file.metadata().ok()?.len();

    // Find the canonical EoCD (mirrors extract_canonical_eocd_disk_fields).
    const WINDOW: u64 = 22 + u16::MAX as u64;
    let read_size = file_size.min(WINDOW);
    let start = file_size.checked_sub(read_size)?;
    file.seek(SeekFrom::Start(start)).ok()?;
    let mut tail = vec![0u8; usize::try_from(read_size).ok()?];
    file.read_exact(&mut tail).ok()?;
    let (_, eocd_offsets) = scan_tail_bytes(&tail, start, file_size);
    let last_eocd = *eocd_offsets.last()?;
    let rel_eocd = usize::try_from(last_eocd.checked_sub(start)?).ok()?;

    // Read cd_offset + cd_size from the EoCD's standard layout
    // (PKWARE APPNOTE §4.3.16; offsets 12/16 within the 22-byte
    // fixed header).
    let header = tail.get(rel_eocd..rel_eocd.checked_add(22)?)?;
    let cd_size = u32::from_le_bytes(header.get(12..16)?.try_into().ok()?);
    let cd_offset = u32::from_le_bytes(header.get(16..20)?.try_into().ok()?);

    // ZIP64 sentinel — refuse the walk; ZIP64 EoCD locator is out of
    // scope for this detector (the ZIP64-aware path owns it).
    if cd_offset == u32::MAX || cd_size == u32::MAX {
        return None;
    }

    // Cap walked CD bytes at MAX_CD_BYTES_WALKED. cd_size is u32 (≤4 GB by type);
    // without this limit, the post-decode names Vec<String> can balloon to ~3×
    // cd_size via lossy UTF-8 decode of non-ASCII name payloads.
    // 256 MB ceiling keeps worst-case resident under ~1 GB.
    if cd_size > MAX_CD_BYTES_WALKED {
        return None;
    }

    let cd_start: u64 = u64::from(cd_offset);
    let cd_end: u64 = cd_start.checked_add(u64::from(cd_size))?;
    if cd_end > file_size {
        return None;
    }

    // Read CD bytes into memory. Bounded by MAX_CD_BYTES_WALKED above.
    // ZIP64 case rejected above.
    file.seek(SeekFrom::Start(cd_start)).ok()?;
    let mut cd_bytes = vec![0u8; usize::try_from(cd_size).ok()?];
    file.read_exact(&mut cd_bytes).ok()?;

    let mut names: Vec<String> = Vec::new();
    let mut cursor: usize = 0;
    while cursor < cd_bytes.len() && names.len() < MAX_CD_ENTRIES_ENUMERATED {
        // Bounds-check the 46-byte fixed header.
        let fixed = cd_bytes.get(cursor..cursor.checked_add(46)?)?;
        let sig = u32::from_le_bytes(fixed.get(0..4)?.try_into().ok()?);
        if sig != CD_FILE_HEADER_SIGNATURE {
            // Not a CD entry — likely the start of the EoCD or a
            // ZIP64 EoCD locator. Stop the walk; we've enumerated as
            // far as the central directory extends.
            break;
        }
        let name_len = u16::from_le_bytes(fixed.get(28..30)?.try_into().ok()?);
        let extra_len = u16::from_le_bytes(fixed.get(30..32)?.try_into().ok()?);
        let comment_len = u16::from_le_bytes(fixed.get(32..34)?.try_into().ok()?);

        let name_start = cursor.checked_add(46)?;
        let name_end = name_start.checked_add(usize::from(name_len))?;
        let name_bytes = cd_bytes.get(name_start..name_end)?;
        // CD file names are usually IBM Code Page 437 OR UTF-8 (per
        // general-purpose-bit 11). The detector is name-equality
        // only; lossy decode preserves equality on the dominant
        // attacker shape (ASCII paths). High-byte payloads survive
        // as U+FFFD substitutions which still distinguish two
        // ATTACKER-distinct names.
        let name = String::from_utf8_lossy(name_bytes).into_owned();
        names.push(name);

        // Advance to next CD entry.
        let entry_size = 46usize
            .checked_add(usize::from(name_len))?
            .checked_add(usize::from(extra_len))?
            .checked_add(usize::from(comment_len))?;
        cursor = cursor.checked_add(entry_size)?;
    }

    // If we hit the cap, the CD may carry more entries. Returning a partial
    // Some(...) would let an attacker pad to ≥ MAX_CD_ENTRIES_ENUMERATED entries
    // and position a duplicate-CD-pair past the cap, evading detection. Instead,
    // return None (matching the docstring's promise and the consumer's fallback
    // behavior on untrusted CD layout). Legitimate APKs are nowhere near 130k
    // entries, so the false-negative rate on legitimate input is negligible.
    if names.len() >= MAX_CD_ENTRIES_ENUMERATED {
        return None;
    }
    Some(names)
}
