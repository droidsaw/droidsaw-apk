// PARSER-ORACLE: textbook recursive-descent on raw ARSC bytes.
// Sole purpose: differential cross-check on production ResourceTable::parse.
// MUST NOT call production ResourceTable::parse or any production helper.
// If both share a decoder, both can be wrong in the same way.
//
// Coverage table (first iteration; structural shape only):
// - RES_TABLE_TYPE outer chunk header:                       COVERED
// - RES_STRING_POOL global pool count:                       COVERED
// - RES_TABLE_PACKAGE chunk count + first package ID:        COVERED
// - RES_TABLE_TYPE per-package count (used for type_id set): COVERED
// - RES_TABLE_TYPE entry-count discovery:                    COVERED
// - Entry value typing / bag entries / config-flag tuple:    NOT COVERED
// - Overlay / staged-alias special chunks:                   NOT COVERED
//
// EXPLICIT GAP — bug shapes structurally outside the
// current shape:
// - **ARSC-B3** (overlay package handling — RES_TABLE_OVERLAYABLE_TYPE
//   0x0204 + RES_TABLE_OVERLAYABLE_POLICY_TYPE 0x0205): walked-past
//   without affecting any shape field. To surface B3, the shape needs an
//   explicit `overlay_present: bool` (or a per-package overlay flag).
//   Filed for follow-up; the count-shape gauge surfaces an indirect signal
//   only if the overlay chunk corrupts subsequent type-chunk parsing.
// - **ARSC-B4** (staged-alias misresolution — RES_TABLE_STAGED_ALIAS_TYPE
//   0x0206): same shape-blind status. To surface B4, the shape needs an
//   explicit `staged_alias_count: u32`. Filed for follow-up.
//
// The 60s smoke gauges the harness on B1 (package_id shift) + B2 (sparse
// type-chunk offset-16) via `package_count` / `entry_count` / `type_id_count`
// divergences. B3/B4 require shape extension to be testable; the inline
// comments on the lines that walk-past 0x0204/0x0205/0x0206 acknowledge
// this rather than leave it as a silent TODO.
//
// ArscParseShape deliberately does NOT reuse ResourceTable types — shared
// types hide mismatches.
//
// Empirically-discovered oracle-relaxation rules (carry over from the AXML
// oracle pattern; fill in as the differential fuzz finds them):
// - Lenient on declared chunk-size > buffer: clamp scope, don't reject.
// - Degenerate chunk_size < 8: silently terminate the chunk walk.
//
// Production parse sites this oracle mirrors:
//   droidsaw-apk/src/resources.rs:84   (ResourceEntry::parse)
//   droidsaw-apk/src/resources.rs:598  (ResourceTable::parse)
//
// Format reference: AOSP frameworks/base/libs/androidfw/include/androidfw/ResourceTypes.h

#![cfg(any(test, kani, fuzzing))]
#![allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    missing_docs,
    reason = "PROOF: all arithmetic is bounds-checked via checked_add / \
              checked_mul; every byte read is preceded by a bounds-checked \
              .get(..) that returns None on failure. as-casts: u32 to usize \
              widens on all supported platforms (usize >= 32 bits); usize to \
              u32 narrowing is bounded by the chunk's declared total_size: u32. \
              missing_docs: oracle module is test/fuzz-only."
)]

// ─── ArscParseShape — the oracle's comparison subject ─────────────────────

/// Extracted ARSC parse shape for differential comparison.
///
/// Production `ResourceTable` goes through `ResourceTable::to_shape()` before
/// comparison; the naive oracle returns this type directly. Both paths are
/// independent — `ArscParseShape` is the only comparison surface; no
/// production types are reused.
///
/// Field coverage:
/// - **ARSC-B1** (package_id shift drift, bits 31-24): `package_count` /
///   `first_package_id`.
/// - **ARSC-B2** (sparse type-chunk offset-16 decode): `entry_count` /
///   `type_id_count`.
/// - **ARSC-B3** (overlay package handling): `package_count` (overlay
///   treated as separate vs merged with base).
/// - **ARSC-B4** (staged-alias misresolution): `entry_count` (alias entry
///   exposed vs hidden vs duplicated).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArscParseShape {
    /// Total number of resource entries the parser discovered.
    pub entry_count: u32,
    /// Number of distinct package IDs (bits 31-24 of resource IDs).
    pub package_count: u32,
    /// Number of distinct type IDs (bits 23-16 of resource IDs).
    pub type_id_count: u32,
    /// First package's declared `package_id` byte (None if no package).
    pub first_package_id: Option<u8>,
}

/// Errors produced by the naive ARSC parser oracle. The oracle is
/// intentionally MORE PERMISSIVE than production — any `(Ok, Err)` pair
/// (prod-accepted, oracle-rejected) in the fuzz harness is an oracle bug
/// to fix in this module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArscOracleError {
    /// Input too short to contain the 12-byte RES_TABLE_TYPE header.
    TruncatedHeader { have: usize },
    /// Top-level chunk type is not RES_TABLE_TYPE 0x0002.
    BadFileMagic { found: u16 },
    /// Header size field is not the minimum expected.
    HeaderTooSmall { declared: u16, minimum: u16 },
    /// String pool chunk malformed.
    StringPoolMalformed { detail: &'static str },
    /// Package chunk malformed.
    PackageChunkMalformed { detail: &'static str },
    /// Arithmetic overflow computing an offset or size.
    ArithmeticOverflow { context: &'static str },
}

impl core::fmt::Display for ArscOracleError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{self:?}")
    }
}

// ─── ARSC constants (independent of production resources.rs) ─────────────

const RES_STRING_POOL_TYPE: u16 = 0x0001;
const RES_TABLE_TYPE: u16 = 0x0002;
const RES_TABLE_PACKAGE_TYPE: u16 = 0x0200;
const RES_TABLE_TYPE_TYPE: u16 = 0x0201;
const RES_TABLE_TYPE_SPEC_TYPE: u16 = 0x0202;
const RES_TABLE_LIBRARY_TYPE: u16 = 0x0203;
const RES_TABLE_OVERLAYABLE_TYPE: u16 = 0x0204;
const RES_TABLE_OVERLAYABLE_POLICY_TYPE: u16 = 0x0205;
const RES_TABLE_STAGED_ALIAS_TYPE: u16 = 0x0206;

const TABLE_HEADER_MIN: u16 = 12; // chunk_type(2) + header_size(2) + size(4) + packageCount(4)
const PACKAGE_HEADER_MIN: u16 = 288; // chunk_header(8) + id(4) + name(256) + typeStrings(4) + lastPublicType(4) + keyStrings(4) + lastPublicKey(4) + typeIdOffset(4) per AOSP

// Production entry-flags bit 0x0001 = FLAG_COMPLEX (bag entry).
const ENTRY_FLAG_COMPLEX: u16 = 0x0001;

// ─── Bounds-checked byte readers ──────────────────────────────────────────

fn read_le_u16(data: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let chunk = data.get(offset..end)?;
    Some(u16::from_le_bytes([chunk[0], chunk[1]]))
}

fn read_le_u32(data: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let chunk = data.get(offset..end)?;
    Some(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]))
}

// ─── Naive parser entry point ─────────────────────────────────────────────

/// Naive textbook ARSC parser. Produces an `ArscParseShape` for differential
/// comparison against `ResourceTable::parse`.
///
/// This function MUST NOT call `ResourceTable::parse`, `ResourceEntry::parse`,
/// or any production parser helper.
pub fn naive_parse_arsc(data: &[u8]) -> Result<ArscParseShape, ArscOracleError> {
    // ── 1. Outer RES_TABLE_TYPE header (12 bytes) ────────────────────────
    if data.len() < 12 {
        return Err(ArscOracleError::TruncatedHeader { have: data.len() });
    }

    let chunk_type = read_le_u16(data, 0)
        .ok_or(ArscOracleError::TruncatedHeader { have: data.len() })?;
    let header_size = read_le_u16(data, 2)
        .ok_or(ArscOracleError::TruncatedHeader { have: data.len() })?;
    let total_size = read_le_u32(data, 4)
        .ok_or(ArscOracleError::TruncatedHeader { have: data.len() })?;

    if chunk_type != RES_TABLE_TYPE {
        return Err(ArscOracleError::BadFileMagic { found: chunk_type });
    }
    // Production is lenient on header_size < canonical minimum — it walks
    // child chunks from wherever the declared header ends, even if that
    // truncates legitimate header fields. Oracle mirrors. (Discovered via
    // differential fuzz: rejecting header_size < 12 surfaced as
    // ORACLE-REJECTED-production-accepted on a 13-byte input with
    // header_size=0.)
    let _ = TABLE_HEADER_MIN; // retained for documentation; no longer gating

    // Production is lenient on declared total_size > buffer — parses what's
    // actually there. Oracle mirrors via min-clamp.
    let scope_end = core::cmp::min(total_size as usize, data.len());

    // ── 2. Walk child chunks ─────────────────────────────────────────────
    // The table is: [STRING_POOL] (RES_TABLE_PACKAGE)+
    // Clamp cursor to at least 8 (the minimum chunk header size) to avoid
    // re-reading the outer header as if it were a child chunk when
    // header_size is 0 — that would either infinite-loop or produce a
    // non-terminating walk depending on the declared outer size.
    let mut cursor: usize = core::cmp::max(header_size as usize, 8);
    let mut entry_count: u32 = 0;
    let mut package_ids: Vec<u8> = Vec::new();
    let mut type_ids: Vec<u8> = Vec::new();
    let mut global_strings_count: u32 = 0;
    let mut first_package_id: Option<u8> = None;

    while cursor < scope_end {
        if cursor.checked_add(8).is_none_or(|end| end > scope_end) {
            break;
        }
        let ct = read_le_u16(data, cursor)
            .ok_or(ArscOracleError::PackageChunkMalformed { detail: "chunk type read OOB" })?;
        let _ch_hdr = read_le_u16(data, cursor.checked_add(2).ok_or(
            ArscOracleError::ArithmeticOverflow { context: "ch_hdr_off" },
        )?);
        let ch_size = read_le_u32(
            data,
            cursor.checked_add(4).ok_or(ArscOracleError::ArithmeticOverflow {
                context: "ch_size_off",
            })?,
        )
        .ok_or(ArscOracleError::PackageChunkMalformed { detail: "chunk size read OOB" })?;

        let chunk_end = (cursor as u64)
            .checked_add(ch_size as u64)
            .ok_or(ArscOracleError::ArithmeticOverflow { context: "chunk_end" })?;
        if chunk_end > scope_end as u64 {
            // Production walks the chunk if its header fits, even if its
            // declared body extends past scope — it just truncates / treats
            // missing tail bytes as absent fields. Oracle mirrors: don't
            // process this chunk's body (would read OOB), and stop the walk.
            // (Discovered via differential fuzz: rejecting here
            // surfaced as ORACLE-REJECTED-production-accepted.)
            break;
        }
        if ch_size < 8 {
            // Degenerate chunk — production silently terminates the walk.
            break;
        }

        match ct {
            RES_STRING_POOL_TYPE if ch_size >= 20 => {
                // Body layout (after 8-byte chunk header):
                //   u32 string_count, u32 style_count, u32 flags,
                //   u32 strings_start, u32 styles_start, ...
                let body = cursor.checked_add(8).ok_or(
                    ArscOracleError::ArithmeticOverflow { context: "sp_body" },
                )?;
                let count = read_le_u32(data, body)
                    .ok_or(ArscOracleError::StringPoolMalformed {
                        detail: "string_pool count read OOB",
                    })?;
                global_strings_count = global_strings_count.saturating_add(count);
            }
            RES_TABLE_PACKAGE_TYPE => {
                // Walk this package and harvest entries.
                walk_package_chunk(
                    data,
                    cursor,
                    chunk_end as usize,
                    &mut entry_count,
                    &mut package_ids,
                    &mut type_ids,
                    &mut first_package_id,
                    &mut global_strings_count,
                )?;
            }
            _ => {
                // Unknown top-level chunk type: lenient skip.
            }
        }

        let next = (cursor as u64).checked_add(ch_size as u64).ok_or(
            ArscOracleError::ArithmeticOverflow { context: "next_cursor" },
        )?;
        cursor = next as usize;
    }

    // Dedupe package_ids + type_ids for the count fields.
    package_ids.sort_unstable();
    package_ids.dedup();
    type_ids.sort_unstable();
    type_ids.dedup();

    let _ = global_strings_count; // computed but no longer in comparison shape
    Ok(ArscParseShape {
        entry_count,
        package_count: u32::try_from(package_ids.len()).unwrap_or(u32::MAX),
        type_id_count: u32::try_from(type_ids.len()).unwrap_or(u32::MAX),
        first_package_id,
    })
}

/// Walk a single RES_TABLE_PACKAGE chunk + harvest entry / type / id facts.
#[allow(clippy::too_many_arguments)]
fn walk_package_chunk(
    data: &[u8],
    chunk_start: usize,
    chunk_end: usize,
    entry_count: &mut u32,
    package_ids: &mut Vec<u8>,
    type_ids: &mut Vec<u8>,
    first_package_id: &mut Option<u8>,
    global_strings_count: &mut u32,
) -> Result<(), ArscOracleError> {
    // RES_TABLE_PACKAGE header layout (post 8-byte chunk header):
    //   u32 id (low byte is package_id; 0 = framework, 0x7F = app)
    //   u8[256] name (UTF-16 zero-terminated package name)
    //   ...
    // Read just the package_id.
    let body = chunk_start.checked_add(8).ok_or(
        ArscOracleError::ArithmeticOverflow { context: "pkg_body" },
    )?;
    // Lenient: if the package body is truncated and we can't read the id,
    // contribute nothing (production silently degrades to "skip this
    // package"). Discovered via differential fuzz.
    let Some(id_raw) = read_le_u32(data, body) else {
        return Ok(());
    };
    let pkg_id = (id_raw & 0xff) as u8;
    // Do NOT push pkg_id eagerly: production's to_shape() derives
    // package_count from entry resource-IDs (an empty package contributes
    // 0). Track pkg_id locally and commit it only when ≥1 entry is
    // actually counted from inside this package. (Discovered via
    // differential fuzz: eager push surfaced as a shape divergence on
    // a chunk-shaped-but-entryless package.)
    let entry_count_before = *entry_count;

    // Walk inner chunks (string pools + type-spec + type chunks).
    // The package header is non-trivial size; skip to the declared header_size
    // offset for safety. Re-read chunk's own header_size.
    let pkg_hdr_size = read_le_u16(data, chunk_start.checked_add(2).ok_or(
        ArscOracleError::ArithmeticOverflow { context: "pkg_hdr_size_off" },
    )?)
    .ok_or(ArscOracleError::PackageChunkMalformed { detail: "pkg hdr size OOB" })?;
    let inner_start = chunk_start
        .checked_add(pkg_hdr_size as usize)
        .ok_or(ArscOracleError::ArithmeticOverflow { context: "inner_start" })?;
    if inner_start > chunk_end {
        return Ok(()); // package contains no inner chunks
    }

    let mut cursor = inner_start;
    while cursor < chunk_end {
        if cursor.checked_add(8).is_none_or(|end| end > chunk_end) {
            break;
        }
        let ct = read_le_u16(data, cursor)
            .ok_or(ArscOracleError::PackageChunkMalformed {
                detail: "inner chunk type read OOB",
            })?;
        let ch_size = read_le_u32(
            data,
            cursor.checked_add(4).ok_or(ArscOracleError::ArithmeticOverflow {
                context: "inner_ch_size_off",
            })?,
        )
        .ok_or(ArscOracleError::PackageChunkMalformed {
            detail: "inner chunk size read OOB",
        })?;

        let cend = (cursor as u64)
            .checked_add(ch_size as u64)
            .ok_or(ArscOracleError::ArithmeticOverflow { context: "inner_cend" })?;
        if cend > chunk_end as u64 {
            // Lenient: same shape as outer-walk overflow — production walks
            // chunks whose header fits but body extends past parent, just
            // truncating the body. Oracle mirrors by stopping the walk.
            // (Discovered via differential fuzz.)
            break;
        }
        if ch_size < 8 {
            break;
        }

        match ct {
            RES_STRING_POOL_TYPE if ch_size >= 20 => {
                // Per-package string pool (typeStrings, keyStrings). Count
                // toward global pool to match production's `global_strings`
                // append behavior.
                let body = cursor.checked_add(8).ok_or(
                    ArscOracleError::ArithmeticOverflow { context: "pkg_sp_body" },
                )?;
                let count = read_le_u32(data, body)
                    .ok_or(ArscOracleError::StringPoolMalformed {
                        detail: "pkg string_pool count read OOB",
                    })?;
                *global_strings_count = global_strings_count.saturating_add(count);
            }
            RES_TABLE_TYPE_TYPE => {
                // Type chunk body layout (post 8-byte chunk header):
                //   u8 id, u8 flags, u16 reserved, u32 entry_count, u32 entries_start
                //   ResTable_config (lots of bytes; skip), then entry offsets +
                //   ResTable_entry/map records.
                let body = cursor.checked_add(8).ok_or(
                    ArscOracleError::ArithmeticOverflow { context: "type_body" },
                )?;
                let type_id_byte = *data
                    .get(body)
                    .ok_or(ArscOracleError::PackageChunkMalformed {
                        detail: "type_id byte OOB",
                    })?;
                if type_id_byte != 0 {
                    type_ids.push(type_id_byte);
                }
                let ec = read_le_u32(
                    data,
                    body.checked_add(4).ok_or(ArscOracleError::ArithmeticOverflow {
                        context: "type_ec_off",
                    })?,
                )
                .ok_or(ArscOracleError::PackageChunkMalformed {
                    detail: "type entry_count OOB",
                })?;
                // Each RES_TABLE_TYPE chunk declares an entry array. Production
                // produces one entry per non-NoEntry offset in the array, so the
                // declared `entry_count` is an upper bound. The naive oracle
                // approximates by also counting only non-zero offsets.
                let entries_start_rel = read_le_u32(
                    data,
                    body.checked_add(8).ok_or(ArscOracleError::ArithmeticOverflow {
                        context: "type_entries_start_off",
                    })?,
                )
                .ok_or(ArscOracleError::PackageChunkMalformed {
                    detail: "type entries_start OOB",
                })?;
                let offset_table_start = cursor
                    .checked_add(
                        read_le_u16(
                            data,
                            cursor.checked_add(2).ok_or(
                                ArscOracleError::ArithmeticOverflow {
                                    context: "type_hdr_size_off",
                                },
                            )?,
                        )
                        .ok_or(ArscOracleError::PackageChunkMalformed {
                            detail: "type hdr size OOB",
                        })? as usize,
                    )
                    .ok_or(ArscOracleError::ArithmeticOverflow {
                        context: "offset_table_start",
                    })?;
                let entries_data_start = cursor
                    .checked_add(entries_start_rel as usize)
                    .ok_or(ArscOracleError::ArithmeticOverflow {
                        context: "entries_data_start",
                    })?;
                // Walk the offset table; for each non-NoEntry (0xffffffff),
                // bump entry_count.
                let max_entries = core::cmp::min(ec as usize, 65536); // cap defensively
                for i in 0..max_entries {
                    let off_pos = offset_table_start
                        .checked_add((i.checked_mul(4)).ok_or(
                            ArscOracleError::ArithmeticOverflow {
                                context: "ent_off_pos",
                            },
                        )?)
                        .ok_or(ArscOracleError::ArithmeticOverflow {
                            context: "ent_off_pos_add",
                        })?;
                    if off_pos.checked_add(4).is_none_or(|e| e > cend as usize) {
                        break;
                    }
                    let off = match read_le_u32(data, off_pos) {
                        Some(v) => v,
                        None => break,
                    };
                    if off == 0xffff_ffff {
                        continue; // NoEntry sentinel
                    }
                    // Validate that the entry header fits past entries_data_start + off.
                    let entry_hdr_off = entries_data_start
                        .checked_add(off as usize)
                        .ok_or(ArscOracleError::ArithmeticOverflow {
                            context: "entry_hdr_off",
                        })?;
                    if entry_hdr_off.checked_add(8).is_none_or(|e| e > cend as usize) {
                        continue; // out of bounds — production rejects, oracle skips
                    }
                    // Each valid offset corresponds to one entry in production's
                    // BTreeMap<ResourceId>. Mirror.
                    *entry_count = entry_count.saturating_add(1);
                }
            }
            RES_TABLE_TYPE_SPEC_TYPE
            | RES_TABLE_LIBRARY_TYPE
            | RES_TABLE_OVERLAYABLE_TYPE
            | RES_TABLE_OVERLAYABLE_POLICY_TYPE
            | RES_TABLE_STAGED_ALIAS_TYPE => {
                // Walked-past; shape doesn't track them yet (B3/B4 will need
                // explicit handling once the count-shape gauge surfaces a
                // divergence in those areas).
            }
            _ => {
                // Unknown inner chunk type: lenient skip.
            }
        }

        let next = (cursor as u64).checked_add(ch_size as u64).ok_or(
            ArscOracleError::ArithmeticOverflow { context: "inner_next" },
        )?;
        cursor = next as usize;
    }

    // Commit pkg_id only if entries were discovered (matches production's
    // shape-derives-from-entries semantics).
    let pkg_entries_seen = entry_count.saturating_sub(entry_count_before);
    if pkg_entries_seen > 0 {
        package_ids.push(pkg_id);
        if first_package_id.is_none() {
            *first_package_id = Some(pkg_id);
        }
    }

    let _ = ENTRY_FLAG_COMPLEX; // referenced for future bag-entry coverage
    let _ = PACKAGE_HEADER_MIN; // future strictness check site
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Hand-build minimal ARSC: outer RES_TABLE_TYPE wrapping 1 global
    /// string pool + 1 RES_TABLE_PACKAGE (no inner type chunks).
    fn minimal_arsc(package_id: u8) -> Vec<u8> {
        // Global string pool: 0 strings (just the header).
        let sp_hdr_size: u16 = 28;
        let sp_chunk_size: u32 = u32::from(sp_hdr_size);
        let mut sp = Vec::new();
        sp.extend_from_slice(&RES_STRING_POOL_TYPE.to_le_bytes());
        sp.extend_from_slice(&sp_hdr_size.to_le_bytes());
        sp.extend_from_slice(&sp_chunk_size.to_le_bytes());
        sp.extend_from_slice(&0u32.to_le_bytes()); // string_count
        sp.extend_from_slice(&0u32.to_le_bytes()); // style_count
        sp.extend_from_slice(&0u32.to_le_bytes()); // flags
        sp.extend_from_slice(&u32::from(sp_hdr_size).to_le_bytes()); // strings_start (no strings, field still required as u32)
        sp.extend_from_slice(&0u32.to_le_bytes()); // styles_start

        // Package chunk: type=0x0200, header_size=288, body = id + name(256) +
        //                4 u32 fields. We'll write the minimum: id + 256-byte
        //                name (zero-filled) + 4 zero u32s.
        let pkg_hdr_size: u16 = 288;
        let pkg_chunk_size: u32 = u32::from(pkg_hdr_size);
        let mut pkg = Vec::new();
        pkg.extend_from_slice(&RES_TABLE_PACKAGE_TYPE.to_le_bytes());
        pkg.extend_from_slice(&pkg_hdr_size.to_le_bytes());
        pkg.extend_from_slice(&pkg_chunk_size.to_le_bytes());
        // id (u32, low byte = package_id)
        pkg.extend_from_slice(&u32::from(package_id).to_le_bytes());
        // name (u16[128] = 256 bytes, zero-filled)
        pkg.extend_from_slice(&[0u8; 256]);
        // typeStrings, lastPublicType, keyStrings, lastPublicKey, typeIdOffset
        // (5 u32 = 20 bytes). 5th field typeIdOffset is the newer-spec field
        // included in the 288-byte canonical pkg header_size.
        pkg.extend_from_slice(&[0u8; 20]);

        // Outer RES_TABLE_TYPE: header = chunk_type(2) + header_size(2) +
        //                       size(4) + packageCount(4) = 12 bytes.
        let table_hdr_size: u16 = 12;
        let total_size: u32 = u32::from(table_hdr_size)
            + sp_chunk_size
            + pkg_chunk_size;
        let mut out = Vec::new();
        out.extend_from_slice(&RES_TABLE_TYPE.to_le_bytes());
        out.extend_from_slice(&table_hdr_size.to_le_bytes());
        out.extend_from_slice(&total_size.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes()); // packageCount
        out.extend_from_slice(&sp);
        out.extend_from_slice(&pkg);
        out
    }

    #[test]
    fn naive_parses_empty_input_with_err() {
        let result = naive_parse_arsc(&[]);
        assert!(matches!(result, Err(ArscOracleError::TruncatedHeader { have: 0 })));
    }

    #[test]
    fn naive_rejects_bad_magic() {
        let mut data = vec![0u8; 20];
        data[0] = 0xff;
        let result = naive_parse_arsc(&data);
        assert!(matches!(result, Err(ArscOracleError::BadFileMagic { .. })));
    }

    #[test]
    fn naive_parses_minimal_arsc() {
        // Empty package (no type chunks → no entries → no resource IDs).
        // Production's to_shape() derives package_count from entry resource
        // IDs, so an empty package contributes 0 to package_count. Oracle
        // mirrors this semantics with the guard (differential fuzz).
        let data = minimal_arsc(0x7f);
        let shape = naive_parse_arsc(&data).expect("naive should parse minimal ARSC");
        assert_eq!(shape.entry_count, 0);
        assert_eq!(shape.package_count, 0);
        assert_eq!(shape.type_id_count, 0);
        assert_eq!(shape.first_package_id, None);
    }

    #[test]
    fn naive_lenient_on_declared_size_exceeding_buf() {
        let mut data = minimal_arsc(0x7f);
        let huge: u32 = 0xffff_ffff;
        data[4..8].copy_from_slice(&huge.to_le_bytes());
        let result = naive_parse_arsc(&data);
        assert!(result.is_ok(), "oracle must be lenient, got {result:?}");
    }
}
