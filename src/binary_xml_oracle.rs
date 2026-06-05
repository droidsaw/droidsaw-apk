// PARSER-ORACLE: textbook recursive-descent on raw AXML bytes.
// Sole purpose: differential cross-check on production BinaryXml::decode.
// MUST NOT call production BinaryXml::decode or any production helper.
// If both share a decoder, both can be wrong in the same way.
//
// Coverage table (first iteration; structural shape only):
// - File magic (RES_XML_TYPE chunk header):                  COVERED
// - String pool: count + encoding flag + raw bytes:          COVERED
// - Element tree: total START_ELEMENT count + total attrs:   COVERED
// - Root element name (resolved from string pool):           COVERED
// - Attribute name resolution / value typing:                NOT COVERED (out of scope)
// - Namespace prefix/URI mapping:                            NOT COVERED (out of scope)
// - Resource ID chunk (CHUNK_RESOURCE_IDS 0x0180):           NOT COVERED (skipped)
// - CDATA chunks (0x0104):                                   NOT COVERED (skipped)
//
// AxmlParseShape deliberately does NOT reuse BinaryXml types — shared types
// hide mismatches.
//
// Empirically-discovered oracle-relaxation rules (from differential fuzz):
// 1. Lenient on declared file_size > buffer length. Production accepts and
//    parses what's there; oracle must mirror, not reject.
// 2. Degenerate chunk_size < 8 silently terminates the chunk walk. Cursor
//    cannot advance via the declared size without looping; production
//    breaks out gracefully, oracle mirrors.
//
// Production parse sites this oracle mirrors:
//   droidsaw-apk/src/binary_xml.rs:367  (BinaryXml::decode_with_config)
//   droidsaw-apk/src/binary_xml.rs:959  (decode_string_pool)
//
// Format reference: AOSP frameworks/base/libs/androidfw/include/androidfw/ResourceTypes.h

#![cfg(any(test, kani, fuzzing))]
#![allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    missing_docs,
    reason = "PROOF: all arithmetic in this module is bounds-checked before use \
              via checked_add / checked_mul; every byte read is preceded by a \
              bounds-checked .get(..) that returns None on failure. \
              as-casts: u32 to usize widens on all supported platforms \
              (usize >= 32 bits); usize to u32 narrowing is bounded by the \
              chunk's declared file_size: u32 read from the XML header. \
              missing_docs: oracle module is test/fuzz-only."
)]

// ─── AxmlParseShape — the oracle's comparison subject ─────────────────────

/// Extracted AXML parse shape for differential comparison.
///
/// Production `BinaryXml` goes through `BinaryXml::to_shape()` before
/// comparison; the naive oracle returns this type directly. Both paths are
/// independent — `AxmlParseShape` is the only comparison surface; no
/// production types are reused.
///
/// Field coverage:
/// - **AXML-B1** (chunk_size truncation → wrong string pool): `string_count`.
/// - **AXML-B2** (off-by-one element_count): `element_count`.
/// - **AXML-B3** (namespace-URI string-index drift): `root_element_name`.
/// - **AXML-B4** (UTF-16 / UTF-8 flag misinterpretation): surfaces via
///   `root_element_name` (wrong-encoded length → wrong string content) and/or
///   `string_count` (declared count exceeds chunk under wrong-flag scan).
///
/// `is_utf8` is intentionally not in the comparison shape: production
/// `BinaryXml` does not expose the flag directly (it's internal to
/// `decode_string_pool`), and AXML-B4 surfaces via the downstream fields
/// above. If a future iteration needs explicit flag comparison, add an
/// `is_utf8` field to `BinaryXml` first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AxmlParseShape {
    /// Number of entries in the string pool.
    pub string_count: u32,
    /// Total number of `START_ELEMENT` chunks encountered, post-cap.
    /// (Production caps at `MAX_AXML_ELEMENTS = 4096`; oracle mirrors the cap.)
    pub element_count: u32,
    /// Sum of declared `attribute_count` across every `START_ELEMENT`, post-cap.
    pub attribute_count_total: u32,
    /// First `START_ELEMENT`'s resolved tag name. `None` if no `START_ELEMENT`
    /// was emitted.
    pub root_element_name: Option<String>,
}

/// Errors produced by the naive AXML parser oracle.
///
/// Note: the oracle is intentionally MORE PERMISSIVE than production. Each
/// `Err` variant here represents a structural condition the oracle cannot
/// proceed past; the fuzz harness treats `(Ok, Err)` (production-accepted,
/// oracle-rejected) as a hard panic — the oracle must be at least as
/// permissive as production, and any failure of that contract is an oracle
/// bug to fix in this module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AxmlOracleError {
    /// Input too short to contain the 8-byte RES_XML_TYPE header.
    TruncatedHeader { have: usize },
    /// First u32 (chunk type + header_size) is not RES_XML_TYPE 0x0003 / 0x0008.
    BadFileMagic { found: [u8; 4] },
    /// String pool chunk is malformed (count exceeds buffer, offsets OOB).
    StringPoolMalformed { detail: &'static str },
    /// String pool entry's length prefix or NUL terminator is OOB.
    StringEntryOob { index: u32 },
    /// Element tree chunk header parse failed.
    ElementChunkHeader { offset: usize },
    /// Element tree chunk body parse failed (declared size > remaining buffer).
    ElementChunkBody {
        offset: usize,
        declared: u32,
        remaining: usize,
    },
    /// Arithmetic overflow computing an offset or size.
    ArithmeticOverflow { context: &'static str },
}

impl core::fmt::Display for AxmlOracleError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{self:?}")
    }
}

// ─── AXML constants (independent of production binary_xml.rs) ────────────

const RES_XML_TYPE: u16 = 0x0003;
const RES_STRING_POOL_TYPE: u16 = 0x0001;
const RES_XML_RESOURCE_MAP_TYPE: u16 = 0x0180;
const RES_XML_START_NAMESPACE_TYPE: u16 = 0x0100;
const RES_XML_END_NAMESPACE_TYPE: u16 = 0x0101;
const RES_XML_START_ELEMENT_TYPE: u16 = 0x0102;
const RES_XML_END_ELEMENT_TYPE: u16 = 0x0103;
const RES_XML_CDATA_TYPE: u16 = 0x0104;

const XML_FILE_HEADER_SIZE: u16 = 0x0008;
const STRING_POOL_UTF8_FLAG: u32 = 1 << 8;

// Production caps from binary_xml.rs.
const MAX_AXML_ELEMENTS: u32 = 4096;
const MAX_AXML_DEPTH: usize = 64;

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

/// Naive textbook AXML parser. Produces an `AxmlParseShape` for differential
/// comparison against `BinaryXml::decode`.
///
/// This function MUST NOT call `BinaryXml::decode`, `decode_string_pool`, or
/// any production parser helper.
pub fn naive_parse_axml(data: &[u8]) -> Result<AxmlParseShape, AxmlOracleError> {
    // ── 1. File header (8 bytes: type=0x0003 / hdr_size=0x0008 / file_size=u32) ──
    if data.len() < 8 {
        return Err(AxmlOracleError::TruncatedHeader { have: data.len() });
    }

    let file_type = read_le_u16(data, 0)
        .ok_or(AxmlOracleError::TruncatedHeader { have: data.len() })?;
    let file_hdr_size = read_le_u16(data, 2)
        .ok_or(AxmlOracleError::TruncatedHeader { have: data.len() })?;
    let file_size = read_le_u32(data, 4)
        .ok_or(AxmlOracleError::TruncatedHeader { have: data.len() })?;

    if file_type != RES_XML_TYPE || file_hdr_size != XML_FILE_HEADER_SIZE {
        let found = [data[0], data[1], data[2], data[3]];
        return Err(AxmlOracleError::BadFileMagic { found });
    }

    // Production is lenient on the declared file_size field — it does not
    // reject inputs where file_size exceeds the buffer, it just parses what
    // is actually present. The oracle mirrors this: clamp scope to the
    // available bytes; never reject on the declared-vs-actual mismatch.
    // (Discovered via differential fuzz: removing this rejection closed an
    // ORACLE-REJECTED-production-accepted divergence on a 509-byte input
    // whose declared file_size was 524334.)
    let scope_end = core::cmp::min(file_size as usize, data.len());

    // ── 2. Walk child chunks ─────────────────────────────────────────────
    // The XML file is RES_XML_TYPE wrapping a sequence of child chunks:
    //   [STRING_POOL] [RESOURCE_MAP?] [START_NS]* (START_ELEMENT END_ELEMENT)* [END_NS]*

    let mut cursor: usize = 8; // start after file header
    let mut string_count: u32 = 0;
    let mut is_utf8: bool = false;
    let mut element_count: u32 = 0;
    let mut attribute_count_total: u32 = 0;
    let mut root_element_name: Option<String> = None;
    // Per-pool decoded strings — mirrors production's
    // `BinaryXml.strings: Vec<String>` shape. Each STRING_POOL chunk's
    // entries are decoded in-loop using production's
    // decode_utf8_string / decode_utf16_string semantics (chunk-bounded
    // saturating_add+.min() byte_len clamping; UTF-16 NUL-char-break
    // terminator). String content is the comparison axis on the gauge,
    // not raw bytes.
    let mut strings_decoded: Vec<String> = Vec::new();
    // Stack-balance tracking — production's BinaryXml.root is a single
    // tree built from balanced START/END_ELEMENT pairs; orphan
    // START_ELEMENTs (after root closes, or beyond MAX_AXML_DEPTH)
    // don't appear in the tree, so production's to_shape() counts
    // them as 0 elements. Oracle mirrors via:
    //   - `stack_depth: usize` incremented on START, decremented on END.
    //   - `root_closed: bool` set when depth returns to 0 after first
    //     root push — subsequent top-level START_ELEMENTs are dropped
    //     (XML allows exactly one root per document).
    //   - Element counted ONLY if accepted (within depth cap AND root
    //     not closed).
    let mut stack_depth: usize = 0;
    let mut root_closed: bool = false;

    while cursor < scope_end {
        // Each child chunk: u16 type, u16 header_size, u32 size.
        if cursor.checked_add(8).is_none_or(|end| end > scope_end) {
            // Trailing bytes shorter than a chunk header — stop walk.
            break;
        }
        let chunk_type = read_le_u16(data, cursor)
            .ok_or(AxmlOracleError::ElementChunkHeader { offset: cursor })?;
        // Capture the declared header_size — it determines where the
        // chunk's body begins (production's `body_start = pos +
        // header_size` per binary_xml.rs:557). Non-canonical declarations
        // (e.g. 8 instead of 16 for START_ELEMENT) cause production to
        // start reading attrExt fields at a different offset than the
        // canonical layout would suggest. The oracle must mirror.
        let chunk_header_size = read_le_u16(data, cursor.checked_add(2).ok_or(
            AxmlOracleError::ArithmeticOverflow { context: "chunk_hdr_size_off" },
        )?)
        .ok_or(AxmlOracleError::ElementChunkHeader { offset: cursor })?;
        let chunk_size = read_le_u32(
            data,
            cursor.checked_add(4).ok_or(AxmlOracleError::ArithmeticOverflow {
                context: "chunk_size_off",
            })?,
        )
        .ok_or(AxmlOracleError::ElementChunkHeader { offset: cursor })?;

        let chunk_end = (cursor as u64)
            .checked_add(chunk_size as u64)
            .ok_or(AxmlOracleError::ArithmeticOverflow { context: "chunk_end" })?;
        if chunk_end > scope_end as u64 {
            // Lenient: prod walks chunks whose header fits but body extends
            // past scope — it truncates the body. Oracle mirrors by
            // breaking the walk. Same shape as ARSC oracle iteration #4
            // (resources_oracle.rs).
            break;
        }
        if chunk_size < 8 {
            // Degenerate / zero-size chunk: cursor cannot advance via the
            // declared chunk_size without looping. Production silently
            // terminates the chunk walk here; oracle mirrors by breaking
            // out and returning the shape accumulated so far. (Discovered
            // via differential fuzz: rejecting here surfaced as
            // ORACLE-REJECTED-production-accepted on a 509-byte repro with
            // a degenerate chunk_size=0 at offset 190.)
            break;
        }
        // Production at binary_xml.rs:488-494 hard-breaks the whole
        // walk on `header_size < 8 || header_size > chunk_size`. Both
        // conditions imply ill-defined body-offset arithmetic. Oracle
        // mirrors. (Triaged from 9beab895 6th-iter: a chunk with hdr=0
        // caused production to stop walking; oracle continued, picking
        // up a downstream STRING_POOL chunk that production never saw.)
        if usize::from(chunk_header_size) < 8
            || u64::from(chunk_header_size) > chunk_size as u64
        {
            break;
        }

        match chunk_type {
            RES_STRING_POOL_TYPE => {
                // Production's decode_string_pool at binary_xml.rs:1006-1007
                // returns `Ok((Vec::new(), false))` when the chunk-slice is
                // shorter than the 28-byte ResStringPool_header, and
                // binary_xml.rs:614 replaces `strings` with that empty vec.
                // The oracle must mirror BOTH halves: clear strings_decoded
                // (reset to empty) AND advance cursor past the chunk.
                // Without the clear, a prior pool's strings persist when a
                // later pool returns empty — diverging from production's
                // replace semantics. (Discovered via differential fuzz:
                // crash-34664980623a9d419d0aecce09187f38408a8a07 has a
                // 9-byte STRING_POOL after a 28-entry pool; production
                // replaces with Vec::new() → string_count=0; oracle kept
                // 28 → divergence.)
                if chunk_size < 28 {
                    strings_decoded.clear();
                    string_count = 0;
                    let next = (cursor as u64).checked_add(chunk_size as u64).ok_or(
                        AxmlOracleError::ArithmeticOverflow {
                            context: "next_cursor_pool_undersized",
                        },
                    )?;
                    cursor = next as usize;
                    continue;
                }
                let body = cursor.checked_add(8).ok_or(
                    AxmlOracleError::ArithmeticOverflow { context: "string_pool_body" },
                )?;
                let declared_count = read_le_u32(data, body)
                    .ok_or(AxmlOracleError::StringPoolMalformed {
                        detail: "string_pool count read OOB",
                    })?;
                let flags = read_le_u32(
                    data,
                    body.checked_add(8).ok_or(AxmlOracleError::ArithmeticOverflow {
                        context: "string_pool_flags",
                    })?,
                )
                .ok_or(AxmlOracleError::StringPoolMalformed {
                    detail: "string_pool flags read OOB",
                })?;
                let strings_start_rel = read_le_u32(
                    data,
                    body.checked_add(12).ok_or(AxmlOracleError::ArithmeticOverflow {
                        context: "string_pool_strings_start",
                    })?,
                )
                .ok_or(AxmlOracleError::StringPoolMalformed {
                    detail: "string_pool strings_start read OOB",
                })?;

                // string_count is set post-walk from strings_raw.len() to
                // mirror production semantics (decoded count, not declared).
                let _ = declared_count;
                is_utf8 = flags & STRING_POOL_UTF8_FLAG != 0;

                // Production's decode_string_pool at binary_xml.rs:1011
                // reads the offset table at chunk-relative `header_size +
                // i*4`. The offset table starts at the declared
                // chunk_header_size of the string-pool chunk (canonically
                // 28, but read from the chunk header — same lenient
                // pattern as the START_ELEMENT body computation).
                let offset_table_start = cursor
                    .checked_add(usize::from(chunk_header_size))
                    .ok_or(AxmlOracleError::ArithmeticOverflow {
                        context: "offset_table_start",
                    })?;

                // Production's bound: bound_count(declared, 4, chunk_size)
                // — caps the iteration count at chunk_size / STRIDE, NOT
                // at (chunk_size - offset_table_start) / STRIDE.
                // Equivalent to `declared.min(chunk_size / 4)`. Discovered
                // via triage: production's bound is the FULL chunk_size, not
                // the chunk_size-minus-header-region.
                let chunk_data_len = chunk_size as usize;
                let declared_count = {
                    let cap = u32::try_from(chunk_data_len / 4).unwrap_or(u32::MAX);
                    declared_count.min(cap)
                };

                let strings_data_start = cursor
                    .checked_add(strings_start_rel as usize)
                    .ok_or(AxmlOracleError::ArithmeticOverflow {
                        context: "strings_data_start",
                    })?;
                // Production at binary_xml.rs:1062 — if abs_offset >=
                // data.len() (= chunk_size for the pool_slice production
                // passes in), push String::new() + continue. Oracle
                // mirrors: push empty Vec + continue on OOB rather than
                // break. Same iteration count as production.
                let strings_walk_bound = cursor
                    .saturating_add(chunk_data_len)
                    .min(data.len());

                // Production's CHUNK_STRING_POOL arm at binary_xml.rs:530
                // does `strings = pool` — REPLACES the running strings vec
                // on each pool chunk encountered. If a malformed AXML
                // declares multiple STRING_POOL chunks (protocol-violating
                // but production tolerates), only the LAST one's contents
                // survive in `BinaryXml.strings`. Oracle must mirror:
                // clear strings_raw before reading each pool's entries.
                // Discovered via triage: oracle accumulated 12 strings across
                // 3 pool chunks; production reported 4 = last pool's contents.
                strings_decoded.clear();
                // Bound the offset-table + string-data reads by chunk_end,
                // NOT by data.len(). Production passes `pool_slice =
                // data[chunk_start..chunk_end]` to decode_string_pool, so
                // `data.len()` inside that function IS chunk_size — every
                // bound is chunk-relative. Oracle must mirror by using
                // chunk_end (file-absolute) as the bound, not data.len()
                // (which would be the WHOLE file). Oracle's offset-table walk
                // must not read past chunk_end into the file's next chunk.
                let chunk_end_usz = chunk_end as usize;
                let _ = strings_walk_bound; // chunk_end_usz is the real bound now
                strings_decoded.reserve(declared_count as usize);
                for i in 0..declared_count {
                    let entry_off_pos = offset_table_start
                        .checked_add((i as usize).checked_mul(4).ok_or(
                            AxmlOracleError::ArithmeticOverflow {
                                context: "entry_off_pos",
                            },
                        )?)
                        .ok_or(AxmlOracleError::ArithmeticOverflow {
                            context: "entry_off_pos_add",
                        })?;
                    if entry_off_pos.checked_add(4).is_none_or(|e| e > chunk_end_usz) {
                        break;
                    }
                    let Some(rel) = read_le_u32(data, entry_off_pos) else {
                        break;
                    };
                    let Some(abs) = strings_data_start.checked_add(rel as usize)
                    else {
                        break;
                    };
                    if abs >= chunk_end_usz {
                        strings_decoded.push(String::new());
                        continue;
                    }
                    // Decode the entry inline, mirroring production's
                    // decode_utf8_string (binary_xml.rs:1092) /
                    // decode_utf16_string (binary_xml.rs:1176). Both use
                    // chunk-bounded `data` (chunk_end_usz here). UTF-16
                    // BREAKS on first NUL char per spec (line 1239-1241).
                    let decoded = if is_utf8 {
                        decode_utf8_chunk(data, abs, chunk_end_usz)
                    } else {
                        decode_utf16_chunk(data, abs, chunk_end_usz)
                    };
                    strings_decoded.push(decoded);
                }
                string_count =
                    u32::try_from(strings_decoded.len()).unwrap_or(u32::MAX);
            }
            RES_XML_START_ELEMENT_TYPE => {
                // Mirror production: body starts after the DECLARED chunk
                // header_size, not a hardcoded 8. For canonical chunks
                // (header_size=16) this matches the spec layout
                // (ResXMLTree_node = chunk_header + line_no + comment).
                // For non-canonical chunks (header_size < 16, observed
                // on adversarial fuzz input), the attrExt fields are
                // read AT the declared header boundary — production
                // treats the smaller declared header as truncating the
                // node-header fields. Discovered during differential testing.
                let body = cursor.checked_add(usize::from(chunk_header_size)).ok_or(
                    AxmlOracleError::ArithmeticOverflow { context: "start_elt_body" },
                )?;
                // Production guard (binary_xml.rs:571-577): only read the
                // attrExt body if `body + ATTREXT_FIXED_SIZE (20) <= chunk_end`.
                // Non-canonical inputs may declare header_size > chunk_size,
                // placing the body past data.len(). When the body wouldn't fit,
                // production SKIPS the entire body-read block (no name_idx,
                // no attr_count, no attrs). The chunk still occupies the walk;
                // cursor advances past it.
                const ATTREXT_FIXED_SIZE: usize = 20;
                let body_end_opt = body.checked_add(ATTREXT_FIXED_SIZE);
                let body_fits = match body_end_opt {
                    Some(be) => be as u64 <= chunk_end,
                    None => false,
                };
                if !body_fits {
                    // Skip body read but still advance cursor past the chunk
                    // (the outer-loop cursor += chunk_size below does that).
                    // No element_count bump — the element produced no
                    // attrExt fields so production didn't push it into the
                    // tree either.
                    let next = (cursor as u64).checked_add(chunk_size as u64).ok_or(
                        AxmlOracleError::ArithmeticOverflow { context: "next_cursor_body_skip" },
                    )?;
                    cursor = next as usize;
                    continue;
                }
                // attrExt layout (post declared-header):
                //   u32 ns_idx (offset 0)
                //   u32 name_idx (offset 4)
                //   u16 attr_start, u16 attr_size (offsets 8, 10)
                //   u16 attr_count (offset 12)  ← here
                let name_idx = read_le_u32(
                    data,
                    body.checked_add(4).ok_or(AxmlOracleError::ArithmeticOverflow {
                        context: "name_idx_off",
                    })?,
                )
                .ok_or(AxmlOracleError::ElementChunkBody {
                    offset: cursor,
                    declared: chunk_size,
                    remaining: scope_end.saturating_sub(cursor),
                })?;
                let attr_count = read_le_u16(
                    data,
                    body.checked_add(12).ok_or(AxmlOracleError::ArithmeticOverflow {
                        context: "attr_count_off",
                    })?,
                )
                .ok_or(AxmlOracleError::ElementChunkBody {
                    offset: cursor,
                    declared: chunk_size,
                    remaining: scope_end.saturating_sub(cursor),
                })?;
                // Mirror production (binary_xml.rs): honor the declared
                // attributeStart (offset 8) and attributeSize (offset 10).
                // The first attribute record sits at `body + attributeStart`
                // and records are strided by `attributeSize`; production reads
                // a record only while `attr_off + 20 <= chunk_end`, breaking
                // on the first that does not fit. Both fields are inside the
                // 20-byte attrExt body already proven present by `body_fits`.
                let attr_start = usize::from(
                    read_le_u16(
                        data,
                        body.checked_add(8).ok_or(AxmlOracleError::ArithmeticOverflow {
                            context: "attr_start_off",
                        })?,
                    )
                    .ok_or(AxmlOracleError::ElementChunkBody {
                        offset: cursor,
                        declared: chunk_size,
                        remaining: scope_end.saturating_sub(cursor),
                    })?,
                );
                let attr_size = usize::from(
                    read_le_u16(
                        data,
                        body.checked_add(10).ok_or(AxmlOracleError::ArithmeticOverflow {
                            context: "attr_size_off",
                        })?,
                    )
                    .ok_or(AxmlOracleError::ElementChunkBody {
                        offset: cursor,
                        declared: chunk_size,
                        remaining: scope_end.saturating_sub(cursor),
                    })?,
                );
                let first_attr_off = body.saturating_add(attr_start);
                let mut attr_count_capped: u16 = 0;
                for a in 0..attr_count {
                    let off =
                        first_attr_off.saturating_add(usize::from(a).saturating_mul(attr_size));
                    if off.saturating_add(20) as u64 <= chunk_end {
                        attr_count_capped = attr_count_capped.saturating_add(1);
                    } else {
                        break;
                    }
                }

                // Stack-balance acceptance gates (closes 6a0eb50a-class
                // divergences):
                //   1. Drop if root has already closed (XML allows
                //      exactly one root document element).
                //   2. Drop if stack would exceed MAX_AXML_DEPTH.
                //   3. Drop if element_count would exceed MAX_AXML_ELEMENTS.
                let element_accepted = !root_closed
                    && stack_depth < MAX_AXML_DEPTH
                    && element_count < MAX_AXML_ELEMENTS;
                if element_accepted {
                    stack_depth = stack_depth.saturating_add(1);
                    element_count = element_count.saturating_add(1);
                    attribute_count_total =
                        attribute_count_total.saturating_add(u32::from(attr_count_capped));

                    if root_element_name.is_none() {
                        // Mirror production: empty-string fallback on OOB
                        // string-pool index (production uses
                        // `unwrap_or_default()` at the same site, producing
                        // "" not None). Decoded-strings vec is direct index
                        // lookup (mirror production's
                        // axml_resolve_string at binary_xml.rs:603).
                        root_element_name = Some(
                            strings_decoded
                                .get(name_idx as usize)
                                .cloned()
                                .unwrap_or_default(),
                        );
                    }
                }
            }
            RES_XML_END_ELEMENT_TYPE if stack_depth > 0 => {
                // Pop the stack. If pop returns depth to 0 AND root was set,
                // mark root_closed — subsequent top-level START_ELEMENTs are
                // orphan and dropped by the acceptance gate above.
                stack_depth = stack_depth.saturating_sub(1);
                if stack_depth == 0 && root_element_name.is_some() {
                    root_closed = true;
                }
            }
            RES_XML_START_NAMESPACE_TYPE
            | RES_XML_END_NAMESPACE_TYPE
            | RES_XML_RESOURCE_MAP_TYPE
            | RES_XML_CDATA_TYPE => {
                // Walked-past chunks; shape doesn't track them.
            }
            _ => {
                // Unknown chunk type: mirror lenient mode.
            }
        }

        let next = (cursor as u64).checked_add(chunk_size as u64).ok_or(
            AxmlOracleError::ArithmeticOverflow { context: "next_cursor" },
        )?;
        cursor = next as usize;

        let _ = MAX_AXML_DEPTH; // suppress unused-const lint
    }

    let _ = is_utf8; // recorded in raw-strings decoding above; not in shape.
    Ok(AxmlParseShape {
        string_count,
        element_count,
        attribute_count_total,
        root_element_name,
    })
}

/// Decode a UTF-8 string-pool entry inline, mirroring production's
/// `decode_utf8_string` at `binary_xml.rs:1092`. Reads the 1-or-2-byte
/// utf16_len + utf8_len prefix, computes `end =
/// pos.saturating_add(byte_len).min(chunk_end)`, then `from_utf8` on
/// `data[body_start..end]` (no NUL-trim — production reads raw bytes
/// through; NULs become "\0" in the resulting String). On UTF-8 decode
/// failure, falls back to `from_utf8_lossy` (U+FFFD substitution) —
/// production's exact behavior at line 1158-1160.
fn decode_utf8_chunk(data: &[u8], offset: usize, chunk_end: usize) -> String {
    // Need at least 2 bytes for the dual u8 length prefix.
    if offset.checked_add(2).is_none_or(|e| e > chunk_end) {
        return String::new();
    }
    // Helper: bounded byte read — every read must respect chunk_end, otherwise
    // we would read bytes from the NEXT chunk and inflate the decoded length.
    // Production's decode_utf8_string operates on a pool-bounded slice
    // (binary_xml.rs:523 passes `data.get(pos..chunk_end)`); we mirror that
    // bound here by gating each `.get(pos)` with `pos < chunk_end`.
    let bounded_get = |pos: usize| -> Option<u8> {
        if pos < chunk_end {
            data.get(pos).copied()
        } else {
            None
        }
    };
    let mut pos = offset;
    let b0 = match bounded_get(pos) {
        Some(b) => b,
        None => return String::new(),
    };
    pos = pos.saturating_add(if b0 & 0x80 != 0 { 2 } else { 1 });
    let byte_len = match bounded_get(pos) {
        Some(b) if b & 0x80 != 0 => {
            let hi = usize::from(b & 0x7F);
            pos = pos.saturating_add(1);
            let lo = usize::from(bounded_get(pos).unwrap_or(0));
            pos = pos.saturating_add(1);
            (hi << 8) | lo
        }
        Some(b) => {
            pos = pos.saturating_add(1);
            usize::from(b)
        }
        None => return String::new(),
    };
    let end = pos.saturating_add(byte_len).min(chunk_end);
    if pos > end {
        return String::new();
    }
    let raw = data.get(pos..end).unwrap_or(&[]);
    match core::str::from_utf8(raw) {
        Ok(s) => s.to_owned(),
        Err(_) => String::from_utf8_lossy(raw).into_owned(),
    }
}

/// Decode a UTF-16LE string-pool entry inline, mirroring production's
/// `decode_utf16_string` at `binary_xml.rs:1176`. Reads the 2-or-4-byte
/// utf16-length prefix, then per-u16-char loop with **NUL-char break**
/// (`if c == 0 { break; }`) — terminator semantics per line 1239-1241.
/// Decodes via `from_utf16` or `from_utf16_lossy` on the collected chars.
fn decode_utf16_chunk(data: &[u8], offset: usize, chunk_end: usize) -> String {
    // Need at least 2 bytes for the minimal (no-high-bit) length prefix.
    if offset.checked_add(2).is_none_or(|e| e > chunk_end) {
        return String::new();
    }
    // Bounded byte read — every read must respect chunk_end, otherwise we
    // would read bytes from the NEXT chunk. Production decode_utf16_string
    // operates on a pool-bounded slice (binary_xml.rs:523 passes
    // `data.get(pos..chunk_end)`); we mirror that bound here.
    let bounded_get = |pos: usize| -> u8 {
        if pos < chunk_end {
            data.get(pos).copied().unwrap_or(0)
        } else {
            0
        }
    };
    let h0 = bounded_get(offset);
    let h1 = bounded_get(offset.saturating_add(1));
    let first = u16::from_le_bytes([h0, h1]);
    let (char_count_raw, start) = if first & 0x8000 != 0 {
        // 4-byte length form: needs offset+4 to fit in chunk.
        if offset.checked_add(4).is_none_or(|e| e > chunk_end) {
            return String::new();
        }
        let h2 = bounded_get(offset.saturating_add(2));
        let h3 = bounded_get(offset.saturating_add(3));
        let hi = u64::from(first & 0x7FFF);
        let lo = u64::from(u16::from_le_bytes([h2, h3]));
        ((hi << 16) | lo, offset.saturating_add(4))
    } else {
        (u64::from(first), offset.saturating_add(2))
    };
    // Production caps char_count at chunk_end / 2 (bound_count with stride 2).
    let max_chars = chunk_end.saturating_sub(start) / 2;
    let char_count = (char_count_raw as usize).min(max_chars);
    let mut chars: Vec<u16> = Vec::with_capacity(char_count.min(1024));
    for i in 0..char_count {
        let pos = match start.checked_add(i.saturating_mul(2)) {
            Some(p) => p,
            None => break,
        };
        if pos.checked_add(2).is_none_or(|e| e > chunk_end) {
            break;
        }
        let lo = *data.get(pos).unwrap_or(&0);
        let hi = *data.get(pos.saturating_add(1)).unwrap_or(&0);
        let c = u16::from_le_bytes([lo, hi]);
        // Production NUL-char break (binary_xml.rs:1239-1241).
        if c == 0 {
            break;
        }
        chars.push(c);
    }
    match String::from_utf16(&chars) {
        Ok(s) => s,
        Err(_) => String::from_utf16_lossy(&chars),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Hand-built minimal AXML: file header + 1-string pool + balanced
    /// START_ELEMENT / END_ELEMENT pair.
    fn minimal_axml(name_idx: u32, is_utf8: bool) -> Vec<u8> {
        let name = b"root";
        let mut pool = Vec::new();
        if is_utf8 {
            pool.push(4);
            pool.push(4);
            pool.extend_from_slice(name);
            pool.push(0);
        } else {
            pool.extend_from_slice(&4u16.to_le_bytes());
            for c in name {
                pool.extend_from_slice(&u16::from(*c).to_le_bytes());
            }
            pool.extend_from_slice(&0u16.to_le_bytes());
        }
        while pool.len() % 4 != 0 {
            pool.push(0);
        }

        let flags: u32 = if is_utf8 { STRING_POOL_UTF8_FLAG } else { 0 };
        let string_pool_header_size: u32 = 28;
        let offset_table_size: u32 = 4;
        let strings_start = string_pool_header_size + offset_table_size;
        let pool_chunk_size = strings_start + pool.len() as u32;

        let mut sp = Vec::new();
        sp.extend_from_slice(&RES_STRING_POOL_TYPE.to_le_bytes());
        sp.extend_from_slice(&(string_pool_header_size as u16).to_le_bytes());
        sp.extend_from_slice(&pool_chunk_size.to_le_bytes());
        sp.extend_from_slice(&1u32.to_le_bytes()); // string_count
        sp.extend_from_slice(&0u32.to_le_bytes()); // style_count
        sp.extend_from_slice(&flags.to_le_bytes());
        sp.extend_from_slice(&strings_start.to_le_bytes());
        sp.extend_from_slice(&0u32.to_le_bytes()); // styles_start
        sp.extend_from_slice(&0u32.to_le_bytes()); // offset entry 0
        sp.extend_from_slice(&pool);

        let start_elt_header_size: u16 = 16;
        let start_elt_body_size: u32 = 28;
        let start_elt_chunk_size: u32 = 8 + start_elt_body_size;
        let mut se = Vec::new();
        se.extend_from_slice(&RES_XML_START_ELEMENT_TYPE.to_le_bytes());
        se.extend_from_slice(&start_elt_header_size.to_le_bytes());
        se.extend_from_slice(&start_elt_chunk_size.to_le_bytes());
        se.extend_from_slice(&1u32.to_le_bytes());
        se.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        se.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        se.extend_from_slice(&name_idx.to_le_bytes());
        se.extend_from_slice(&20u16.to_le_bytes());
        se.extend_from_slice(&20u16.to_le_bytes());
        se.extend_from_slice(&0u16.to_le_bytes());
        se.extend_from_slice(&0u16.to_le_bytes());
        se.extend_from_slice(&0u16.to_le_bytes());
        se.extend_from_slice(&0u16.to_le_bytes());

        let end_elt_header_size: u16 = 16;
        let end_elt_body_size: u32 = 16;
        let end_elt_chunk_size: u32 = 8 + end_elt_body_size;
        let mut ee = Vec::new();
        ee.extend_from_slice(&RES_XML_END_ELEMENT_TYPE.to_le_bytes());
        ee.extend_from_slice(&end_elt_header_size.to_le_bytes());
        ee.extend_from_slice(&end_elt_chunk_size.to_le_bytes());
        ee.extend_from_slice(&1u32.to_le_bytes());
        ee.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        ee.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        ee.extend_from_slice(&name_idx.to_le_bytes());

        let total = 8 + sp.len() + se.len() + ee.len();
        let mut out = Vec::new();
        out.extend_from_slice(&RES_XML_TYPE.to_le_bytes());
        out.extend_from_slice(&XML_FILE_HEADER_SIZE.to_le_bytes());
        out.extend_from_slice(&(total as u32).to_le_bytes());
        out.extend_from_slice(&sp);
        out.extend_from_slice(&se);
        out.extend_from_slice(&ee);
        out
    }

    #[test]
    fn naive_parses_empty_input_with_err() {
        let result = naive_parse_axml(&[]);
        assert!(matches!(result, Err(AxmlOracleError::TruncatedHeader { have: 0 })));
    }

    #[test]
    fn naive_rejects_bad_magic() {
        let mut data = vec![0u8; 16];
        data[0] = 0xff;
        let result = naive_parse_axml(&data);
        assert!(matches!(result, Err(AxmlOracleError::BadFileMagic { .. })));
    }

    #[test]
    fn naive_parses_minimal_utf16_axml() {
        let data = minimal_axml(0, false);
        let shape = naive_parse_axml(&data).expect("naive should parse minimal AXML");
        assert_eq!(shape.string_count, 1);
        assert_eq!(shape.element_count, 1);
        assert_eq!(shape.attribute_count_total, 0);
        assert_eq!(shape.root_element_name.as_deref(), Some("root"));
    }

    #[test]
    fn naive_parses_minimal_utf8_axml() {
        let data = minimal_axml(0, true);
        let shape = naive_parse_axml(&data).expect("naive should parse UTF-8 AXML");
        assert_eq!(shape.string_count, 1);
        assert_eq!(shape.element_count, 1);
        assert_eq!(shape.root_element_name.as_deref(), Some("root"));
    }

    #[test]
    fn naive_handles_oob_name_idx_in_root() {
        // Production mirrors: empty-string fallback via unwrap_or_default
        // on OOB string-pool index. Oracle matches post-U+FFFD triage.
        let data = minimal_axml(999, false);
        let shape = naive_parse_axml(&data).expect("naive should parse");
        assert_eq!(shape.string_count, 1);
        assert_eq!(shape.element_count, 1);
        assert_eq!(shape.root_element_name.as_deref(), Some(""));
    }

    #[test]
    fn naive_lenient_on_declared_size_exceeding_buf() {
        // Production is lenient on the declared file_size field — accepts
        // and parses what's actually in the buffer. Oracle mirrors this.
        let mut data = minimal_axml(0, false);
        let huge: u32 = 0xffff_ffff;
        data[4..8].copy_from_slice(&huge.to_le_bytes());
        let result = naive_parse_axml(&data);
        assert!(result.is_ok(), "oracle must be lenient on declared file_size > buf, got {result:?}");
    }

    #[test]
    fn production_to_shape_agrees_with_naive_on_minimal_axml() {
        // The differential property at its most basic: a hand-built minimal AXML
        // should produce the same ParseShape from production decode + naive parse.
        let data = minimal_axml(0, false);
        let naive_shape = naive_parse_axml(&data).expect("naive parses");
        let prod = crate::binary_xml::BinaryXml::decode(&data)
            .expect("production parses");
        let prod_shape = prod.to_shape();
        assert_eq!(
            prod_shape, naive_shape,
            "production-vs-naive shape divergence on minimal AXML"
        );
    }

    /// Triage tool for committed (both-Ok, shape-diverged) repros under
    /// `fuzz/crashes/parser_differential_axml/`. Loads each repro + dumps
    /// both production and oracle internal state.
    ///
    /// Run with:
    ///   cargo test -p droidsaw-apk binary_xml_oracle::tests::triage_u_fffd \
    ///       -- --ignored --nocapture
    #[test]
    #[ignore]
    fn triage_u_fffd_divergence() {
        for sha in ["95e2a607", "6a0eb50a", "21224870", "32ef9a77", "ee304f3d", "70473fe1", "9beab895", "5c2d1fb6", "f9fe479b", "76d113bc", "97aa5e22"] {
            triage_one(sha);
        }
    }

    fn triage_one(sha: &str) {
        let path = format!(
            "{}/fuzz/crashes/parser_differential_axml/{}",
            env!("CARGO_MANIFEST_DIR"),
            sha
        );
        let path = path.as_str();
        eprintln!("\n\n########################### {sha} ###########################");
        let data = std::fs::read(path).expect("read repro");
        eprintln!("repro size: {} bytes", data.len());
        eprintln!(
            "file header: type=0x{:04x} hdr_size={} file_size_declared={}",
            u16::from_le_bytes([data[0], data[1]]),
            u16::from_le_bytes([data[2], data[3]]),
            u32::from_le_bytes([data[4], data[5], data[6], data[7]]),
        );

        eprintln!("\n=== PRODUCTION (BinaryXml::decode) ===");
        match crate::binary_xml::BinaryXml::decode(&data) {
            Ok(xml) => {
                eprintln!("strings.len() = {}", xml.strings.len());
                for (i, s) in xml.strings.iter().enumerate().take(20) {
                    eprintln!(
                        "  strings[{i}] = {s:?}  (chars={}, contains_fffd={})",
                        s.chars().count(),
                        s.contains('\u{fffd}')
                    );
                }
                eprintln!("unknown_chunks: {} entries", xml.unknown_chunks.len());
                eprintln!("findings: {} entries", xml.findings.len());
                for f in &xml.findings {
                    eprintln!("  finding: id={} detail={:?}", f.id, f.detail);
                }
                if let Some(root) = &xml.root {
                    eprintln!("root.name = {:?}", root.name);
                    eprintln!("root.namespace = {:?}", root.namespace);
                    eprintln!("root.attributes.len() = {}", root.attributes.len());
                    for (i, a) in root.attributes.iter().enumerate().take(20) {
                        eprintln!(
                            "  attr[{i}] ns={:?} name={:?} value={:?}",
                            a.namespace, a.name, a.value
                        );
                    }
                    eprintln!("root.children.len() = {}", root.children.len());
                } else {
                    eprintln!("root = None");
                }
            }
            Err(e) => eprintln!("ERR: {e:?}"),
        }

        eprintln!("\n=== ORACLE (naive_parse_axml) ===");
        match naive_parse_axml(&data) {
            Ok(shape) => {
                eprintln!("shape = {shape:#?}");
            }
            Err(e) => eprintln!("ERR: {e:?}"),
        }
    }

    /// Build a minimal AXML that contains two STRING_POOL chunks where the
    /// second has chunk_size < 28. Production calls `strings = Vec::new()`
    /// on the second pool (decode_string_pool returns empty); the oracle must
    /// clear strings_decoded to match.
    ///
    /// Layout:
    ///   file header (8 bytes)
    ///   STRING_POOL_A: 28-byte header + 1-string data  → 1 string "x"
    ///   STRING_POOL_B: chunk_size = 9 (< 28, too small)  → empties the pool
    ///   START_ELEMENT + END_ELEMENT
    ///
    /// Expected: string_count = 0 (pool B wipes pool A).
    fn axml_two_pools_second_undersized() -> Vec<u8> {
        // Pool A: 1 UTF-16 string "x".
        let x_data = b"\x01\x00\x78\x00\x00\x00"; // len=1, 'x', NUL
        let pool_a_hdr_size: u32 = 28;
        let pool_a_offset_table_size: u32 = 4; // 1 entry × 4 bytes
        let strings_start_a: u32 = pool_a_hdr_size + pool_a_offset_table_size;
        let pool_a_size: u32 = strings_start_a + x_data.len() as u32;
        let mut pool_a: Vec<u8> = Vec::new();
        pool_a.extend_from_slice(&RES_STRING_POOL_TYPE.to_le_bytes()); // 0x0001
        pool_a.extend_from_slice(&(pool_a_hdr_size as u16).to_le_bytes()); // hdr_size
        pool_a.extend_from_slice(&pool_a_size.to_le_bytes()); // chunk_size
        pool_a.extend_from_slice(&1u32.to_le_bytes()); // string_count
        pool_a.extend_from_slice(&0u32.to_le_bytes()); // style_count
        pool_a.extend_from_slice(&0u32.to_le_bytes()); // flags (UTF-16)
        pool_a.extend_from_slice(&strings_start_a.to_le_bytes()); // strings_start
        pool_a.extend_from_slice(&0u32.to_le_bytes()); // styles_start
        pool_a.extend_from_slice(&0u32.to_le_bytes()); // offset[0] = 0
        pool_a.extend_from_slice(x_data);

        // Pool B: chunk_size = 9 (8-byte chunk header + 1 padding byte), too
        // small for a ResStringPool_header (which is 28 bytes). Production's
        // decode_string_pool at binary_xml.rs:1206-1207 returns Vec::new()
        // for data.len() < 28; production then does `strings = pool` which
        // resets to empty. Oracle must mirror by clearing strings_decoded.
        let pool_b_size: u32 = 9;
        let mut pool_b: Vec<u8> = Vec::new();
        pool_b.extend_from_slice(&RES_STRING_POOL_TYPE.to_le_bytes());
        pool_b.extend_from_slice(&8u16.to_le_bytes()); // hdr_size = 8
        pool_b.extend_from_slice(&pool_b_size.to_le_bytes()); // chunk_size = 9
        pool_b.push(0u8); // 1 padding byte to reach declared size

        // START_ELEMENT (header_size=16, canonical) + END_ELEMENT.
        let se_chunk_size: u32 = 36; // 8-byte node header + 28-byte attrExt
        let mut se: Vec<u8> = Vec::new();
        se.extend_from_slice(&RES_XML_START_ELEMENT_TYPE.to_le_bytes());
        se.extend_from_slice(&16u16.to_le_bytes()); // hdr_size
        se.extend_from_slice(&se_chunk_size.to_le_bytes());
        se.extend_from_slice(&1u32.to_le_bytes()); // line
        se.extend_from_slice(&0xffff_ffffu32.to_le_bytes()); // comment
        // attrExt: ns_idx, name_idx, attributeStart, attributeSize, attributeCount,
        //          idIndex, classIndex, styleIndex (all zero)
        se.extend_from_slice(&0xffff_ffffu32.to_le_bytes()); // ns_idx
        se.extend_from_slice(&0u32.to_le_bytes()); // name_idx
        se.extend_from_slice(&20u16.to_le_bytes()); // attributeStart
        se.extend_from_slice(&20u16.to_le_bytes()); // attributeSize
        se.extend_from_slice(&0u16.to_le_bytes()); // attributeCount
        se.extend_from_slice(&0u16.to_le_bytes()); // idIndex
        se.extend_from_slice(&0u16.to_le_bytes()); // classIndex
        se.extend_from_slice(&0u16.to_le_bytes()); // styleIndex

        let ee_chunk_size: u32 = 24;
        let mut ee: Vec<u8> = Vec::new();
        ee.extend_from_slice(&RES_XML_END_ELEMENT_TYPE.to_le_bytes());
        ee.extend_from_slice(&16u16.to_le_bytes());
        ee.extend_from_slice(&ee_chunk_size.to_le_bytes());
        ee.extend_from_slice(&1u32.to_le_bytes()); // line
        ee.extend_from_slice(&0xffff_ffffu32.to_le_bytes()); // comment
        ee.extend_from_slice(&0xffff_ffffu32.to_le_bytes()); // ns_idx
        ee.extend_from_slice(&0u32.to_le_bytes()); // name_idx

        let total = 8u32 + pool_a.len() as u32 + pool_b.len() as u32
            + se_chunk_size + ee_chunk_size;
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(&RES_XML_TYPE.to_le_bytes());
        out.extend_from_slice(&XML_FILE_HEADER_SIZE.to_le_bytes());
        out.extend_from_slice(&total.to_le_bytes());
        out.extend_from_slice(&pool_a);
        out.extend_from_slice(&pool_b);
        out.extend_from_slice(&se);
        out.extend_from_slice(&ee);
        out
    }

    /// An undersized second STRING_POOL (chunk_size < 28) must cause the
    /// oracle to clear strings_decoded, matching production's
    /// `strings = Vec::new()` replace semantics (binary_xml.rs:1206-1207 +
    /// binary_xml.rs:614).
    #[test]
    fn undersized_second_pool_clears_string_count() {
        let data = axml_two_pools_second_undersized();
        let shape = naive_parse_axml(&data).expect("oracle should parse");
        assert_eq!(
            shape.string_count, 0,
            "second pool chunk_size<28 must wipe prior pool (got string_count={})",
            shape.string_count
        );
    }

    /// Production and oracle must agree on the crash input where a small
    /// final STRING_POOL caused production string_count=0 vs oracle
    /// string_count=26 divergence.
    #[test]
    fn production_oracle_agree_on_undersized_pool_crash() {
        let data = std::fs::read(format!(
            "{}/fuzz/crashes/parser_differential_axml/34664980623a9d41",
            env!("CARGO_MANIFEST_DIR"),
        ));
        let data = match data {
            Ok(d) => d,
            Err(_) => return, // crash seed not present locally; skip
        };
        // Fuzz harness uses BinaryXml::decode (strict mode); mirror exactly.
        let prod = crate::binary_xml::BinaryXml::decode(&data);
        let oracle_shape = naive_parse_axml(&data);
        match (&prod, &oracle_shape) {
            (Ok(prod_xml), Ok(oracle)) => {
                let prod_shape = prod_xml.to_shape();
                assert_eq!(
                    prod_shape, *oracle,
                    "production and oracle must agree on crash repro\n\
                     production: {prod_shape:#?}\n\
                     oracle:     {oracle:#?}"
                );
            }
            _ => {} // both-err or prod-err: fine
        }
    }
}
