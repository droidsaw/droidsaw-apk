//! Adversarial tests for the ARSC `ResourceEntry.values` amplification caps
//! (P1 CRITICAL).
//!
//! Per-res_id cap (`MAX_ARSC_CONFIGS_PER_RES_ID = 64`): protects against an
//! attacker permuting `ResTableConfig` across many type-chunks that target
//! the same `(package_id, type_id, entry_idx)`.
//!
//! Cumulative cap (`MAX_ARSC_TOTAL_VALUES = 262_144`): the protocol-level
//! ceiling on `Σ values.len()` across the entire `ResourceTable`. The
//! end-to-end cumulative path is unit-tested in `resources.rs` against the
//! private `ArscParseProgress::try_push` helper; this file pins the
//! per-res_id end-to-end behaviour through the public `ResourceTable::parse`
//! API since that's the surface a real attacker sees.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    clippy::cast_possible_wrap,
    reason = "Test fixture synthesis: byte-encoding hand-rolled wire structures from small literal sizes; truncation/sign are deliberately bounded by the test author's chosen constants."
)]

use std::time::{Duration, Instant};

use droidsaw_apk::resources::{
    ARSC_CONFIG_PERMUTATION_OVERFLOW, MAX_ARSC_CONFIGS_PER_RES_ID, ResourceTable,
};

const TIME_BUDGET: Duration = Duration::from_millis(500);

/// Build a 28-byte `ResTableConfig` payload with a distinct `locale` field
/// derived from `id` so each chunk's config is unique. The parser pulls
/// 28 bytes for the config (see `ResTableConfig::parse`), so anything more
/// is ignored. The chunk's header_size carries the 20-byte chunk header +
/// the 28-byte config = 48.
fn config_payload(id: u32) -> [u8; 28] {
    let mut payload = [0u8; 28];
    payload[0..4].copy_from_slice(&28_u32.to_le_bytes()); // config size
    payload[8..12].copy_from_slice(&id.to_le_bytes()); // locale — uniqueness axis
    payload
}

/// Build a minimal key-strings pool chunk carrying a single UTF-8 string `"x"`.
/// Reused across every type chunk; key_idx 0 → "x" in every entry.
fn key_strings_chunk() -> Vec<u8> {
    let mut pool = Vec::new();
    pool.extend_from_slice(&0x0001_u16.to_le_bytes()); // chunk_type STRING_POOL
    pool.extend_from_slice(&28_u16.to_le_bytes()); // header_size
    pool.extend_from_slice(&36_u32.to_le_bytes()); // chunk_size
    pool.extend_from_slice(&1_u32.to_le_bytes()); // string_count
    pool.extend_from_slice(&0_u32.to_le_bytes()); // style_count
    pool.extend_from_slice(&(1_u32 << 8).to_le_bytes()); // flags = UTF-8
    pool.extend_from_slice(&32_u32.to_le_bytes()); // strings_start
    pool.extend_from_slice(&0_u32.to_le_bytes()); // styles_start
    pool.extend_from_slice(&0_u32.to_le_bytes()); // offset_table[0]
    pool.extend_from_slice(&[0x01, 0x01, b'x', 0x00]); // "x" UTF-8
    assert_eq!(pool.len(), 36);
    pool
}

/// Build one `RES_TABLE_TYPE_TYPE` chunk targeting a single entry
/// (entry_idx=0) with a simple (non-bag) value. The config payload comes
/// from `config_payload(config_id)` so distinct chunks present distinct
/// configs (driving the per-res_id pile-up).
fn build_type_chunk_single_entry(config_id: u32) -> Vec<u8> {
    // header = 8 (chunk hdr) + 12 (TypeChunk-specific) + 28 (Config) = 48
    let header_size: u16 = 48;
    // entries_start = header + offset_table (4 bytes / entry) = 52
    let entries_start: u32 = u32::from(header_size) + 4;
    // Simple-entry header is 8 bytes (size + flags + key_idx); the
    // Res_value follows at entry_pos + entry_size. The on-disk total
    // (header + value) is 16 bytes.
    let entry_header_bytes: u16 = 8;
    let entry_total_on_disk: u32 = u32::from(entry_header_bytes) + 8;
    let chunk_size: u32 = entries_start + entry_total_on_disk;

    let mut chunk = Vec::new();
    chunk.extend_from_slice(&0x0201_u16.to_le_bytes()); // chunk_type TYPE
    chunk.extend_from_slice(&header_size.to_le_bytes()); // header_size
    chunk.extend_from_slice(&chunk_size.to_le_bytes()); // chunk_size
    chunk.push(1); // type_id
    chunk.push(0); // res0
    chunk.extend_from_slice(&[0, 0]); // res1
    chunk.extend_from_slice(&1_u32.to_le_bytes()); // entry_count
    chunk.extend_from_slice(&entries_start.to_le_bytes()); // entries_start
    // ResTableConfig payload (28 bytes — distinct locale per config_id)
    chunk.extend_from_slice(&config_payload(config_id));
    // offset_table[0] = 0 — entry lives at entries_start + 0
    chunk.extend_from_slice(&0_u32.to_le_bytes());
    // Entry header (simple, not FLAG_COMPLEX): size + flags + key_idx
    chunk.extend_from_slice(&entry_header_bytes.to_le_bytes()); // entry_size = 8 (header only)
    chunk.extend_from_slice(&0_u16.to_le_bytes()); // entry_flags (not COMPLEX)
    chunk.extend_from_slice(&0_u32.to_le_bytes()); // key_idx → "x"
    // Res_value: 8 bytes (size, res0, data_type, data) — sits at
    // entry_pos + entry_size in the parser's simple-value path.
    chunk.extend_from_slice(&8_u16.to_le_bytes()); // size
    chunk.push(0); // res0
    chunk.push(0x10); // data_type = TYPE_INT_DEC
    chunk.extend_from_slice(&0_u32.to_le_bytes()); // data
    assert_eq!(chunk.len() as u32, chunk_size);
    chunk
}

/// Build a full ARSC where `n` distinct-config type-chunks all push onto
/// the same res_id `0x7f010000`.
fn build_arsc_same_res_id_n_configs(n: usize) -> Vec<u8> {
    let key_pool = key_strings_chunk();
    let mut all_type_chunks: Vec<u8> = Vec::new();
    for i in 0..n {
        all_type_chunks.extend(build_type_chunk_single_entry(i as u32));
    }

    let pkg_chunk_size = 288 + key_pool.len() + all_type_chunks.len();
    let mut pkg = Vec::with_capacity(pkg_chunk_size);
    pkg.extend_from_slice(&0x0200_u16.to_le_bytes()); // PACKAGE
    pkg.extend_from_slice(&288_u16.to_le_bytes()); // header_size
    pkg.extend_from_slice(&(pkg_chunk_size as u32).to_le_bytes());
    pkg.extend_from_slice(&0x7F_u32.to_le_bytes()); // package_id
    pkg.resize(268, 0);
    pkg.extend_from_slice(&0_u32.to_le_bytes()); // type_strings_offset (none)
    pkg.extend_from_slice(&0_u32.to_le_bytes()); // type_id_offset
    pkg.extend_from_slice(&288_u32.to_le_bytes()); // key_strings_offset
    pkg.extend_from_slice(&0_u32.to_le_bytes()); // key_id_offset
    pkg.resize(288, 0);
    pkg.extend_from_slice(&key_pool);
    pkg.extend_from_slice(&all_type_chunks);
    assert_eq!(pkg.len(), pkg_chunk_size);

    let total_size = 12 + pkg.len();
    let mut out = Vec::with_capacity(total_size);
    out.extend_from_slice(&0x0002_u16.to_le_bytes()); // TABLE
    out.extend_from_slice(&12_u16.to_le_bytes()); // header_size
    out.extend_from_slice(&(total_size as u32).to_le_bytes()); // total_size
    out.extend_from_slice(&1_u32.to_le_bytes()); // package_count
    out.extend_from_slice(&pkg);
    out
}

#[test]
fn per_res_id_cap_truncates_at_64_and_emits_finding() {
    // 80 type-chunks, each with a distinct Config but the same res_id.
    // The cap (64) must fire after 64 pushes; the remaining 16 are dropped.
    let n_chunks = MAX_ARSC_CONFIGS_PER_RES_ID + 16;
    let raw = build_arsc_same_res_id_n_configs(n_chunks);

    let start = Instant::now();
    let table = ResourceTable::parse(&raw).expect("synth ARSC must parse");
    let elapsed = start.elapsed();
    assert!(
        elapsed < TIME_BUDGET,
        "parse_arsc took {elapsed:?}, budget {TIME_BUDGET:?}"
    );

    let entry = table
        .get(0x7f01_0000)
        .expect("res_id 0x7f010000 must be present");
    assert_eq!(
        entry.values.len(),
        MAX_ARSC_CONFIGS_PER_RES_ID,
        "per-res_id values count must equal the cap after overflow"
    );

    let overflow_findings: Vec<_> = table
        .findings
        .iter()
        .filter(|f| f.id == ARSC_CONFIG_PERMUTATION_OVERFLOW)
        .collect();
    assert_eq!(
        overflow_findings.len(),
        1,
        "exactly one ARSC_CONFIG_PERMUTATION_OVERFLOW Finding expected (dedup by res_id); got {}",
        overflow_findings.len()
    );
    assert!(
        overflow_findings[0].detail.contains("res_id 0x7f010000"),
        "Finding detail must name the affected res_id; got: {}",
        overflow_findings[0].detail
    );
}

#[test]
fn per_res_id_within_cap_no_finding() {
    // 16 distinct configs, all under the cap. No Finding should fire.
    let raw = build_arsc_same_res_id_n_configs(16);
    let table = ResourceTable::parse(&raw).expect("synth ARSC must parse");
    let entry = table.get(0x7f01_0000).expect("res_id must be present");
    assert_eq!(entry.values.len(), 16);
    assert!(
        !table
            .findings
            .iter()
            .any(|f| f.id == ARSC_CONFIG_PERMUTATION_OVERFLOW),
        "no ARSC_CONFIG_PERMUTATION_OVERFLOW must fire below the cap"
    );
}

#[test]
fn parse_does_not_panic_on_attacker_extreme_chunk_count() {
    // 1024 distinct-config chunks. The per-res_id cap fires after 64; the
    // remaining 960 chunks each look at `entry.values.len() >= 64`, dedup
    // the Finding, and skip-push without panic. Bounded wall-clock time.
    let raw = build_arsc_same_res_id_n_configs(1024);
    let start = Instant::now();
    let _ = ResourceTable::parse(&raw).expect("must parse");
    let elapsed = start.elapsed();
    assert!(
        elapsed < TIME_BUDGET,
        "1024-chunk synth must finish in {TIME_BUDGET:?}, took {elapsed:?}"
    );
}
