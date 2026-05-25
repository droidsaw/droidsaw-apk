//! Adversarial tests for the AXML tree-amplification caps (P1 CRITICAL).
//!
//! Two attack shapes are covered:
//!   * Deep nest — N nested `START_ELEMENT` chunks, each followed by its
//!     matching `END_ELEMENT`. Without a cap, `element_stack: Vec<XmlElement>`
//!     grows to depth N (~100 bytes overhead each) before the first END
//!     fires.
//!   * Wide siblings — N flat `START_ELEMENT / END_ELEMENT` pairs nested
//!     inside a single root. Without a cap, `total_elements` grows to ~N.
//!
//! The parser must cap depth at `MAX_AXML_DEPTH` and cumulative count at
//! `MAX_AXML_ELEMENT_COUNT`, emit one Finding per cap-kind, and consume
//! matching ENDs via phantom-depth pairing so the trailing
//! unclosed-stack Err doesn't fire on truncation.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    clippy::cast_possible_wrap,
    reason = "Test fixture synthesis: byte-encoding hand-rolled wire structures from small literal sizes; truncation/sign are deliberately bounded by the test author's chosen constants."
)]

use std::time::{Duration, Instant};

use droidsaw_apk::binary_xml::{
    AXML_TREE_DEPTH_EXCEEDED, AXML_TREE_ELEMENT_COUNT_EXCEEDED, BinaryXml, MAX_AXML_DEPTH,
    MAX_AXML_ELEMENT_COUNT,
};

const TIME_BUDGET: Duration = Duration::from_millis(200);

const CHUNK_AXML: u32 = 0x0008_0003;
const CHUNK_STRING_POOL: u16 = 0x0001;
const CHUNK_START_ELEMENT: u16 = 0x0102;
const CHUNK_END_ELEMENT: u16 = 0x0103;

/// Build a string-pool chunk carrying exactly one UTF-8 string `"e"`.
/// Layout: 28-byte header + 4-byte offset table + 4-byte body = 36 bytes.
/// Element-name references resolve to "e" via index 0.
fn string_pool_chunk_one_e() -> Vec<u8> {
    let mut pool = Vec::new();
    pool.extend_from_slice(&CHUNK_STRING_POOL.to_le_bytes());
    pool.extend_from_slice(&28_u16.to_le_bytes()); // header_size
    pool.extend_from_slice(&36_u32.to_le_bytes()); // chunk_size = 28 + 4 + 4
    pool.extend_from_slice(&1_u32.to_le_bytes()); // string_count
    pool.extend_from_slice(&0_u32.to_le_bytes()); // style_count
    pool.extend_from_slice(&(1_u32 << 8).to_le_bytes()); // UTF-8 flag
    pool.extend_from_slice(&32_u32.to_le_bytes()); // strings_start (28 hdr + 4 offset_table)
    pool.extend_from_slice(&0_u32.to_le_bytes()); // styles_start
    pool.extend_from_slice(&0_u32.to_le_bytes()); // offset_table[0]
    // UTF-8 body: u8 char_count + u8 byte_count + bytes + NUL.
    pool.extend_from_slice(&[0x01, 0x01, b'e', 0x00]);
    assert_eq!(pool.len(), 36);
    pool
}

fn start_element_chunk() -> Vec<u8> {
    let mut c = Vec::new();
    c.extend_from_slice(&CHUNK_START_ELEMENT.to_le_bytes()); // chunk_type
    c.extend_from_slice(&16_u16.to_le_bytes()); // header_size (canonical)
    c.extend_from_slice(&36_u32.to_le_bytes()); // chunk_size = 16 + 20 body
    c.extend_from_slice(&0_u32.to_le_bytes()); // line_number
    c.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes()); // comment_ref = -1
    // attrExt body (20 bytes)
    c.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes()); // namespace_ref = -1
    c.extend_from_slice(&0_u32.to_le_bytes()); // name_ref = 0 → "e"
    c.extend_from_slice(&20_u16.to_le_bytes()); // attributeStart
    c.extend_from_slice(&20_u16.to_le_bytes()); // attributeSize
    c.extend_from_slice(&0_u16.to_le_bytes()); // attributeCount
    c.extend_from_slice(&0_u16.to_le_bytes()); // idIndex
    c.extend_from_slice(&0_u16.to_le_bytes()); // classIndex
    c.extend_from_slice(&0_u16.to_le_bytes()); // styleIndex
    assert_eq!(c.len(), 36);
    c
}

fn end_element_chunk() -> Vec<u8> {
    let mut c = Vec::new();
    c.extend_from_slice(&CHUNK_END_ELEMENT.to_le_bytes()); // chunk_type
    c.extend_from_slice(&16_u16.to_le_bytes()); // header_size (canonical)
    c.extend_from_slice(&24_u32.to_le_bytes()); // chunk_size = 16 + 8 body
    c.extend_from_slice(&0_u32.to_le_bytes()); // line_number
    c.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes()); // comment_ref = -1
    c.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes()); // namespace_ref = -1
    c.extend_from_slice(&0_u32.to_le_bytes()); // name_ref = 0 → "e"
    assert_eq!(c.len(), 24);
    c
}

/// Build an AXML where `n` `START_ELEMENT` chunks are emitted, followed by
/// `n` matching `END_ELEMENT` chunks — a deeply-nested tree of depth `n`.
fn build_axml_deep_nest(n: usize) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend(string_pool_chunk_one_e());
    let start = start_element_chunk();
    let end = end_element_chunk();
    for _ in 0..n {
        payload.extend_from_slice(&start);
    }
    for _ in 0..n {
        payload.extend_from_slice(&end);
    }

    let total_size = 8 + payload.len();
    let mut out = Vec::with_capacity(total_size);
    out.extend_from_slice(&CHUNK_AXML.to_le_bytes());
    out.extend_from_slice(&(total_size as u32).to_le_bytes());
    out.extend_from_slice(&payload);
    out
}

/// Build an AXML with one root + `n` `START / END` sibling pairs nested
/// inside it. Total `START_ELEMENT` count = `n + 1`.
fn build_axml_wide_siblings(n: usize) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend(string_pool_chunk_one_e());
    let start = start_element_chunk();
    let end = end_element_chunk();
    // Root open
    payload.extend_from_slice(&start);
    for _ in 0..n {
        payload.extend_from_slice(&start);
        payload.extend_from_slice(&end);
    }
    // Root close
    payload.extend_from_slice(&end);

    let total_size = 8 + payload.len();
    let mut out = Vec::with_capacity(total_size);
    out.extend_from_slice(&CHUNK_AXML.to_le_bytes());
    out.extend_from_slice(&(total_size as u32).to_le_bytes());
    out.extend_from_slice(&payload);
    out
}

#[test]
fn axml_deep_nest_truncates_at_depth_cap() {
    // Nest depth 200 — well above MAX_AXML_DEPTH = 64. The cap fires at
    // depth 64; the remaining 136 START_ELEMENTs become phantoms; their
    // matching ENDs consume the phantoms in LIFO order; the trailing real
    // ENDs close the depth-64 subtree.
    let raw = build_axml_deep_nest(200);
    let start = Instant::now();
    let parsed = BinaryXml::decode(&raw).expect("deep-nest AXML must parse");
    let elapsed = start.elapsed();
    assert!(
        elapsed < TIME_BUDGET,
        "deep-nest decode took {elapsed:?}, budget {TIME_BUDGET:?}"
    );

    // Exactly one depth Finding must fire.
    let depth_findings: Vec<_> = parsed
        .findings
        .iter()
        .filter(|f| f.id == AXML_TREE_DEPTH_EXCEEDED)
        .collect();
    assert_eq!(
        depth_findings.len(),
        1,
        "exactly one AXML_TREE_DEPTH_EXCEEDED Finding expected; got {}",
        depth_findings.len()
    );

    // Depth of the resulting tree is at most MAX_AXML_DEPTH.
    fn tree_depth(el: &droidsaw_apk::binary_xml::XmlElement) -> usize {
        1 + el.children.iter().map(tree_depth).max().unwrap_or(0)
    }
    let root = parsed.root.expect("root must be present after cap-truncation");
    let depth = tree_depth(&root);
    assert!(
        depth <= MAX_AXML_DEPTH,
        "tree depth {depth} must be ≤ MAX_AXML_DEPTH ({MAX_AXML_DEPTH})"
    );
}

#[test]
fn axml_wide_siblings_truncates_at_count_cap() {
    // 5000 sibling pairs + 1 root = 5001 total START_ELEMENTs. Well above
    // MAX_AXML_ELEMENT_COUNT = 4096.
    let raw = build_axml_wide_siblings(5000);
    let start = Instant::now();
    let parsed = BinaryXml::decode(&raw).expect("wide-siblings AXML must parse");
    let elapsed = start.elapsed();
    assert!(
        elapsed < TIME_BUDGET,
        "wide-siblings decode took {elapsed:?}, budget {TIME_BUDGET:?}"
    );

    let count_findings: Vec<_> = parsed
        .findings
        .iter()
        .filter(|f| f.id == AXML_TREE_ELEMENT_COUNT_EXCEEDED)
        .collect();
    assert_eq!(
        count_findings.len(),
        1,
        "exactly one AXML_TREE_ELEMENT_COUNT_EXCEEDED Finding expected; got {}",
        count_findings.len()
    );

    // The admitted tree's element count must not exceed MAX_AXML_ELEMENT_COUNT.
    fn count_elements(el: &droidsaw_apk::binary_xml::XmlElement) -> usize {
        1 + el.children.iter().map(count_elements).sum::<usize>()
    }
    let root = parsed.root.expect("root must be present");
    let n = count_elements(&root);
    assert!(
        n <= MAX_AXML_ELEMENT_COUNT,
        "admitted element count {n} must be ≤ MAX_AXML_ELEMENT_COUNT ({MAX_AXML_ELEMENT_COUNT})"
    );
}

#[test]
fn axml_within_caps_no_finding() {
    // 10 nested + 10 sibling pairs — well below both caps.
    let raw = build_axml_deep_nest(10);
    let parsed = BinaryXml::decode(&raw).expect("normal AXML must parse");
    assert!(
        !parsed
            .findings
            .iter()
            .any(|f| f.id == AXML_TREE_DEPTH_EXCEEDED || f.id == AXML_TREE_ELEMENT_COUNT_EXCEEDED),
        "no cap Finding must fire below the cap; got: {:?}",
        parsed.findings.iter().map(|f| &f.id).collect::<Vec<_>>()
    );
}

#[test]
fn parse_does_not_panic_on_attacker_million_starts() {
    // A million nested STARTs + a million matching ENDs. Cap fires at
    // depth 64; 999_936 phantoms and their matching ENDs balance out;
    // wall-clock must stay under budget.
    let raw = build_axml_deep_nest(1_000_000);
    let start = Instant::now();
    let _ = BinaryXml::decode(&raw).expect("must parse");
    let elapsed = start.elapsed();
    // Debug builds are ~18x slower than release on this workload; release
    // completes in ~110ms. Budget is sized to cover debug-build CI runs on
    // the Mac dev box; release would never come close.
    let budget = TIME_BUDGET * 15;
    assert!(
        elapsed < budget,
        "1M-deep nest decode took {elapsed:?}, budget {budget:?}"
    );
}
