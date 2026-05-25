#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    clippy::cast_possible_wrap,
    reason = "Test fixture synthesis: byte-encoding hand-rolled wire structures from small literal sizes; truncation/sign are deliberately bounded by the test author's chosen constants."
)]

// One-shot regenerator for fuzz/seeds/<target>/*.bin.
//
// Mirrors the byte vectors from `tests/adversarial.rs` (`build_axml_*`,
// `build_arsc_*`, `aab_varint_runaway_*`) and the on-disk adversarial
// fixtures (`tests/fixtures/adversarial/*`) into the corresponding
// libFuzzer seed directories. Backport scope from the fuzz-orphan
// corpus cleanup + seed-backport stream.
//
// Run with:
//   cargo test --test regenerate_fuzz_seeds -- --ignored regenerate
//
// Drift detector (runs by default) asserts that on-disk seeds match the
// in-memory regeneration. If you edit a `build_*` helper in
// adversarial.rs, mirror the edit here and re-run --ignored to refresh.

use std::path::{Path, PathBuf};

// ---------- AXML byte-vector builders (mirrored from adversarial.rs) ----------

/// Mirror of `adversarial.rs::build_axml_string_count_bomb`.
fn build_axml_string_count_bomb() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0x0008_0003_u32.to_le_bytes());
    out.extend_from_slice(&36_u32.to_le_bytes());
    out.extend_from_slice(&0x0001_u16.to_le_bytes());
    out.extend_from_slice(&28_u16.to_le_bytes());
    out.extend_from_slice(&28_u32.to_le_bytes());
    out.extend_from_slice(&0x4000_0000_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    assert_eq!(out.len(), 36);
    out
}

/// Mirror of `adversarial.rs::build_axml_utf16_char_count_bomb`.
fn build_axml_utf16_char_count_bomb() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0x0008_0003_u32.to_le_bytes());
    out.extend_from_slice(&48_u32.to_le_bytes());
    out.extend_from_slice(&0x0001_u16.to_le_bytes());
    out.extend_from_slice(&28_u16.to_le_bytes());
    out.extend_from_slice(&40_u32.to_le_bytes());
    out.extend_from_slice(&1_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&32_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&0xC000_u16.to_le_bytes());
    out.extend_from_slice(&0x0000_u16.to_le_bytes());
    out.extend_from_slice(&[0xAA, 0xAA, 0xAA, 0xAA]);
    assert_eq!(out.len(), 48);
    out
}

/// Mirror of `adversarial.rs::build_axml_unknown_chunk`.
fn build_axml_unknown_chunk() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0x0008_0003_u32.to_le_bytes());
    out.extend_from_slice(&(8 + 36 + 8 + 36 + 24_u32).to_le_bytes());
    // String pool: UTF-8, one entry "x" (36 bytes)
    out.extend_from_slice(&0x0001_u16.to_le_bytes());
    out.extend_from_slice(&28_u16.to_le_bytes());
    out.extend_from_slice(&36_u32.to_le_bytes());
    out.extend_from_slice(&1_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&(1_u32 << 8).to_le_bytes());
    out.extend_from_slice(&32_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&[0x01, 0x01, b'x', 0x00]);
    // Unknown chunk (8 bytes header, no body)
    out.extend_from_slice(&0x5555_u16.to_le_bytes());
    out.extend_from_slice(&8_u16.to_le_bytes());
    out.extend_from_slice(&8_u32.to_le_bytes());
    // START_ELEMENT (36 bytes; attr_count=0)
    out.extend_from_slice(&0x0102_u16.to_le_bytes());
    out.extend_from_slice(&16_u16.to_le_bytes());
    out.extend_from_slice(&36_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes());
    out.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&0x0014_0014_u32.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    // END_ELEMENT (24 bytes)
    out.extend_from_slice(&0x0103_u16.to_le_bytes());
    out.extend_from_slice(&16_u16.to_le_bytes());
    out.extend_from_slice(&24_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes());
    out.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out
}

/// Mirror of `adversarial.rs::build_axml_chunksize_u32_max`.
fn build_axml_chunksize_u32_max() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0x0008_0003_u32.to_le_bytes());
    out.extend_from_slice(&16_u32.to_le_bytes());
    out.extend_from_slice(&0x0001_u16.to_le_bytes());
    out.extend_from_slice(&8_u16.to_le_bytes());
    out.extend_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(out.len(), 16);
    out
}

/// Mirror of `adversarial.rs::build_axml_manifest_with_0x0104`.
fn build_axml_manifest_with_0x0104() -> Vec<u8> {
    let strings: [&str; 3] = ["manifest", "package", "com.example.lenient"];

    let mut body: Vec<u8> = Vec::new();
    let mut offsets: Vec<u32> = Vec::new();
    for s in &strings {
        offsets.push(body.len() as u32);
        let bytes = s.as_bytes();
        body.push(bytes.len() as u8);
        body.push(bytes.len() as u8);
        body.extend_from_slice(bytes);
        body.push(0);
    }
    while !body.len().is_multiple_of(4) {
        body.push(0);
    }

    let header_size: u16 = 28;
    let offset_table_bytes: u32 = (offsets.len() as u32) * 4;
    let strings_start: u32 = u32::from(header_size) + offset_table_bytes;
    let chunk_size_strpool: u32 = strings_start + body.len() as u32;

    let mut out = Vec::new();
    out.extend_from_slice(&0x0008_0003_u32.to_le_bytes());
    let total_size_offset = out.len();
    out.extend_from_slice(&0_u32.to_le_bytes());

    // String pool
    out.extend_from_slice(&0x0001_u16.to_le_bytes());
    out.extend_from_slice(&header_size.to_le_bytes());
    out.extend_from_slice(&chunk_size_strpool.to_le_bytes());
    out.extend_from_slice(&(strings.len() as u32).to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&(1_u32 << 8).to_le_bytes());
    out.extend_from_slice(&strings_start.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    for o in &offsets {
        out.extend_from_slice(&o.to_le_bytes());
    }
    out.extend_from_slice(&body);

    // Unknown chunk 0x0104 (mid-stream)
    out.extend_from_slice(&0x0104_u16.to_le_bytes());
    out.extend_from_slice(&8_u16.to_le_bytes());
    out.extend_from_slice(&8_u32.to_le_bytes());

    // START_ELEMENT <manifest package="com.example.lenient">
    let attr_count: u16 = 1;
    let start_chunk_size: u32 = 36 + 20 * u32::from(attr_count);
    out.extend_from_slice(&0x0102_u16.to_le_bytes());
    out.extend_from_slice(&16_u16.to_le_bytes());
    out.extend_from_slice(&start_chunk_size.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes());
    out.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&0x0014_0014_u32.to_le_bytes());
    out.extend_from_slice(&attr_count.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());

    // Attribute
    out.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes());
    out.extend_from_slice(&1_u32.to_le_bytes());
    out.extend_from_slice(&2_u32.to_le_bytes());
    out.extend_from_slice(&8_u16.to_le_bytes());
    out.push(0);
    out.push(0x03);
    out.extend_from_slice(&2_u32.to_le_bytes());

    // END_ELEMENT
    out.extend_from_slice(&0x0103_u16.to_le_bytes());
    out.extend_from_slice(&16_u16.to_le_bytes());
    out.extend_from_slice(&24_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes());
    out.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());

    let total_size = out.len() as u32;
    out[total_size_offset..total_size_offset + 4].copy_from_slice(&total_size.to_le_bytes());

    out
}

// ---------- ARSC byte-vector builders (mirrored from adversarial.rs) ----------

/// Mirror of `adversarial.rs::build_arsc_bag_count_bomb`.
fn build_arsc_bag_count_bomb() -> Vec<u8> {
    // Key-strings pool (36 B, one UTF-8 string "x")
    let mut key_pool = Vec::new();
    key_pool.extend_from_slice(&0x0001_u16.to_le_bytes());
    key_pool.extend_from_slice(&28_u16.to_le_bytes());
    key_pool.extend_from_slice(&36_u32.to_le_bytes());
    key_pool.extend_from_slice(&1_u32.to_le_bytes());
    key_pool.extend_from_slice(&0_u32.to_le_bytes());
    key_pool.extend_from_slice(&(1_u32 << 8).to_le_bytes());
    key_pool.extend_from_slice(&32_u32.to_le_bytes());
    key_pool.extend_from_slice(&0_u32.to_le_bytes());
    key_pool.extend_from_slice(&0_u32.to_le_bytes());
    key_pool.extend_from_slice(&[0x01, 0x01, b'x', 0x00]);
    assert_eq!(key_pool.len(), 36);

    // Type chunk (68 B; header_size = 48 includes a zeroed ResTable_config
    // region; FLAG_COMPLEX, adversarial count). Mirrors adversarial.rs —
    // header_size = 20 trips ARSC_RESTABLECONFIG_TRUNCATED before reaching
    // the bag-count amplification check, so we use 48 here.
    let mut type_chunk = Vec::new();
    type_chunk.extend_from_slice(&0x0201_u16.to_le_bytes());
    type_chunk.extend_from_slice(&48_u16.to_le_bytes());
    type_chunk.extend_from_slice(&68_u32.to_le_bytes());
    type_chunk.push(1);
    type_chunk.push(0);
    type_chunk.extend_from_slice(&[0, 0]);
    type_chunk.extend_from_slice(&1_u32.to_le_bytes());
    type_chunk.extend_from_slice(&52_u32.to_le_bytes());
    type_chunk.extend_from_slice(&[0u8; 28]); // ResTable_config region
    type_chunk.extend_from_slice(&0_u32.to_le_bytes());
    type_chunk.extend_from_slice(&16_u16.to_le_bytes());
    type_chunk.extend_from_slice(&0x0001_u16.to_le_bytes());
    type_chunk.extend_from_slice(&0_u32.to_le_bytes());
    type_chunk.extend_from_slice(&0_u32.to_le_bytes());
    type_chunk.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes());
    assert_eq!(type_chunk.len(), 68);

    // Package chunk (288 B header + 36 + 40 = 364 B)
    let pkg_chunk_size = 288 + key_pool.len() + type_chunk.len();
    let mut pkg = Vec::new();
    pkg.extend_from_slice(&0x0200_u16.to_le_bytes());
    pkg.extend_from_slice(&288_u16.to_le_bytes());
    pkg.extend_from_slice(&(pkg_chunk_size as u32).to_le_bytes());
    pkg.extend_from_slice(&0x7F_u32.to_le_bytes());
    pkg.resize(268, 0);
    pkg.extend_from_slice(&0_u32.to_le_bytes());
    pkg.extend_from_slice(&0_u32.to_le_bytes());
    pkg.extend_from_slice(&288_u32.to_le_bytes());
    pkg.extend_from_slice(&0_u32.to_le_bytes());
    pkg.resize(288, 0);
    pkg.extend_from_slice(&key_pool);
    pkg.extend_from_slice(&type_chunk);
    assert_eq!(pkg.len(), pkg_chunk_size);

    // ResTable outer header
    let total_size = 12 + pkg.len();
    let mut out = Vec::new();
    out.extend_from_slice(&0x0002_u16.to_le_bytes());
    out.extend_from_slice(&12_u16.to_le_bytes());
    out.extend_from_slice(&(total_size as u32).to_le_bytes());
    out.extend_from_slice(&1_u32.to_le_bytes());
    out.extend_from_slice(&pkg);
    out
}

/// Mirror of `adversarial.rs::build_malformed_arsc_unknown_chunk`.
fn build_malformed_arsc_unknown_chunk() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0x0002_u16.to_le_bytes());
    out.extend_from_slice(&12_u16.to_le_bytes());
    out.extend_from_slice(&20_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&0xAAAA_u16.to_le_bytes());
    out.extend_from_slice(&8_u16.to_le_bytes());
    out.extend_from_slice(&8_u32.to_le_bytes());
    out
}

/// Mirror of `adversarial.rs::build_valid_minimal_arsc`.
fn build_valid_minimal_arsc() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0x0002_u16.to_le_bytes());
    out.extend_from_slice(&12_u16.to_le_bytes());
    out.extend_from_slice(&12_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out
}

/// Mirror of `adversarial.rs::build_arsc_chunksize_u32_max`.
fn build_arsc_chunksize_u32_max() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0x0002_u16.to_le_bytes());
    out.extend_from_slice(&12_u16.to_le_bytes());
    out.extend_from_slice(&12_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&0x0001_u16.to_le_bytes());
    out.extend_from_slice(&8_u16.to_le_bytes());
    out.extend_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(out.len(), 20);
    out
}

// ---------- AAB byte-vector (mirrored from adversarial.rs) ----------

/// Mirror of `adversarial.rs::aab_varint_runaway_continuation_bytes_typed_err`'s
/// `vec![0xFFu8; 200]` adversarial input.
fn aab_varint_runaway_continuation() -> Vec<u8> {
    vec![0xFFu8; 200]
}

/// 10000-deep `XmlNode { element { child { XmlNode { ... } } } }` chain.
/// Discovery surface for the `MAX_AAB_XML_NODE_DEPTH = 64` cap on the
/// AAB protobuf walker. Without the cap, a chain like this overflowed
/// the stack; with it, the parser returns a typed
/// `ApkError::AabXmlNodeRecursionDepth` without panicking.
fn aab_deeply_nested_xml_node() -> Vec<u8> {
    // Protobuf wire constants mirror `src/aab.rs`:
    //   XmlNode.element = 1 → tag = (1 << 3) | WIRE_LEN(2) = 0x0A
    //   XmlElement.child = 5 → tag = (5 << 3) | WIRE_LEN(2) = 0x2A
    fn encode_varint(mut v: u64) -> Vec<u8> {
        let mut out = Vec::new();
        while v >= 0x80 {
            out.push((v as u8) | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
        out
    }
    fn encode_len(bytes: &[u8]) -> Vec<u8> {
        let mut out = encode_varint(bytes.len() as u64);
        out.extend_from_slice(bytes);
        out
    }
    const NESTING: usize = 10_000;
    let mut element: Vec<u8> = Vec::new();
    for _ in 0..NESTING {
        // Wrap current `element` as an XmlNode { element = ... }.
        let mut node = Vec::new();
        node.push(0x0A);
        node.extend(encode_len(&element));
        // Wrap that node as the only child of a new XmlElement.
        let mut next_element = Vec::new();
        next_element.push(0x2A);
        next_element.extend(encode_len(&node));
        element = next_element;
    }
    // Final outer XmlNode.
    let mut out = Vec::new();
    out.push(0x0A);
    out.extend(encode_len(&element));
    out
}

// ---------- v1 PKCS#7 wrapper (envelope-format expected by fuzz_v1_pkcs7) ----------

/// Wrap raw PKCS#7 bytes with the u16-LE length prefix the fuzz target
/// uses to split corpus bytes across the envelope and optional SF bytes.
/// Mirrors `fuzz/fuzz_targets/fuzz_v1_pkcs7.rs` framing: data[0..2] is
/// pkcs7_len, data[2..2+pkcs7_len] is the envelope, remainder is optional
/// SF. We emit no SF (one envelope, no remainder).
fn wrap_v1_pkcs7(envelope: &[u8]) -> Vec<u8> {
    let len: u16 = envelope.len().try_into().expect("envelope must fit in u16");
    let mut out = Vec::with_capacity(2 + envelope.len());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(envelope);
    out
}

// ---------- Seed table ----------

struct SeedSpec {
    target: &'static str,
    name: &'static str,
    /// Provenance line: which test function or fixture this came from.
    provenance: &'static str,
    /// Producer that returns the seed bytes deterministically.
    producer: fn(&Path) -> Vec<u8>,
}

fn p_axml_string_count_bomb(_root: &Path) -> Vec<u8> { build_axml_string_count_bomb() }
fn p_axml_utf16_char_count_bomb(_root: &Path) -> Vec<u8> { build_axml_utf16_char_count_bomb() }
fn p_axml_unknown_chunk(_root: &Path) -> Vec<u8> { build_axml_unknown_chunk() }
fn p_axml_chunksize_u32_max(_root: &Path) -> Vec<u8> { build_axml_chunksize_u32_max() }
fn p_axml_manifest_0x0104(_root: &Path) -> Vec<u8> { build_axml_manifest_with_0x0104() }
fn p_arsc_bag_count_bomb(_root: &Path) -> Vec<u8> { build_arsc_bag_count_bomb() }
fn p_arsc_unknown_chunk(_root: &Path) -> Vec<u8> { build_malformed_arsc_unknown_chunk() }
fn p_arsc_valid_minimal(_root: &Path) -> Vec<u8> { build_valid_minimal_arsc() }
fn p_arsc_chunksize_u32_max(_root: &Path) -> Vec<u8> { build_arsc_chunksize_u32_max() }
fn p_aab_varint_runaway(_root: &Path) -> Vec<u8> { aab_varint_runaway_continuation() }
fn p_aab_deeply_nested_xml_node(_root: &Path) -> Vec<u8> { aab_deeply_nested_xml_node() }

fn read_fixture(root: &Path, rel: &str) -> Vec<u8> {
    let path = root.join(rel);
    std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn p_axml_f72537d2e661(root: &Path) -> Vec<u8> {
    read_fixture(root, "tests/fixtures/adversarial/binary_xml/f72537d2e661.bin")
}
fn p_arsc_eec54b311985(root: &Path) -> Vec<u8> {
    read_fixture(root, "tests/fixtures/adversarial/arsc/eec54b311985.bin")
}
fn p_pkcs7_oversized_oid(root: &Path) -> Vec<u8> {
    wrap_v1_pkcs7(&read_fixture(root, "tests/fixtures/adversarial/v1_pkcs7/der_oversized_oid.bin"))
}
fn p_pkcs7_negative_integer(root: &Path) -> Vec<u8> {
    wrap_v1_pkcs7(&read_fixture(root, "tests/fixtures/adversarial/v1_pkcs7/der_negative_integer.bin"))
}
fn p_pkcs7_deep_nested_set(root: &Path) -> Vec<u8> {
    wrap_v1_pkcs7(&read_fixture(root, "tests/fixtures/adversarial/v1_pkcs7/der_deep_nested_set.bin"))
}
fn p_pkcs7_truncated_outer(root: &Path) -> Vec<u8> {
    wrap_v1_pkcs7(&read_fixture(root, "tests/fixtures/adversarial/v1_pkcs7/truncated_outer.bin"))
}
fn p_pkcs7_truncated_signed_data(root: &Path) -> Vec<u8> {
    wrap_v1_pkcs7(&read_fixture(root, "tests/fixtures/adversarial/v1_pkcs7/truncated_signed_data.bin"))
}
fn p_pkcs7_empty_encrypted_digest(root: &Path) -> Vec<u8> {
    wrap_v1_pkcs7(&read_fixture(root, "tests/fixtures/adversarial/v1_pkcs7/empty_encrypted_digest.bin"))
}

fn seeds() -> Vec<SeedSpec> {
    vec![
        // fuzz_binary_xml
        SeedSpec { target: "fuzz_binary_xml", name: "axml_string_count_bomb.bin",
            provenance: "adversarial.rs::build_axml_string_count_bomb (axml_string_count_bomb_rejected_by_decode)",
            producer: p_axml_string_count_bomb },
        SeedSpec { target: "fuzz_binary_xml", name: "axml_utf16_char_count_bomb.bin",
            provenance: "adversarial.rs::build_axml_utf16_char_count_bomb (axml_utf16_char_count_bomb_rejected_by_decode)",
            producer: p_axml_utf16_char_count_bomb },
        SeedSpec { target: "fuzz_binary_xml", name: "axml_unknown_chunk.bin",
            provenance: "adversarial.rs::build_axml_unknown_chunk (axml_unknown_chunk_strict_errors_lenient_succeeds)",
            producer: p_axml_unknown_chunk },
        SeedSpec { target: "fuzz_binary_xml", name: "axml_chunksize_u32_max.bin",
            provenance: "adversarial.rs::build_axml_chunksize_u32_max (axml_chunksize_u32_max_rejected_typed_err)",
            producer: p_axml_chunksize_u32_max },
        SeedSpec { target: "fuzz_binary_xml", name: "axml_manifest_with_0x0104.bin",
            provenance: "adversarial.rs::build_axml_manifest_with_0x0104 (manifest_lenient_recovery_*)",
            producer: p_axml_manifest_0x0104 },
        SeedSpec { target: "fuzz_binary_xml", name: "f72537d2e661.bin",
            provenance: "copy of tests/fixtures/adversarial/binary_xml/f72537d2e661.bin (fuzz_binary_xml_f72537d2e661_no_root_element_err)",
            producer: p_axml_f72537d2e661 },
        // fuzz_arsc
        SeedSpec { target: "fuzz_arsc", name: "arsc_bag_count_bomb.bin",
            provenance: "adversarial.rs::build_arsc_bag_count_bomb (arsc_bag_count_bomb_rejected_by_parse)",
            producer: p_arsc_bag_count_bomb },
        SeedSpec { target: "fuzz_arsc", name: "arsc_unknown_chunk.bin",
            provenance: "adversarial.rs::build_malformed_arsc_unknown_chunk (resource_table_strict_surfaces_unknown_chunk_err)",
            producer: p_arsc_unknown_chunk },
        SeedSpec { target: "fuzz_arsc", name: "arsc_valid_minimal.bin",
            provenance: "adversarial.rs::build_valid_minimal_arsc (apk_parse_multiple_surfaces_per_split_arsc_errors baseline)",
            producer: p_arsc_valid_minimal },
        SeedSpec { target: "fuzz_arsc", name: "arsc_chunksize_u32_max.bin",
            provenance: "adversarial.rs::build_arsc_chunksize_u32_max (arsc_chunksize_u32_max_rejected_typed_err_or_graceful_skip)",
            producer: p_arsc_chunksize_u32_max },
        SeedSpec { target: "fuzz_arsc", name: "eec54b311985.bin",
            provenance: "copy of tests/fixtures/adversarial/arsc/eec54b311985.bin (fuzz_arsc_eec54b311985_parses_ok)",
            producer: p_arsc_eec54b311985 },
        // fuzz_aab_decode_xml_node
        SeedSpec { target: "fuzz_aab_decode_xml_node", name: "varint_runaway_continuation.bin",
            provenance: "adversarial.rs::aab_varint_runaway_continuation_bytes_typed_err (vec![0xFFu8; 200])",
            producer: p_aab_varint_runaway },
        SeedSpec { target: "fuzz_aab_decode_xml_node", name: "deeply_nested_xml_node_10000.bin",
            provenance: "regenerate_fuzz_seeds.rs::aab_deeply_nested_xml_node (10000-deep XmlNode→XmlElement.child chain; discovery seed for the MAX_AAB_XML_NODE_DEPTH cap)",
            producer: p_aab_deeply_nested_xml_node },
        // fuzz_v1_pkcs7 — wrapped with u16-LE length prefix per target framing
        SeedSpec { target: "fuzz_v1_pkcs7", name: "der_oversized_oid.bin",
            provenance: "wrap_v1_pkcs7(tests/fixtures/adversarial/v1_pkcs7/der_oversized_oid.bin) (v1_pkcs7_oversized_oid_does_not_panic)",
            producer: p_pkcs7_oversized_oid },
        SeedSpec { target: "fuzz_v1_pkcs7", name: "der_negative_integer.bin",
            provenance: "wrap_v1_pkcs7(tests/fixtures/adversarial/v1_pkcs7/der_negative_integer.bin) (v1_pkcs7_negative_integer_does_not_panic)",
            producer: p_pkcs7_negative_integer },
        SeedSpec { target: "fuzz_v1_pkcs7", name: "der_deep_nested_set.bin",
            provenance: "wrap_v1_pkcs7(tests/fixtures/adversarial/v1_pkcs7/der_deep_nested_set.bin) (v1_pkcs7_deep_nested_set_does_not_panic)",
            producer: p_pkcs7_deep_nested_set },
        SeedSpec { target: "fuzz_v1_pkcs7", name: "truncated_outer.bin",
            provenance: "wrap_v1_pkcs7(tests/fixtures/adversarial/v1_pkcs7/truncated_outer.bin) (v1_pkcs7_truncated_outer_does_not_panic)",
            producer: p_pkcs7_truncated_outer },
        SeedSpec { target: "fuzz_v1_pkcs7", name: "truncated_signed_data.bin",
            provenance: "wrap_v1_pkcs7(tests/fixtures/adversarial/v1_pkcs7/truncated_signed_data.bin) (v1_pkcs7_truncated_signed_data_does_not_panic)",
            producer: p_pkcs7_truncated_signed_data },
        SeedSpec { target: "fuzz_v1_pkcs7", name: "empty_encrypted_digest.bin",
            provenance: "wrap_v1_pkcs7(tests/fixtures/adversarial/v1_pkcs7/empty_encrypted_digest.bin) (v1_pkcs7_empty_encrypted_digest_is_signerinfo_invalid)",
            producer: p_pkcs7_empty_encrypted_digest },
    ]
}

fn crate_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn seed_path(root: &Path, spec: &SeedSpec) -> PathBuf {
    root.join("fuzz/seeds").join(spec.target).join(spec.name)
}

fn provenance_index_path(root: &Path) -> PathBuf {
    // Top-of-seeds, ABOVE the per-target subdirs, so libFuzzer never reads
    // it as corpus input when invoked with `fuzz/seeds/<target>`.
    root.join("fuzz/seeds/PROVENANCE.md")
}

#[test]
#[ignore]
fn regenerate() {
    let root = crate_root();
    let mut index = String::from(
        "# fuzz/seeds provenance\n\n\
         Generated by `tests/regenerate_fuzz_seeds.rs` (fuzz-orphan corpus cleanup\n\
         + seed-backport). Re-run with:\n\n\
         ```\n\
         cargo test --test regenerate_fuzz_seeds -- --ignored regenerate\n\
         ```\n\n\
         | Target | Seed | Provenance |\n\
         |---|---|---|\n",
    );
    for spec in seeds() {
        let seed = seed_path(&root, &spec);
        if let Some(parent) = seed.parent() {
            std::fs::create_dir_all(parent).expect("create seed dir");
        }
        let bytes = (spec.producer)(&root);
        std::fs::write(&seed, &bytes).expect("write seed");
        index.push_str(&format!(
            "| `{}` | `{}` | {} |\n",
            spec.target, spec.name, spec.provenance
        ));
        println!("wrote {} ({} bytes)", seed.display(), bytes.len());
    }
    std::fs::write(provenance_index_path(&root), index).expect("write PROVENANCE.md");
}

/// Default-runs drift check: confirms each seed-on-disk matches what
/// `regenerate` would produce. Fails loudly if a build_* helper here drifts
/// from the source-of-truth in `tests/adversarial.rs` (mirrored bytes) or
/// from the on-disk fixtures (read+wrap pathway).
#[test]
fn seeds_on_disk_match_regeneration() {
    let root = crate_root();
    let mut drift: Vec<String> = Vec::new();
    for spec in seeds() {
        let seed = seed_path(&root, &spec);
        let expected = (spec.producer)(&root);
        match std::fs::read(&seed) {
            Ok(actual) if actual == expected => {}
            Ok(actual) => drift.push(format!(
                "{} mismatch: disk={}B, regen={}B",
                seed.display(), actual.len(), expected.len(),
            )),
            Err(e) => drift.push(format!("{} missing: {e}", seed.display())),
        }
    }
    assert!(drift.is_empty(), "seed drift detected:\n{}", drift.join("\n"));
}
