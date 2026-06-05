//! Positive control for the AXML attribute-stride honoring + finding.
//!
//! Android's `PackageParser` reads the first attribute record at the
//! declared `attributeStart` and strides records by the declared
//! `attributeSize`; apktool/jadx/androguard hardcode 20. droidsaw now
//! honors the declared values (so the recovered attribute set equals the
//! device's) and emits `AXML_NON_CANONICAL_ATTR_STRIDE` when either ≠ 20.
//!
//! Three cases:
//!   A. non-canonical `attributeSize` → the Finding fires.
//!   B. canonical (20/20) → the Finding does NOT fire (no FP).
//!   C. an attribute at a non-canonical 24-byte stride is still recovered
//!      with the correct name/value (the stride-honoring correctness claim).

#![allow(
    clippy::missing_panics_doc,
    reason = "Test harness — hand-rolled AXML wire bytes from small literal sizes; panics surface as test failures."
)]

use droidsaw_apk::Apk;
use droidsaw_apk::binary_xml::{AXML_NON_CANONICAL_ATTR_STRIDE, BinaryXml};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

const CHUNK_AXML: u32 = 0x0008_0003;
const CHUNK_STRING_POOL: u16 = 0x0001;
const CHUNK_START_ELEMENT: u16 = 0x0102;
const CHUNK_END_ELEMENT: u16 = 0x0103;

/// UTF-8 string-pool chunk carrying the given strings (indices 0..n).
fn string_pool(strings: &[&str]) -> Vec<u8> {
    let mut bodies = Vec::new();
    let mut offsets = Vec::new();
    for s in strings {
        offsets.push(u32::try_from(bodies.len()).expect("offset fits u32"));
        let bytes = s.as_bytes();
        bodies.push(u8::try_from(bytes.len()).expect("char count")); // char_count
        bodies.push(u8::try_from(bytes.len()).expect("byte count")); // byte_count
        bodies.extend_from_slice(bytes);
        bodies.push(0x00); // NUL
    }
    let header_size = 28u16;
    let strings_start = u32::from(header_size) + u32::try_from(offsets.len() * 4).unwrap();
    let chunk_size = u32::from(header_size)
        + u32::try_from(offsets.len() * 4).unwrap()
        + u32::try_from(bodies.len()).unwrap();
    let mut pool = Vec::new();
    pool.extend_from_slice(&CHUNK_STRING_POOL.to_le_bytes());
    pool.extend_from_slice(&header_size.to_le_bytes());
    pool.extend_from_slice(&chunk_size.to_le_bytes());
    pool.extend_from_slice(&u32::try_from(strings.len()).unwrap().to_le_bytes()); // string_count
    pool.extend_from_slice(&0_u32.to_le_bytes()); // style_count
    pool.extend_from_slice(&(1_u32 << 8).to_le_bytes()); // UTF-8 flag
    pool.extend_from_slice(&strings_start.to_le_bytes());
    pool.extend_from_slice(&0_u32.to_le_bytes()); // styles_start
    for off in &offsets {
        pool.extend_from_slice(&off.to_le_bytes());
    }
    pool.extend_from_slice(&bodies);
    pool
}

/// START_ELEMENT chunk with explicit attributeStart / attributeSize and a
/// list of raw 20-byte attribute records (each strided by `attr_size`).
fn start_element(attr_start: u16, attr_size: u16, name_idx: u32, attrs: &[[u8; 20]]) -> Vec<u8> {
    let attr_count = u16::try_from(attrs.len()).expect("attr count");
    let body_and_attrs = 20 + attrs.len() * usize::from(attr_size);
    let chunk_size = u32::try_from(16 + body_and_attrs).expect("chunk size");
    let mut c = Vec::new();
    c.extend_from_slice(&CHUNK_START_ELEMENT.to_le_bytes());
    c.extend_from_slice(&16_u16.to_le_bytes()); // header_size (canonical)
    c.extend_from_slice(&chunk_size.to_le_bytes());
    c.extend_from_slice(&0_u32.to_le_bytes()); // line_number
    c.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes()); // comment_ref = -1
    // attrExt body (20 bytes)
    c.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes()); // namespace_ref = -1
    c.extend_from_slice(&name_idx.to_le_bytes()); // name_ref
    c.extend_from_slice(&attr_start.to_le_bytes());
    c.extend_from_slice(&attr_size.to_le_bytes());
    c.extend_from_slice(&attr_count.to_le_bytes());
    c.extend_from_slice(&0_u16.to_le_bytes()); // idIndex
    c.extend_from_slice(&0_u16.to_le_bytes()); // classIndex
    c.extend_from_slice(&0_u16.to_le_bytes()); // styleIndex
    // attribute records, each padded to attr_size bytes.
    for a in attrs {
        c.extend_from_slice(a);
        for _ in 20..usize::from(attr_size) {
            c.push(0x00);
        }
    }
    c
}

fn end_element(name_idx: u32) -> Vec<u8> {
    let mut c = Vec::new();
    c.extend_from_slice(&CHUNK_END_ELEMENT.to_le_bytes());
    c.extend_from_slice(&16_u16.to_le_bytes());
    c.extend_from_slice(&24_u32.to_le_bytes());
    c.extend_from_slice(&0_u32.to_le_bytes()); // line_number
    c.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes()); // comment_ref = -1
    c.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes()); // namespace_ref = -1
    c.extend_from_slice(&name_idx.to_le_bytes());
    c
}

fn axml(payload: Vec<u8>) -> Vec<u8> {
    let total = u32::try_from(8 + payload.len()).expect("total size");
    let mut out = Vec::new();
    out.extend_from_slice(&CHUNK_AXML.to_le_bytes());
    out.extend_from_slice(&total.to_le_bytes());
    out.extend_from_slice(&payload);
    out
}

/// One 20-byte attribute record: ns=-1, name=`name_idx`, rawValue=`value_idx`
/// (string), typedValue = TYPE_STRING(`value_idx`).
fn attr_record(name_idx: u32, value_idx: u32) -> [u8; 20] {
    let mut r = [0u8; 20];
    r[0..4].copy_from_slice(&0xFFFF_FFFF_u32.to_le_bytes()); // ns = -1
    r[4..8].copy_from_slice(&name_idx.to_le_bytes());
    r[8..12].copy_from_slice(&value_idx.to_le_bytes()); // rawValue (string)
    r[12..14].copy_from_slice(&8_u16.to_le_bytes()); // typedValue size
    r[14] = 0; // res0
    r[15] = 0x03; // dataType = TYPE_STRING
    r[16..20].copy_from_slice(&value_idx.to_le_bytes()); // typedValue data
    r
}

fn fires_stride_finding(xml: &BinaryXml) -> bool {
    xml.findings.iter().any(|f| f.id == AXML_NON_CANONICAL_ATTR_STRIDE)
}

#[test]
fn non_canonical_attribute_size_fires_finding() {
    let raw = axml(
        [string_pool(&["e"]), start_element(20, 24, 0, &[]), end_element(0)].concat(),
    );
    let xml = BinaryXml::decode(&raw).expect("non-canonical-stride AXML parses (lenient)");
    assert!(
        fires_stride_finding(&xml),
        "attributeSize=24 must raise AXML_NON_CANONICAL_ATTR_STRIDE; got ids: {:?}",
        xml.findings.iter().map(|f| f.id.as_str()).collect::<Vec<_>>()
    );
}

#[test]
fn canonical_attribute_stride_does_not_fire() {
    let raw =
        axml([string_pool(&["e"]), start_element(20, 20, 0, &[]), end_element(0)].concat());
    let xml = BinaryXml::decode(&raw).expect("canonical AXML parses");
    assert!(
        !fires_stride_finding(&xml),
        "canonical attributeStart/Size (20/20) must NOT raise the stride finding; got ids: {:?}",
        xml.findings.iter().map(|f| f.id.as_str()).collect::<Vec<_>>()
    );
}

#[test]
fn attribute_recovered_at_non_canonical_stride() {
    // pool: "e"(0 elem), "n"(1 attr-name), "v"(2 attr-value).
    let raw = axml(
        [
            string_pool(&["e", "n", "v"]),
            start_element(20, 24, 0, &[attr_record(1, 2)]),
            end_element(0),
        ]
        .concat(),
    );
    let xml = BinaryXml::decode(&raw).expect("non-canonical-stride AXML with one attribute parses");
    assert!(fires_stride_finding(&xml), "the stride finding must fire");
    let root = xml.root.expect("root element recovered");
    assert_eq!(
        root.attr("", "n").as_deref(),
        Some("v"),
        "the attribute must be recovered with the correct value when read at the declared 24-byte stride (matching the device), not the hardcoded 20",
    );
}

/// End-to-end audit-wire regression: a non-canonical AXML packaged as
/// `AndroidManifest.xml` in a real APK surfaces the AXML finding in
/// `Apk::audit_security()` output — proving Phase 2 (the structural
/// findings reach audit, not just `BinaryXml::findings`).
#[test]
fn axml_structural_finding_reaches_audit_security_output() {
    use std::io::Write as _;
    let manifest = axml(
        [string_pool(&["e"]), start_element(20, 24, 0, &[]), end_element(0)].concat(),
    );
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("non-canonical-stride.apk");
    {
        let f = std::fs::File::create(&path).expect("create apk");
        let mut zw = ZipWriter::new(f);
        zw.start_file("AndroidManifest.xml", SimpleFileOptions::default().compression_method(CompressionMethod::Stored))
            .expect("start manifest entry");
        zw.write_all(&manifest).expect("write manifest");
        zw.finish().expect("finish zip");
    }
    let apk = Apk::parse(&path).expect("minimal APK with a non-canonical manifest parses");
    let findings = apk.audit_security();
    assert!(
        findings.iter().any(|f| f.id == AXML_NON_CANONICAL_ATTR_STRIDE),
        "AXML_NON_CANONICAL_ATTR_STRIDE must reach audit_security() output (Phase 2 audit-wire), not be dropped at decode_manifest; got ids: {:?}",
        findings.iter().map(|f| f.id.as_str()).collect::<Vec<_>>()
    );
}

