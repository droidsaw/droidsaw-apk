//! APK_DEX_COMPACT_FORMAT — CDEX magic in classes*.dex slot fires CWE-436 (Medium).
//! Standard DEX magic does not fire it.
//!
//! Tests cover four paths:
//! - Synthetic CDEX blob in `classes.dex` / `classes2.dex` (APK walk)
//! - Standard DEX blob — no false positive
//! - Fixture binary with correct CDEX v001 wire-format bytes (APK walk)
//! - AAB walk: CDEX in `base/dex/classes.dex` via `Apk::parse_aab`
//! - Dexopt extension: `.cdex` filename fires `ASSET_DEXOPT`

use std::io::Write as _;

use droidsaw_apk::Apk;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

/// Minimal CDEX blob: magic `cdex\0` + zero padding to 0x70 bytes.
fn cdex_minimal_bytes() -> Vec<u8> {
    let mut v = vec![0u8; 0x70];
    v[0..5].copy_from_slice(b"cdex\0");
    v
}

/// Load the fixture CDEX binary that carries the full CDEX wire-format header
/// (magic `cdex\0` + version `001\0` + endian tag).
fn cdex_fixture_bytes() -> Vec<u8> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/cdex/minimal_v001.cdex");
    std::fs::read(&path).expect("read cdex fixture")
}

fn synth_apk_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut buf: Vec<u8> = Vec::new();
    let mut zw = ZipWriter::new(std::io::Cursor::new(&mut buf));
    let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    for (name, bytes) in entries {
        zw.start_file(*name, opts).expect("start_file");
        zw.write_all(bytes).expect("write_all");
    }
    zw.finish().expect("finish");
    buf
}

fn write_to_tmp(name: &str, bytes: &[u8]) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join("droidsaw-apk-cdex-tests");
    std::fs::create_dir_all(&dir).expect("create_dir_all");
    let path = dir.join(name);
    std::fs::write(&path, bytes).expect("write");
    path
}

#[test]
fn cdex_in_classes_dex_slot_emits_apk_dex_compact_format() {
    let cdex = cdex_minimal_bytes();
    let bytes = synth_apk_bytes(&[("classes.dex", &cdex)]);
    let path = write_to_tmp("cdex_classes_dex.apk", &bytes);
    let apk = Apk::parse(&path).expect("parse");
    let findings = apk.audit_security();
    let f = findings
        .iter()
        .find(|f| f.id == "APK_DEX_COMPACT_FORMAT")
        .expect("APK_DEX_COMPACT_FORMAT present");
    assert_eq!(f.severity, droidsaw_apk::Severity::Medium);
    assert_eq!(f.cwe, Some(436), "CWE-436, got {:?}", f.cwe);
    assert!(
        f.detail.contains("classes.dex"),
        "detail names the file: {}",
        f.detail
    );
}

#[test]
fn cdex_in_classes2_dex_slot_also_fires() {
    let cdex = cdex_minimal_bytes();
    let bytes = synth_apk_bytes(&[("classes2.dex", &cdex)]);
    let path = write_to_tmp("cdex_classes2_dex.apk", &bytes);
    let apk = Apk::parse(&path).expect("parse");
    let findings = apk.audit_security();
    assert!(
        findings.iter().any(|f| f.id == "APK_DEX_COMPACT_FORMAT"),
        "APK_DEX_COMPACT_FORMAT fires for classes2.dex"
    );
}

#[test]
fn standard_dex_does_not_emit_apk_dex_compact_format() {
    let mut dex = vec![0u8; 0x70];
    dex[0..8].copy_from_slice(b"dex\n035\0");
    let bytes = synth_apk_bytes(&[("classes.dex", &dex)]);
    let path = write_to_tmp("std_dex.apk", &bytes);
    let apk = Apk::parse(&path).expect("parse");
    let findings = apk.audit_security();
    assert!(
        findings.iter().all(|f| f.id != "APK_DEX_COMPACT_FORMAT"),
        "no CDEX finding for standard DEX"
    );
}

/// Exercises the fixture binary at `tests/fixtures/cdex/minimal_v001.cdex`.
/// This carries the correct CDEX wire-format bytes (magic `cdex\0` + version
/// `001\0` + endian tag at the CompactDexHeader offset), matching what
/// compact_dex_converter / ART produces for Android 9+ (API 28) CDEX v001.
#[test]
fn fixture_cdex_v001_emits_finding() {
    let cdex = cdex_fixture_bytes();
    assert_eq!(&cdex[0..5], b"cdex\0", "fixture magic check");
    assert_eq!(&cdex[5..9], b"001\0", "fixture version check");
    let bytes = synth_apk_bytes(&[("classes.dex", &cdex)]);
    let path = write_to_tmp("fixture_cdex_v001.apk", &bytes);
    let apk = Apk::parse(&path).expect("parse");
    let findings = apk.audit_security();
    assert!(
        findings.iter().any(|f| f.id == "APK_DEX_COMPACT_FORMAT"),
        "APK_DEX_COMPACT_FORMAT fires for fixture CDEX v001"
    );
}

// ── AAB path ─────────────────────────────────────────────────────────────

/// Build a minimal protobuf varint (unsigned, base-128).
fn proto_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let b = (v & 0x7F) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            break;
        }
        out.push(b | 0x80);
    }
}

fn proto_len_delim(out: &mut Vec<u8>, tag: u64, bytes: &[u8]) {
    proto_varint(out, (tag << 3) | 2);
    proto_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

fn proto_xml_element(name: &str) -> Vec<u8> {
    let mut elem = Vec::new();
    proto_len_delim(&mut elem, 3, name.as_bytes()); // tag 3 = name
    elem
}

fn proto_xml_node(element_bytes: &[u8]) -> Vec<u8> {
    let mut node = Vec::new();
    proto_len_delim(&mut node, 1, element_bytes); // tag 1 = element
    node
}

fn aab_bundle_config_stub() -> Vec<u8> {
    let mut v = Vec::new();
    proto_len_delim(&mut v, 1, b"0.14.0");
    v
}

fn aab_manifest_xmlnode() -> Vec<u8> {
    let manifest_elem = proto_xml_element("manifest");
    proto_xml_node(&manifest_elem)
}

fn synth_aab_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut buf: Vec<u8> = Vec::new();
    let mut zw = ZipWriter::new(std::io::Cursor::new(&mut buf));
    let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    for (name, bytes) in entries {
        zw.start_file(*name, opts).expect("start_file");
        zw.write_all(bytes).expect("write_all");
    }
    zw.finish().expect("finish");
    buf
}

/// CDEX in `base/dex/classes.dex` of an AAB fires `APK_DEX_COMPACT_FORMAT`
/// via the `Apk::parse_aab` code path.
#[test]
fn aab_cdex_in_base_dex_slot_emits_finding() {
    let cdex = cdex_minimal_bytes();
    let manifest = aab_manifest_xmlnode();
    let bundle_config = aab_bundle_config_stub();
    let bytes = synth_aab_bytes(&[
        ("BundleConfig.pb", &bundle_config),
        ("base/manifest/AndroidManifest.xml", &manifest),
        ("base/dex/classes.dex", &cdex),
    ]);
    let path = write_to_tmp("cdex_aab.aab", &bytes);
    let apk = Apk::parse(&path).expect("parse_aab");
    let findings = apk.audit_security();
    assert!(
        findings.iter().any(|f| f.id == "APK_DEX_COMPACT_FORMAT"),
        "APK_DEX_COMPACT_FORMAT fires for CDEX in AAB base/dex slot"
    );
}

// ── Dexopt extension ─────────────────────────────────────────────────────

/// A file named `assets/dexopt/preopt.cdex` fires `ASSET_DEXOPT`, confirming
/// `.cdex` was added to the dexopt extension list.
#[test]
fn cdex_extension_fires_asset_dexopt() {
    // The content doesn't matter — the finding is triggered by the filename.
    let bytes = synth_apk_bytes(&[("assets/dexopt/preopt.cdex", b"irrelevant")]);
    let path = write_to_tmp("cdex_extension.apk", &bytes);
    let apk = Apk::parse(&path).expect("parse");
    let findings = apk.audit_security();
    assert!(
        findings.iter().any(|f| f.id == "ASSET_DEXOPT"),
        "ASSET_DEXOPT fires for .cdex extension, got: {:?}",
        findings.iter().map(|f| &f.id).collect::<Vec<_>>()
    );
}
