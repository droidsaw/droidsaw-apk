//! Oracle tests for `ApkError` typed-variant discipline.
//!
//! Each test feeds a synthesized bad input to a public-API function and
//! asserts the exact `ApkError::<variant>` shape returned. The goal is not
//! coverage (that's the fixture ratchet's job) but to lock the contract:
//! callers can `match` on the variant, not the error string.

use droidsaw_apk::{ApkError, ParseLayer};

#[test]
fn binary_xml_truncated_input_errors_as_truncated_at_android_xml_layer() {
    let err = droidsaw_apk::binary_xml::BinaryXml::decode(&[0x03, 0x00]).unwrap_err();
    match err {
        ApkError::Truncated {
            layer: ParseLayer::AndroidXml,
            need: 8,
            have: 2,
            offset: 0,
        } => {}
        other => panic!("expected Truncated{{layer=AndroidXml,need=8,have=2}}, got {other:?}"),
    }
}

#[test]
fn binary_xml_bad_magic_errors_as_bad_magic_at_android_xml_layer() {
    let mut buf = vec![0u8; 16];
    buf[0..4].copy_from_slice(b"XXXX");
    let err = droidsaw_apk::binary_xml::BinaryXml::decode(&buf).unwrap_err();
    match err {
        ApkError::BadMagic {
            layer: ParseLayer::AndroidXml,
            got,
            ..
        } => assert_eq!(got, b"XXXX"),
        other => panic!("expected BadMagic{{layer=AndroidXml}}, got {other:?}"),
    }
}

#[test]
fn parse_multiple_empty_slice_errors_as_contract() {
    let empty: [&std::path::Path; 0] = [];
    let err = droidsaw_apk::Apk::parse_multiple(&empty).unwrap_err();
    match err {
        ApkError::Contract { detail } => {
            assert!(detail.contains("no APK paths"), "detail: {detail}");
        }
        other => panic!("expected Contract, got {other:?}"),
    }
}

#[test]
fn elf_bad_magic_routes_through_parse_failed_at_elf_layer() {
    let mut buf = vec![0u8; 128];
    buf[0..4].copy_from_slice(b"XXXX");
    let err = droidsaw_apk::elf::parse_elf(&buf).unwrap_err();
    match err {
        ApkError::ParseFailed {
            layer: ParseLayer::Elf,
            ref source,
        } => assert!(
            source.to_string().contains("ELF magic"),
            "source: {source}"
        ),
        ref other => panic!("expected ParseFailed{{layer=Elf}}, got {other:?}"),
    }
}

#[test]
fn dex_short_input_routes_through_parse_failed_at_dex_layer() {
    let err = droidsaw_apk::dex::extract_native_methods(&[0x64, 0x65, 0x78, 0x0a]).unwrap_err();
    match err {
        ApkError::ParseFailed {
            layer: ParseLayer::Dex,
            ref source,
        } => assert!(
            source.to_string().contains("DEX too short"),
            "source: {source}"
        ),
        ref other => panic!("expected ParseFailed{{layer=Dex}}, got {other:?}"),
    }
}

#[test]
fn apkerror_is_send_sync_static() {
    fn assert_send_sync_static<T: Send + Sync + 'static>() {}
    assert_send_sync_static::<ApkError>();
}
