//! Integration tests for the lossy-decode finding coverage at five
//! attacker-controlled byte sources:
//!
//!   (a) META-INF/<group>_<artifact>.version file body
//!   (b) ZIP EOCD comment bytes
//!
//! For each site: verify that clean (valid-UTF-8) input produces no
//! `*_LOSSY` finding, and that input with 0x80-byte corruption produces
//! the paired finding with raw bytes recoverable.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    clippy::cast_possible_wrap,
    reason = "Test fixture synthesis: byte-encoding hand-rolled wire structures from \
              small literal sizes; truncation/sign are deliberately bounded by the \
              test author's chosen constants."
)]

use std::io::Write;
use std::path::Path;

use droidsaw_apk::Apk;
use droidsaw_apk::apk::{APK_EOCD_COMMENT_LOSSY, APK_META_INF_VERSION_LOSSY, ZipAnomalyKind};
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

// ── helpers ────────────────────────────────────────────────────────────────

fn write_zip_to_vec(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut buf = Vec::new();
    {
        let cursor = std::io::Cursor::new(&mut buf);
        let mut zw = ZipWriter::new(cursor);
        let opts = SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        for (name, bytes) in entries {
            zw.start_file(*name, opts).expect("start_file");
            zw.write_all(bytes).expect("write_all");
        }
        zw.finish().expect("finish");
    }
    buf
}

fn write_zip_file(path: &Path, entries: &[(&str, &[u8])]) {
    let bytes = write_zip_to_vec(entries);
    std::fs::write(path, bytes).expect("write zip");
}

/// Find the last `PK\x05\x06` EOCD signature in `bytes`.
fn find_eocd(bytes: &[u8]) -> usize {
    bytes
        .windows(4)
        .rposition(|w| w == b"PK\x05\x06")
        .expect("no EOCD in synthesized ZIP")
}

/// Splice `comment` bytes into the EOCD of a well-formed ZIP blob,
/// returning the modified bytes.
fn splice_eocd_comment(bytes: &mut Vec<u8>, comment: &[u8]) {
    let eocd = find_eocd(bytes);
    let comment_len_offset = eocd + 20;
    let old_len =
        u16::from_le_bytes([bytes[comment_len_offset], bytes[comment_len_offset + 1]]) as usize;
    bytes.truncate(eocd + 22 + old_len);
    let new_len = comment.len() as u16;
    bytes[comment_len_offset..comment_len_offset + 2].copy_from_slice(&new_len.to_le_bytes());
    bytes.extend_from_slice(comment);
}

// ── (a) META-INF .version lossy-decode ─────────────────────────────────────

#[test]
fn clean_version_file_no_lossy_finding() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join("clean.apk");
    write_zip_file(
        &path,
        &[
            ("resources.arsc", b"\x02\x00\x0c\x00\x0c\x00\x00\x00\x00\x00\x00\x00"),
            // Clean ASCII version string (no 0x80+ bytes).
            ("META-INF/com.example_sdk.version", b"21.5.0\n"),
        ],
    );
    let apk = Apk::parse(&path).expect("parse");

    // The version string is captured cleanly.
    let version = apk
        .meta_inf_versions
        .get("META-INF/com.example_sdk.version")
        .map(|s| s.as_str());
    assert_eq!(version, Some("21.5.0"), "version should be captured cleanly");

    // No lossy-decode tracking for this entry.
    assert!(
        apk.meta_inf_version_lossy_names.is_empty(),
        "clean input must not populate meta_inf_version_lossy_names; got {:?}",
        apk.meta_inf_version_lossy_names,
    );

    // audit_security must not emit APK_META_INF_VERSION_LOSSY.
    let findings = apk.audit_security();
    let lossy_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.id == APK_META_INF_VERSION_LOSSY)
        .collect();
    assert!(
        lossy_findings.is_empty(),
        "clean version file must not emit APK_META_INF_VERSION_LOSSY; got {:?}",
        lossy_findings,
    );
}

#[test]
fn non_utf8_version_file_emits_lossy_finding() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join("lossy_version.apk");

    // 0x80 is a lone continuation byte — invalid UTF-8.
    let lossy_version: Vec<u8> = b"1.0\x80.2\n".to_vec();

    write_zip_file(
        &path,
        &[
            ("resources.arsc", b"\x02\x00\x0c\x00\x0c\x00\x00\x00\x00\x00\x00\x00"),
            ("META-INF/com.example_sdk.version", &lossy_version),
        ],
    );
    let apk = Apk::parse(&path).expect("parse");

    // The version entry is still captured (U+FFFD-substituted).
    assert!(
        apk.meta_inf_versions
            .contains_key("META-INF/com.example_sdk.version"),
        "lossy version must still be inserted into meta_inf_versions",
    );

    // Lossy entry name must be tracked.
    assert!(
        apk.meta_inf_version_lossy_names
            .contains(&"META-INF/com.example_sdk.version".to_string()),
        "lossy entry name must appear in meta_inf_version_lossy_names; got {:?}",
        apk.meta_inf_version_lossy_names,
    );

    // audit_security must emit exactly one APK_META_INF_VERSION_LOSSY finding.
    let findings = apk.audit_security();
    let lossy: Vec<_> = findings
        .iter()
        .filter(|f| f.id == APK_META_INF_VERSION_LOSSY)
        .collect();
    assert_eq!(
        lossy.len(),
        1,
        "expected 1 APK_META_INF_VERSION_LOSSY finding; got {:?}",
        lossy,
    );
    // Finding must mention the entry name.
    assert!(
        lossy[0]
            .detail
            .contains("META-INF/com.example_sdk.version"),
        "finding detail must name the offending entry; got: {}",
        lossy[0].detail,
    );
    // CWE-116 must be set.
    assert_eq!(
        lossy[0].cwe,
        Some(116),
        "APK_META_INF_VERSION_LOSSY must carry CWE-116",
    );
}

// ── (b) EOCD comment lossy-decode ──────────────────────────────────────────

#[test]
fn clean_eocd_comment_no_lossy_finding() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join("clean_eocd.apk");

    let mut bytes = write_zip_to_vec(&[(
        "resources.arsc",
        b"\x02\x00\x0c\x00\x0c\x00\x00\x00\x00\x00\x00\x00",
    )]);
    // Valid ASCII EOCD comment — no 0x80+ bytes.
    splice_eocd_comment(&mut bytes, b"PACKER-ASCII-COMMENT");
    std::fs::write(&path, &bytes).expect("write");

    let apk = Apk::parse(&path).expect("parse");

    // The SuspiciousEocdComment anomaly must be present.
    let eocd_anomaly = apk.zip_anomalies.iter().find(|a| {
        matches!(&a.kind, ZipAnomalyKind::SuspiciousEocdComment { .. })
    });
    assert!(eocd_anomaly.is_some(), "EOCD comment anomaly must be recorded");

    // had_lossy must be false.
    if let Some(a) = eocd_anomaly
        && let ZipAnomalyKind::SuspiciousEocdComment {
            had_lossy,
            raw_preview,
            preview,
            ..
        } = &a.kind
    {
        assert!(!had_lossy, "clean ASCII comment must not set had_lossy");
        // raw_preview must equal the first 20 bytes of the comment.
        assert_eq!(
            raw_preview,
            b"PACKER-ASCII-COMMENT",
            "raw_preview must match comment bytes exactly",
        );
        // preview must equal the ASCII string.
        assert_eq!(
            preview,
            "PACKER-ASCII-COMMENT",
            "preview must equal decoded string for clean input",
        );
    }

    // audit_security must not emit APK_EOCD_COMMENT_LOSSY.
    let findings = apk.audit_security();
    let lossy: Vec<_> = findings
        .iter()
        .filter(|f| f.id == APK_EOCD_COMMENT_LOSSY)
        .collect();
    assert!(
        lossy.is_empty(),
        "clean EOCD comment must not emit APK_EOCD_COMMENT_LOSSY; got {:?}",
        lossy,
    );
}

#[test]
fn non_utf8_eocd_comment_emits_lossy_finding() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join("lossy_eocd.apk");

    let mut bytes = write_zip_to_vec(&[(
        "resources.arsc",
        b"\x02\x00\x0c\x00\x0c\x00\x00\x00\x00\x00\x00\x00",
    )]);
    // 0x80 is a lone continuation byte — invalid UTF-8 — as an EOCD comment.
    let comment: Vec<u8> = b"PACKER\x80SENTINEL".to_vec();
    splice_eocd_comment(&mut bytes, &comment);
    std::fs::write(&path, &bytes).expect("write");

    let apk = Apk::parse(&path).expect("parse");

    // The SuspiciousEocdComment anomaly must be present with had_lossy=true.
    let eocd_anomaly = apk.zip_anomalies.iter().find(|a| {
        matches!(&a.kind, ZipAnomalyKind::SuspiciousEocdComment { had_lossy: true, .. })
    });
    assert!(
        eocd_anomaly.is_some(),
        "non-UTF-8 EOCD comment must set had_lossy=true on SuspiciousEocdComment",
    );

    if let Some(a) = eocd_anomaly
        && let ZipAnomalyKind::SuspiciousEocdComment { raw_preview, preview, .. } = &a.kind
    {
        // raw_preview must preserve the exact attacker bytes.
        assert_eq!(
            raw_preview.as_slice(),
            comment.as_slice(),
            "raw_preview must preserve the exact on-disk bytes",
        );
        // preview must differ (U+FFFD substitution).
        assert!(
            preview.contains('\u{FFFD}'),
            "preview must contain U+FFFD replacement character; got: {:?}",
            preview,
        );
    }

    // audit_security must emit exactly one APK_EOCD_COMMENT_LOSSY finding.
    let findings = apk.audit_security();
    let lossy: Vec<_> = findings
        .iter()
        .filter(|f| f.id == APK_EOCD_COMMENT_LOSSY)
        .collect();
    assert_eq!(
        lossy.len(),
        1,
        "expected 1 APK_EOCD_COMMENT_LOSSY finding; got {:?}",
        lossy,
    );
    // CWE-116 must be set.
    assert_eq!(
        lossy[0].cwe,
        Some(116),
        "APK_EOCD_COMMENT_LOSSY must carry CWE-116",
    );
}
