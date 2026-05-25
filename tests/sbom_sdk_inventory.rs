//! Integration tests for M.5 SDK inventory → `SDK_DETECTED` audit findings.
//! Acceptance gates:
//!   1. `audit()` on an APK with known SDK markers emits `SDK_DETECTED`.
//!   2. `SDK_DETECTED` findings carry name, category, evidence, optional version.
//!   3. Version extraction: populated from `META-INF/<group>_<artifact>.version`
//!      when present; absent when not.
//!   4. APK with zero SDK markers emits zero `SDK_DETECTED` findings.
//!   5. Existing findings do not regress.

use std::io::Write;
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Build a minimal synthetic APK in a tempfile. `entries` is a list of
/// `(zip_entry_name, payload)` pairs. Returns the tempfile path.
fn build_synthetic_apk(test_tag: &str, entries: &[(&str, &[u8])]) -> std::path::PathBuf {
    let pid = std::process::id();
    let path = std::env::temp_dir().join(format!("sbom-sdk-{pid}-{test_tag}.apk"));
    let file = std::fs::File::create(&path).expect("create tempfile");
    let mut zw = ZipWriter::new(file);
    let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    for (name, payload) in entries {
        zw.start_file(*name, opts).expect("start entry");
        zw.write_all(payload).expect("write payload");
    }
    zw.finish().expect("finalize zip");
    path
}

fn sdk_findings_owned(apk: &droidsaw_apk::Apk) -> Vec<droidsaw_common::Finding> {
    apk.audit_security()
        .into_iter()
        .filter(|f| f.id == "SDK_DETECTED")
        .collect()
}

// ---------------------------------------------------------------------------
// Gate 1 + 2: audit() emits SDK_DETECTED with required fields
// ---------------------------------------------------------------------------

#[test]
fn firebase_analytics_marker_emits_sdk_detected_finding() {
    // Firebase Analytics: `META-INF/com.google.firebase_firebase-analytics.version`
    // is a version-marker file; the path_contains rule is
    // `"META-INF/com.google.firebase_firebase-analytics"`.
    let version_content = b"21.5.0";
    let path = build_synthetic_apk(
        "firebase-analytics",
        &[
            (
                "META-INF/com.google.firebase_firebase-analytics.version",
                version_content,
            ),
            ("AndroidManifest.xml", b""),
        ],
    );

    let apk = droidsaw_apk::Apk::parse(&path).expect("Apk::parse must succeed");
    let findings = sdk_findings_owned(&apk);

    assert!(
        !findings.is_empty(),
        "SDK_DETECTED finding must be emitted for Firebase Analytics marker"
    );

    let f = findings
        .iter()
        .find(|f| f.detail.contains("Firebase Analytics"))
        .expect("finding detail must name the SDK");

    // Gate 2: required fields
    assert_eq!(f.id, "SDK_DETECTED");
    assert_eq!(
        f.severity,
        droidsaw_common::Severity::Info,
        "SDK_DETECTED must be Info severity"
    );
    assert!(
        f.detail.contains("analytics"),
        "category 'analytics' must appear in detail; got: {}",
        f.detail
    );
    assert!(
        f.detail.contains("META-INF/com.google.firebase_firebase-analytics"),
        "evidence path must appear in detail; got: {}",
        f.detail
    );

    // Gate 3: version populated from .version file
    assert!(
        f.detail.contains("21.5.0"),
        "version '21.5.0' must appear in detail when .version file is present; got: {}",
        f.detail
    );
    assert_eq!(
        f.extra.as_deref(),
        Some("21.5.0"),
        "version must be stored in extra field for structured consumption"
    );

    let _ = std::fs::remove_file(&path);
}

#[test]
fn flutter_runtime_marker_emits_sdk_detected_finding() {
    // Flutter: `assets/flutter_assets/...`. Category = runtime.
    // No version file present.
    let path = build_synthetic_apk(
        "flutter-runtime",
        &[
            (
                "assets/flutter_assets/AssetManifest.json",
                b"{}",
            ),
            ("AndroidManifest.xml", b""),
        ],
    );

    let apk = droidsaw_apk::Apk::parse(&path).expect("Apk::parse must succeed");
    let findings = sdk_findings_owned(&apk);

    let f = findings
        .iter()
        .find(|f| f.detail.contains("Flutter"))
        .expect("SDK_DETECTED finding must be emitted for Flutter runtime");

    assert_eq!(f.severity, droidsaw_common::Severity::Info);
    assert!(
        f.detail.contains("runtime"),
        "Flutter category must be 'runtime'; got: {}",
        f.detail
    );
    assert!(
        f.detail.contains("flutter_assets"),
        "evidence must reference flutter_assets path; got: {}",
        f.detail
    );

    // Gate 3 (absent): no version expected when no .version file present
    assert!(
        !f.detail.contains("version:"),
        "version must be absent when no .version file present; got: {}",
        f.detail
    );

    let _ = std::fs::remove_file(&path);
}

#[test]
fn bugsnag_crash_reporter_marker_emits_sdk_detected_finding() {
    // Bugsnag: `META-INF/com.bugsnag_bugsnag-android`. Category = crash.
    let path = build_synthetic_apk(
        "bugsnag-crash",
        &[
            (
                "META-INF/com.bugsnag_bugsnag-android.version",
                b"5.28.0",
            ),
            ("AndroidManifest.xml", b""),
        ],
    );

    let apk = droidsaw_apk::Apk::parse(&path).expect("Apk::parse must succeed");
    let findings = sdk_findings_owned(&apk);

    let f = findings
        .iter()
        .find(|f| f.detail.contains("Bugsnag"))
        .expect("SDK_DETECTED finding must be emitted for Bugsnag");

    assert_eq!(f.severity, droidsaw_common::Severity::Info);
    assert!(
        f.detail.contains("crash"),
        "Bugsnag category must be 'crash'; got: {}",
        f.detail
    );
    assert_eq!(
        f.extra.as_deref(),
        Some("5.28.0"),
        "Bugsnag version must be stored in extra"
    );

    let _ = std::fs::remove_file(&path);
}

// ---------------------------------------------------------------------------
// Gate 3: version present vs absent
// ---------------------------------------------------------------------------

#[test]
fn version_absent_when_no_version_file() {
    // A native-lib marker (libhermes.so) — no associated .version file.
    let path = build_synthetic_apk(
        "rn-hermes-no-version",
        &[
            ("lib/arm64-v8a/libhermes.so", &[0u8; 16]),
            ("AndroidManifest.xml", b""),
        ],
    );

    let apk = droidsaw_apk::Apk::parse(&path).expect("Apk::parse must succeed");
    let findings = sdk_findings_owned(&apk);

    let f = findings
        .iter()
        .find(|f| f.detail.contains("Hermes"))
        .expect("SDK_DETECTED finding must be emitted for libhermes.so");

    assert!(
        f.extra.is_none(),
        "extra must be None when no version file present; got: {:?}",
        f.extra
    );

    let _ = std::fs::remove_file(&path);
}

#[test]
fn version_populated_from_meta_inf_version_file() {
    // OneSignal: `META-INF/com.onesignal_OneSignal.version`.
    let path = build_synthetic_apk(
        "onesignal-version",
        &[
            ("META-INF/com.onesignal_OneSignal.version", b"5.1.6\n"),
            ("AndroidManifest.xml", b""),
        ],
    );

    let apk = droidsaw_apk::Apk::parse(&path).expect("Apk::parse must succeed");
    let findings = sdk_findings_owned(&apk);

    let f = findings
        .iter()
        .find(|f| f.detail.contains("OneSignal"))
        .expect("SDK_DETECTED finding must be emitted for OneSignal");

    assert_eq!(
        f.extra.as_deref(),
        Some("5.1.6"),
        "version must be trimmed and stored in extra; got: {:?}",
        f.extra
    );
    assert!(
        f.detail.contains("5.1.6"),
        "version must appear in detail; got: {}",
        f.detail
    );

    let _ = std::fs::remove_file(&path);
}

// ---------------------------------------------------------------------------
// Gate 4: zero SDK markers → zero SDK_DETECTED findings
// ---------------------------------------------------------------------------

#[test]
fn apk_with_no_sdk_markers_emits_no_sdk_detected_findings() {
    let path = build_synthetic_apk(
        "empty-no-sdks",
        &[
            ("classes.dex", b"dex\n035\0"),
            ("AndroidManifest.xml", b""),
        ],
    );

    let apk = droidsaw_apk::Apk::parse(&path).expect("Apk::parse must succeed");
    let findings = sdk_findings_owned(&apk);

    assert!(
        findings.is_empty(),
        "APK with no SDK markers must emit zero SDK_DETECTED findings; got: {findings:?}"
    );

    let _ = std::fs::remove_file(&path);
}

// ---------------------------------------------------------------------------
// Gate 5: existing findings do not regress
// ---------------------------------------------------------------------------

#[test]
fn existing_audit_findings_not_suppressed_by_sdk_inventory() {
    // Zip with a ProGuard mapping file — should still emit PROGUARD_MAPPING_LEAK.
    // Also includes a Firebase marker so SDK_DETECTED is emitted alongside.
    let path = build_synthetic_apk(
        "regression-existing-findings",
        &[
            ("mapping.txt", b"# ProGuard mapping\n"),
            ("META-INF/com.google.firebase_firebase-messaging.version", b"23.3.1"),
            ("AndroidManifest.xml", b""),
        ],
    );

    let apk = droidsaw_apk::Apk::parse(&path).expect("Apk::parse must succeed");
    let all_findings = apk.audit_security();

    let has_proguard = all_findings.iter().any(|f| f.id == "PROGUARD_MAPPING_LEAK");
    assert!(
        has_proguard,
        "PROGUARD_MAPPING_LEAK must still be emitted when SDK_DETECTED is also present"
    );

    let has_sdk = all_findings.iter().any(|f| f.id == "SDK_DETECTED");
    assert!(
        has_sdk,
        "SDK_DETECTED must be emitted alongside PROGUARD_MAPPING_LEAK"
    );

    let _ = std::fs::remove_file(&path);
}

// ---------------------------------------------------------------------------
// Gate 7: three representative SDK categories (runtime, analytics, crash)
// ---------------------------------------------------------------------------

#[test]
fn three_sdk_categories_runtime_analytics_crash_all_detected() {
    let path = build_synthetic_apk(
        "three-categories",
        &[
            // runtime — Flutter
            ("assets/flutter_assets/AssetManifest.json", b"{}"),
            // analytics — Firebase Analytics
            (
                "META-INF/com.google.firebase_firebase-analytics.version",
                b"21.5.0",
            ),
            // crash — Sentry
            (
                "META-INF/io.sentry_sentry-android.version",
                b"6.30.0",
            ),
            ("AndroidManifest.xml", b""),
        ],
    );

    let apk = droidsaw_apk::Apk::parse(&path).expect("Apk::parse must succeed");
    let findings = sdk_findings_owned(&apk);

    let has_runtime = findings.iter().any(|f| f.detail.contains("runtime"));
    let has_analytics = findings.iter().any(|f| f.detail.contains("analytics"));
    let has_crash = findings.iter().any(|f| f.detail.contains("crash"));

    assert!(has_runtime, "runtime category SDK must be detected");
    assert!(has_analytics, "analytics category SDK must be detected");
    assert!(has_crash, "crash category SDK must be detected");

    // All three categories present in SDK_DETECTED findings
    assert_eq!(
        findings.iter().filter(|f| f.id == "SDK_DETECTED").count(),
        3,
        "exactly 3 SDK_DETECTED findings for 3 distinct SDK markers; got: {findings:?}"
    );

    let _ = std::fs::remove_file(&path);
}

// ---------------------------------------------------------------------------
// Adversarial: oversized .version file is skipped gracefully (no panic)
// ---------------------------------------------------------------------------

#[test]
fn oversized_version_file_is_skipped_gracefully() {
    // A .version file > 64 bytes must be silently skipped (size guard).
    // The SDK must still be detected via its path marker; version = absent.
    let oversized_version = vec![b'0'; 128]; // 128 bytes > VERSION_FILE_MAX (64)
    let path = build_synthetic_apk(
        "oversized-version",
        &[
            (
                "META-INF/com.bugsnag_bugsnag-android.version",
                &oversized_version,
            ),
            ("AndroidManifest.xml", b""),
        ],
    );

    let apk = droidsaw_apk::Apk::parse(&path).expect("Apk::parse must succeed — oversized .version must not panic");
    let findings = sdk_findings_owned(&apk);

    let f = findings
        .iter()
        .find(|f| f.detail.contains("Bugsnag"))
        .expect("SDK must still be detected when .version file is oversized");

    // Version should be absent (skipped by size guard)
    assert!(
        f.extra.is_none(),
        "version must be absent for oversized .version file; got: {:?}",
        f.extra
    );

    let _ = std::fs::remove_file(&path);
}
