//! Regression tests for `detector-yara-aws-secret-access-key-fp`.
//!
//! Without the guard the `aws_secret_access_key` YARA rule fired Critical 27 times
//! across Amazon Alexa / AtoZ / Flex with zero real keys — every match
//! traced to one of three FP shapes:
//!
//! 1. AWS SDK class literals (the keyword `aws_secret_access_key` is a
//!    parameter name in the SDK; many DEX strings happen to be 40 chars of
//!    base64 alphabet, so the unanchored pair fires anywhere).
//! 2. Pre-signed S3 URLs whose `X-Amz-Credential=AKIA…/<date>/<region>/s3/
//!    aws4_request` parameter contains the access-key-ID by design.
//! 3. SQLite-backed asset DBs (e.g. Chipotle's `assets/android-devices.db`,
//!    1.6 MB device-name lookup) where random page bytes happen to spell
//!    out both an `AKIA[0-9A-Z]{16}` shape and a 40-char base64-shaped run.
//!
//! Three calibrations were planned:
//! - **(1) AKIA co-anchor in the YARA rule body** — landed here.
//! - **(2) AWS SDK namespace allowlist** (`software.amazon.awssdk.*` etc.)
//!   — owned by the provenance-aware-suppression umbrella.
//!   The fixture below is `#[ignore = "umbrella-owned"]` until that lands.
//! - **(3) SQLite magic-byte skip** — also owned by the umbrella
//!   (container-magic-byte gate). Fixture below is similarly ignored.
//!
//! These tests exercise the bundled YARA rule via `scan_bytes` directly to
//! pin rule-level behavior. Apk-level integration is covered by the
//! existing `bundled_credential_rules_compile_and_are_cached` unit test.
//!
//! Reference idiom: `tests/encrypted_asset_expo_fp.rs` (synthesize input →
//! audit → assert finding-set, with positive + negative cases that pin the
//! ratchet).

use droidsaw_apk::yara_scan::{YaraMatch, bundled_credential_rules, scan_bytes};

/// Helper — count YARA matches that fire `aws_secret_access_key`.
fn count_aws_secret_hits(matches: &[YaraMatch]) -> usize {
    matches
        .iter()
        .filter(|m| m.rule == "aws_secret_access_key")
        .count()
}

/// Helper — count YARA matches that fire `aws_access_key_id` (the sibling
/// rule that catches AKIA/ASIA in isolation).
fn count_aws_access_key_id_hits(matches: &[YaraMatch]) -> usize {
    matches
        .iter()
        .filter(|m| m.rule == "aws_access_key_id")
        .count()
}

// ---------------------------------------------------------------------------
// Real-positive sentinel — the rule must STILL flag a real-shaped pair.
// ---------------------------------------------------------------------------

#[test]
fn real_aws_credential_pair_in_ini_format_still_fires_critical() {
    // The canonical example pair from the AWS docs. AKIA + 40-char secret
    // separated by INI-style assignment. Realistic config-file shape.
    let ini = b"\
[default]
aws_access_key_id = AKIAIOSFODNN7EXAMPLE
aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
";
    let rules = bundled_credential_rules().expect("bundled rules compile");
    let matches = scan_bytes(rules, "test:ini", ini);
    assert_eq!(
        count_aws_secret_hits(&matches),
        1,
        "real AWS credential pair in INI must fire aws_secret_access_key; got {matches:?}"
    );
}

#[test]
fn real_aws_credential_pair_in_json_format_still_fires_critical() {
    // JSON shape often used in Cognito Identity / temporary-credential
    // exchanges. AccessKeyId + SecretAccessKey within tens of bytes.
    let json = br#"{"Credentials":{"AccessKeyId":"AKIAIOSFODNN7EXAMPLE","SecretAccessKey":"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY","SessionToken":"FQoGZ"}}"#;
    let rules = bundled_credential_rules().expect("bundled rules compile");
    let matches = scan_bytes(rules, "test:json", json);
    assert_eq!(
        count_aws_secret_hits(&matches),
        1,
        "real AWS credential pair in JSON must fire aws_secret_access_key; got {matches:?}"
    );
}

#[test]
fn real_aws_sts_session_credential_pair_with_asia_prefix_fires() {
    // STS-issued short-term credentials use the ASIA prefix. The rule
    // accepts both AKIA and ASIA as access-key-ID anchors.
    let ini = b"\
[temp]
aws_access_key_id = ASIAEXAMPLE0CL07GUAA9
aws_secret_access_key = TpvLk6oiQ/9Yz3K9RXmZjE9pVVGfGfhJyYz3HYjK
aws_session_token = FQoGZXIvYXdzEPv//////////w==
";
    let rules = bundled_credential_rules().expect("bundled rules compile");
    let matches = scan_bytes(rules, "test:sts", ini);
    assert_eq!(
        count_aws_secret_hits(&matches),
        1,
        "STS short-term credential pair must fire aws_secret_access_key; got {matches:?}"
    );
}

// ---------------------------------------------------------------------------
// FP-shape #1 — AWS SDK class-literal noise (no AKIA anywhere).
// Without the guard this fired because the rule only required keyword + ANY 40-char
// base64-shaped run anywhere in the same buffer. With the guard the AKIA
// co-anchor suppresses it.
// ---------------------------------------------------------------------------

#[test]
fn aws_sdk_class_literal_without_akia_no_longer_fires() {
    // Synthesised AWS-SDK string-table noise: the keyword as a parameter
    // name, plus several 40-char base64-shaped strings that resemble class
    // descriptor hashes / proguard-shrunk identifiers. NO AKIA token.
    //
    // This is the dominant FP shape across Alexa / AtoZ / Flex (all 3 apps
    // have AWS SDK code; none have hard-coded credentials).
    let dex_like = b"\
Lcom/amazonaws/auth/AWSCredentials;->getAWSSecretKey()Ljava/lang/String;
field aws_secret_access_key:Ljava/lang/String;
const-string v0 \"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMN+\"
const-string v1 \"OPQRSTUVWXYZ0123456789+/abcdefghijklmnop\"
const-string v2 \"qrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123\"
";
    let rules = bundled_credential_rules().expect("bundled rules compile");
    let matches = scan_bytes(rules, "dex:classes.dex", dex_like);
    assert_eq!(
        count_aws_secret_hits(&matches),
        0,
        "SDK class literal without AKIA anchor MUST NOT fire aws_secret_access_key; got {matches:?}"
    );
}

#[test]
fn keyword_present_but_distant_from_random_base64_run_no_longer_fires() {
    // Adversarial: the keyword and a 40-char base64-shaped run BOTH appear
    // in the same buffer, but separated by > 256 bytes (no AKIA anywhere).
    // Without the guard this fired (any-distance co-occurrence). With the guard the
    // co-anchor requires AKIA within 256 bytes of the secret.
    let mut buf = Vec::new();
    buf.extend_from_slice(b"aws_secret_access_key");
    buf.extend(std::iter::repeat_n(b'.', 512));
    buf.extend_from_slice(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMN");
    let rules = bundled_credential_rules().expect("bundled rules compile");
    let matches = scan_bytes(rules, "test:far", &buf);
    assert_eq!(
        count_aws_secret_hits(&matches),
        0,
        "keyword + far-away 40-char run with NO AKIA must not fire; got {matches:?}"
    );
}

#[test]
fn akia_present_but_no_keyword_no_longer_fires_secret_rule() {
    // AKIA literal alone (the sibling `aws_access_key_id` rule fires here,
    // but `aws_secret_access_key` MUST NOT fire without the keyword).
    let buf = b"some token AKIAIOSFODNN7EXAMPLE in a buffer with random words.";
    let rules = bundled_credential_rules().expect("bundled rules compile");
    let matches = scan_bytes(rules, "test:akia_only", buf);
    assert_eq!(
        count_aws_secret_hits(&matches),
        0,
        "AKIA without secret-keyword + 40-char paired run must NOT fire aws_secret_access_key; got {matches:?}"
    );
    // Sibling rule still fires on the AKIA literal.
    assert_eq!(
        count_aws_access_key_id_hits(&matches),
        1,
        "AKIA literal must still trip aws_access_key_id; got {matches:?}"
    );
}

// ---------------------------------------------------------------------------
// FP-shape #2 — AWS SDK class-FQN namespace.
// The verifier Predicate C in `yara_verify::verify_aws_secret_access_key`
// downgrades to Low when AwsSdkJavaV2/V1 namespaces are detected.
// This detector-local suppression prevents false positives when AWS SDK
// source code contains example credential strings.
// ---------------------------------------------------------------------------

#[test]
fn aws_sdk_namespace_class_with_paired_akia_secret_should_be_suppressed() {
    // Synthetic DEX-like buffer: the AWS SDK v1 namespace marker
    // (`Lcom/amazonaws/`) is present in the buffer alongside a real
    // AKIA+secret pair, as happens when SDK source embeds example
    // credentials in Javadoc / test-vector comments.
    //
    // Verifier predicate C detects `AwsSdkJavaV1` in the namespace set
    // (populated from the buffer via `detect_library_namespaces`) and
    // downgrades to Low rather than Confirm. The YARA rule still fires at
    // Critical — suppression is post-YARA in the verifier table.
    //
    // This fixture exercises the end-to-end flow:
    //   scan_bytes → YaraMatch (Critical) → apply_verifiers (SDK namespace
    //   detected) → AnnotatedMatch with Downgrade(Low).
    use droidsaw_apk::yara_scan::{bundled_credential_rules, detect_library_namespaces, scan_bytes};
    use droidsaw_apk::yara_verify::{AnnotatedMatch, VerifierTable, VerifierVerdict, apply_verifiers};

    let dex_like = b"\
Lcom/amazonaws/auth/AWSStaticCredentialsProvider;\
example AKIAIOSFODNN7EXAMPLE secretAccessKey wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\
";
    let target = "dex:classes.dex";
    let rules = bundled_credential_rules().expect("bundled rules compile");
    let raw = scan_bytes(rules, target, dex_like);

    // The YARA rule must fire on this buffer (AKIA co-anchor present).
    assert!(
        raw.iter().any(|m| m.rule == "aws_secret_access_key"),
        "YARA rule must fire on SDK class with AKIA+secret pair; got {raw:?}"
    );

    // Detect namespaces from the same buffer (mirrors what audit_bundled_yara does).
    let nss = detect_library_namespaces(dex_like);
    let mut ns_map = std::collections::BTreeMap::new();
    ns_map.insert(target.to_string(), nss);

    let table = VerifierTable::default();
    let crypto_strings_map: std::collections::BTreeMap<String, Vec<String>> =
        std::collections::BTreeMap::new();
    let crypto_loaders_map: std::collections::BTreeMap<
        String,
        std::collections::BTreeMap<String, Vec<String>>,
    > = std::collections::BTreeMap::new();
    let annotated: Vec<AnnotatedMatch> = apply_verifiers(
        &raw,
        &table,
        &ns_map,
        &crypto_strings_map,
        &crypto_loaders_map,
        None,
    );

    // After verification, the aws_secret_access_key match must be downgraded
    // to Low (not Confirm / Critical) because AwsSdkJavaV1 is in the namespace set.
    let aws_hit = annotated
        .iter()
        .find(|am| am.m.rule == "aws_secret_access_key");
    if let Some(hit) = aws_hit {
        assert!(
            matches!(
                hit.verdict,
                VerifierVerdict::Downgrade {
                    to: droidsaw_common::Severity::Low,
                    ..
                }
            ),
            "aws_secret_access_key in SDK namespace must be downgraded to Low; got verdict={:?}",
            hit.verdict
        );
    } else {
        panic!("aws_secret_access_key annotated match must still appear (not dismissed); got {annotated:?}");
    }
}

// ---------------------------------------------------------------------------
// FP-shape #3 — SQLite asset DB byte collisions.
// Detector-local SQLite skip added to `Apk::yara_scan`.
// The scan loop skips assets whose first 16 bytes are the SQLite format-3
// magic (`SQLite format 3\0`) before calling `scan_bytes_with_scanner`.
// No verifier involved — the scan is skipped entirely, so no YARA match
// is produced for SQLite-magic assets. Future work may centralise
// container-magic-byte skips across multiple detectors.
// ---------------------------------------------------------------------------

#[test]
fn sqlite_asset_db_with_collision_bytes_should_be_suppressed() {
    // Construct a minimal APK (ZIP) with two entries:
    // 1. `assets/data.db` — SQLite-format-3 magic followed by collision bytes
    //    (an AKIA+secret pair in the "page content"). The S4 gate skips this
    //    asset before YARA runs.
    // 2. `assets/config.ini` — a real credential pair (positive control: must
    //    still fire).
    //
    // Asserting `yara_scan` produces zero aws_secret_access_key matches for
    // the SQLite asset while still firing on the INI asset.
    use std::io::Write as _;
    use zip::ZipWriter;
    use zip::write::SimpleFileOptions;

    let pid = std::process::id();
    let path = std::env::temp_dir()
        .join(format!("sqlite_fp_test_{pid}.apk"));
    let file = std::fs::File::create(&path).expect("create temp apk");
    let mut zw = ZipWriter::new(file);
    let opts = SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Stored);

    // Entry 1: SQLite-magic asset with collision bytes.
    // Bytes after the 16-byte magic are crafted to contain both the
    // aws_secret_access_key keyword and an AKIA+40-char pair, mimicking
    // the Chipotle `android-devices.db` FP shape.
    let mut sqlite_payload = b"SQLite format 3\x00".to_vec();
    // Pad to 256 bytes with noise, then append the triggering pattern.
    sqlite_payload.extend_from_slice(&[0xAA_u8; 200]);
    sqlite_payload.extend_from_slice(
        b"aws_secret_access_key=AKIAIOSFODNN7EXAMPLE wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    );
    zw.start_file("assets/data.db", opts).expect("start sqlite entry");
    zw.write_all(&sqlite_payload).expect("write sqlite payload");

    // Entry 2: plain INI credential pair — positive control.
    let ini_payload = b"[default]\naws_access_key_id=AKIAIOSFODNN7EXAMPLE\naws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n";
    zw.start_file("assets/config.ini", opts).expect("start ini entry");
    zw.write_all(ini_payload).expect("write ini payload");

    zw.finish().expect("finalize zip");

    let rules = bundled_credential_rules().expect("bundled rules compile");
    // Parse the minimal APK — Apk::parse is lenient about missing manifest.
    let apk = droidsaw_apk::Apk::parse(&path).expect("Apk::parse must succeed on minimal zip");
    let (raw, _overflow) = apk.yara_scan(rules);

    // The SQLite-magic asset must produce zero aws_secret_access_key matches
    // (S4 skipped it before YARA ran).
    let sqlite_hits: Vec<_> = raw
        .iter()
        .filter(|m| m.rule == "aws_secret_access_key" && m.target.contains("data.db"))
        .collect();
    assert!(
        sqlite_hits.is_empty(),
        "SQLite-magic asset must produce zero aws_secret_access_key matches (S4 skip); got {sqlite_hits:?}"
    );

    // The plain INI asset must still fire (positive control).
    let ini_hits: Vec<_> = raw
        .iter()
        .filter(|m| m.rule == "aws_secret_access_key" && m.target.contains("config.ini"))
        .collect();
    assert!(
        !ini_hits.is_empty(),
        "Plain INI credential pair must still fire aws_secret_access_key; got raw={raw:?}"
    );

    let _ = std::fs::remove_file(&path);
}

// ---------------------------------------------------------------------------
// Severity / metadata invariants — the rule still emits Critical on real
// findings, and downstream `match_to_finding` is unchanged.
// ---------------------------------------------------------------------------

#[test]
fn real_pair_emits_critical_severity_via_match_to_finding() {
    let ini = b"\
aws_access_key_id=AKIAIOSFODNN7EXAMPLE
aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
";
    let rules = bundled_credential_rules().expect("bundled rules compile");
    let matches = scan_bytes(rules, "test:ini-tight", ini);
    let secret_match = matches
        .iter()
        .find(|m| m.rule == "aws_secret_access_key")
        .expect("real pair must fire aws_secret_access_key");
    let finding = droidsaw_apk::yara_scan::match_to_finding(secret_match);
    assert!(
        matches!(finding.severity, droidsaw_common::Severity::Critical),
        "real AWS pair must surface as Critical; got severity={:?}",
        finding.severity
    );
    assert_eq!(finding.id, "YARA_CREDENTIAL");
}
