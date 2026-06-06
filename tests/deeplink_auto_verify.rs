//! Integration tests for `DEEP_LINK_NO_AUTO_VERIFY` (CWE-601).
//!
//! An `http`/`https` BROWSABLE intent-filter is an App-Link. Without
//! `android:autoVerify="true"` the domain is unverified, so any installed
//! app can register the same filter and intercept the link via the chooser
//! (hijack / open-redirect primitive). The detector emits
//! `DEEP_LINK_NO_AUTO_VERIFY` (Medium) for such filters while leaving the
//! existing `DEEP_LINK` (Info) inventory finding in place.
//!
//! Direct construction of `Manifest` exercises the same `security_findings`
//! code path `Apk::security_findings` calls, mirroring the precedent in
//! `tests/exported_noperm_tiering.rs`. The parse-side `autoVerify` wiring is
//! panic-free (`attr_value(...).map(...).unwrap_or(false)`) and covered by
//! the manifest binary-XML fuzz target.

use droidsaw_apk::manifest::{Component, ComponentKind, Finding, IntentFilter, Manifest, Severity};

/// Single exported activity holding `filter`, SDK 34 (explicit export rules).
///
/// The activity carries a signature-level permission guard
/// (`BIND_DEVICE_ADMIN`). The deep-link emission block lives after the
/// unguarded-component `continue` in `security_findings_with_signer`, so an
/// unguarded exported component never reaches it; a signature-guarded
/// component falls through (classified `Restricted`, an Info inventory note)
/// and exercises the DEEP_LINK / DEEP_LINK_NO_AUTO_VERIFY logic.
fn manifest_with_filter(filter: IntentFilter) -> Manifest {
    let mut m = Manifest {
        package: "com.example.test".into(),
        target_sdk_int: 34,
        ..Default::default()
    };
    m.components.push(Component {
        kind: ComponentKind::Activity,
        name: "com.example.test.DeepLinkActivity".into(),
        exported: Some(true),
        permission: Some("android.permission.BIND_DEVICE_ADMIN".into()),
        intent_filters: vec![filter],
        ..Default::default()
    });
    m
}

fn findings_for(filter: IntentFilter) -> Vec<Finding> {
    manifest_with_filter(filter).security_findings()
}

fn has(findings: &[Finding], id: &str) -> bool {
    findings.iter().any(|f| f.id == id)
}

/// http/https BROWSABLE filter WITHOUT autoVerify: both findings fire.
#[test]
fn http_browsable_no_auto_verify_fires() {
    let filter = IntentFilter {
        actions: vec!["android.intent.action.VIEW".into()],
        categories: vec!["android.intent.category.BROWSABLE".into()],
        data_schemes: vec!["https".into()],
        data_hosts: vec!["app.example.com".into()],
        auto_verify: false,
        ..Default::default()
    };
    let findings = findings_for(filter);
    assert!(
        has(&findings, "DEEP_LINK"),
        "DEEP_LINK inventory finding must still fire: {findings:?}",
    );
    let nav: Vec<_> = findings
        .iter()
        .filter(|f| f.id == "DEEP_LINK_NO_AUTO_VERIFY")
        .collect();
    assert_eq!(
        nav.len(),
        1,
        "expected exactly one DEEP_LINK_NO_AUTO_VERIFY: {findings:?}",
    );
    let f = nav[0];
    assert_eq!(f.severity, Severity::Medium);
    assert_eq!(f.cwe, Some(601));
    assert!(
        f.detail.contains("com.example.test.DeepLinkActivity"),
        "detail should name the component: {:?}",
        f.detail,
    );
    assert!(
        f.detail.contains("https") && f.detail.contains("app.example.com"),
        "detail should name scheme + host: {:?}",
        f.detail,
    );
    assert!(
        f.detail.contains("autoVerify"),
        "detail should state the missing autoVerify: {:?}",
        f.detail,
    );
}

/// Same filter WITH autoVerify="true": no DEEP_LINK_NO_AUTO_VERIFY (no FP),
/// DEEP_LINK inventory still fires.
#[test]
fn http_browsable_with_auto_verify_no_fp() {
    let filter = IntentFilter {
        actions: vec!["android.intent.action.VIEW".into()],
        categories: vec!["android.intent.category.BROWSABLE".into()],
        data_schemes: vec!["https".into()],
        data_hosts: vec!["app.example.com".into()],
        auto_verify: true,
        ..Default::default()
    };
    let findings = findings_for(filter);
    assert!(
        has(&findings, "DEEP_LINK"),
        "DEEP_LINK inventory finding must still fire: {findings:?}",
    );
    assert!(
        !has(&findings, "DEEP_LINK_NO_AUTO_VERIFY"),
        "verified App-Link must not be flagged: {findings:?}",
    );
}

/// Custom-scheme BROWSABLE filter (not http/https): not an App-Link, so
/// DEEP_LINK_NO_AUTO_VERIFY must not fire regardless of autoVerify.
#[test]
fn custom_scheme_browsable_no_finding() {
    let filter = IntentFilter {
        actions: vec!["android.intent.action.VIEW".into()],
        categories: vec!["android.intent.category.BROWSABLE".into()],
        data_schemes: vec!["myapp".into()],
        data_hosts: vec!["open".into()],
        auto_verify: false,
        ..Default::default()
    };
    let findings = findings_for(filter);
    assert!(
        !has(&findings, "DEEP_LINK_NO_AUTO_VERIFY"),
        "custom-scheme deep link is not an App-Link: {findings:?}",
    );
    assert!(
        !has(&findings, "DEEP_LINK"),
        "DEEP_LINK only emits for http/https schemes: {findings:?}",
    );
}

/// An UNGUARDED exported http/https BROWSABLE deep link without autoVerify is
/// the primary App-Link hijack target (a malicious app registers the same host
/// filter at the OS chooser regardless of the victim's permission). Both
/// DEEP_LINK and DEEP_LINK_NO_AUTO_VERIFY fire for it.
#[test]
fn unguarded_http_browsable_no_auto_verify_fires() {
    let filter = IntentFilter {
        actions: vec!["android.intent.action.VIEW".into()],
        categories: vec![
            "android.intent.category.BROWSABLE".into(),
            "android.intent.category.DEFAULT".into(),
        ],
        data_schemes: vec!["https".into()],
        data_hosts: vec!["app.example.com".into()],
        auto_verify: false,
        ..Default::default()
    };
    let mut m = Manifest {
        package: "com.example.test".into(),
        target_sdk_int: 34,
        ..Default::default()
    };
    m.components.push(Component {
        kind: ComponentKind::Activity,
        name: "com.example.test.UnguardedDeepLink".into(),
        exported: Some(true),
        permission: None, // unguarded — the actually-hijackable case
        intent_filters: vec![filter],
        ..Default::default()
    });
    let findings = m.security_findings();
    assert!(
        has(&findings, "DEEP_LINK_NO_AUTO_VERIFY"),
        "unguarded http deep link without autoVerify must flag the hijack risk",
    );
    assert!(has(&findings, "DEEP_LINK"), "inventory must cover unguarded deep links too");
    // The unguarded activity still also emits its export finding.
    assert!(has(&findings, "EXPORTED_NO_PERMISSION"));
}

/// No-FP after the hoist: an unguarded exported activity whose only filter is a
/// MAIN/LAUNCHER (no http/https BROWSABLE) gets no deep-link finding.
#[test]
fn unguarded_launcher_no_deep_link_finding() {
    let filter = IntentFilter {
        actions: vec!["android.intent.action.MAIN".into()],
        categories: vec!["android.intent.category.LAUNCHER".into()],
        ..Default::default()
    };
    let mut m = Manifest {
        package: "com.example.test".into(),
        target_sdk_int: 34,
        ..Default::default()
    };
    m.components.push(Component {
        kind: ComponentKind::Activity,
        name: "com.example.test.Main".into(),
        exported: Some(true),
        permission: None,
        intent_filters: vec![filter],
        ..Default::default()
    });
    let findings = m.security_findings();
    assert!(!has(&findings, "DEEP_LINK_NO_AUTO_VERIFY"));
    assert!(!has(&findings, "DEEP_LINK"));
}
