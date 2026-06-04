//! Integration test for kind/action-aware severity tiering of
//! `EXPORTED_NO_PERMISSION`.
//!
//! Builds synthetic [`Manifest`]s with exported, unguarded components and
//! asserts the SEVERITY of the resulting `EXPORTED_NO_PERMISSION` finding.
//! This is a pure re-tier: every exported, non-MAIN, unguarded component
//! still emits exactly one `EXPORTED_NO_PERMISSION` (id + CWE 926 + detail
//! unchanged); only the `Severity` reflects who can actually reach it.
//!
//!   provider                                -> High
//!   service                                 -> Medium
//!   receiver, all-OS-protected actions      -> Low
//!   receiver, mixed/forgeable/filterless    -> Medium
//!   activity, pure deeplink (VIEW+BROWSABLE) -> Info
//!   activity, deeplink + custom-action filter -> Medium
//!   activity, no filter                     -> Medium
//!
//! Direct construction of `Manifest` exercises the same `security_findings`
//! code path `Apk::security_findings` calls, mirroring the precedent in
//! `tests/exported_weak_guard_perm_class.rs`.

use droidsaw_apk::manifest::{Component, ComponentKind, IntentFilter, Manifest, Severity};

/// Build a manifest holding a single exported, unguarded `component`.
/// SDK 34 so implicit-export rules play no part — `exported: Some(true)`
/// is authoritative.
fn manifest_with(component: Component) -> Manifest {
    let mut m = Manifest {
        package: "com.example.test".into(),
        target_sdk_int: 34,
        ..Default::default()
    };
    m.components.push(component);
    m
}

/// Return the single `EXPORTED_NO_PERMISSION` finding's severity, asserting
/// exactly one fired and its id/cwe/detail invariants hold.
fn no_perm_severity(m: &Manifest) -> Severity {
    let findings = m.security_findings();
    let np: Vec<_> = findings
        .iter()
        .filter(|f| f.id == "EXPORTED_NO_PERMISSION")
        .collect();
    assert_eq!(
        np.len(),
        1,
        "expected exactly one EXPORTED_NO_PERMISSION; got {findings:?}",
    );
    let f = np[0];
    // Severity-only re-tier: id, cwe, and detail shape are invariant.
    assert_eq!(f.id, "EXPORTED_NO_PERMISSION");
    assert_eq!(f.cwe, Some(926));
    assert!(
        f.detail.contains("is exported without permission guard"),
        "detail string changed: {:?}",
        f.detail,
    );
    f.severity
}

fn filter_with_actions(actions: &[&str]) -> IntentFilter {
    IntentFilter {
        actions: actions.iter().map(|s| s.to_string()).collect(),
        ..Default::default()
    }
}

/// VIEW + BROWSABLE deeplink filter.
fn deeplink_filter() -> IntentFilter {
    IntentFilter {
        actions: vec!["android.intent.action.VIEW".into()],
        categories: vec!["android.intent.category.BROWSABLE".into()],
        ..Default::default()
    }
}

#[test]
fn provider_no_guard_is_high() {
    let c = Component {
        kind: ComponentKind::Provider,
        name: "com.example.test.ExposedProvider".into(),
        exported: Some(true),
        permission: None,
        authorities: vec!["com.example.test.provider".into()],
        ..Default::default()
    };
    assert_eq!(no_perm_severity(&manifest_with(c)), Severity::High);
}

#[test]
fn service_no_guard_is_medium() {
    let c = Component {
        kind: ComponentKind::Service,
        name: "com.example.test.ExposedService".into(),
        exported: Some(true),
        permission: None,
        ..Default::default()
    };
    assert_eq!(no_perm_severity(&manifest_with(c)), Severity::Medium);
}

#[test]
fn receiver_protected_broadcast_only_is_low() {
    let c = Component {
        kind: ComponentKind::Receiver,
        name: "com.example.test.BootReceiver".into(),
        exported: Some(true),
        permission: None,
        intent_filters: vec![filter_with_actions(&["android.intent.action.BOOT_COMPLETED"])],
        ..Default::default()
    };
    assert_eq!(no_perm_severity(&manifest_with(c)), Severity::Low);
}

#[test]
fn receiver_mixed_filter_is_medium() {
    // Mixed-filter laundering guard: a forgeable action alongside a
    // protected one keeps the receiver injectable -> Medium (the `all()` rule).
    let c = Component {
        kind: ComponentKind::Receiver,
        name: "com.example.test.MixedReceiver".into(),
        exported: Some(true),
        permission: None,
        intent_filters: vec![filter_with_actions(&[
            "android.intent.action.BOOT_COMPLETED",
            "com.evil.PWN",
        ])],
        ..Default::default()
    };
    assert_eq!(no_perm_severity(&manifest_with(c)), Severity::Medium);
}

#[test]
fn receiver_filterless_is_medium() {
    // Component-addressable (no intent-filter) -> Medium.
    let c = Component {
        kind: ComponentKind::Receiver,
        name: "com.example.test.FilterlessReceiver".into(),
        exported: Some(true),
        permission: None,
        intent_filters: vec![],
        ..Default::default()
    };
    assert_eq!(no_perm_severity(&manifest_with(c)), Severity::Medium);
}

#[test]
fn receiver_custom_action_only_is_medium() {
    let c = Component {
        kind: ComponentKind::Receiver,
        name: "com.example.test.CustomReceiver".into(),
        exported: Some(true),
        permission: None,
        intent_filters: vec![filter_with_actions(&["com.evil.PWN"])],
        ..Default::default()
    };
    assert_eq!(no_perm_severity(&manifest_with(c)), Severity::Medium);
}

#[test]
fn activity_deeplink_is_info() {
    let c = Component {
        kind: ComponentKind::Activity,
        name: "com.example.test.DeeplinkActivity".into(),
        exported: Some(true),
        permission: None,
        intent_filters: vec![deeplink_filter()],
        ..Default::default()
    };
    assert_eq!(no_perm_severity(&manifest_with(c)), Severity::Info);
}

#[test]
fn activity_deeplink_plus_custom_action_is_medium() {
    // Most-reachable filter wins: a custom-action filter alongside the
    // deeplink filter makes the activity injectable -> Medium.
    let c = Component {
        kind: ComponentKind::Activity,
        name: "com.example.test.MixedActivity".into(),
        exported: Some(true),
        permission: None,
        intent_filters: vec![
            deeplink_filter(),
            filter_with_actions(&["com.evil.PWN"]),
        ],
        ..Default::default()
    };
    assert_eq!(no_perm_severity(&manifest_with(c)), Severity::Medium);
}

#[test]
fn activity_no_filter_is_medium() {
    let c = Component {
        kind: ComponentKind::Activity,
        name: "com.example.test.NoFilterActivity".into(),
        exported: Some(true),
        permission: None,
        intent_filters: vec![],
        ..Default::default()
    };
    assert_eq!(no_perm_severity(&manifest_with(c)), Severity::Medium);
}

#[test]
fn finding_set_invariant_provider_still_emits_no_permission() {
    // Finding-set invariant: a provider with no guard still emits
    // EXPORTED_NO_PERMISSION with id + CWE 926 unchanged; only the
    // severity differs (High vs the old flat Medium). `no_perm_severity`
    // already asserts the id/cwe/detail invariants.
    let c = Component {
        kind: ComponentKind::Provider,
        name: "com.example.test.ExposedProvider".into(),
        exported: Some(true),
        permission: None,
        authorities: vec!["com.example.test.provider".into()],
        ..Default::default()
    };
    let m = manifest_with(c);
    let findings = m.security_findings();
    let f = findings
        .iter()
        .find(|f| f.id == "EXPORTED_NO_PERMISSION")
        .expect("EXPORTED_NO_PERMISSION must still emit for an unguarded provider");
    assert_eq!(f.cwe, Some(926));
    assert_eq!(f.severity, Severity::High);
}
