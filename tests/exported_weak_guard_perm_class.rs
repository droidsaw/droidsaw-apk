//! Integration test for system-permission classification used by the
//! `EXPORTED_WEAK_GUARD` detector.
//!
//! Builds synthetic [`Manifest`]s with exported components guarded by
//! the system-level permissions whose `KNOWN_PERMISSIONS` entries were
//! added, runs `Manifest::security_findings`, and asserts that the
//! `EXPORTED_WEAK_GUARD` finding is **not** emitted for any of them.
//! Without the guard, every one of these guards classified as `Normal` via the
//! `classify` fallback and surfaced as
//!   `<kind> <name> guarded by <perm> (normal — any app can obtain)`
//! which is the user-visible artifact reports complained about.
//!
//! Normal-protected exported components must continue to surface
//! `EXPORTED_WEAK_GUARD` — covered by a regression-guard test at the
//! bottom.
//!
//! Why a hand-built `Manifest` rather than an AXML fixture: the
//! existing fixture-ratchet harness (`tests/fixture_ratchet.rs`) tracks
//! `ApkFixtureSummary` shape (counts + presence flags), not findings.
//! Direct construction of `Manifest` exercises the same
//! `security_findings` code path that `Apk::security_findings` calls
//! (`src/apk.rs:1544`), so the gate is load-bearing without the AXML
//! overhead.

use droidsaw_apk::manifest::{Component, ComponentKind, Manifest};

/// Permission names added to `KNOWN_PERMISSIONS`. All must classify as
/// third-party-unreachable
/// with the guard; without the guard, all defaulted to `PermProtection::Normal` and
/// triggered `EXPORTED_WEAK_GUARD`.
const SYSTEM_PERMS: &[&str] = &[
    // Cluster A
    "android.permission.BROADCAST_SMS",
    "android.permission.BROADCAST_WAP_PUSH",
    "android.permission.START_VIEW_PERMISSION_USAGE",
    // Cluster B
    "android.permission.WRITE_SECURE_SETTINGS",
    "android.permission.READ_LOGS",
    "android.permission.BIND_DEVICE_ADMIN",
    "android.permission.ACCESS_SURFACE_FLINGER",
    "android.permission.MANAGE_USERS",
];

fn manifest_with_guarded_receiver(perm: &str, target_sdk: u32) -> Manifest {
    let mut m = Manifest {
        package: "com.example.test".into(),
        target_sdk_int: target_sdk,
        ..Default::default()
    };
    m.components.push(Component {
        kind: ComponentKind::Receiver,
        name: "com.example.test.GuardedReceiver".into(),
        exported: Some(true),
        permission: Some(perm.to_string()),
        ..Default::default()
    });
    m
}

#[test]
fn system_perm_guards_do_not_emit_weak_guard() {
    for &perm in SYSTEM_PERMS {
        // Span a representative SDK band — the named permissions have
        // all been signature-or-stricter throughout their lifecycles
        // per AOSP, so reachability must hold across this band.
        for sdk in [21u32, 23, 28, 31, 33, 34] {
            let m = manifest_with_guarded_receiver(perm, sdk);
            let findings = m.security_findings();
            let weak_guard = findings
                .iter()
                .find(|f| f.id == "EXPORTED_WEAK_GUARD" && f.detail.contains(perm));
            assert!(
                weak_guard.is_none(),
                "EXPORTED_WEAK_GUARD fired for {perm} on SDK {sdk}: {weak_guard:?}",
            );
            // EXPORTED_USER_GRANTABLE must also stay quiet — these
            // are Restricted, not Dangerous.
            let user_grantable = findings
                .iter()
                .find(|f| f.id == "EXPORTED_USER_GRANTABLE" && f.detail.contains(perm));
            assert!(
                user_grantable.is_none(),
                "EXPORTED_USER_GRANTABLE fired for {perm} on SDK {sdk}: {user_grantable:?}",
            );
        }
    }
}

#[test]
fn normal_perm_guard_still_emits_weak_guard() {
    // Acceptance gate #4 — a legitimately-Normal-protected guard must
    // continue to surface `EXPORTED_WEAK_GUARD`. Regression guard for
    // the lookup-table change.
    let m = manifest_with_guarded_receiver("android.permission.INTERNET", 34);
    let findings = m.security_findings();
    let weak_guard = findings
        .iter()
        .find(|f| f.id == "EXPORTED_WEAK_GUARD" && f.detail.contains("INTERNET"));
    assert!(
        weak_guard.is_some(),
        "EXPORTED_WEAK_GUARD did not fire for INTERNET — Normal-perm regression: {findings:?}",
    );
}

#[test]
fn dangerous_perm_guard_emits_user_grantable_on_sdk23_plus() {
    // SDK 23+ runtime grants → EXPORTED_USER_GRANTABLE, not WEAK_GUARD.
    let m = manifest_with_guarded_receiver("android.permission.READ_SMS", 33);
    let findings = m.security_findings();
    assert!(
        findings
            .iter()
            .any(|f| f.id == "EXPORTED_USER_GRANTABLE" && f.detail.contains("READ_SMS")),
        "expected EXPORTED_USER_GRANTABLE for READ_SMS on SDK 33; got {findings:?}",
    );
    assert!(
        !findings
            .iter()
            .any(|f| f.id == "EXPORTED_WEAK_GUARD" && f.detail.contains("READ_SMS")),
        "EXPORTED_WEAK_GUARD must not fire for runtime-granted permissions",
    );
}
