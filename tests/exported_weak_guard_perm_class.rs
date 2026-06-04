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

use droidsaw_apk::manifest::{
    Component, ComponentKind, DeclaredPermission, Manifest, ProtectionLevel, Severity,
};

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
    // Cluster C — signature/system guards. MANAGE_ACCOUNTS is intentionally
    // absent: it is Dangerous (third-party-obtainable via grant), so it
    // surfaces EXPORTED_USER_GRANTABLE, not silence.
    "android.permission.DUMP",
    "android.permission.INTERACT_ACROSS_USERS_FULL",
    "android.permission.MANAGE_DOCUMENTS",
    "android.permission.SEND_RESPOND_VIA_MESSAGE",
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

#[test]
fn manage_accounts_emits_user_grantable_on_sdk23_plus() {
    // MANAGE_ACCOUNTS is Dangerous (deprecated API 23) — third-party
    // reachable via runtime grant, so on SDK 23+ it surfaces
    // EXPORTED_USER_GRANTABLE, NOT EXPORTED_WEAK_GUARD. This is more
    // accurate than the Normal default it had before the table entry.
    let m = manifest_with_guarded_receiver("android.permission.MANAGE_ACCOUNTS", 33);
    let findings = m.security_findings();
    assert!(
        findings
            .iter()
            .any(|f| f.id == "EXPORTED_USER_GRANTABLE" && f.detail.contains("MANAGE_ACCOUNTS")),
        "expected EXPORTED_USER_GRANTABLE for MANAGE_ACCOUNTS on SDK 33; got {findings:?}",
    );
    assert!(
        !findings
            .iter()
            .any(|f| f.id == "EXPORTED_WEAK_GUARD" && f.detail.contains("MANAGE_ACCOUNTS")),
        "EXPORTED_WEAK_GUARD must not fire for MANAGE_ACCOUNTS (Dangerous, not Normal)",
    );
}

/// Build a manifest with one component guarded by an app-declared
/// Normal-protection permission. `exported` controls whether that
/// component is reachable by other apps.
fn manifest_with_declared_normal_guard(exported: bool) -> Manifest {
    let guard = "com.example.test.permission.PRIVATE";
    let mut m = Manifest {
        package: "com.example.test".into(),
        target_sdk_int: 34,
        ..Default::default()
    };
    m.declared_permissions.push(DeclaredPermission {
        name: guard.to_string(),
        protection_level: "normal".to_string(),
        level: ProtectionLevel::Normal,
    });
    m.components.push(Component {
        kind: ComponentKind::Service,
        name: "com.example.test.GuardedService".into(),
        // exported: Some(false) for the non-exported case; Some(true) for
        // the positive control. No intent-filter, so the None default
        // would also classify as non-exported on SDK 34.
        exported: Some(exported),
        permission: Some(guard.to_string()),
        ..Default::default()
    });
    m
}

#[test]
fn weak_permission_guard_skips_non_exported_component() {
    // A non-exported component is unreachable by other apps, so the
    // "any app can obtain its guard" claim is a false exposure — no
    // WEAK_PERMISSION_GUARD must fire.
    let m = manifest_with_declared_normal_guard(false);
    let findings = m.security_findings();
    assert!(
        !findings.iter().any(|f| f.id == "WEAK_PERMISSION_GUARD"),
        "WEAK_PERMISSION_GUARD fired on a non-exported component: {findings:?}",
    );
}

#[test]
fn weak_permission_guard_fires_on_exported_component() {
    // Positive control: the same declared-Normal guard on an EXPORTED
    // component is a real exposure and must still surface
    // WEAK_PERMISSION_GUARD.
    let m = manifest_with_declared_normal_guard(true);
    let findings = m.security_findings();
    assert!(
        findings.iter().any(|f| f.id == "WEAK_PERMISSION_GUARD"
            && f.detail.contains("com.example.test.permission.PRIVATE")),
        "WEAK_PERMISSION_GUARD did not fire on an exported component: {findings:?}",
    );
}

/// Build a manifest with one exported receiver guarded by `guard`, where
/// `guard` is app-declared at the given protection level/string.
fn manifest_with_declared_guard(
    guard: &str,
    protection_level: &str,
    level: ProtectionLevel,
    target_sdk: u32,
) -> Manifest {
    let mut m = Manifest {
        package: "com.example.test".into(),
        target_sdk_int: target_sdk,
        ..Default::default()
    };
    m.declared_permissions.push(DeclaredPermission {
        name: guard.to_string(),
        protection_level: protection_level.to_string(),
        level,
    });
    m.components.push(Component {
        kind: ComponentKind::Receiver,
        name: "com.example.test.GuardedReceiver".into(),
        exported: Some(true),
        permission: Some(guard.to_string()),
        ..Default::default()
    });
    m
}

#[test]
fn declared_signature_guard_suppresses_weak_guard() {
    // An app-declared signature custom permission is authoritative: the
    // platform classifier defaults unknown customs to Normal (→ Open →
    // EXPORTED_WEAK_GUARD), but the app's own protectionLevel proves it is
    // signature-protected. No EXPORTED_WEAK_GUARD; instead the
    // EXPORTED_SIGNATURE_GUARDED inventory note. (Pre-B false-positive Medium.)
    let guard = "com.example.test.C2D_MESSAGE";
    let m = manifest_with_declared_guard(guard, "signature", ProtectionLevel::Signature, 34);
    let findings = m.security_findings();
    assert!(
        !findings
            .iter()
            .any(|f| f.id == "EXPORTED_WEAK_GUARD" && f.detail.contains(guard)),
        "EXPORTED_WEAK_GUARD fired for a declared-signature guard: {findings:?}",
    );
    assert!(
        !findings
            .iter()
            .any(|f| f.id == "WEAK_PERMISSION_GUARD" && f.detail.contains(guard)),
        "WEAK_PERMISSION_GUARD fired for a declared-signature guard: {findings:?}",
    );
    assert!(
        findings
            .iter()
            .any(|f| f.id == "EXPORTED_SIGNATURE_GUARDED" && f.detail.contains(guard)),
        "expected EXPORTED_SIGNATURE_GUARDED for a declared-signature guard; got {findings:?}",
    );
}

#[test]
fn declared_normal_guard_emits_high_not_medium() {
    // A declared-normal custom guard on an exported component is provably
    // weak from the app's own protectionLevel: exactly one finding,
    // WEAK_PERMISSION_GUARD High, and NO EXPORTED_WEAK_GUARD Medium
    // (the Medium+High double-count is eliminated).
    let guard = "com.example.test.permission.PRIVATE";
    let m = manifest_with_declared_guard(guard, "normal", ProtectionLevel::Normal, 34);
    let findings = m.security_findings();
    let weak_perm: Vec<_> = findings
        .iter()
        .filter(|f| f.id == "WEAK_PERMISSION_GUARD" && f.detail.contains(guard))
        .collect();
    assert_eq!(
        weak_perm.len(),
        1,
        "expected exactly one WEAK_PERMISSION_GUARD; got {findings:?}",
    );
    assert_eq!(weak_perm[0].severity, Severity::High);
    assert!(
        !findings
            .iter()
            .any(|f| f.id == "EXPORTED_WEAK_GUARD" && f.detail.contains(guard)),
        "EXPORTED_WEAK_GUARD Medium must not co-fire with WEAK_PERMISSION_GUARD: {findings:?}",
    );
}

#[test]
fn declared_dangerous_guard_user_grantable_sdk23() {
    // A declared-dangerous custom guard on SDK 33 is third-party reachable
    // via runtime grant → EXPORTED_USER_GRANTABLE Low; no WEAK_GUARD.
    let guard = "com.example.test.permission.DANGEROUS";
    let m = manifest_with_declared_guard(guard, "dangerous", ProtectionLevel::Dangerous, 33);
    let findings = m.security_findings();
    assert!(
        findings
            .iter()
            .any(|f| f.id == "EXPORTED_USER_GRANTABLE" && f.detail.contains(guard)),
        "expected EXPORTED_USER_GRANTABLE for a declared-dangerous guard on SDK 33; got {findings:?}",
    );
    assert!(
        !findings
            .iter()
            .any(|f| (f.id == "EXPORTED_WEAK_GUARD" || f.id == "WEAK_PERMISSION_GUARD")
                && f.detail.contains(guard)),
        "no weak-guard finding must fire for a declared-dangerous guard: {findings:?}",
    );
}

#[test]
fn signature_guard_emits_inventory_note() {
    // A signature/system guard (DUMP) on an exported component surfaces the
    // EXPORTED_SIGNATURE_GUARDED Info inventory note and no EXPORTED_WEAK_GUARD.
    let m = manifest_with_guarded_receiver("android.permission.DUMP", 34);
    let findings = m.security_findings();
    assert!(
        findings
            .iter()
            .any(|f| f.id == "EXPORTED_SIGNATURE_GUARDED" && f.detail.contains("DUMP")),
        "expected EXPORTED_SIGNATURE_GUARDED inventory note for DUMP; got {findings:?}",
    );
    assert!(
        !findings
            .iter()
            .any(|f| f.id == "EXPORTED_WEAK_GUARD" && f.detail.contains("DUMP")),
        "EXPORTED_WEAK_GUARD must not fire for signature-guarded DUMP receiver",
    );
}

#[test]
fn platform_perm_redeclared_normal_uses_platform_level() {
    // A platform permission's protection level is owned by the OS, not the
    // app: PackageManager ignores an app's redeclaration of
    // android.permission.* and enforces the platform level. So an app that
    // squats android.permission.DUMP at protectionLevel="normal" cannot
    // weaken it — the platform table (signature/system → Restricted) wins,
    // and the exported receiver stays system-locked. No WEAK_PERMISSION_GUARD
    // High and no EXPORTED_WEAK_GUARD Medium false positive; the
    // EXPORTED_SIGNATURE_GUARDED Info inventory note fires instead.
    let perm = "android.permission.DUMP";
    let mut m = manifest_with_guarded_receiver(perm, 34);
    // The squat: app declares the platform name at normal protection.
    m.declared_permissions.push(DeclaredPermission {
        name: perm.to_string(),
        protection_level: "normal".to_string(),
        level: ProtectionLevel::Normal,
    });
    let findings = m.security_findings();
    assert!(
        !findings
            .iter()
            .any(|f| f.id == "WEAK_PERMISSION_GUARD" && f.detail.contains(perm)),
        "WEAK_PERMISSION_GUARD fired for a platform perm squatted at normal — \
         an app cannot weaken android.permission.*: {findings:?}",
    );
    assert!(
        !findings
            .iter()
            .any(|f| f.id == "EXPORTED_WEAK_GUARD" && f.detail.contains(perm)),
        "EXPORTED_WEAK_GUARD fired for a platform perm squatted at normal: {findings:?}",
    );
    let sig_guarded: Vec<_> = findings
        .iter()
        .filter(|f| f.id == "EXPORTED_SIGNATURE_GUARDED" && f.detail.contains(perm))
        .collect();
    assert_eq!(
        sig_guarded.len(),
        1,
        "expected EXPORTED_SIGNATURE_GUARDED Info for the platform-level DUMP guard; got {findings:?}",
    );
    assert_eq!(sig_guarded[0].severity, Severity::Info);
}
