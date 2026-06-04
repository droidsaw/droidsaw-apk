//! Android permission knowledge base.
//!
//! Static database of platform permissions with protection level, group,
//! and runtime grant semantics. Enables formal reachability analysis.
#![allow(missing_docs, reason = "internal")]

/// A known Android platform permission.
#[derive(Debug, Clone)]
pub struct PermissionInfo {
    pub name: &'static str,
    pub group: &'static str,
    pub protection: PermProtection,
    /// Minimum SDK where this permission requires runtime grant (0 = install-time only)
    pub runtime_since_sdk: u32,
}

/// Protection classification for reachability analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PermProtection {
    /// Any app can request and receive at install time
    Normal,
    /// Requires user approval (runtime on SDK 23+)
    Dangerous,
    /// Only apps signed with the platform key
    Signature,
    /// System/privileged apps only
    SystemOrSignature,
}

impl PermProtection {
    /// Whether an arbitrary third-party app can obtain this permission.
    pub fn obtainable_by_third_party(&self, _target_sdk: u32) -> bool {
        match self {
            PermProtection::Normal => true,
            PermProtection::Dangerous => true, // user can grant
            PermProtection::Signature => false,
            PermProtection::SystemOrSignature => false,
        }
    }

    /// Whether the permission requires runtime user approval.
    pub fn requires_runtime_grant(&self, target_sdk: u32) -> bool {
        matches!(self, PermProtection::Dangerous) && target_sdk >= 23
    }
}

/// Look up a known platform permission by name.
pub fn lookup(name: &str) -> Option<&'static PermissionInfo> {
    KNOWN_PERMISSIONS.iter().find(|p| p.name == name)
}

/// Classify a permission for reachability analysis.
/// Falls back to heuristics for unknown permissions.
pub fn classify(name: &str) -> PermProtection {
    if let Some(info) = lookup(name) {
        return info.protection;
    }
    // Unknown permission — heuristic based on naming conventions
    if name.starts_with("android.permission.BIND_") {
        PermProtection::Signature
    } else {
        PermProtection::Normal
    }
}

/// Classify a component's attack surface based on its permission guard and target SDK.
pub fn component_reachability(permission: Option<&str>, target_sdk: u32) -> ComponentReachability {
    match permission {
        None => ComponentReachability::Open,
        Some(perm) => {
            let protection = classify(perm);
            if protection.obtainable_by_third_party(target_sdk) {
                if protection.requires_runtime_grant(target_sdk) {
                    ComponentReachability::UserGranted
                } else {
                    ComponentReachability::Open
                }
            } else {
                ComponentReachability::Restricted
            }
        }
    }
}

/// Attack surface classification for an exported component.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComponentReachability {
    /// No permission guard or guard is obtainable without user interaction
    Open,
    /// Guarded by a dangerous permission (user must grant)
    UserGranted,
    /// Guarded by signature/system permission (third-party apps cannot access)
    Restricted,
}

/// Given a set of held permissions and target SDK, determine which components
/// from a manifest are reachable by a third-party app.
///
/// Reasons about the *intersection* of permission sets rather than individual lookups.
pub fn reachable_components<'a>(
    manifest: &'a crate::manifest::Manifest,
    held_permissions: &[&str],
) -> Vec<ReachableComponent<'a>> {
    let mut results = Vec::new();

    for component in manifest.exported_components() {
        let reach = match &component.permission {
            None => ComponentReachability::Open,
            Some(perm) => {
                // Check if the attacker holds this exact permission
                if held_permissions.contains(&perm.as_str()) {
                    ComponentReachability::Open
                } else {
                    // Check if it's obtainable
                    component_reachability(Some(perm), manifest.target_sdk_int)
                }
            }
        };

        results.push(ReachableComponent {
            component,
            reachability: reach,
        });
    }

    results
}

/// A component with its reachability classification.
pub struct ReachableComponent<'a> {
    pub component: &'a crate::manifest::Component,
    pub reachability: ComponentReachability,
}

/// Compute the meet (intersection) of two protection levels in the lattice.
/// The meet is the stronger of the two — the minimum protection required
/// to satisfy both constraints simultaneously.
pub fn protection_meet(a: PermProtection, b: PermProtection) -> PermProtection {
    // In the lattice Normal < Dangerous < Signature < SystemOrSignature
    // Meet = max (strongest protection wins)
    if a >= b { a } else { b }
}

/// Compute the join (union) of two protection levels.
/// The join is the weaker of the two — the minimum protection that
/// satisfies at least one constraint.
pub fn protection_join(a: PermProtection, b: PermProtection) -> PermProtection {
    // Join = min (weakest protection)
    if a <= b { a } else { b }
}

// ── Known permission database ──────────────────────────────────────────────
// Source: Android framework PermissionInfo, SDK 34

static KNOWN_PERMISSIONS: &[PermissionInfo] = &[
    // Dangerous — Calendar
    PermissionInfo {
        name: "android.permission.READ_CALENDAR",
        group: "CALENDAR",
        protection: PermProtection::Dangerous,
        runtime_since_sdk: 23,
    },
    PermissionInfo {
        name: "android.permission.WRITE_CALENDAR",
        group: "CALENDAR",
        protection: PermProtection::Dangerous,
        runtime_since_sdk: 23,
    },
    // Dangerous — Camera
    PermissionInfo {
        name: "android.permission.CAMERA",
        group: "CAMERA",
        protection: PermProtection::Dangerous,
        runtime_since_sdk: 23,
    },
    // Dangerous — Contacts
    PermissionInfo {
        name: "android.permission.READ_CONTACTS",
        group: "CONTACTS",
        protection: PermProtection::Dangerous,
        runtime_since_sdk: 23,
    },
    PermissionInfo {
        name: "android.permission.WRITE_CONTACTS",
        group: "CONTACTS",
        protection: PermProtection::Dangerous,
        runtime_since_sdk: 23,
    },
    PermissionInfo {
        name: "android.permission.GET_ACCOUNTS",
        group: "CONTACTS",
        protection: PermProtection::Dangerous,
        runtime_since_sdk: 23,
    },
    // Dangerous — Location
    PermissionInfo {
        name: "android.permission.ACCESS_FINE_LOCATION",
        group: "LOCATION",
        protection: PermProtection::Dangerous,
        runtime_since_sdk: 23,
    },
    PermissionInfo {
        name: "android.permission.ACCESS_COARSE_LOCATION",
        group: "LOCATION",
        protection: PermProtection::Dangerous,
        runtime_since_sdk: 23,
    },
    PermissionInfo {
        name: "android.permission.ACCESS_BACKGROUND_LOCATION",
        group: "LOCATION",
        protection: PermProtection::Dangerous,
        runtime_since_sdk: 29,
    },
    // Dangerous — Microphone
    PermissionInfo {
        name: "android.permission.RECORD_AUDIO",
        group: "MICROPHONE",
        protection: PermProtection::Dangerous,
        runtime_since_sdk: 23,
    },
    // Dangerous — Phone
    PermissionInfo {
        name: "android.permission.READ_PHONE_STATE",
        group: "PHONE",
        protection: PermProtection::Dangerous,
        runtime_since_sdk: 23,
    },
    PermissionInfo {
        name: "android.permission.READ_PHONE_NUMBERS",
        group: "PHONE",
        protection: PermProtection::Dangerous,
        runtime_since_sdk: 26,
    },
    PermissionInfo {
        name: "android.permission.CALL_PHONE",
        group: "PHONE",
        protection: PermProtection::Dangerous,
        runtime_since_sdk: 23,
    },
    PermissionInfo {
        name: "android.permission.READ_CALL_LOG",
        group: "PHONE",
        protection: PermProtection::Dangerous,
        runtime_since_sdk: 23,
    },
    PermissionInfo {
        name: "android.permission.WRITE_CALL_LOG",
        group: "PHONE",
        protection: PermProtection::Dangerous,
        runtime_since_sdk: 23,
    },
    // Dangerous — SMS
    PermissionInfo {
        name: "android.permission.SEND_SMS",
        group: "SMS",
        protection: PermProtection::Dangerous,
        runtime_since_sdk: 23,
    },
    PermissionInfo {
        name: "android.permission.RECEIVE_SMS",
        group: "SMS",
        protection: PermProtection::Dangerous,
        runtime_since_sdk: 23,
    },
    PermissionInfo {
        name: "android.permission.READ_SMS",
        group: "SMS",
        protection: PermProtection::Dangerous,
        runtime_since_sdk: 23,
    },
    PermissionInfo {
        name: "android.permission.RECEIVE_MMS",
        group: "SMS",
        protection: PermProtection::Dangerous,
        runtime_since_sdk: 23,
    },
    // Dangerous — Storage
    PermissionInfo {
        name: "android.permission.READ_EXTERNAL_STORAGE",
        group: "STORAGE",
        protection: PermProtection::Dangerous,
        runtime_since_sdk: 23,
    },
    PermissionInfo {
        name: "android.permission.WRITE_EXTERNAL_STORAGE",
        group: "STORAGE",
        protection: PermProtection::Dangerous,
        runtime_since_sdk: 23,
    },
    PermissionInfo {
        name: "android.permission.READ_MEDIA_IMAGES",
        group: "STORAGE",
        protection: PermProtection::Dangerous,
        runtime_since_sdk: 33,
    },
    PermissionInfo {
        name: "android.permission.READ_MEDIA_VIDEO",
        group: "STORAGE",
        protection: PermProtection::Dangerous,
        runtime_since_sdk: 33,
    },
    PermissionInfo {
        name: "android.permission.READ_MEDIA_AUDIO",
        group: "STORAGE",
        protection: PermProtection::Dangerous,
        runtime_since_sdk: 33,
    },
    // Dangerous — Sensors
    PermissionInfo {
        name: "android.permission.BODY_SENSORS",
        group: "SENSORS",
        protection: PermProtection::Dangerous,
        runtime_since_sdk: 23,
    },
    PermissionInfo {
        name: "android.permission.ACTIVITY_RECOGNITION",
        group: "ACTIVITY_RECOGNITION",
        protection: PermProtection::Dangerous,
        runtime_since_sdk: 29,
    },
    // Dangerous — Nearby devices (SDK 31+)
    PermissionInfo {
        name: "android.permission.BLUETOOTH_CONNECT",
        group: "NEARBY_DEVICES",
        protection: PermProtection::Dangerous,
        runtime_since_sdk: 31,
    },
    PermissionInfo {
        name: "android.permission.BLUETOOTH_SCAN",
        group: "NEARBY_DEVICES",
        protection: PermProtection::Dangerous,
        runtime_since_sdk: 31,
    },
    PermissionInfo {
        name: "android.permission.BLUETOOTH_ADVERTISE",
        group: "NEARBY_DEVICES",
        protection: PermProtection::Dangerous,
        runtime_since_sdk: 31,
    },
    // Dangerous — Notifications (SDK 33+)
    PermissionInfo {
        name: "android.permission.POST_NOTIFICATIONS",
        group: "NOTIFICATIONS",
        protection: PermProtection::Dangerous,
        runtime_since_sdk: 33,
    },
    // Normal
    PermissionInfo {
        name: "android.permission.INTERNET",
        group: "",
        protection: PermProtection::Normal,
        runtime_since_sdk: 0,
    },
    PermissionInfo {
        name: "android.permission.ACCESS_NETWORK_STATE",
        group: "",
        protection: PermProtection::Normal,
        runtime_since_sdk: 0,
    },
    PermissionInfo {
        name: "android.permission.ACCESS_WIFI_STATE",
        group: "",
        protection: PermProtection::Normal,
        runtime_since_sdk: 0,
    },
    PermissionInfo {
        name: "android.permission.RECEIVE_BOOT_COMPLETED",
        group: "",
        protection: PermProtection::Normal,
        runtime_since_sdk: 0,
    },
    PermissionInfo {
        name: "android.permission.WAKE_LOCK",
        group: "",
        protection: PermProtection::Normal,
        runtime_since_sdk: 0,
    },
    PermissionInfo {
        name: "android.permission.VIBRATE",
        group: "",
        protection: PermProtection::Normal,
        runtime_since_sdk: 0,
    },
    PermissionInfo {
        name: "android.permission.NFC",
        group: "",
        protection: PermProtection::Normal,
        runtime_since_sdk: 0,
    },
    PermissionInfo {
        name: "android.permission.FOREGROUND_SERVICE",
        group: "",
        protection: PermProtection::Normal,
        runtime_since_sdk: 0,
    },
    PermissionInfo {
        name: "android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS",
        group: "",
        protection: PermProtection::Normal,
        runtime_since_sdk: 0,
    },
    PermissionInfo {
        name: "android.permission.USE_BIOMETRIC",
        group: "",
        protection: PermProtection::Normal,
        runtime_since_sdk: 0,
    },
    PermissionInfo {
        name: "android.permission.USE_FINGERPRINT",
        group: "",
        protection: PermProtection::Normal,
        runtime_since_sdk: 0,
    },
    // Signature / System
    PermissionInfo {
        name: "android.permission.INSTALL_PACKAGES",
        group: "",
        protection: PermProtection::Signature,
        runtime_since_sdk: 0,
    },
    PermissionInfo {
        name: "android.permission.WRITE_SETTINGS",
        group: "",
        protection: PermProtection::Signature,
        runtime_since_sdk: 0,
    },
    PermissionInfo {
        name: "android.permission.SYSTEM_ALERT_WINDOW",
        group: "",
        protection: PermProtection::Signature,
        runtime_since_sdk: 0,
    },
    PermissionInfo {
        name: "android.permission.BIND_ACCESSIBILITY_SERVICE",
        group: "",
        protection: PermProtection::Signature,
        runtime_since_sdk: 0,
    },
    PermissionInfo {
        name: "android.permission.QUERY_ALL_PACKAGES",
        group: "",
        protection: PermProtection::Normal,
        runtime_since_sdk: 0,
    },
    PermissionInfo {
        name: "android.permission.PACKAGE_USAGE_STATS",
        group: "",
        protection: PermProtection::Signature,
        runtime_since_sdk: 0,
    },
    // ── System-level permissions misclassified as Normal without the guard ──────────
    //
    // Source: AOSP `frameworks/base/core/res/AndroidManifest.xml` and
    // `frameworks/base/data/etc/platform.xml` at Android 14 / API 34.
    //
    // These permissions either (a) lack a `BIND_` prefix that the
    // `classify()` fallback heuristic uses, or (b) carry protection levels
    // strictly stronger than the heuristic infers. Without explicit
    // entries, `EXPORTED_WEAK_GUARD` fires on legitimately system-protected
    // exported components (e.g. SMS/MMS broadcast receivers) and reports
    // them as "normal — any app can obtain", which is incorrect.
    //
    // Reachability invariant (verified against AOSP API 34):
    //   For each entry below, `obtainable_by_third_party(any_sdk) == false`
    //   — that is, a third-party app cannot acquire the permission via
    //   manifest declaration alone, regardless of `targetSdk`. Protection
    //   levels in AOSP have been signature-or-stricter for these
    //   permissions throughout their entire lifecycle, so a single
    //   snapshot suffices (no per-API-level table needed).
    //
    // Cluster A — system perms with weak protection-level guards that have
    // historically been mis-claimed by third-party manifests:
    PermissionInfo {
        // AOSP API 34: protectionLevel="signature|privileged".
        // Only the Android OS broadcasts SMS-related intents to apps
        // holding it; apps cannot claim it.
        name: "android.permission.BROADCAST_SMS",
        group: "",
        protection: PermProtection::SystemOrSignature,
        runtime_since_sdk: 0,
    },
    PermissionInfo {
        // AOSP API 34: protectionLevel="signature|privileged".
        // Same shape as BROADCAST_SMS — system-only WAP push delivery.
        name: "android.permission.BROADCAST_WAP_PUSH",
        group: "",
        protection: PermProtection::SystemOrSignature,
        runtime_since_sdk: 0,
    },
    PermissionInfo {
        // AOSP API 31+ (introduced Android 12):
        // protectionLevel="signature|installer|verifier|appPredictor".
        // Used by the system permission-usage UI; not third-party
        // obtainable. `runtime_since_sdk = 0` because the permission is
        // install-time-only — `requires_runtime_grant` is irrelevant
        // since `obtainable_by_third_party` returns false anyway.
        name: "android.permission.START_VIEW_PERMISSION_USAGE",
        group: "",
        protection: PermProtection::Signature,
        runtime_since_sdk: 0,
    },
    // Cluster B (write-secure-settings protection-level fix — merged
    // into this lookup table; same gate; one fixture covers both
    // clusters):
    PermissionInfo {
        // AOSP API 34: protectionLevel="signature|privileged".
        // Obtainable only via platform-key signature or explicit
        // `adb shell pm grant`; not third-party reachable.
        name: "android.permission.WRITE_SECURE_SETTINGS",
        group: "",
        protection: PermProtection::SystemOrSignature,
        runtime_since_sdk: 0,
    },
    PermissionInfo {
        // AOSP API 34: protectionLevel="signature|privileged|development".
        // Logcat read access; system-only on production devices.
        name: "android.permission.READ_LOGS",
        group: "",
        protection: PermProtection::SystemOrSignature,
        runtime_since_sdk: 0,
    },
    PermissionInfo {
        // AOSP API 34: protectionLevel="signature".
        // Already covered by the `BIND_*` fallback heuristic, but
        // explicit entry pins the classification against future
        // heuristic changes.
        name: "android.permission.BIND_DEVICE_ADMIN",
        group: "",
        protection: PermProtection::Signature,
        runtime_since_sdk: 0,
    },
    PermissionInfo {
        // AOSP API 34: protectionLevel="signature".
        // SurfaceFlinger access — display-server-only.
        name: "android.permission.ACCESS_SURFACE_FLINGER",
        group: "",
        protection: PermProtection::Signature,
        runtime_since_sdk: 0,
    },
    PermissionInfo {
        // AOSP API 34: protectionLevel="signature|privileged".
        // Multi-user management — system-only.
        name: "android.permission.MANAGE_USERS",
        group: "",
        protection: PermProtection::SystemOrSignature,
        runtime_since_sdk: 0,
    },
    // Cluster C — exported-component signature guards (EXPORTED_WEAK_GUARD FP fix).
    // Platform permissions used by AndroidX/system components to guard
    // exported receivers; missing protection levels made classify() default
    // them to Normal, so EXPORTED_WEAK_GUARD reported system-locked guards
    // as "any app can obtain".
    PermissionInfo {
        // AOSP API 34: protectionLevel="signature|privileged|development".
        // 'development' = adb shell pm grant only, not app-installable;
        // AndroidX ProfileInstaller/WorkManager receivers guard with it so
        // only shell/system can trigger them.
        name: "android.permission.DUMP",
        group: "",
        protection: PermProtection::SystemOrSignature,
        runtime_since_sdk: 0,
    },
    PermissionInfo {
        // AOSP API 34: protectionLevel="signature|installer".
        // Multi-user, system/installer only.
        name: "android.permission.INTERACT_ACROSS_USERS_FULL",
        group: "",
        protection: PermProtection::SystemOrSignature,
        runtime_since_sdk: 0,
    },
    PermissionInfo {
        // AOSP API 34: protectionLevel="signature".
        // DocumentsUI / Storage Access Framework picker only.
        name: "android.permission.MANAGE_DOCUMENTS",
        group: "",
        protection: PermProtection::Signature,
        runtime_since_sdk: 0,
    },
    PermissionInfo {
        // AOSP API 34: protectionLevel="signature|privileged".
        // Telephony quick-response, system only.
        name: "android.permission.SEND_RESPOND_VIA_MESSAGE",
        group: "",
        protection: PermProtection::SystemOrSignature,
        runtime_since_sdk: 0,
    },
    PermissionInfo {
        // AOSP API 34: protectionLevel="dangerous" (deprecated API 23).
        // Third-party-reachable via grant → classifies UserGranted, not
        // Open (more accurate than the Normal default).
        name: "android.permission.MANAGE_ACCOUNTS",
        group: "",
        protection: PermProtection::Dangerous,
        runtime_since_sdk: 23,
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    /// Cluster A + B — every entry must classify as
    /// third-party-unreachable. Without explicit classification, the
    /// fallback in `classify` defaults them to `PermProtection::Normal`,
    /// which makes `EXPORTED_WEAK_GUARD` fire on legitimately
    /// system-guarded exported components.
    #[test]
    fn system_perms_classify_as_unreachable() {
        // Each pair: (permission name, expected reachability behavior).
        // `obtainable_by_third_party` must be false across all SDKs.
        let system_perms = [
            "android.permission.BROADCAST_SMS",
            "android.permission.BROADCAST_WAP_PUSH",
            "android.permission.START_VIEW_PERMISSION_USAGE",
            "android.permission.WRITE_SECURE_SETTINGS",
            "android.permission.READ_LOGS",
            "android.permission.BIND_DEVICE_ADMIN",
            "android.permission.ACCESS_SURFACE_FLINGER",
            "android.permission.MANAGE_USERS",
            // Cluster C — signature/system guards (MANAGE_ACCOUNTS excluded:
            // it is Dangerous → third-party-obtainable, so this assertion
            // would correctly fail for it).
            "android.permission.DUMP",
            "android.permission.INTERACT_ACROSS_USERS_FULL",
            "android.permission.MANAGE_DOCUMENTS",
            "android.permission.SEND_RESPOND_VIA_MESSAGE",
        ];
        for name in system_perms {
            let info = match lookup(name) {
                Some(info) => info,
                None => {
                    // panic! gives a structured failure with a clear message;
                    // test bodies are exempt from clippy::panic via cfg-not-test.
                    panic!(
                        "expected {name} in KNOWN_PERMISSIONS — Phase-0 audit failed (entry missing from static table)"
                    );
                }
            };
            // Span SDKs 21 (Lollipop) through 34 (Android 14) — none
            // of these permissions has flipped reachability across
            // that range, so all SDKs in the band must report false.
            for sdk in [21, 23, 28, 31, 33, 34] {
                assert!(
                    !info.protection.obtainable_by_third_party(sdk),
                    "{name} (SDK {sdk}) classified as obtainable by third party — EXPORTED_WEAK_GUARD will misfire"
                );
            }
            // component_reachability is the call-site that the
            // EXPORTED_WEAK_GUARD detector reads; assert it lands on
            // Restricted for all SDKs in the band.
            for sdk in [21, 23, 28, 31, 33, 34] {
                assert_eq!(
                    component_reachability(Some(name), sdk),
                    ComponentReachability::Restricted,
                    "{name} (SDK {sdk}) — expected Restricted; EXPORTED_WEAK_GUARD will misfire on this guard"
                );
            }
        }
    }

    /// Regression guard — pre-existing Normal-protected permissions
    /// must still classify as Open so EXPORTED_WEAK_GUARD continues
    /// firing on them.
    #[test]
    fn known_normal_perms_still_open() {
        let normal_perms = [
            "android.permission.INTERNET",
            "android.permission.ACCESS_NETWORK_STATE",
            "android.permission.WAKE_LOCK",
            "android.permission.QUERY_ALL_PACKAGES",
        ];
        for name in normal_perms {
            assert_eq!(
                component_reachability(Some(name), 34),
                ComponentReachability::Open,
                "{name} should remain Open — regression in Normal-perm classification"
            );
        }
    }

    /// Dangerous permissions remain UserGranted on SDK >= 23 (regression
    /// guard for the runtime-grant lattice).
    #[test]
    fn dangerous_perms_still_user_granted() {
        let dangerous = [
            "android.permission.READ_SMS",
            "android.permission.RECORD_AUDIO",
            "android.permission.ACCESS_FINE_LOCATION",
        ];
        for name in dangerous {
            assert_eq!(
                component_reachability(Some(name), 33),
                ComponentReachability::UserGranted,
                "{name} should remain UserGranted on SDK 33 — regression in Dangerous-perm classification"
            );
        }
    }

    /// Pre-existing signature-protected entries must continue to
    /// classify as Restricted.
    #[test]
    fn known_signature_perms_still_restricted() {
        let sig_perms = [
            "android.permission.INSTALL_PACKAGES",
            "android.permission.WRITE_SETTINGS",
            "android.permission.PACKAGE_USAGE_STATS",
            "android.permission.BIND_ACCESSIBILITY_SERVICE",
        ];
        for name in sig_perms {
            assert_eq!(
                component_reachability(Some(name), 34),
                ComponentReachability::Restricted,
                "{name} should remain Restricted — regression in Signature-perm classification"
            );
        }
    }

    /// No `permission == None` regression — exported components without
    /// any guard must continue to surface as Open (separate detector
    /// path: EXPORTED_NO_PERMISSION).
    #[test]
    fn no_permission_is_open() {
        assert_eq!(
            component_reachability(None, 34),
            ComponentReachability::Open
        );
    }

    /// The unknown-permission heuristic must continue to map
    /// `android.permission.BIND_*` to Signature (so unknown framework
    /// service-binder permissions don't accidentally surface as weak
    /// guards). Regression guard for the fallback at `classify`'s
    /// final branch. The heuristic deliberately scopes to the
    /// `android.permission.` namespace — vendor-defined `BIND_*`
    /// permissions still fall through to Normal because their
    /// protection level is at the vendor's discretion (often Normal,
    /// sometimes signature-pinned to the vendor cert; we can't know
    /// without the declaring app's manifest).
    #[test]
    fn unknown_aosp_bind_perm_falls_back_to_signature() {
        let unknown_bind = "android.permission.BIND_HYPOTHETICAL_SERVICE";
        // Not in KNOWN_PERMISSIONS — exercise the heuristic branch.
        assert!(lookup(unknown_bind).is_none());
        assert_eq!(classify(unknown_bind), PermProtection::Signature);
        assert_eq!(
            component_reachability(Some(unknown_bind), 34),
            ComponentReachability::Restricted
        );
    }

    /// Vendor-namespaced unknown permissions fall through to Normal —
    /// the BIND_* heuristic only fires inside `android.permission.`.
    /// Vendor-specific permissions should be handled with explicit
    /// entries rather than relying on the generic heuristic.
    #[test]
    fn unknown_vendor_perm_classifies_as_normal() {
        let vendor = "com.example.permission.BIND_VENDOR_SERVICE";
        assert!(lookup(vendor).is_none());
        assert_eq!(classify(vendor), PermProtection::Normal);
    }
}
