//! Accessibility service configuration parser.
//!
//! Services that hold `BIND_ACCESSIBILITY_SERVICE` point — via a
//! `<meta-data android:name="android.accessibilityservice" android:resource=...>`
//! entry — at an XML resource describing *what* they can observe. Banking
//! trojans abuse this: they set `packageNames` to empty (observe every app),
//! `canRetrieveWindowContent="true"`, and `accessibilityEventTypes=0xffffffff`
//! to read bank-app screens and overlay fake login prompts.
//!
//! This module decodes the compiled binary XML (AAPT-built) for an
//! `<accessibility-service>` element and exposes the observable scope so
//! [`crate::apk::Apk::audit_security`] can emit `ACCESSIBILITY_SERVICE_SCOPE`
//! (Info) and — when the scope is effectively unlimited —
//! `ACCESSIBILITY_UNRESTRICTED_SCOPE` (High, CWE-250).

use crate::binary_xml::BinaryXml;
use droidsaw_common::{Finding, Layer, Severity};

const NS_ANDROID: &str = "http://schemas.android.com/apk/res/android";

/// All-bits-set — AOSP `AccessibilityServiceInfo.DEFAULT`-style "observe every
/// event" marker. Banking trojans default to this.
const EVENT_TYPES_ALL: u32 = 0xFFFF_FFFF;

/// `flagRetrieveInteractiveWindows` — required to enumerate and read content
/// of windows other than the active one.
const FLAG_RETRIEVE_INTERACTIVE_WINDOWS: u32 = 0x40;

/// Parsed `<accessibility-service>` config.
#[derive(Debug, Clone, Default)]
pub struct AccessibilityServiceConfig {
    /// `android:packageNames` — comma-separated list of packages this
    /// service is allowed to observe. Empty / absent means "all apps".
    pub package_names: Vec<String>,
    /// `android:accessibilityEventTypes` — bitmask of event types. `0xffffffff`
    /// (`typesAllMask`) means every UI event on the device is delivered.
    pub event_types: u32,
    /// `android:accessibilityFlags` — bitmask. See AOSP
    /// `AccessibilityServiceInfo` FLAG_* constants.
    pub flags: u32,
    /// `android:canRetrieveWindowContent` — true means the service can read
    /// the text inside every window it observes (bank login, SMS, etc.).
    pub can_retrieve_window_content: bool,
    /// `android:canRequestFilterKeyEvents` — true means it can intercept
    /// hardware key events.
    pub can_request_filter_key_events: bool,
    /// `android:canPerformGestures` — true means it can synthesize touches
    /// (automated clicks, form fills).
    pub can_perform_gestures: bool,
    /// `android:canRequestFingerprintGestures` — biometric-hardware access.
    pub can_request_fingerprint_gestures: bool,
}

impl AccessibilityServiceConfig {
    /// Parse from raw binary-XML bytes (AAPT-compiled `res/xml/*.xml`).
    pub fn from_binary_xml(data: &[u8]) -> crate::error::Result<Self> {
        use crate::error::{ApkError, ParseLayer};
        let xml = BinaryXml::decode(data)?;
        let root = xml.root.as_ref().ok_or_else(|| ApkError::Structural {
            layer: ParseLayer::AccessibilityXml,
            detail: "no root element".into(),
        })?;
        if root.name != "accessibility-service" {
            return Err(ApkError::Structural {
                layer: ParseLayer::AccessibilityXml,
                detail: format!("expected <accessibility-service>, got <{}>", root.name).into(),
            });
        }

        let mut cfg = AccessibilityServiceConfig::default();

        if let Some(v) = root
            .attr(NS_ANDROID, "packageNames")
            .filter(|v| !v.is_empty())
        {
            cfg.package_names = v
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }

        cfg.event_types = parse_int_flags(&root.attr(NS_ANDROID, "accessibilityEventTypes"));
        cfg.flags = parse_int_flags(&root.attr(NS_ANDROID, "accessibilityFlags"));
        cfg.can_retrieve_window_content =
            parse_bool(&root.attr(NS_ANDROID, "canRetrieveWindowContent"));
        cfg.can_request_filter_key_events =
            parse_bool(&root.attr(NS_ANDROID, "canRequestFilterKeyEvents"));
        cfg.can_perform_gestures = parse_bool(&root.attr(NS_ANDROID, "canPerformGestures"));
        cfg.can_request_fingerprint_gestures =
            parse_bool(&root.attr(NS_ANDROID, "canRequestFingerprintGestures"));

        Ok(cfg)
    }

    /// Whether this service is scoped to all apps rather than a whitelist.
    pub fn observes_all_apps(&self) -> bool {
        self.package_names.is_empty()
    }

    /// Whether this service observes every event type (typesAllMask).
    pub fn observes_all_events(&self) -> bool {
        self.event_types == EVENT_TYPES_ALL
    }

    /// Whether this service can enumerate and read non-foreground windows.
    pub fn observes_other_windows(&self) -> bool {
        self.flags & FLAG_RETRIEVE_INTERACTIVE_WINDOWS != 0
    }

    /// "Banking-trojan shape": read every window of every app. Not a malware
    /// verdict on its own — password managers and screen readers legitimately
    /// need this — but it's the privileged combination worth calling out.
    pub fn is_unrestricted(&self) -> bool {
        self.observes_all_apps() && self.can_retrieve_window_content
    }

    /// Short human-readable scope summary for finding details.
    pub fn scope_summary(&self) -> String {
        let mut parts = Vec::new();
        if self.observes_all_apps() {
            parts.push("all apps".to_string());
        } else {
            parts.push(format!(
                "{} package(s): {}",
                self.package_names.len(),
                self.package_names.join(",")
            ));
        }
        if self.can_retrieve_window_content {
            parts.push("window content".into());
        }
        if self.observes_other_windows() {
            parts.push("other windows".into());
        }
        if self.can_perform_gestures {
            parts.push("synthetic gestures".into());
        }
        if self.can_request_filter_key_events {
            parts.push("filter key events".into());
        }
        if self.can_request_fingerprint_gestures {
            parts.push("fingerprint gestures".into());
        }
        parts.join(", ")
    }
}

/// Emit findings for a slice of `(service_name, config)` entries: one
/// `ACCESSIBILITY_SERVICE_SCOPE` Info finding per service, plus a
/// `ACCESSIBILITY_UNRESTRICTED_SCOPE` High finding when the config has the
/// banking-trojan shape.
pub fn scope_findings(services: &[(String, AccessibilityServiceConfig)]) -> Vec<Finding> {
    let mut out = Vec::new();
    for (name, cfg) in services {
        out.push(Finding::new(
            "ACCESSIBILITY_SERVICE_SCOPE",
            Layer::Apk,
            Severity::Info,
            format!("{}: {}", name, cfg.scope_summary()),
        ));
        if cfg.is_unrestricted() {
            out.push(
                Finding::new(
                    "ACCESSIBILITY_UNRESTRICTED_SCOPE",
                    Layer::Apk,
                    Severity::High,
                    format!(
                        "{}: observes all apps and can read window content{}",
                        name,
                        if cfg.can_perform_gestures {
                            " + synthetic gestures"
                        } else {
                            ""
                        },
                    ),
                )
                .with_cwe(250),
            );
        }
    }
    out
}

/// Parse `"0xff" | "123" | "flag1|flag2"` — AAPT emits the compiled int,
/// but hand-written XML may still carry the symbolic form; we only care
/// about the numeric case.
fn parse_int_flags(s: &Option<String>) -> u32 {
    let Some(s) = s else { return 0 };
    let s = s.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        return u32::from_str_radix(hex, 16).unwrap_or(0);
    }
    s.parse::<u32>().unwrap_or(0)
}

fn parse_bool(s: &Option<String>) -> bool {
    s.as_deref()
        .map(|v| v == "true" || v == "0xffffffff")
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_int_flags_handles_decimal_and_hex() {
        assert_eq!(parse_int_flags(&Some("0xffffffff".into())), 0xFFFF_FFFF);
        assert_eq!(parse_int_flags(&Some("64".into())), 64);
        assert_eq!(parse_int_flags(&None), 0);
    }

    #[test]
    fn unrestricted_detects_banking_trojan_shape() {
        let cfg = AccessibilityServiceConfig {
            package_names: Vec::new(),
            event_types: EVENT_TYPES_ALL,
            flags: FLAG_RETRIEVE_INTERACTIVE_WINDOWS,
            can_retrieve_window_content: true,
            ..Default::default()
        };
        assert!(cfg.is_unrestricted());
        assert!(cfg.observes_all_apps());
        assert!(cfg.observes_all_events());
        assert!(cfg.observes_other_windows());
    }

    #[test]
    fn scope_findings_emit_info_and_high_for_unrestricted() {
        let svcs = vec![(
            ".TrojanService".to_string(),
            AccessibilityServiceConfig {
                package_names: Vec::new(),
                event_types: EVENT_TYPES_ALL,
                flags: FLAG_RETRIEVE_INTERACTIVE_WINDOWS,
                can_retrieve_window_content: true,
                can_perform_gestures: true,
                ..Default::default()
            },
        )];
        let findings = scope_findings(&svcs);
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].id, "ACCESSIBILITY_SERVICE_SCOPE");
        assert_eq!(findings[0].severity, Severity::Info);
        assert_eq!(findings[1].id, "ACCESSIBILITY_UNRESTRICTED_SCOPE");
        assert_eq!(findings[1].severity, Severity::High);
        assert_eq!(findings[1].cwe, Some(250));
        assert!(findings[1].detail.contains("synthetic gestures"));
    }

    #[test]
    fn scope_findings_info_only_for_whitelisted() {
        let svcs = vec![(
            ".LegitReader".to_string(),
            AccessibilityServiceConfig {
                package_names: vec!["com.bank.app".into()],
                can_retrieve_window_content: true,
                ..Default::default()
            },
        )];
        let findings = scope_findings(&svcs);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, "ACCESSIBILITY_SERVICE_SCOPE");
        assert!(findings[0].detail.contains("com.bank.app"));
    }

    #[test]
    fn whitelisted_service_is_not_unrestricted() {
        let cfg = AccessibilityServiceConfig {
            package_names: vec!["com.example.target".into()],
            can_retrieve_window_content: true,
            ..Default::default()
        };
        assert!(!cfg.is_unrestricted());
        assert!(!cfg.observes_all_apps());
    }
}
