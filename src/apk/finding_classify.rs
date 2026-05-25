//! Post-parse finding classifiers and audit-time helpers.
//!
//! Each function here transforms parser output (ELF info, manifest, etc.)
//! into a [`Finding`] or a resolved configuration value. Pure functions
//! with no shared state — each is a small step the audit loop calls once
//! per per-entry / per-component pass.

use std::collections::BTreeMap;

use super::Apk;

/// Build the `DEBUG_SYMBOL_LEAK` finding for a single ELF, or `None` when
/// the ELF carries neither `.symtab` nor `.debug_*` sections.
///
/// Severity selection:
/// - `Severity::Info` when [`is_crash_reporter_trampoline`] matches the
///   `lib_path` — debug symbols are intentional on Crashlytics / Bugsnag
///   / Sentry NDK trampolines so the remote symbolication service can
///   resolve native crashes back to source.
/// - `Severity::Medium` otherwise (app-vendor-controlled `.so`).
///
/// Pure function: trivially unit-testable without constructing a full
/// [`Apk`]. The audit-loop calls this once per `(lib_path, elf)` pair in
/// [`Apk::audit_elf_anomalies`].
pub(super) fn classify_debug_symbol_leak(
    lib_path: &str,
    elf: &crate::elf::ElfInfo,
) -> Option<crate::manifest::Finding> {
    if !elf.has_debug_sections && !elf.has_symtab {
        return None;
    }
    let mut leaks = Vec::new();
    if elf.has_symtab {
        leaks.push(".symtab".to_string());
    }
    if !elf.debug_section_names.is_empty() {
        // Just name the first few
        let head: Vec<String> = elf.debug_section_names.iter().take(3).cloned().collect();
        if elf.debug_section_names.len() > 3 {
            leaks.push(format!(
                "{} (+{} more)",
                head.join(", "),
                elf.debug_section_names.len() - 3
            ));
        } else {
            leaks.push(head.join(", "));
        }
    }
    let (severity, detail) = if is_crash_reporter_trampoline(lib_path) {
        (
            crate::manifest::Severity::Info,
            format!(
                "{lib_path}: debug symbols present ({}) — expected for crash symbolication (Crashlytics/Bugsnag/Sentry NDK trampoline)",
                leaks.join(", ")
            ),
        )
    } else {
        (
            crate::manifest::Severity::Medium,
            format!(
                "{lib_path}: debug symbols present ({}) — should be stripped in release",
                leaks.join(", ")
            ),
        )
    };
    Some(
        crate::manifest::Finding::new(
            "DEBUG_SYMBOL_LEAK",
            droidsaw_common::Layer::Apk,
            severity,
            detail,
        )
        .with_cwe(540),
    )
}

/// Whether the ELF at `lib_path` is a known crash-reporter NDK trampoline
/// that intentionally ships debug symbols for remote crash symbolication.
///
/// Recognised vendors (basename match, case-insensitive):
/// - `lib*crashlytics*.so` — Firebase Crashlytics (e.g.
///   `libcrashlytics-trampoline.so`, `libcrashlytics-handler.so`).
/// - `lib*bugsnag*.so` — Bugsnag NDK plugin (`libbugsnag-ndk.so`,
///   `libbugsnag-anr.so`).
/// - `lib*sentry*.so` — Sentry Android NDK (`libsentry.so`,
///   `libsentry-android.so`).
///
/// Any other `.so` (including app-vendor-controlled libraries) returns
/// `false` and continues to flag at Medium severity.
/// Project a YARA-match target onto its coalesce key for the dedup step
/// in [`Apk::audit_bundled_yara`].
///
/// For `hermes-string:<asset>:<index>` targets — emitted by the
/// top-binary's bundle-aware per-string scan — strip the trailing
/// `:<index>` so every match in the same bundle asset under the same
/// rule shares a key. All other target shapes (`dex:`, `asset:`,
/// `manifest`, `resources.arsc:`, `so:`, `hermes-fallback-raw:`,
/// `inline`, …) pass through unchanged: their full target is the dedup
/// key, identical to the pre-coalesce `(rule, target)` behaviour.
///
/// `hermes-fallback-raw:<asset>` carries no index suffix — the
/// fallback path scans the whole asset as one buffer — so it's
/// already single-finding-per-rule-per-asset without help. (Brief
/// open question 1 resolved: same effective behaviour either way.)
pub(super) fn coalesce_target_for_dedup(target: &str) -> &str {
    if let Some(rest) = target.strip_prefix("hermes-string:")
        && let Some(colon) = rest.rfind(':')
    {
        return &target[..target.len() - rest.len() + colon];
    }
    target
}

pub(super) fn is_crash_reporter_trampoline(lib_path: &str) -> bool {
    // Anchor on the file basename only; the same `.so` may live under
    // `lib/arm64-v8a/`, `lib/x86_64/`, etc., and the vendor signal is the
    // filename, not the ABI directory.
    let basename = lib_path.rsplit('/').next().unwrap_or(lib_path);
    let lower = basename.to_ascii_lowercase();
    if !lower.starts_with("lib") || !lower.ends_with(".so") {
        return false;
    }
    lower.contains("crashlytics") || lower.contains("bugsnag") || lower.contains("sentry")
}

/// Resolve the NSC file path via the resource table and manifest reference.
///
/// Returns the raw binary XML bytes for the NSC file if:
/// 1. The manifest has a `networkSecurityConfig` attribute that is a resource ref (`@0x...`)
/// 2. The resource table resolves that ref to a file path
/// 3. That file path was collected in `xml_blobs` during the ZIP scan
pub(super) fn resolve_nsc_via_resources(
    apk: &Apk,
    xml_blobs: &mut BTreeMap<String, Vec<u8>>,
) -> Option<Vec<u8>> {
    let manifest_raw = apk.manifest_raw.as_ref()?;
    let table = apk.resources.as_ref()?;

    let manifest = crate::manifest::Manifest::from_binary_xml(manifest_raw).ok()?;
    let nsc_ref = manifest.network_security_config?;

    let hex = nsc_ref.strip_prefix("@0x")?;
    let id = u32::from_str_radix(hex, 16).ok()?;

    // Follow TYPE_REFERENCE chains to get the actual file path string
    let file_path = table.resolve_value(id)?;

    xml_blobs.remove(file_path)
}

/// M.6 — classify backend vendors from hostnames already present in the
/// parsed manifest (intent filter `android:host` values) and network
/// security config (pinned + domain-config entries).
///
/// Does **not** scan DEX strings — that belongs in droidsaw-dex + external
/// tooling (trufflehog / semgrep / grep over a structured string dump).
/// Backend vendor classification lives in `backend_vendor.rs`.
pub(super) fn classify_backend_vendors(
    apk: &Apk,
) -> std::collections::BTreeSet<crate::backend_vendor::BackendVendor> {
    let mut hosts: Vec<String> = Vec::new();

    if let Some(ref raw) = apk.manifest_raw
        && let Ok(manifest) = crate::manifest::Manifest::from_binary_xml(raw)
    {
        for comp in &manifest.components {
            for f in &comp.intent_filters {
                hosts.extend(f.data_hosts.iter().cloned());
            }
        }
    }

    if let Some(ref raw) = apk.network_security_config_raw
        && let Ok(nsc) = crate::network_security::NetworkSecurityConfig::from_binary_xml(raw)
    {
        for dc in &nsc.domain_configs {
            for d in &dc.domains {
                hosts.push(d.name.clone());
            }
        }
    }

    crate::backend_vendor::classify_all(hosts)
}

/// B.7 — resolve every `<service android:permission="BIND_ACCESSIBILITY_SERVICE">`
/// to its config XML and parse it.
///
/// The config is pointed at via a `<meta-data android:name="android.accessibilityservice"
/// android:resource="@0xRESID">` child. `@0xRESID` chains through the resource
/// table to a file path like `res/xml/accessibility_service.xml`, which we
/// already collected in `xml_blobs` during the ZIP walk.
pub(super) fn resolve_accessibility_services(
    apk: &Apk,
    xml_blobs: &BTreeMap<String, Vec<u8>>,
) -> Vec<(String, crate::accessibility::AccessibilityServiceConfig)> {
    let Some(manifest_raw) = apk.manifest_raw.as_ref() else {
        return Vec::new();
    };
    let Ok(manifest) = crate::manifest::Manifest::from_binary_xml(manifest_raw) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for comp in &manifest.components {
        if !matches!(comp.kind, crate::manifest::ComponentKind::Service) {
            continue;
        }
        let perm = comp.permission.as_deref().unwrap_or("");
        if !perm.ends_with("BIND_ACCESSIBILITY_SERVICE") {
            continue;
        }

        let Some(md) = comp
            .meta_data
            .iter()
            .find(|m| m.name == "android.accessibilityservice")
        else {
            continue;
        };
        let Some(rref) = md.resource.as_deref() else {
            continue;
        };

        // Prefer resource-table resolution; otherwise fall back to the raw
        // path string (some builds ship meta-data as literal paths).
        let file_path: Option<String> = if let Some(hex) = rref.strip_prefix("@0x") {
            let id = u32::from_str_radix(hex, 16).ok();
            id.and_then(|id| apk.resources.as_ref()?.resolve_value(id))
                .map(String::from)
        } else if rref.starts_with("res/") {
            Some(rref.to_string())
        } else {
            None
        };

        let Some(path) = file_path else { continue };
        let Some(blob) = xml_blobs.get(&path) else {
            continue;
        };
        let Ok(cfg) = crate::accessibility::AccessibilityServiceConfig::from_binary_xml(blob)
        else {
            continue;
        };
        out.push((comp.name.clone(), cfg));
    }
    out
}

/// Inspect an `EXPORTED_NO_PERMISSION` manifest finding and, if the
/// referenced activity is in the cross-referenced widget configure
/// set, return a swapped `WIDGET_CONFIGURE_ACTIVITY` Info finding.
/// Returns `None` for any other finding kind, or when the activity is
/// not in the suppression set — caller falls back to the original.
///
/// Detail-string parsing keys off the manifest emitter's exact format
/// at `manifest.rs:1467`:
///   `"{kind} {name} is exported without permission guard"`
/// where `{kind}` is the lowercase `ComponentKind` display ("activity",
/// "service", "receiver", "provider"). We only swap when `kind ==
/// "activity"` and `name` is in `widget_configure_activities` — widget
/// configure references must by construction be activities.
pub(super) fn remap_widget_configure_finding(
    f: &crate::manifest::Finding,
    widget_configure_activities: &std::collections::BTreeSet<String>,
) -> Option<crate::manifest::Finding> {
    if f.id != "EXPORTED_NO_PERMISSION" {
        return None;
    }
    if widget_configure_activities.is_empty() {
        return None;
    }
    // Format: "activity <name> is exported without permission guard"
    let prefix = "activity ";
    let suffix = " is exported without permission guard";
    let detail = f.detail.as_str();
    let rest = detail.strip_prefix(prefix)?;
    let name = rest.strip_suffix(suffix)?;
    if !widget_configure_activities.contains(name) {
        return None;
    }
    Some(crate::manifest::Finding::new(
        "WIDGET_CONFIGURE_ACTIVITY",
        droidsaw_common::Layer::Apk,
        crate::manifest::Severity::Info,
        format!(
            "activity {} is the configure activity of an <appwidget-provider> \
             — Android framework requires the launcher to start it directly, \
             so its exported / unguarded exposure is intentional",
            name
        ),
    ))
}

/// Cross-reference `<receiver>` widget declarations to their
/// `<appwidget-provider>` resource XMLs and return the fully-qualified
/// names of every activity referenced as `android:configure="..."`.
///
/// Walks every `<receiver>` whose `<intent-filter>` matches
/// `APPWIDGET_UPDATE`, follows its `<meta-data android:name="android.appwidget.provider">`
/// resource ref through the resource table (or literal `res/...` path)
/// to a blob in `xml_blobs`, parses the blob as
/// [`crate::widget_provider::AppWidgetProvider`], and resolves any
/// `configure` attribute against the manifest's package.
///
/// Mirrors [`resolve_accessibility_services`] (B.7). Returns the empty
/// set when the APK ships no widgets, when the manifest is absent, or
/// when no resolution succeeds — a malformed or dangling reference is
/// silently skipped (the receiver simply stays out of the suppression
/// set, so `EXPORTED_NO_PERMISSION` continues to fire on its
/// configure activity, preserving the safer audit signal).
pub(super) fn resolve_widget_configure_activities(
    apk: &Apk,
    xml_blobs: &BTreeMap<String, Vec<u8>>,
) -> std::collections::BTreeSet<String> {
    use crate::widget_provider::{
        APPWIDGET_PROVIDER_META, APPWIDGET_UPDATE_ACTION, AppWidgetProvider,
        resolve_configure_activity,
    };

    let mut out = std::collections::BTreeSet::new();

    let Some(manifest_raw) = apk.manifest_raw.as_ref() else {
        return out;
    };
    let Ok(manifest) = crate::manifest::Manifest::from_binary_xml(manifest_raw) else {
        return out;
    };

    for comp in &manifest.components {
        if !matches!(comp.kind, crate::manifest::ComponentKind::Receiver) {
            continue;
        }
        // Receiver must declare APPWIDGET_UPDATE in some intent-filter.
        let is_widget_receiver = comp
            .intent_filters
            .iter()
            .any(|f| f.actions.iter().any(|a| a == APPWIDGET_UPDATE_ACTION));
        if !is_widget_receiver {
            continue;
        }
        // Receiver must point at an `<appwidget-provider>` resource.
        let Some(md) = comp
            .meta_data
            .iter()
            .find(|m| m.name == APPWIDGET_PROVIDER_META)
        else {
            continue;
        };
        let Some(rref) = md.resource.as_deref() else {
            continue;
        };

        // Resolve the resource ref to a path in `xml_blobs`. Same
        // pattern as B.7 (accessibility services).
        let file_path: Option<String> = if let Some(hex) = rref.strip_prefix("@0x") {
            let id = u32::from_str_radix(hex, 16).ok();
            id.and_then(|id| apk.resources.as_ref()?.resolve_value(id))
                .map(String::from)
        } else if rref.starts_with("res/") {
            Some(rref.to_string())
        } else {
            None
        };
        let Some(path) = file_path else { continue };
        let Some(blob) = xml_blobs.get(&path) else {
            continue;
        };
        let Ok(provider) = AppWidgetProvider::from_binary_xml(blob) else {
            continue;
        };
        let Some(configure) = provider.configure.as_deref() else {
            continue;
        };
        out.insert(resolve_configure_activity(configure, &manifest.package));
    }
    out
}
