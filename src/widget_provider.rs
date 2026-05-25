//! `<appwidget-provider>` configuration parser.
//!
//! Home-screen widgets register through a `<receiver>` whose
//! `<intent-filter>` matches `android.appwidget.action.APPWIDGET_UPDATE`.
//! The receiver carries a `<meta-data android:name="android.appwidget.provider"
//! android:resource="@xml/widget_info"/>` pointer at a separate XML
//! resource describing the widget. That resource — an
//! `<appwidget-provider>` element — optionally names a configure
//! activity via `android:configure="..."`. When the user adds the
//! widget to their launcher, the launcher process (system UID, not the
//! owning app) starts the configure activity directly. The Android
//! framework therefore *requires* the configure activity to be
//! `exported` and *not* permission-guarded, otherwise the launcher
//! cannot reach it.
//!
//! This module decodes the compiled binary XML for an
//! `<appwidget-provider>` element and exposes the configure-activity
//! name so [`crate::apk::Apk::parse_multiple`] can build the
//! cross-reference set that suppresses the `EXPORTED_NO_PERMISSION`
//! Medium false-positive on configure activities (replacing it with a
//! `WIDGET_CONFIGURE_ACTIVITY` Info finding documenting the
//! framework-required exposure). Datadog's six widget configure
//! activities (`Incident`, `MonitorSavedView`, `OnCallShifts`,
//! `OnCallPages`, `Slo`, `Dashboard`) are the motivating case.
//!
//! Reference implementation: `src/accessibility.rs` (B.7 — same
//! cross-reference shape: meta-data resource ref → resource-table
//! resolution → `xml_blobs` blob → typed `from_binary_xml`).

use crate::binary_xml::BinaryXml;
use crate::error::{ApkError, ParseLayer, Result};

const NS_ANDROID: &str = "http://schemas.android.com/apk/res/android";

/// `<intent-filter>` `<action android:name=...>` value identifying
/// a `<receiver>` as an app-widget provider declaration.
pub const APPWIDGET_UPDATE_ACTION: &str = "android.appwidget.action.APPWIDGET_UPDATE";

/// `<meta-data android:name=...>` value the receiver uses to point at
/// the `<appwidget-provider>` resource XML.
pub const APPWIDGET_PROVIDER_META: &str = "android.appwidget.provider";

/// Parsed `<appwidget-provider>` config. The only field downstream
/// consumes (today) is the configure-activity reference, but the
/// element carries other fields (`initialLayout`, `minWidth`, …) that
/// may be surfaced later — keep the struct extensible.
#[derive(Debug, Clone, Default)]
pub struct AppWidgetProvider {
    /// `android:configure` — fully-qualified or relative class name of
    /// the activity launched when the user adds this widget. `None`
    /// when the widget has no configure step (the widget renders
    /// immediately on add).
    pub configure: Option<String>,
}

impl AppWidgetProvider {
    /// Parse from raw binary-XML bytes (AAPT-compiled `res/xml/*.xml`).
    ///
    /// Returns `Err(ApkError::Structural { layer: ParseLayer::AppWidgetXml, .. })`
    /// when the XML is well-formed at the byte layer but does not contain
    /// the expected `<appwidget-provider>` root element. Forwards
    /// underlying `BinaryXml::decode` errors otherwise.
    pub fn from_binary_xml(data: &[u8]) -> Result<Self> {
        let xml = BinaryXml::decode(data)?;
        let root = xml.root.as_ref().ok_or_else(|| ApkError::Structural {
            layer: ParseLayer::AppWidgetXml,
            detail: "no root element".into(),
        })?;
        if root.name != "appwidget-provider" {
            return Err(ApkError::Structural {
                layer: ParseLayer::AppWidgetXml,
                detail: format!("expected <appwidget-provider>, got <{}>", root.name).into(),
            });
        }

        let configure = root.attr(NS_ANDROID, "configure").filter(|v| !v.is_empty());

        Ok(Self { configure })
    }
}

/// Resolve a configure-activity attribute (`android:configure="..."`)
/// to a fully-qualified class name, given the owning APK's package.
///
/// Android accepts three forms:
///
/// - Fully-qualified: `com.example.app.WidgetConfigActivity` — passed
///   through unchanged.
/// - Relative-to-package: `.WidgetConfigActivity` — prefixed with the
///   manifest's `package` attribute.
/// - Bare class name: `WidgetConfigActivity` — also prefixed (the
///   Android compiler normalizes these to relative form, but
///   hand-written manifests may omit the dot).
///
/// Returns the canonical fully-qualified name. An empty `package` (or
/// an already-FQ `configure`) yields `configure` unchanged.
pub fn resolve_configure_activity(configure: &str, package: &str) -> String {
    if package.is_empty() {
        return configure.to_string();
    }
    if let Some(rest) = configure.strip_prefix('.') {
        return format!("{}.{}", package, rest);
    }
    if configure.contains('.') {
        // Already fully-qualified.
        return configure.to_string();
    }
    format!("{}.{}", package, configure)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_configure_handles_fq_relative_and_bare() {
        let pkg = "com.example.app";
        assert_eq!(
            resolve_configure_activity("com.other.Activity", pkg),
            "com.other.Activity"
        );
        assert_eq!(
            resolve_configure_activity(".LocalActivity", pkg),
            "com.example.app.LocalActivity"
        );
        assert_eq!(
            resolve_configure_activity("BareName", pkg),
            "com.example.app.BareName"
        );
    }

    #[test]
    fn resolve_configure_passthrough_when_package_empty() {
        assert_eq!(
            resolve_configure_activity(".LocalActivity", ""),
            ".LocalActivity"
        );
    }

    #[test]
    fn from_binary_xml_rejects_non_axml_bytes() {
        // Garbage bytes that fail BinaryXml::decode entirely: the
        // function should forward the decode error, not panic. The
        // exact ApkError variant is decoder-defined; we only assert
        // that we get an Err rather than a structural-path crash.
        let err = AppWidgetProvider::from_binary_xml(&[0u8; 16])
            .expect_err("should reject garbage input");
        // Sanity: it's some ApkError variant; specific shape is the
        // decoder's contract.
        let _ = err;
    }
}
