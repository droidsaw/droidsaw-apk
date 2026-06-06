//! AndroidManifest.xml parser.
//!
//! Extracts security-relevant information from the parsed binary XML:
//! permissions, exported components, intent filters, debuggable flag.
#![allow(missing_docs, reason = "internal")]

#![allow(clippy::arithmetic_side_effects, reason = "manifest.rs operates on already-parsed AXML (binary_xml walks the attacker-controlled bytes; this module consumes the materialized AST). The flagged arithmetic is post-parse analytics on bounded data — fold-counters over queries.iter() (small finite sets) and a Levenshtein distance over component-name strings. Neither runs on attacker-scaled input: query counts are O(unique manifest declarations) and Levenshtein inputs are Android-permission string names (≤ ~64 B).")]

use crate::binary_xml::{BinaryXml, XmlElement};

/// Parsed AndroidManifest with security-relevant fields.
#[derive(Debug, Default)]
pub struct Manifest {
    /// Package name (e.g., "com.example.app")
    pub package: String,
    /// Version code
    pub version_code: String,
    /// Version name
    pub version_name: String,
    /// Minimum SDK version
    pub min_sdk: String,
    /// Target SDK version (string for display)
    pub target_sdk: String,
    /// Target SDK version (parsed, 0 if unknown)
    pub target_sdk_int: u32,
    /// Whether the app is debuggable
    pub debuggable: bool,
    /// Whether the app allows cleartext traffic
    pub uses_cleartext_traffic: Option<bool>,
    /// Network security config resource reference
    pub network_security_config: Option<String>,
    /// Whether the app allows backup (android:allowBackup)
    pub allow_backup: Option<bool>,
    /// `android:dataExtractionRules` resource ref (SDK 31+ backup rules).
    /// Replaces the older `fullBackupContent` attribute.
    pub data_extraction_rules: Option<String>,
    /// `android:sharedUserId` — deprecated but still valid, apps sharing a
    /// UID share process memory and permissions.
    pub shared_user_id: Option<String>,
    /// `android:name` on `<application>` — the fully-qualified class
    /// name of the custom `Application` subclass (e.g.
    /// `com.example.App`). Commercial shielding/runtime vendors install
    /// their own application entry-point class here (e.g.
    /// `com.apiguard3.runtime.ApplicationWrapper`), which the
    /// obfuscation-feature extractor matches against the
    /// application-class fingerprint table. `None` when absent.
    pub application_name: Option<String>,
    /// Application display label (may be a resource reference like `@0x7f...`)
    pub label: Option<String>,
    /// `android:icon` on `<application>`, raw as it appears in the
    /// manifest (typically a resource reference like `@0x7f...`).
    /// Captured for H.2 disguise heuristics.
    pub icon: Option<String>,
    /// `android:roundIcon` on `<application>` — added in API 25,
    /// shipped alongside `icon` so the system can pick the shape
    /// that matches the launcher's rendering.
    pub round_icon: Option<String>,
    /// Custom task affinity on the application element
    pub task_affinity: Option<String>,
    /// Requested permissions
    pub permissions: Vec<String>,
    /// Permissions with maxSdkVersion (permission_name, max_sdk)
    pub permission_max_sdk: Vec<(String, u32)>,
    /// Declared permissions (`<permission>` elements)
    pub declared_permissions: Vec<DeclaredPermission>,
    /// Application components
    pub components: Vec<Component>,
    /// `<queries>` element contents (SDK 30+ package visibility).
    /// Each entry is a package name, intent action, or provider authority
    /// the app can see on the device.
    pub queries: Vec<QueryEntry>,
    /// B.8 — `android:usesNonSdkApi` on `<application>`. When `true`,
    /// the app declares (to the platform) that it intentionally calls
    /// restricted / greylist non-SDK APIs. Most legitimate apps don't
    /// set this; it's a vendor-level flag that let OEMs run pre-installed
    /// apps against hidden APIs, but it's also a
    /// clear fingerprint of an app that's bypassing Android's
    /// compatibility guarantees.
    pub uses_non_sdk_api: bool,
    /// B.8 — `<uses-native-library>` entries declared under
    /// `<application>` (SDK 28+). Each entry names a vendor native
    /// library the app depends on (`required="true"` by default). A
    /// required native library that isn't part of the NDK standard
    /// set implies a coupling to specific OEM firmware.
    pub uses_native_libraries: Vec<UsesNativeLibrary>,
    /// B.9 — `<meta-data>` elements declared directly under `<application>`.
    /// This is where SDK API keys live in practice: Google Maps
    /// (`com.google.android.geo.API_KEY`), Facebook
    /// (`com.facebook.sdk.ApplicationId`), Firebase
    /// (`google_api_key`), Mapbox (`com.mapbox.token`), and many more.
    /// Per-component meta-data lives on each `Component::meta_data`;
    /// this list is the application-scope sibling.
    pub application_meta_data: Vec<MetaData>,
}

/// Lightweight snapshot of a [`Manifest`] for `droidsaw_common::diag`
/// bundle dumps. Full derive cascade across `Component`, `IntentFilter`,
/// `ProviderEntry`, etc. is feasible (~10 types) but bloats the bundle
/// for apps with hundreds of components — ship counts + presence for v1.
#[derive(serde::Serialize)]
pub(crate) struct ManifestSummary<'a> {
    pub package: &'a str,
    pub version_code: &'a str,
    pub target_sdk_int: u32,
    pub debuggable: bool,
    pub allow_backup: Option<bool>,
    pub uses_cleartext_traffic: Option<bool>,
    pub components: usize,
    pub exported_components: usize,
    pub permissions: usize,
    pub declared_permissions: usize,
}

impl<'a> From<&'a Manifest> for ManifestSummary<'a> {
    fn from(m: &'a Manifest) -> Self {
        Self {
            package: &m.package,
            version_code: &m.version_code,
            target_sdk_int: m.target_sdk_int,
            debuggable: m.debuggable,
            allow_backup: m.allow_backup,
            uses_cleartext_traffic: m.uses_cleartext_traffic,
            components: m.components.len(),
            exported_components: m
                .components
                .iter()
                .filter(|c| c.exported == Some(true))
                .count(),
            permissions: m.permissions.len(),
            declared_permissions: m.declared_permissions.len(),
        }
    }
}

/// B.8 — one declared `<uses-native-library>` entry.
#[derive(Debug, Clone)]
pub struct UsesNativeLibrary {
    /// `android:name` — the native library name (e.g., `libOpenCL.so`,
    /// `android.ext.adservices`, `libedgetpu_util.vendor.so`).
    pub name: String,
    /// `android:required` — defaults to `true` per AOSP. When `false`
    /// the app tolerates absence and degrades gracefully.
    pub required: bool,
}

/// An entry inside the `<queries>` element — what packages the app can see
/// on SDK 30+. An app declares queries to be able to look up other apps
/// via `PackageManager` APIs without holding `QUERY_ALL_PACKAGES`.
#[derive(Debug, Clone)]
pub enum QueryEntry {
    /// `<package android:name="com.example.other"/>` — explicit package
    Package(String),
    /// `<intent><action android:name="..."/></intent>` — action pattern
    IntentAction(String),
    /// `<provider android:authorities="..."/>` — provider authority
    ProviderAuthority(String),
}

/// A `<meta-data>` element under a component.
///
/// In AndroidManifest these are used for everything from Firebase API keys
/// to accessibility-service config refs. Captured so higher layers (B.7
/// accessibility metadata, B.9 meta-data harvesting) can resolve them.
#[derive(Debug, Clone)]
pub struct MetaData {
    /// `android:name` — the meta-data key.
    pub name: String,
    /// `android:value` — literal value, if present.
    pub value: Option<String>,
    /// `android:resource` — resource ref (typically `@0x7f...`), if present.
    pub resource: Option<String>,
}

/// An application component (activity, service, receiver, provider).
#[derive(Debug)]
pub struct Component {
    pub kind: ComponentKind,
    pub name: String,
    pub exported: Option<bool>,
    pub permission: Option<String>,
    pub task_affinity: Option<String>,
    pub intent_filters: Vec<IntentFilter>,
    /// `<meta-data>` children of this component.
    pub meta_data: Vec<MetaData>,
    /// `android:authorities` on `<provider>` components, split on `;`.
    /// Empty for non-provider components. M.4 — content provider
    /// authority inventory is a primary recon signal: exported providers
    /// with unrestricted URIs are still a live hijack class.
    pub authorities: Vec<String>,
    /// `android:grantUriPermissions` on `<provider>` components.
    pub grant_uri_permissions: bool,
}

impl Default for Component {
    fn default() -> Self {
        Self {
            kind: ComponentKind::Activity,
            name: String::new(),
            exported: None,
            permission: None,
            task_affinity: None,
            intent_filters: Vec::new(),
            meta_data: Vec::new(),
            authorities: Vec::new(),
            grant_uri_permissions: false,
        }
    }
}

impl Component {
    /// Whether this component has MAIN + LAUNCHER intent filter (always exported).
    pub fn is_launcher(&self) -> bool {
        self.intent_filters.iter().any(|f| {
            f.actions.iter().any(|a| a == "android.intent.action.MAIN")
                && f.categories
                    .iter()
                    .any(|c| c == "android.intent.category.LAUNCHER")
        })
    }

    /// Whether this component has MAIN action (suppress EXPORTED_NO_PERMISSION noise).
    pub fn is_main_entry(&self) -> bool {
        self.intent_filters
            .iter()
            .any(|f| f.actions.iter().any(|a| a == "android.intent.action.MAIN"))
    }
}

#[derive(Debug, Clone, Copy)]
pub enum ComponentKind {
    Activity,
    Service,
    Receiver,
    Provider,
}

/// A declared permission (`<permission>` element).
#[derive(Debug)]
pub struct DeclaredPermission {
    pub name: String,
    pub protection_level: String,
    pub level: ProtectionLevel,
}

/// Android protection level.
/// Values from Android Framework's PermissionInfo.java.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ProtectionLevel {
    Normal = 0,
    Dangerous = 1,
    Signature = 2,
    Internal = 3, // Includes signatureOrSystem (0x12)
}

impl ProtectionLevel {
    /// Parse from manifest string (e.g. "normal", "0x00000001", "signature|privileged").
    pub fn parse(s: &str) -> Self {
        let s = s.trim().to_ascii_lowercase();
        // Numeric (aapt-compiled) form: low nibble = base protection level;
        // high bits are flags (privileged/system/...) that only strengthen.
        let numeric = s
            .strip_prefix("0x")
            .and_then(|h| u32::from_str_radix(h, 16).ok())
            .or_else(|| s.parse::<u32>().ok());
        if let Some(n) = numeric {
            return match n & 0xf {
                0 => ProtectionLevel::Normal,
                1 => ProtectionLevel::Dangerous,
                // signature base; any flag bit (privileged/system/...) -> internal-class
                2 => {
                    if n & !0xf != 0 {
                        ProtectionLevel::Internal
                    } else {
                        ProtectionLevel::Signature
                    }
                }
                3 | 4 => ProtectionLevel::Internal, // signatureOrSystem (legacy) / internal
                _ => ProtectionLevel::Normal,       // unknown base -> weakest (safe over-report)
            };
        }
        // Symbolic form: EXACT '|'-split token match (Android's grammar). A token
        // that merely CONTAINS "signature"/"internal" (e.g. "notsignature") is NOT
        // a signature level and must stay weak.
        let mut base = ProtectionLevel::Normal;
        let mut strong_flag = false;
        for tok in s.split('|') {
            match tok.trim() {
                "dangerous" if base < ProtectionLevel::Dangerous => {
                    base = ProtectionLevel::Dangerous
                }
                "signature" if base < ProtectionLevel::Signature => {
                    base = ProtectionLevel::Signature
                }
                "signatureorsystem" | "internal" => return ProtectionLevel::Internal,
                "privileged" | "system" | "verifier" | "installer" | "appop"
                | "vendorprivileged" | "oem" | "setup" | "development" => strong_flag = true,
                _ => {}
            }
        }
        if base == ProtectionLevel::Signature && strong_flag {
            ProtectionLevel::Internal
        } else {
            base
        }
    }

    /// Whether any app can obtain this permission.
    pub fn is_weak(&self) -> bool {
        matches!(self, ProtectionLevel::Normal)
    }
}

/// An intent filter on a component.
#[derive(Debug, Default)]
pub struct IntentFilter {
    pub actions: Vec<String>,
    pub categories: Vec<String>,
    pub data_schemes: Vec<String>,
    pub data_hosts: Vec<String>,
    /// Path matching patterns from `<data android:path="..."/>`,
    /// `android:pathPrefix`, `android:pathPattern`, `android:pathSuffix`.
    /// Stored as `(kind, value)` where kind is one of
    /// `"path"` | `"pathPrefix"` | `"pathPattern"` | `"pathSuffix"`.
    pub data_paths: Vec<(String, String)>,
    /// Intent filter priority (`android:priority`). High values on exported
    /// components enable default-handler hijacking. Default 0.
    pub priority: i32,
    /// `android:autoVerify="true"` on the `<intent-filter>`. Required for an
    /// http/https App-Link domain to be verified so only the owning app
    /// handles it. Default false; absence on a BROWSABLE http/https filter
    /// leaves the link hijackable by any installed app via the chooser.
    pub auto_verify: bool,
}

// Severity and Finding are re-exported from droidsaw-common.
// Construction uses struct-literal syntax with `..Default::default()` for
// the extra fields (layer, func_id, provenance).
pub use droidsaw_common::{Finding, Severity};

/// A simplified entry point for attack surface mapping.
#[derive(Debug)]
pub struct EntryPoint {
    pub kind: ComponentKind,
    pub name: String,
    pub permission: Option<String>,
    pub schemes: Vec<String>,
    pub is_launcher: bool,
}

/// M.3 — One row of the flattened intent-filter inventory.
///
/// Flattens every `component × intent-filter × data` tuple into a flat
/// table, so recon tools can answer "what URLs will this app accept?"
/// with a single query instead of walking the nested component →
/// filter → data graph.
#[derive(Debug, Clone)]
pub struct IntentFilterRow {
    /// Component class name (e.g. `".MainActivity"` or fully-qualified).
    pub component: String,
    /// `ComponentKind::Activity` | `Service` | `Receiver` | `Provider`.
    pub kind: ComponentKind,
    /// Effective export state — matches the implicit-export rule
    /// used by `Manifest::exported_components`: SDK < 31 inherits
    /// from intent-filter presence; SDK ≥ 31 requires explicit
    /// `exported="true"`; launcher activities are always exported.
    pub exported: bool,
    /// Per-component permission, if set.
    pub permission: Option<String>,
    /// One of the actions on this intent-filter (e.g.
    /// `android.intent.action.VIEW`). Empty if the filter declared no
    /// actions — unusual but legal.
    pub action: String,
    /// Intent category, if present (e.g.
    /// `android.intent.category.BROWSABLE`). `None` when the filter
    /// has no category (deep-link filters without BROWSABLE exist).
    pub category: Option<String>,
    /// URI scheme (e.g. `"https"`, `"myapp"`). Empty string when the
    /// filter is not URI-typed.
    pub scheme: String,
    /// URI host (e.g. `"example.com"`). Empty string when not present.
    pub host: String,
    /// Path-match: one of `("path"|"pathPrefix"|"pathPattern"|"pathSuffix", value)`.
    /// `None` when the filter has no path constraint.
    pub path: Option<(String, String)>,
    /// `android:priority` on the intent-filter. 0 when unset.
    pub priority: i32,
}

/// M.4 — A single `<provider>` entry for the recon inventory.
#[derive(Debug, Clone)]
pub struct ProviderEntry {
    /// Class name, e.g. `com.example.MyProvider`.
    pub name: String,
    /// The `android:authorities` values (already split on `;`).
    pub authorities: Vec<String>,
    /// Effective export state (explicit + implicit via intent-filter
    /// on pre-SDK-31 targets).
    pub exported: bool,
    /// Access permission, if any.
    pub permission: Option<String>,
    /// `android:grantUriPermissions` — when true, other apps can be
    /// handed temporary read/write access to specific URIs via
    /// Intent.FLAG_GRANT_READ_URI_PERMISSION. Widens the attack
    /// surface for unrestricted providers.
    pub grant_uri_permissions: bool,
}

/// A risk profile based on permission clusters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RiskProfile {
    Surveillance,
    Financial,
    Persistence,
    Exfiltration,
    SystemPrivilege,
}

impl RiskProfile {
    pub fn id(&self) -> &'static str {
        match self {
            RiskProfile::Surveillance => "SURVEILLANCE",
            RiskProfile::Financial => "FINANCIAL",
            RiskProfile::Persistence => "PERSISTENCE",
            RiskProfile::Exfiltration => "EXFILTRATION",
            RiskProfile::SystemPrivilege => "SYSTEM_PRIVILEGE",
        }
    }

    pub fn description(&self) -> &'static str {
        match self {
            RiskProfile::Surveillance => "Access to camera, microphone, or precise location.",
            RiskProfile::Financial => "Access to SMS, biometric data, or payment services.",
            RiskProfile::Persistence => {
                "Can start automatically or run indefinitely in background."
            }
            RiskProfile::Exfiltration => "Can read personal data and communicate over the network.",
            RiskProfile::SystemPrivilege => {
                "Can modify system settings or interact with other apps."
            }
        }
    }
}

impl Manifest {
    /// Group requested permissions into risk clusters.
    pub fn risk_profiles(&self) -> Vec<RiskProfile> {
        let mut profiles = Vec::new();

        // Surveillance: Camera, Audio, Location
        if self.has_any_permission(&[
            "android.permission.CAMERA",
            "android.permission.RECORD_AUDIO",
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.ACCESS_COARSE_LOCATION",
            "android.permission.ACCESS_BACKGROUND_LOCATION",
        ]) {
            profiles.push(RiskProfile::Surveillance);
        }

        // Financial: SMS (2FA), Biometric, NFC
        if self.has_any_permission(&[
            "android.permission.READ_SMS",
            "android.permission.RECEIVE_SMS",
            "android.permission.SEND_SMS",
            "android.permission.USE_BIOMETRIC",
            "android.permission.USE_FINGERPRINT",
            "android.permission.NFC",
        ]) {
            profiles.push(RiskProfile::Financial);
        }

        // Persistence: Boot, Battery, Foreground
        if self.has_any_permission(&[
            "android.permission.RECEIVE_BOOT_COMPLETED",
            "android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS",
            "android.permission.FOREGROUND_SERVICE",
            "android.permission.SYSTEM_ALERT_WINDOW",
        ]) {
            profiles.push(RiskProfile::Persistence);
        }

        // Exfiltration: personal data + internet
        if self.has_any_permission(&[
            "android.permission.READ_CONTACTS",
            "android.permission.READ_CALL_LOG",
            "android.permission.READ_CALENDAR",
            "android.permission.READ_EXTERNAL_STORAGE",
        ]) && self.has_permission("android.permission.INTERNET")
        {
            profiles.push(RiskProfile::Exfiltration);
        }

        // System/Privilege: Settings, Accessibility, Install
        if self.has_any_permission(&[
            "android.permission.WRITE_SETTINGS",
            "android.permission.BIND_ACCESSIBILITY_SERVICE",
            "android.permission.INSTALL_PACKAGES",
            "android.permission.QUERY_ALL_PACKAGES",
            "android.permission.PACKAGE_USAGE_STATS",
        ]) {
            profiles.push(RiskProfile::SystemPrivilege);
        }

        profiles
    }

    fn has_permission(&self, name: &str) -> bool {
        self.permissions.iter().any(|p| p == name)
    }

    fn has_any_permission(&self, names: &[&str]) -> bool {
        names.iter().any(|&n| self.has_permission(n))
    }
}

// Display for Finding and Severity is provided by droidsaw-common.

const NS_ANDROID: &str = "http://schemas.android.com/apk/res/android";

impl Manifest {
    /// Parse from raw binary XML bytes (APK / AXML path).
    ///
    /// Strict mode: an unknown AXML chunk type (e.g. the `0x0104`
    /// commercial-obfuscator marker observed on DexGuard-protected
    /// builds) surfaces as `Err`. Use
    /// [`Manifest::from_binary_xml_with_config`] to opt into lenient
    /// recovery — the caller then receives both the parsed manifest and
    /// a list of skipped chunks via the underlying
    /// [`BinaryXml::unknown_chunks`] field.
    pub fn from_binary_xml(data: &[u8]) -> crate::error::Result<Self> {
        Self::from_binary_xml_with_config(data, &crate::config::ParseConfig::strict())
            .map(|(m, _, _)| m)
    }

    /// Parse from raw binary XML bytes with an explicit
    /// [`crate::config::ParseConfig`]. Returns the parsed manifest, the
    /// list of unknown chunks the lenient path skipped (empty in strict
    /// mode — that path is unreachable since strict returns `Err` on the
    /// first unknown chunk), and the AXML findings the decode emitted
    /// (e.g. [`crate::binary_xml::AXML_NON_CANONICAL_HEADER_SIZE`]).
    ///
    /// The unknown-chunk list lets the MCP `manifest` tool surface
    /// `_meta.warnings` and the audit pipeline emit
    /// `COMMERCIAL_OBFUSCATOR_DETECTED`. The findings list carries the
    /// post-decode AXML diagnostics across the function boundary so the
    /// audit pipeline can surface them; they are returned only when the
    /// manifest builds (this fn returns `Err` when there is no root, so a
    /// finding on decode-ok-but-no-root AXML is not surfaced here).
    pub fn from_binary_xml_with_config(
        data: &[u8],
        cfg: &crate::config::ParseConfig,
    ) -> crate::error::Result<(Self, Vec<crate::config::UnknownChunk>, Vec<Finding>)> {
        use crate::error::{ApkError, ParseLayer};
        let xml = BinaryXml::decode_with_config(data, cfg)?;
        let unknown_chunks = xml.unknown_chunks.clone();
        let findings = xml.findings.clone();
        let root = xml.root.as_ref().ok_or_else(|| ApkError::Structural {
            layer: ParseLayer::AndroidXml,
            detail: "no root element".into(),
        })?;
        let manifest = Self::from_xml_element(root)?;
        Ok((manifest, unknown_chunks, findings))
    }

    /// Parse from an already-decoded `XmlElement` tree. Shared entry
    /// point for the APK (binary XML) and AAB (protobuf `XmlNode`) paths.
    pub fn from_xml_element(root: &XmlElement) -> crate::error::Result<Self> {
        use crate::error::{ApkError, ParseLayer};
        if root.name != "manifest" {
            return Err(ApkError::Structural {
                layer: ParseLayer::AndroidXml,
                detail: std::borrow::Cow::Owned(format!(
                    "expected <manifest>, got <{}>",
                    root.name
                )),
            });
        }

        let raw_version_code = attr_value(root, NS_ANDROID, "versionCode").unwrap_or_default();
        let mut manifest = Manifest {
            package: attr_value(root, "", "package").unwrap_or_default(),
            version_code: normalize_int_string(&raw_version_code),
            version_name: attr_value(root, NS_ANDROID, "versionName").unwrap_or_default(),
            // B.3 sharedUserId — deprecated but still valid. Apps that
            // share a UID share process memory and permissions.
            shared_user_id: attr_value(root, NS_ANDROID, "sharedUserId"),
            ..Default::default()
        };

        // <uses-sdk>
        if let Some(sdk) = find_child(root, "uses-sdk") {
            manifest.min_sdk = attr_value(sdk, NS_ANDROID, "minSdkVersion").unwrap_or_default();
            manifest.target_sdk =
                attr_value(sdk, NS_ANDROID, "targetSdkVersion").unwrap_or_default();
            manifest.target_sdk_int = manifest.target_sdk.parse::<u32>().unwrap_or(0);
        }

        // <uses-permission>, <permission>, <queries>
        for child in &root.children {
            if child.name == "uses-permission"
                && let Some(name) = attr_value(child, NS_ANDROID, "name")
            {
                if let Some(max_sdk_str) = attr_value(child, NS_ANDROID, "maxSdkVersion")
                    && let Ok(max_sdk) = max_sdk_str.parse::<u32>()
                {
                    manifest.permission_max_sdk.push((name.clone(), max_sdk));
                }
                manifest.permissions.push(name);
            }
            if child.name == "permission"
                && let Some(name) = attr_value(child, NS_ANDROID, "name")
            {
                let protection_level = attr_value(child, NS_ANDROID, "protectionLevel")
                    .unwrap_or_else(|| "normal".into());
                let level = ProtectionLevel::parse(&protection_level);
                manifest.declared_permissions.push(DeclaredPermission {
                    name,
                    protection_level,
                    level,
                });
            }
            // B.2 <queries> — SDK 30+ package visibility declarations.
            // An app declares queries to resolve/query packages by name,
            // intent action, or provider authority without holding
            // QUERY_ALL_PACKAGES.
            if child.name == "queries" {
                for q in &child.children {
                    match q.name.as_str() {
                        "package" => {
                            if let Some(name) = attr_value(q, NS_ANDROID, "name") {
                                manifest.queries.push(QueryEntry::Package(name));
                            }
                        }
                        "intent" => {
                            // <intent><action android:name="..."/><data/></intent>
                            for ic in &q.children {
                                if ic.name == "action"
                                    && let Some(name) = attr_value(ic, NS_ANDROID, "name")
                                {
                                    manifest.queries.push(QueryEntry::IntentAction(name));
                                }
                            }
                        }
                        "provider" => {
                            if let Some(auth) = attr_value(q, NS_ANDROID, "authorities") {
                                // authorities can be semicolon-separated
                                for a in auth.split(';') {
                                    if !a.is_empty() {
                                        manifest
                                            .queries
                                            .push(QueryEntry::ProviderAuthority(a.to_string()));
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }

        // <application>
        if let Some(app) = find_child(root, "application") {
            manifest.application_name = attr_value(app, NS_ANDROID, "name");
            manifest.label = attr_value(app, NS_ANDROID, "label");
            manifest.icon = attr_value(app, NS_ANDROID, "icon");
            manifest.round_icon = attr_value(app, NS_ANDROID, "roundIcon");
            manifest.debuggable = attr_value(app, NS_ANDROID, "debuggable")
                .map(|v| v == "true")
                .unwrap_or(false);
            manifest.uses_cleartext_traffic =
                attr_value(app, NS_ANDROID, "usesCleartextTraffic").map(|v| v == "true");
            manifest.network_security_config = attr_value(app, NS_ANDROID, "networkSecurityConfig");
            manifest.allow_backup = attr_value(app, NS_ANDROID, "allowBackup").map(|v| v == "true");
            // B.4 dataExtractionRules — SDK 31+ replacement for fullBackupContent.
            manifest.data_extraction_rules = attr_value(app, NS_ANDROID, "dataExtractionRules");
            manifest.task_affinity = attr_value(app, NS_ANDROID, "taskAffinity");
            // B.8 — android:usesNonSdkApi attribute on <application>.
            // Defaults to false; anything explicitly `true` is flagged.
            manifest.uses_non_sdk_api = attr_value(app, NS_ANDROID, "usesNonSdkApi")
                .map(|v| v == "true")
                .unwrap_or(false);

            // B.9 — application-scope <meta-data> harvesting. These
            // are direct children of <application>, distinct from
            // per-component meta-data which is handled in the loop
            // below. API keys for Maps / Firebase / Facebook / etc.
            // almost always live here.
            for child in &app.children {
                if child.name == "meta-data" {
                    manifest.application_meta_data.push(MetaData {
                        name: attr_value(child, NS_ANDROID, "name").unwrap_or_default(),
                        value: attr_value(child, NS_ANDROID, "value"),
                        resource: attr_value(child, NS_ANDROID, "resource"),
                    });
                }
                // B.8 — <uses-native-library> under <application>
                if child.name == "uses-native-library" {
                    let name = attr_value(child, NS_ANDROID, "name").unwrap_or_default();
                    let required = attr_value(child, NS_ANDROID, "required")
                        .map(|v| v == "true")
                        .unwrap_or(true); // defaults to true per AOSP
                    if !name.is_empty() {
                        manifest
                            .uses_native_libraries
                            .push(UsesNativeLibrary { name, required });
                    }
                }
            }

            // Components
            for child in &app.children {
                let kind = match child.name.as_str() {
                    "activity" | "activity-alias" => ComponentKind::Activity,
                    "service" => ComponentKind::Service,
                    "receiver" => ComponentKind::Receiver,
                    "provider" => ComponentKind::Provider,
                    _ => continue,
                };
                let name = attr_value(child, NS_ANDROID, "name").unwrap_or_default();
                let exported = attr_value(child, NS_ANDROID, "exported").map(|v| v == "true");
                let permission = attr_value(child, NS_ANDROID, "permission");
                let task_affinity = attr_value(child, NS_ANDROID, "taskAffinity");

                let mut intent_filters = Vec::new();
                let mut meta_data = Vec::new();
                for filter in &child.children {
                    if filter.name == "meta-data" {
                        meta_data.push(MetaData {
                            name: attr_value(filter, NS_ANDROID, "name").unwrap_or_default(),
                            value: attr_value(filter, NS_ANDROID, "value"),
                            resource: attr_value(filter, NS_ANDROID, "resource"),
                        });
                        continue;
                    }
                    if filter.name == "intent-filter" {
                        // B.5 android:priority — high values on default handlers
                        // enable hijacking. Android ints can be decimal or hex.
                        let priority = attr_value(filter, NS_ANDROID, "priority")
                            .and_then(|s| {
                                let s = s.trim();
                                if let Some(hex) =
                                    s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))
                                {
                                    i32::from_str_radix(hex, 16).ok()
                                } else {
                                    s.parse::<i32>().ok()
                                }
                            })
                            .unwrap_or(0);
                        // App-Links domain verification: only an http/https
                        // BROWSABLE filter carrying autoVerify="true" is
                        // domain-verified. Boolean attribute, default false.
                        let auto_verify = attr_value(filter, NS_ANDROID, "autoVerify")
                            .map(|v| v.trim().eq_ignore_ascii_case("true"))
                            .unwrap_or(false);
                        let mut ifilter = IntentFilter {
                            priority,
                            auto_verify,
                            ..IntentFilter::default()
                        };
                        for fc in &filter.children {
                            match fc.name.as_str() {
                                "action" => {
                                    if let Some(a) = attr_value(fc, NS_ANDROID, "name") {
                                        ifilter.actions.push(a);
                                    }
                                }
                                "category" => {
                                    if let Some(c) = attr_value(fc, NS_ANDROID, "name") {
                                        ifilter.categories.push(c);
                                    }
                                }
                                "data" => {
                                    if let Some(s) = attr_value(fc, NS_ANDROID, "scheme") {
                                        ifilter.data_schemes.push(s);
                                    }
                                    if let Some(h) = attr_value(fc, NS_ANDROID, "host") {
                                        ifilter.data_hosts.push(h);
                                    }
                                    // B.6 capture path matching patterns for
                                    // deep link parameter analysis.
                                    for kind in &["path", "pathPrefix", "pathPattern", "pathSuffix"]
                                    {
                                        if let Some(v) = attr_value(fc, NS_ANDROID, kind) {
                                            ifilter.data_paths.push((kind.to_string(), v));
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }
                        intent_filters.push(ifilter);
                    }
                }

                // Provider-specific attributes (`android:authorities`,
                // `android:grantUriPermissions`). Ignored for non-providers.
                let (authorities, grant_uri_permissions) =
                    if matches!(kind, ComponentKind::Provider) {
                        let auth = attr_value(child, NS_ANDROID, "authorities")
                            .map(|s| {
                                s.split(';')
                                    .map(|a| a.trim().to_string())
                                    .filter(|a| !a.is_empty())
                                    .collect::<Vec<_>>()
                            })
                            .unwrap_or_default();
                        let grant = attr_value(child, NS_ANDROID, "grantUriPermissions")
                            .map(|v| v == "true")
                            .unwrap_or(false);
                        (auth, grant)
                    } else {
                        (Vec::new(), false)
                    };

                manifest.components.push(Component {
                    kind,
                    name,
                    exported,
                    permission,
                    task_affinity,
                    intent_filters,
                    meta_data,
                    authorities,
                    grant_uri_permissions,
                });
            }
        }

        droidsaw_common::diag::stage_dump("manifest", &ManifestSummary::from(&manifest));
        Ok(manifest)
    }

    /// Resolve the app display label, optionally using a resource table to
    /// dereference `@0x...` references. Falls back to the raw value (which may
    /// be a literal string or an unresolved ref) when the table can't resolve it.
    pub fn resolved_label<'a>(
        &'a self,
        table: Option<&'a crate::resources::ResourceTable>,
    ) -> Option<&'a str> {
        let raw = self.label.as_deref()?;
        if let Some(t) = table {
            Some(t.resolve_value_or_passthrough(raw))
        } else {
            Some(raw)
        }
    }

    /// Components that are exported (explicitly or implicitly via intent-filter).
    ///
    /// On SDK 31+ (Android 12), components without an explicit `exported` attribute
    /// are NOT implicitly exported even if they have intent-filters.
    pub fn exported_components(&self) -> Vec<&Component> {
        self.components
            .iter()
            .filter(|c| {
                c.exported == Some(true)
                    || (c.exported.is_none() && !c.intent_filters.is_empty() && self.target_sdk_int < 31)
                    // LAUNCHER activity is always exported regardless of SDK level
                    || (c.exported.is_none() && c.is_launcher())
            })
            .collect()
    }

    /// Detailed entry point report for the attack surface.
    pub fn exported_entry_points(&self) -> Vec<EntryPoint> {
        let mut out = Vec::new();
        for c in self.exported_components() {
            let mut ep = EntryPoint {
                kind: c.kind,
                name: c.name.clone(),
                permission: c.permission.clone(),
                schemes: Vec::new(),
                is_launcher: c.is_launcher(),
            };
            for f in &c.intent_filters {
                for s in &f.data_schemes {
                    if !ep.schemes.contains(s) {
                        ep.schemes.push(s.clone());
                    }
                }
            }
            out.push(ep);
        }
        out
    }

    /// M.3 — Flat intent-filter inventory across the whole manifest.
    ///
    /// Returns one [`IntentFilterRow`] per `(component × filter × action × data)`
    /// cross-product. Missing data dimensions (no scheme, no host, no
    /// path) fall back to the empty string / `None` so the row shape is
    /// stable and you can pass it directly to `serde` / tabulate it.
    ///
    /// Filters with multiple actions and multiple `<data>` elements
    /// generate the Cartesian product of rows, because that's what a
    /// recon walker actually needs — "component X accepts scheme Y with
    /// action Z" is the per-row question, not "here's a nested tree."
    pub fn intent_filter_inventory(&self) -> Vec<IntentFilterRow> {
        let exported_names: std::collections::BTreeSet<String> = self
            .exported_components()
            .into_iter()
            .map(|c| c.name.clone())
            .collect();
        let mut out = Vec::new();
        for comp in &self.components {
            let exported = exported_names.contains(&comp.name);
            for filter in &comp.intent_filters {
                // Enumerate (action × data-row). Data rows are either
                // scheme/host × path combinations, or a single synthetic
                // "bare" row when the filter is actionless / datalessly
                // declared.
                let actions: Vec<String> = if filter.actions.is_empty() {
                    vec![String::new()]
                } else {
                    filter.actions.clone()
                };
                let categories: Vec<Option<String>> = if filter.categories.is_empty() {
                    vec![None]
                } else {
                    filter.categories.iter().cloned().map(Some).collect()
                };
                // Data cross product: pick each combination of
                // (scheme, host, path). Empty slot → empty string/None.
                let schemes = if filter.data_schemes.is_empty() {
                    vec![String::new()]
                } else {
                    filter.data_schemes.clone()
                };
                let hosts = if filter.data_hosts.is_empty() {
                    vec![String::new()]
                } else {
                    filter.data_hosts.clone()
                };
                let paths: Vec<Option<(String, String)>> = if filter.data_paths.is_empty() {
                    vec![None]
                } else {
                    filter.data_paths.iter().cloned().map(Some).collect()
                };

                for action in &actions {
                    for category in &categories {
                        for scheme in &schemes {
                            for host in &hosts {
                                for path in &paths {
                                    out.push(IntentFilterRow {
                                        component: comp.name.clone(),
                                        kind: comp.kind,
                                        exported,
                                        permission: comp.permission.clone(),
                                        action: action.clone(),
                                        category: category.clone(),
                                        scheme: scheme.clone(),
                                        host: host.clone(),
                                        path: path.clone(),
                                        priority: filter.priority,
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
        out
    }

    /// M.4 — Content provider inventory. Flat list of every declared
    /// `<provider>` with its authority URIs, export state, and
    /// `grantUriPermissions` attribute. Recon consumers (and the SAST
    /// pipeline that feeds `content://` URI fuzzers) consume this as a
    /// table rather than fishing through `components` manually.
    pub fn provider_inventory(&self) -> Vec<ProviderEntry> {
        let mut out = Vec::new();
        for c in &self.components {
            if !matches!(c.kind, ComponentKind::Provider) {
                continue;
            }
            // Implicit-export rules match `exported_components`: SDK < 31
            // infers export from intent-filter presence; SDK ≥ 31
            // requires explicit `exported="true"`.
            let exported = c.exported == Some(true)
                || (c.exported.is_none()
                    && !c.intent_filters.is_empty()
                    && self.target_sdk_int < 31);
            out.push(ProviderEntry {
                name: c.name.clone(),
                authorities: c.authorities.clone(),
                exported,
                permission: c.permission.clone(),
                grant_uri_permissions: c.grant_uri_permissions,
            });
        }
        out
    }

    /// Security findings from the manifest.
    ///
    /// Backward-compatible wrapper for callers that don't have the
    /// signer-cert subject available; equivalent to
    /// [`Self::security_findings_with_signer`] with `signer_subject=None`.
    /// The H.3 `PACKAGE_NAME_SQUAT` heuristic loses its signer-org
    /// false-positive gate on this path — it falls back to pure
    /// edit-distance + basename matching, which is why apk audit
    /// dispatch (`audit_security_at_inner`) prefers the
    /// `_with_signer` variant after parsing the v1 cert once.
    pub fn security_findings(&self) -> Vec<Finding> {
        self.security_findings_with_signer(None)
    }

    /// Security findings from the manifest, with the signer-cert subject
    /// DN threaded through for detector-local FP suppression.
    ///
    /// `signer_subject`: the RFC 4514 string representation of the v1
    /// signing cert's subject DN, e.g.,
    /// `CN=eBay Mobile,O=eBay Inc.,L=San Jose,C=US`. `None` when the
    /// APK has no v1 cert (AAB without v1 sig, malformed PKCS#7) or
    /// when parsing failed — in that case the detector falls back to
    /// pure edit-distance / basename matching, preserving the
    /// "no-cert ⇒ no-suppression" invariant.
    pub fn security_findings_with_signer(&self, signer_subject: Option<&str>) -> Vec<Finding> {
        let mut findings = Vec::new();

        if self.debuggable {
            findings.push(Finding::new("APP_DEBUGGABLE", droidsaw_common::Layer::Apk, Severity::High, "application is debuggable")
                    .with_cwe(215));
        }
        if self.uses_cleartext_traffic == Some(true)
            || (self.uses_cleartext_traffic.is_none() && self.target_sdk_int < 28)
        {
            findings.push(Finding::new("CLEARTEXT_TRAFFIC", droidsaw_common::Layer::Apk, Severity::Medium, if self.uses_cleartext_traffic == Some(true) {
                    "app explicitly allows cleartext HTTP".into()
                } else {
                    format!(
                        "cleartext HTTP allowed by default (target SDK {} < 28)",
                        self.target_sdk_int
                    )
                })
                    .with_cwe(319));
        }
        if self.network_security_config.is_none() && self.target_sdk_int >= 24 {
            findings.push(Finding::new("NO_NETWORK_SECURITY_CONFIG", droidsaw_common::Layer::Apk, Severity::Low, "no custom network security config (using defaults)"));
        }

        // Banking-trojan permission cluster — used by both B.2
        // `QUERIES_SENSITIVE_PACKAGES` (severity gate) and H.4
        // `SUSPICIOUS_PERMISSION_CLUSTER` (emission). Hoisted here so
        // the same predicate gates both findings without recomputation.
        //
        // R5 / provenance: this is a within-manifest predicate over
        // `permissions` × `queries`, not signer-context or
        // library-provenance, so it stays detector-local rather than
        // moving to the `provenance-aware-suppression-layer` umbrella.
        // The umbrella's signer-cert-org knob (proposed for the
        // cert-chain layer) is orthogonal:
        // umbrella gate would suppress on legitimate financial-app
        // signer; detector-local cluster gate downgrades on absence
        // of trojan-shape permission cluster. Both can compose.
        let has_perm = |name: &str| self.permissions.iter().any(|p| p.ends_with(name));
        let cluster_accessibility = has_perm(".BIND_ACCESSIBILITY_SERVICE");
        let cluster_overlay = has_perm(".SYSTEM_ALERT_WINDOW");
        let cluster_notif_listen = has_perm(".BIND_NOTIFICATION_LISTENER_SERVICE");
        let cluster_post_notif = has_perm(".POST_NOTIFICATIONS");
        let cluster_recv_sms = has_perm(".RECEIVE_SMS") || has_perm(".READ_SMS");
        let banking_trojan_perm_cluster = cluster_accessibility
            && cluster_overlay
            && (cluster_notif_listen || cluster_post_notif || cluster_recv_sms);

        // B.2 <queries> — SDK 30+ package visibility declarations.
        // Three distinct findings:
        //   * `QUERIES_ALL_PACKAGES` (Medium) — app holds the broad
        //     QUERY_ALL_PACKAGES permission. Google Play restricts
        //     this to apps with a "core functional need" (launchers,
        //     antivirus, backup, device management, accessibility).
        //     Anything else holding it is either misconfigured or
        //     surveillance.
        //   * `QUERIES_SENSITIVE_PACKAGES` — app enumerates explicit
        //     package names from the sensitive-targets watchlist
        //     (banking, wallets, messengers, password managers).
        //     Severity is gated on the banking-trojan permission
        //     cluster: High when the cluster is also present (the
        //     real banking-trojan / stalkerware reconnaissance
        //     fingerprint), Info otherwise (legitimate financial-app
        //     integration pattern — e.g. Fidelity declaring PayPal +
        //     Venmo for transfer-flow options is a normal Mastercard
        //     Open Banking shape, not malware). Cluster-of-evidence
        //     gating: `<queries>` alone is a normal pattern; combined
        //     with overlay-window + accessibility-service +
        //     SMS/notification permissions it's the trojan shape.
        //   * `QUERIES_INVENTORY` (Info) — a single inventory line
        //     listing counts by kind so analysts can eyeball scope.
        if self.has_permission("android.permission.QUERY_ALL_PACKAGES") {
            findings.push(Finding::new("QUERIES_ALL_PACKAGES", droidsaw_common::Layer::Apk, Severity::Medium, "app holds QUERY_ALL_PACKAGES — grants broad package visibility on SDK 30+ (Play Store restricts this to a short list of functional categories; most apps shouldn't need it)")
                    .with_cwe(359));
        }

        if !self.queries.is_empty() {
            let mut sensitive_hits: Vec<&str> = Vec::new();
            for q in &self.queries {
                if let QueryEntry::Package(name) = q
                    && let Some(label) = classify_sensitive_package(name)
                {
                    sensitive_hits.push(label);
                }
            }
            sensitive_hits.sort();
            sensitive_hits.dedup();

            if !sensitive_hits.is_empty() {
                let category_word = if sensitive_hits.len() == 1 {
                    "y"
                } else {
                    "ies"
                };
                let (severity, detail) = if banking_trojan_perm_cluster {
                    (
                        Severity::High,
                        format!(
                            "<queries> enumerates {} sensitive target categor{}: {} — paired with banking-trojan permission cluster (accessibility + overlay + notification/SMS); reconnaissance fingerprint",
                            sensitive_hits.len(),
                            category_word,
                            sensitive_hits.join(", ")
                        ),
                    )
                } else {
                    (
                        Severity::Info,
                        format!(
                            "<queries> enumerates {} sensitive target categor{}: {} — no banking-trojan permission cluster present (legitimate financial-app integration pattern; cluster-of-evidence gate not satisfied)",
                            sensitive_hits.len(),
                            category_word,
                            sensitive_hits.join(", ")
                        ),
                    )
                };
                findings.push(Finding::new("QUERIES_SENSITIVE_PACKAGES", droidsaw_common::Layer::Apk, severity, detail)
                    .with_cwe(359));
            }

            let (pkg_count, action_count, auth_count) =
                self.queries
                    .iter()
                    .fold((0usize, 0usize, 0usize), |(p, a, u), q| match q {
                        QueryEntry::Package(_) => (p + 1, a, u),
                        QueryEntry::IntentAction(_) => (p, a + 1, u),
                        QueryEntry::ProviderAuthority(_) => (p, a, u + 1),
                    });
            findings.push(Finding::new("QUERIES_INVENTORY", droidsaw_common::Layer::Apk, Severity::Info, format!(
                    "<queries>: {} package(s), {} intent action(s), {} provider authorit{}",
                    pkg_count,
                    action_count,
                    auth_count,
                    if auth_count == 1 { "y" } else { "ies" }
                )));
        }

        // B.3 sharedUserId — deprecated but still valid. Two apps that share
        // a UID share process memory and permissions, which means a
        // compromise of one is a compromise of both.
        if let Some(ref uid) = self.shared_user_id {
            findings.push(Finding::new("SHARED_USER_ID", droidsaw_common::Layer::Apk, Severity::Medium, format!(
                    "app declares android:sharedUserId=\"{}\" (deprecated since SDK 29; other apps with the same sharedUserId share UID, memory, and permissions)",
                    uid
                ))
                    .with_cwe(250));
        }

        // B.5 high-priority intent filters on exported components.
        // High priority (>0) on a BROADCAST or VIEW default handler lets
        // the component win over the legitimate handler.
        for c in self.exported_components() {
            for f in &c.intent_filters {
                if f.priority > 0 {
                    findings.push(Finding::new("HIGH_PRIORITY_INTENT_FILTER", droidsaw_common::Layer::Apk, if f.priority >= 100 { Severity::Medium } else { Severity::Low }, format!(
                            "{} {} has intent filter with android:priority={} (can hijack default handler)",
                            c.kind, c.name, f.priority
                        ))
                    .with_cwe(927));
                }
            }
        }

        // B.6 deep link open-redirect heuristic. A `<data>` path or pattern
        // that accepts `redirect_url`, `next`, `returnTo`, or `continue`
        // query parameters is the open-redirect vuln class. We can only
        // see what the manifest declares (path patterns) — actual
        // parameter handling is in DEX code.
        let suspicious_params = [
            "redirect",
            "return",
            "next=",
            "continue",
            "callback",
            "target_url",
        ];
        for c in self.exported_components() {
            if !matches!(c.kind, ComponentKind::Activity) {
                continue;
            }
            for f in &c.intent_filters {
                let has_browsable = f
                    .categories
                    .iter()
                    .any(|cat| cat == "android.intent.category.BROWSABLE");
                if !has_browsable {
                    continue;
                }
                for (kind, val) in &f.data_paths {
                    let lower = val.to_lowercase();
                    if suspicious_params.iter().any(|p| lower.contains(p)) {
                        findings.push(Finding::new("DEEP_LINK_OPEN_REDIRECT", droidsaw_common::Layer::Apk, Severity::Medium, format!(
                                "{} {} deep link {} \"{}\" contains redirect-like parameter (open-redirect class)",
                                c.kind, c.name, kind, val
                            ))
                    .with_cwe(601));
                    }
                }
            }
        }

        // Disguised launcher: more than one activity declares MAIN+LAUNCHER.
        // Banking trojans (Cerberus, Anubis, Hydra) ship multiple launcher
        // activities with different labels/icons so the icon the user sees
        // differs from the app name. Legitimate apps almost never have
        // multiple launchers — only some Google first-party apps do.
        let launcher_count = self
            .components
            .iter()
            .filter(|c| matches!(c.kind, ComponentKind::Activity) && c.is_launcher())
            .count();
        if launcher_count > 1 {
            let launcher_names: Vec<&str> = self
                .components
                .iter()
                .filter(|c| matches!(c.kind, ComponentKind::Activity) && c.is_launcher())
                .map(|c| c.name.as_str())
                .collect();
            findings.push(Finding::new("DISGUISED_LAUNCHER", droidsaw_common::Layer::Apk, Severity::High, format!(
                    "{} launcher activities declared (normally 1) — possible disguise: {}",
                    launcher_count,
                    launcher_names.join(", ")
                ))
                    .with_cwe(656));
        }

        // H.2 — icon mismatch / hiding. Real apps ship their own
        // launcher icon in the app's own resource package (0x7f).
        // Trojans that want to hide from the user either omit
        // `android:icon` entirely (platform falls back to a generic
        // placeholder) or reference a platform drawable
        // (`@android:drawable/*`, package byte 0x01), then swap in
        // the real icon at runtime via PackageManager. Both shapes
        // are distinguishable from a real app on the static surface.
        //
        // Three possible findings, from most to least severe:
        //
        //   * ICON_FROM_PLATFORM (High, CWE-656) — at least one
        //     icon reference resolves to the android package.
        //   * ICON_MISSING       (Medium, CWE-656) — neither `icon`
        //     nor `roundIcon` is declared at all.
        //   * (silent)           — normal `@0x7f...` resource ref.
        //
        // Suppressed when the app ships no components at all
        // (pure library / instrumentation APK), since those don't
        // need an icon.
        if !self.components.is_empty() {
            let mut platform_refs: Vec<&str> = Vec::new();
            for r in [self.icon.as_deref(), self.round_icon.as_deref()]
                .iter()
                .flatten()
            {
                if icon_ref_from_platform(r) {
                    platform_refs.push(r);
                }
            }
            if !platform_refs.is_empty() {
                findings.push(Finding::new("ICON_FROM_PLATFORM", droidsaw_common::Layer::Apk, Severity::High, format!(
                        "app icon references the Android platform package ({}) — the launcher will render a generic drawable and the real icon is likely loaded at runtime (hiding pattern)",
                        platform_refs.join(", ")
                    ))
                    .with_cwe(656));
            } else if self.icon.is_none() && self.round_icon.is_none() {
                findings.push(Finding::new("ICON_MISSING", droidsaw_common::Layer::Apk, Severity::Medium, "neither android:icon nor android:roundIcon declared on <application> — launcher will render the platform default")
                    .with_cwe(656));
            }
        }

        // H.3 — package name squat. Run the app's declared package
        // name against the curated watchlist of banks / payments /
        // crypto wallets / messengers / password managers / 2FA
        // authenticators and flag near-matches. Exact matches are
        // the legit apps themselves and don't fire.
        //
        // Cert-chain FP gate: suppress when
        // our package matches a known-non-fintech-brand entry AND the
        // signer cert's `O=` matches the entry's expected aliases. This
        // catches eBay (`com.ebay.mobile` signed by `O=eBay Inc.`)
        // FP-flagged as typosquat of BMO (`com.bmo.mobile`), and Etsy
        // (`com.etsy.android` signed by `O=Etsy, Inc.`) FP-flagged as
        // typosquat of Wise (`com.wise.android`). Real squats won't have
        // a matching legit-brand signer org, so the heuristic stays
        // functional. No-cert ⇒ no-suppression (preserves heuristic on
        // AAB without v1 sig).
        if let Some((target, label, reason)) = squat_match(&self.package)
            && !is_legitimate_brand_signer(&self.package, signer_subject)
        {
            findings.push(Finding::new("PACKAGE_NAME_SQUAT", droidsaw_common::Layer::Apk, Severity::High, format!(
                    "package name '{}' resembles {} ({}) — {}: possible disguise targeting the {} brand",
                    self.package, target, label, reason, label
                ))
                    .with_cwe(656));
        }

        // H.5 NO_LAUNCHER: zero launcher activities but the app ships
        // services/receivers/providers. This is the stalkerware /
        // background-only pattern — the app can't be opened by the user
        // and has no icon on the launcher, but still runs on boot.
        // We skip apps that have no components at all (library projects).
        let has_any_component = !self.components.is_empty();
        let has_non_activity_component = self
            .components
            .iter()
            .any(|c| !matches!(c.kind, ComponentKind::Activity));
        if launcher_count == 0 && has_any_component && has_non_activity_component {
            findings.push(Finding::new("NO_LAUNCHER", droidsaw_common::Layer::Apk, Severity::Medium, format!(
                    "app ships no launcher activity but has {} background component(s) — stalkerware / pure-background pattern",
                    self.components.iter()
                        .filter(|c| !matches!(c.kind, ComponentKind::Activity))
                        .count()
                ))
                    .with_cwe(656));
        }

        // H.6 TARGET_SDK_STUCK: targetSdk far behind current platform.
        // Baseline is Android 15 (API 35), the Play Store requirement.
        // Apps stuck 5+ API levels behind are either
        // abandoned or deliberately dodging Play Store requirements
        // (scoped storage, foreground service restrictions, etc.).
        const CURRENT_SDK_BASELINE: u32 = 35;
        if self.target_sdk_int > 0 {
            let gap = CURRENT_SDK_BASELINE.saturating_sub(self.target_sdk_int);
            if gap >= 5 {
                let severity = if gap >= 8 {
                    Severity::Medium
                } else {
                    Severity::Low
                };
                findings.push(Finding::new("TARGET_SDK_STUCK", droidsaw_common::Layer::Apk, severity, format!(
                        "targetSdk {} is {} API levels behind current baseline ({}) — abandoned or avoiding platform restrictions",
                        self.target_sdk_int, gap, CURRENT_SDK_BASELINE
                    ))
                    .with_cwe(1104));
            }
        }

        // H.4 SUSPICIOUS_PERMISSION_CLUSTER: groups of permissions that
        // individually are benign but together signal a known threat model.
        // Banking-trojan overlay pattern: accessibility service drives the
        // UI, overlay window hides the impersonated screen, notification
        // access lets the malware intercept 2FA prompts.
        //
        // The cluster boolean (`banking_trojan_perm_cluster`) and its
        // component flags are computed once before B.2 above, since
        // B.2 also gates `QUERIES_SENSITIVE_PACKAGES` severity on the
        // same predicate.
        if banking_trojan_perm_cluster {
            let mut detail_parts = vec!["BIND_ACCESSIBILITY_SERVICE", "SYSTEM_ALERT_WINDOW"];
            if cluster_notif_listen {
                detail_parts.push("BIND_NOTIFICATION_LISTENER_SERVICE");
            }
            if cluster_post_notif && !cluster_notif_listen {
                detail_parts.push("POST_NOTIFICATIONS");
            }
            if cluster_recv_sms {
                detail_parts.push("RECEIVE_SMS/READ_SMS");
            }
            findings.push(Finding::new("SUSPICIOUS_PERMISSION_CLUSTER", droidsaw_common::Layer::Apk, Severity::High, format!(
                    "banking-trojan overlay permission cluster: {}",
                    detail_parts.join(" + ")
                ))
                    .with_cwe(250));
        }

        // allowBackup defaults to true; explicit true or missing on SDK < 31 is a finding
        if self.allow_backup == Some(true)
            || (self.allow_backup.is_none() && self.target_sdk_int < 31)
        {
            findings.push(Finding::new("BACKUP_ALLOWED", droidsaw_common::Layer::Apk, Severity::Medium, if self.allow_backup == Some(true) {
                    "app explicitly allows backup".into()
                } else {
                    format!(
                        "backup allowed by default (target SDK {} < 31)",
                        self.target_sdk_int
                    )
                })
                    .with_cwe(530));
        }

        // B.4 — dataExtractionRules is the SDK 31+ successor to
        // allowBackup + fullBackupContent. When targetSdk >= 31 and
        // the app *doesn't* declare it, backups and device-transfer
        // fall back to including everything the app writes — exactly
        // the pattern that leaks auth tokens / PII in practice.
        // BACKUP_ALLOWED above already covers the SDK < 31 case.
        if self.target_sdk_int >= 31
            && self.data_extraction_rules.is_none()
            && self.allow_backup != Some(false)
        {
            findings.push(Finding::new("NO_DATA_EXTRACTION_RULES", droidsaw_common::Layer::Apk, Severity::Low, format!(
                    "no android:dataExtractionRules declared on SDK {} (>= 31) — backup/device-transfer uses defaults that include all app data",
                    self.target_sdk_int
                ))
                    .with_cwe(530));
        }

        // B.8 — android:usesNonSdkApi on <application>. This flag
        // asks the platform to allow calls into the restricted /
        // greylist non-SDK API surface. It was introduced for OEM
        // preinstalled apps; a user-installable app setting it is a
        // compatibility red flag and often correlates with reflection
        // abuse to reach hidden APIs.
        if self.uses_non_sdk_api {
            findings.push(Finding::new("USES_NON_SDK_API", droidsaw_common::Layer::Apk, Severity::Medium, "application declares android:usesNonSdkApi=\"true\" — app intentionally calls into the restricted / greylist non-SDK API surface")
                    .with_cwe(1103));
        }

        // B.8 — <uses-native-library> inventory. These are vendor
        // native libs the app binds against at runtime (SDK 28+).
        // Surface each as Info with required/optional state so
        // downstream analysts can cross-reference against OEM
        // firmware inventories.
        for lib in &self.uses_native_libraries {
            findings.push(Finding::new("USES_NATIVE_LIBRARY", droidsaw_common::Layer::Apk, Severity::Info, format!(
                    "<uses-native-library> {} ({})",
                    lib.name,
                    if lib.required { "required" } else { "optional" }
                )));
        }

        // B.9 — application-scope <meta-data> harvesting. Many SDKs
        // surface API keys via <meta-data> under <application>: Google
        // Maps, Facebook, Firebase, Mapbox, AdMob, etc. Emit one
        // finding per known key name so downstream consumers can
        // correlate with credentials / backend inventories.
        for md in &self.application_meta_data {
            if let Some(kind) = classify_meta_data_key(&md.name) {
                let literal = md.value.as_deref();
                let resource = md.resource.as_deref();
                let detail = match (literal, resource) {
                    (Some(v), _) if !v.is_empty() => {
                        format!("{} ({}) — literal value: {}", md.name, kind, v)
                    }
                    (_, Some(r)) => format!(
                        "{} ({}) — resource reference {} (resolve via resources.arsc)",
                        md.name, kind, r
                    ),
                    _ => format!("{} ({}) — present but empty", md.name, kind),
                };
                findings.push(Finding::new("SDK_META_DATA_KEY", droidsaw_common::Layer::Apk, Severity::Info, detail));
            }
        }

        let exported = self.exported_components();
        for c in &exported {
            // MAIN/LAUNCHER activities are expected to be exported without permission
            if c.is_main_entry() {
                // skip
                continue;
            }
            let Some(perm) = c.permission.as_deref() else {
                findings.push(Finding::new("EXPORTED_NO_PERMISSION", droidsaw_common::Layer::Apk, exported_no_perm_severity(c), format!("{} {} is exported without permission guard", c.kind, c.name))
                    .with_cwe(926));
                continue;
            };
            // Has a permission guard — check if it's actually protective.
            // The app's own <permission> declaration (if any) is authoritative
            // for its own custom permission: that is the protection level
            // PackageManager enforces, so it overrides the platform/heuristic
            // classifier for that guard. Fall back to the platform classifier
            // for non-declared guards (platform perms, undeclared customs).
            {
                // Only the permission's DEFINER sets its protection level: the
                // platform owns android.permission.* names (an app cannot weaken
                // a platform permission by redeclaring it — PackageManager
                // enforces the platform level), so consult the app's
                // <permission> declaration only for non-platform (custom) perms.
                let declared_level = if crate::permissions::lookup(perm).is_some() {
                    None
                } else {
                    self.declared_permissions
                        .iter()
                        .find(|d| d.name == perm)
                        .map(|d| d.level)
                };
                let reach = match declared_level {
                    Some(ProtectionLevel::Normal) => {
                        crate::permissions::ComponentReachability::Open
                    }
                    Some(ProtectionLevel::Dangerous) => {
                        if self.target_sdk_int >= 23 {
                            crate::permissions::ComponentReachability::UserGranted
                        } else {
                            crate::permissions::ComponentReachability::Open
                        }
                    }
                    Some(ProtectionLevel::Signature | ProtectionLevel::Internal) => {
                        crate::permissions::ComponentReachability::Restricted
                    }
                    None => crate::permissions::component_reachability(
                        Some(perm),
                        self.target_sdk_int,
                    ),
                };
                match reach {
                    crate::permissions::ComponentReachability::Open => {
                        if declared_level == Some(ProtectionLevel::Normal) {
                            // App-DECLARED normal guard: the app's own
                            // protectionLevel proves the guard is weak — any
                            // app can obtain it. WEAK_PERMISSION_GUARD now
                            // shares the exported-non-main scope of this loop
                            // (main-entry components are skipped at the top,
                            // consistent with EXPORTED_NO_PERMISSION).
                            findings.push(Finding::new("WEAK_PERMISSION_GUARD", droidsaw_common::Layer::Apk, Severity::High, format!(
                                    "{} {} guarded by normal permission {} (any app can obtain)",
                                    c.kind, c.name, perm
                                ))
                            .with_cwe(732));
                        } else {
                            // Platform/unknown guard classified weak by
                            // inference — Medium/926.
                            findings.push(Finding::new("EXPORTED_WEAK_GUARD", droidsaw_common::Layer::Apk, Severity::Medium, format!(
                                    "{} {} guarded by {} (normal — any app can obtain)",
                                    c.kind, c.name, perm
                                ))
                            .with_cwe(926));
                        }
                    }
                    crate::permissions::ComponentReachability::UserGranted => {
                        findings.push(Finding::new("EXPORTED_USER_GRANTABLE", droidsaw_common::Layer::Apk, Severity::Low, format!(
                                "{} {} guarded by {} (dangerous — user can grant to any app)",
                                c.kind, c.name, perm
                            )));
                    }
                    crate::permissions::ComponentReachability::Restricted => {
                        // Signature/system guard — effectively protected;
                        // inventory note only (not a weakness, no CWE).
                        findings.push(Finding::new("EXPORTED_SIGNATURE_GUARDED", droidsaw_common::Layer::Apk, Severity::Info, format!(
                                "{} {} exported, guarded by signature/system permission {} — system/shell reachable only",
                                c.kind, c.name, perm
                            )));
                    }
                }
            }

            // Task affinity hijack: exported activity with custom taskAffinity
            if matches!(c.kind, ComponentKind::Activity) && c.task_affinity.is_some() {
                findings.push(Finding::new("TASKAFFINITY_HIJACK", droidsaw_common::Layer::Apk, Severity::Medium, format!(
                        "exported activity {} has custom taskAffinity \"{}\"",
                        c.name,
                        c.task_affinity.as_deref().unwrap_or("")
                    ))
                    .with_cwe(927));
            }

        }

        // Deep-link detection runs for every exported activity, independent of
        // the permission-guard loop above: an http/https App-Link without
        // autoVerify is hijackable by any installed app at the OS chooser
        // regardless of the victim activity's own permission, so the activity's
        // permission guard is not a gate on this risk. Emits DEEP_LINK
        // (inventory) for every such filter and DEEP_LINK_NO_AUTO_VERIFY
        // (CWE-601) when autoVerify="true" is absent.
        for c in &exported {
            if !matches!(c.kind, ComponentKind::Activity) {
                continue;
            }
            for filter in &c.intent_filters {
                let has_browsable = filter
                    .categories
                    .iter()
                    .any(|cat| cat == "android.intent.category.BROWSABLE");
                let http_schemes: Vec<&str> = filter
                    .data_schemes
                    .iter()
                    .filter(|s| *s == "http" || *s == "https")
                    .map(|s| s.as_str())
                    .collect();
                if has_browsable && !http_schemes.is_empty() {
                    let hosts: Vec<&str> =
                        filter.data_hosts.iter().map(|h| h.as_str()).collect();
                    // include path patterns in the detail so the finding is
                    // actionable instead of just inventory.
                    let paths_summary = if filter.data_paths.is_empty() {
                        String::new()
                    } else {
                        let paths: Vec<String> = filter
                            .data_paths
                            .iter()
                            .map(|(k, v)| format!("{}={}", k, v))
                            .collect();
                        format!(" paths=[{}]", paths.join(", "))
                    };
                    let hosts_display = if hosts.is_empty() {
                        "*".to_string()
                    } else {
                        hosts.join(", ")
                    };
                    findings.push(Finding::new("DEEP_LINK", droidsaw_common::Layer::Apk, Severity::Info, format!(
                            "{} handles {}://{}{}",
                            c.name,
                            http_schemes.join("|"),
                            hosts_display,
                            paths_summary,
                        )));
                    if !filter.auto_verify {
                        findings.push(Finding::new("DEEP_LINK_NO_AUTO_VERIFY", droidsaw_common::Layer::Apk, Severity::Medium, format!(
                                "{} registers {}://{} BROWSABLE deep link without autoVerify=\"true\" — App-Link domain is unverified and hijackable by any installed app via the chooser{}",
                                c.name,
                                http_schemes.join("|"),
                                hosts_display,
                                paths_summary,
                            ))
                            .with_cwe(601));
                    }
                }
            }
        }

        // maxSdkVersion — permissions that expire above a target SDK
        for (perm, max_sdk) in &self.permission_max_sdk {
            if self.target_sdk_int > *max_sdk {
                findings.push(Finding::new("PERMISSION_EXPIRED", droidsaw_common::Layer::Apk, Severity::Info, format!(
                        "{} has maxSdkVersion={} but target SDK is {} — permission not effective",
                        perm, max_sdk, self.target_sdk_int
                    )));
            }
        }

        for perm in &self.permissions {
            if perm.contains("WRITE_EXTERNAL_STORAGE") || perm.contains("READ_EXTERNAL_STORAGE") {
                findings.push(Finding::new("STORAGE_PERMISSION", droidsaw_common::Layer::Apk, Severity::Info, perm.clone())
                    .with_cwe(276));
            }
            if perm.contains("INSTALL_PACKAGES") {
                findings.push(Finding::new("INSTALL_PERMISSION", droidsaw_common::Layer::Apk, Severity::Medium, perm.clone()));
            }
        }

        findings
    }
}

fn attr_value(el: &XmlElement, namespace: &str, name: &str) -> Option<String> {
    el.attr(namespace, name)
}

fn find_child<'a>(el: &'a XmlElement, name: &str) -> Option<&'a XmlElement> {
    el.child(name)
}

/// Actions declared `<protected-broadcast>` in AOSP
/// `frameworks/base/core/res/AndroidManifest.xml`. Only the OS delivers
/// these; a third-party app cannot forge them. A receiver whose every
/// intent-filter action is on this list is not third-party-injectable.
/// The list is conservative: an action absent here is treated as
/// forgeable (over-reports at Medium, which is safe). It is the same
/// class of AOSP encyclopedia data as `KNOWN_PERMISSIONS`.
// Source: AOSP frameworks/base/core/res/AndroidManifest.xml <protected-broadcast>.
static PROTECTED_BROADCAST_ACTIONS: &[&str] = &[
    "android.intent.action.BOOT_COMPLETED",
    "android.intent.action.LOCKED_BOOT_COMPLETED",
    "android.intent.action.MY_PACKAGE_REPLACED",
    "android.intent.action.MY_PACKAGE_SUSPENDED",
    "android.intent.action.MY_PACKAGE_UNSUSPENDED",
    "android.intent.action.PACKAGE_ADDED",
    "android.intent.action.PACKAGE_REMOVED",
    "android.intent.action.PACKAGE_REPLACED",
    "android.intent.action.PACKAGE_CHANGED",
    "android.intent.action.PACKAGE_RESTARTED",
    "android.intent.action.PACKAGE_FULLY_REMOVED",
    "android.intent.action.PACKAGE_DATA_CLEARED",
    "android.intent.action.PACKAGE_FIRST_LAUNCH",
    "android.intent.action.TIME_SET",
    "android.intent.action.TIMEZONE_CHANGED",
    "android.intent.action.TIME_TICK",
    "android.intent.action.DATE_CHANGED",
    "android.intent.action.LOCALE_CHANGED",
    "android.intent.action.BATTERY_CHANGED",
    "android.intent.action.BATTERY_LOW",
    "android.intent.action.BATTERY_OKAY",
    "android.intent.action.ACTION_POWER_CONNECTED",
    "android.intent.action.ACTION_POWER_DISCONNECTED",
    "android.intent.action.DEVICE_STORAGE_LOW",
    "android.intent.action.DEVICE_STORAGE_OK",
    "android.intent.action.SCREEN_ON",
    "android.intent.action.SCREEN_OFF",
    "android.intent.action.USER_PRESENT",
    "android.intent.action.USER_ADDED",
    "android.intent.action.USER_REMOVED",
    "android.intent.action.USER_SWITCHED",
    "android.intent.action.AIRPLANE_MODE",
    "android.intent.action.ACTION_SHUTDOWN",
    "android.intent.action.REBOOT",
    "android.intent.action.MEDIA_MOUNTED",
    "android.intent.action.MEDIA_UNMOUNTED",
    "android.intent.action.MEDIA_EJECT",
    "android.intent.action.MEDIA_REMOVED",
    "android.intent.action.MEDIA_BAD_REMOVAL",
    "android.net.conn.CONNECTIVITY_CHANGE",
    "android.net.wifi.WIFI_STATE_CHANGED",
    "android.net.wifi.STATE_CHANGE",
    "android.net.wifi.SCAN_RESULTS",
    "android.bluetooth.adapter.action.STATE_CHANGED",
    "android.bluetooth.device.action.ACL_CONNECTED",
    "android.bluetooth.device.action.ACL_DISCONNECTED",
    "android.bluetooth.device.action.BOND_STATE_CHANGED",
    "android.bluetooth.device.action.FOUND",
    "android.appwidget.action.APPWIDGET_ENABLED",
    "android.appwidget.action.APPWIDGET_DISABLED",
    "android.appwidget.action.APPWIDGET_DELETED",
    "android.intent.action.SIM_STATE_CHANGED",
    "android.intent.action.PHONE_STATE",
    "android.provider.Telephony.SMS_RECEIVED",
    "android.provider.Telephony.SMS_DELIVER",
    "android.app.action.DEVICE_ADMIN_ENABLED",
];

/// Severity for an exported, unguarded component, by kind + intent-filter
/// reachability. A pure re-tier — every component still emits
/// EXPORTED_NO_PERMISSION; only the severity reflects who can actually reach it.
fn exported_no_perm_severity(c: &Component) -> Severity {
    match c.kind {
        // Exported content provider, no guard: any app reads/writes its
        // authorities — the CWE-926 data-exposure primitive. Escalate.
        ComponentKind::Provider => Severity::High,
        // Bind/start reachable by any app; no defensible benign subclass.
        ComponentKind::Service => Severity::Medium,
        ComponentKind::Receiver => {
            // Low ONLY if every action across every filter is an OS-protected
            // broadcast (a third-party app cannot forge these — only the OS
            // delivers them). A single non-protected action, or a filterless
            // receiver (component-addressable), stays Medium (injectable).
            let all_os_protected = !c.intent_filters.is_empty()
                && c.intent_filters.iter().all(|f| {
                    !f.actions.is_empty()
                        && f.actions.iter().all(|a| {
                            PROTECTED_BROADCAST_ACTIONS.contains(&a.as_str())
                        })
                });
            if all_os_protected {
                Severity::Low
            } else {
                Severity::Medium
            }
        }
        ComponentKind::Activity => {
            // Info ONLY for a pure deeplink/share entry: at least one
            // VIEW+BROWSABLE filter (intentional public web entry) AND every
            // filter is deeplink-shaped or actionless. A custom-action filter
            // makes it injectable -> Medium (most-reachable filter wins).
            let is_deeplink = |f: &IntentFilter| {
                f.actions.iter().any(|a| a == "android.intent.action.VIEW")
                    && f.categories
                        .iter()
                        .any(|cat| cat == "android.intent.category.BROWSABLE")
            };
            let has_deeplink = c.intent_filters.iter().any(&is_deeplink);
            let all_deeplink_or_empty = c
                .intent_filters
                .iter()
                .all(|f| f.actions.is_empty() || is_deeplink(f));
            if has_deeplink && all_deeplink_or_empty {
                Severity::Info
            } else {
                Severity::Medium
            }
        }
    }
}

/// B.9 — recognize `<application>/<meta-data>` names that carry API
/// keys or SDK-identifying configuration. Returns a short human label
/// for the SDK when the name matches, `None` otherwise. The match is
/// case-insensitive on the full `android:name` string because SDKs
/// may ship variant casings across SDK versions.
fn classify_meta_data_key(name: &str) -> Option<&'static str> {
    // Table kept sorted by SDK family. First match wins. Prefix match
    // so `com.google.android.geo.API_KEY` and `com.google.android.maps.v2.API_KEY`
    // both resolve.
    const TABLE: &[(&str, &str)] = &[
        // Google Maps / Geo / Places
        ("com.google.android.geo.API_KEY", "Google Maps API key"),
        (
            "com.google.android.maps.v2.API_KEY",
            "Google Maps v2 API key",
        ),
        ("com.google.android.places.API_KEY", "Google Places API key"),
        // Firebase / GMS
        ("google_api_key", "Firebase API key"),
        ("google_app_id", "Firebase app ID"),
        ("firebase_database_url", "Firebase database URL"),
        (
            "firebase_crash_collection_enabled",
            "Firebase Crashlytics toggle",
        ),
        (
            "firebase_messaging_auto_init_enabled",
            "Firebase Messaging toggle",
        ),
        (
            "com.google.android.gms.version",
            "Google Play Services version",
        ),
        (
            "com.google.firebase.ml.vision.DEPENDENCIES",
            "Firebase ML Vision deps",
        ),
        // AdMob
        (
            "com.google.android.gms.ads.APPLICATION_ID",
            "AdMob application ID",
        ),
        (
            "com.google.android.gms.ads.AD_MANAGER_APP",
            "Ad Manager toggle",
        ),
        // Facebook SDK
        ("com.facebook.sdk.ApplicationId", "Facebook application ID"),
        ("com.facebook.sdk.ClientToken", "Facebook client token"),
        (
            "com.facebook.sdk.AutoLogAppEventsEnabled",
            "Facebook auto-log toggle",
        ),
        (
            "com.facebook.sdk.AdvertiserIDCollectionEnabled",
            "Facebook advertiser ID toggle",
        ),
        // Mapbox
        ("com.mapbox.token", "Mapbox access token"),
        ("com.mapbox.TOKEN", "Mapbox access token"),
        ("MAPBOX_ACCESS_TOKEN", "Mapbox access token"),
        // Crashlytics legacy (Fabric)
        ("io.fabric.ApiKey", "Fabric/Crashlytics API key"),
        // Branch.io / AppsFlyer / Adjust / Amplitude
        ("io.branch.sdk.BranchKey", "Branch.io live key"),
        ("io.branch.sdk.BranchKey.test", "Branch.io test key"),
        ("AppsFlyerDevKey", "AppsFlyer dev key"),
        ("com.adjust.AppToken", "Adjust app token"),
        // Segment / Mixpanel
        ("com.segment.analytics.key", "Segment write key"),
        (
            "com.mixpanel.android.MPConfig.AutoShowMixpanelUpdates",
            "Mixpanel toggle",
        ),
        // Sentry / Bugsnag
        ("io.sentry.dsn", "Sentry DSN"),
        ("com.bugsnag.android.API_KEY", "Bugsnag API key"),
        // Azure / Microsoft
        ("com.microsoft.appcenter.AppSecret", "App Center app secret"),
        // OneSignal / PushWoosh
        ("onesignal_app_id", "OneSignal app ID"),
        ("com.pushwoosh.appid", "Pushwoosh app ID"),
        // Flutter / React Native / Expo
        ("flutterEmbedding", "Flutter embedding version"),
        ("expo.modules.updates.EXPO_UPDATE_URL", "Expo updates URL"),
        // HockeyApp (legacy)
        (
            "net.hockeyapp.android.appIdentifier",
            "HockeyApp app identifier",
        ),
        // Unity Ads
        ("unityads.game_id", "Unity Ads game ID"),
    ];
    let lower = name.to_ascii_lowercase();
    for (key, label) in TABLE {
        if lower == key.to_ascii_lowercase() {
            return Some(label);
        }
    }
    None
}

/// B.2 — recognize sensitive package names that an app might enumerate
/// via `<queries><package android:name="..."/></queries>`. Legitimate
/// apps have no reason to probe whether the user has installed a
/// specific bank, wallet, messenger, or password manager; this is the
/// reconnaissance pattern of banking trojans (Cerberus, Anubis, Hydra,
/// SharkBot, Octo) and stalkerware. Returns a short category label on
/// hit, `None` otherwise. Match is exact on the full package name
/// (trojans hard-code these; substring matching would false-positive
/// on any app whose package happens to contain "bank").
/// Curated watchlist of high-value target packages: banks, payment
/// apps, crypto wallets, messengers, password managers, 2FA. Shared
/// by [`classify_sensitive_package`] (B.2 `<queries>` detection) and
/// [`squat_match`] (H.3 `PACKAGE_NAME_SQUAT` heuristic). The full
/// package strings are exact — substring matching would
/// false-positive on any app whose package happens to contain a
/// brand name as a component.
const SENSITIVE_PACKAGES: &[(&str, &str)] = &[
    // Tier-1 US / international banks
    ("com.chase.sig.android", "banking:Chase"),
    ("com.wf.wellsfargomobile", "banking:WellsFargo"),
    ("com.bankofamerica.digitalwallet", "banking:BankOfAmerica"),
    ("com.infonow.bofa", "banking:BankOfAmerica"),
    ("com.citi.citimobile", "banking:Citi"),
    ("com.usaa.mobile.android.usaa", "banking:USAA"),
    ("com.htsu.hsbcpersonalbanking", "banking:HSBC"),
    ("uk.co.santander.santanderUK", "banking:Santander"),
    (
        "com.barclays.android.barclaysmobilebanking",
        "banking:Barclays",
    ),
    ("com.grppl.android.shell.CMBlloydsTSB73", "banking:Lloyds"),
    ("com.rbs.mobile.android.natwest", "banking:NatWest"),
    ("com.ing.mobile", "banking:ING"),
    ("com.bbva.bbvacontigo", "banking:BBVA"),
    ("com.db.pwcc.dbmobile", "banking:DeutscheBank"),
    ("com.commerzbanking.mobil", "banking:Commerzbank"),
    ("it.popso.SCRIGNOapp", "banking:BPS"),
    ("com.unicredit", "banking:Unicredit"),
    ("com.bmo.mobile", "banking:BMO"),
    ("com.td", "banking:TD"),
    ("com.scotiabank.mobile", "banking:Scotiabank"),
    // Payment / fintech
    ("com.paypal.android.p2pmobile", "payments:PayPal"),
    ("com.squareup.cash", "payments:CashApp"),
    ("com.venmo", "payments:Venmo"),
    ("com.zellepay.zelle", "payments:Zelle"),
    ("com.google.android.apps.walletnfcrel", "payments:GooglePay"),
    ("com.samsung.android.spay", "payments:SamsungPay"),
    ("com.revolut.revolut", "payments:Revolut"),
    ("com.wise.android", "payments:Wise"),
    // Crypto wallets — top banking-trojan targets 2022+
    ("io.metamask", "crypto:MetaMask"),
    ("com.wallet.crypto.trustapp", "crypto:TrustWallet"),
    ("org.toshi", "crypto:CoinbaseWallet"),
    ("com.coinbase.android", "crypto:Coinbase"),
    ("com.binance.dev", "crypto:Binance"),
    ("com.kraken.invest.app", "crypto:Kraken"),
    ("piuk.blockchain.android", "crypto:Blockchain.com"),
    ("io.safepal.wallet", "crypto:SafePal"),
    ("com.ledger.live", "crypto:LedgerLive"),
    ("zapp.exodus.android", "crypto:Exodus"),
    // Messengers — surveillance targets
    ("com.whatsapp", "messenger:WhatsApp"),
    ("com.whatsapp.w4b", "messenger:WhatsAppBusiness"),
    ("org.telegram.messenger", "messenger:Telegram"),
    ("org.telegram.messenger.web", "messenger:Telegram"),
    ("org.thoughtcrime.securesms", "messenger:Signal"),
    ("com.facebook.orca", "messenger:Messenger"),
    ("com.viber.voip", "messenger:Viber"),
    ("com.tencent.mm", "messenger:WeChat"),
    ("jp.naver.line.android", "messenger:LINE"),
    ("com.discord", "messenger:Discord"),
    ("com.kakao.talk", "messenger:KakaoTalk"),
    // Password managers — credential theft targets
    ("com.lastpass.lpandroid", "passwords:LastPass"),
    ("com.agilebits.onepassword", "passwords:1Password"),
    ("com.x8bit.bitwarden", "passwords:Bitwarden"),
    ("com.dashlane.frozenaccount", "passwords:Dashlane"),
    ("com.keepersecurity.passwordmanager", "passwords:Keeper"),
    // 2FA / authenticator — bypass targets
    ("com.google.android.apps.authenticator2", "2fa:GoogleAuth"),
    ("com.microsoft.office.authenticator", "2fa:MicrosoftAuth"),
    ("com.authy.authy", "2fa:Authy"),
    ("com.duosecurity.duomobile", "2fa:Duo"),
];

fn classify_sensitive_package(name: &str) -> Option<&'static str> {
    for (pkg, label) in SENSITIVE_PACKAGES {
        if name == *pkg {
            return Some(label);
        }
    }
    None
}

/// H.3 — package-name squat heuristic. Given an APK's own package
/// name, test it against [`SENSITIVE_PACKAGES`] and return the
/// closest watchlist entry when the match looks like a disguise
/// attempt rather than an exact hit.
///
/// Criteria (first hit wins):
///
/// 1. Levenshtein edit distance ≤ 3 on the full package string and
///    the strings aren't identical. Catches character swaps, added
///    or dropped letters, and common typosquats. The cap at 3
///    prevents false-positives on genuine vendor siblings (e.g.
///    Google's payment portfolio differs by many characters).
/// 2. Exact basename match (the last dot-separated component) with
///    a different parent namespace. Most banking trojans keep the
///    recognizable leaf (`whatsapp`, `chase`) and just change the
///    parent, so this case shows up in real corpora. The ≥ 5-char
///    basename length filter blocks generic components like `app`
///    or `mm`.
///
/// Returns `Some((target_package, category_label, reason))` on
/// match. Exact matches return `None` because they are the legit
/// app and the B.2 `QUERIES_SENSITIVE_PACKAGES` path handles the
/// inverse case of a malicious app *enumerating* these targets.
/// Generic last-dot components that would over-match as basenames.
/// If either the own-package basename or the target basename is in
/// this list, the basename-squat case is suppressed — too many
/// legitimate apps end in these terms. The Levenshtein path still
/// runs, so a genuine typosquat on a generic-leaf target can still
/// fire via the edit-distance path.
const GENERIC_BASENAMES: &[&str] = &[
    "android",
    "app",
    "apps",
    "mobile",
    "mobil",
    "wallet",
    "messenger",
    "voip",
    "talk",
    "spay",
    "pay",
    "live",
    "web",
    "api",
    "lib",
    "sdk",
    "main",
    "test",
    "shell",
    "cash",
    "pro",
    "beta",
    "debug",
    "demo",
    "common",
    "core",
    "base",
    "sig",
    "dev",
    "free",
    "kids",
];

/// Known-legitimate-brand allowlist for the H.3 `PACKAGE_NAME_SQUAT`
/// false-positive gate.
///
/// Each entry pairs a package-name pattern (matched on the literal
/// package string OR on its prefix-up-to-the-final-segment, so
/// `com.ebay.mobile` and `com.ebay.app` both hit the `com.ebay`
/// entry) with a slice of LOWERCASED `O=` substring aliases that the
/// signer cert's organization field must contain for the entry to
/// suppress a typosquat finding.
///
/// Only globally-recognized e-commerce / non-fintech brands that the
/// pure edit-distance heuristic has empirically false-flagged go
/// here. Adding entries is conservative — each one weakens the
/// heuristic on that exact package, so the bar is "observed FP at
/// scale, signer cert org is well-known and stable".
///
/// Real typosquats won't have one of these signer orgs, so the
/// heuristic remains functional on adversarial input. The aliases
/// stay short (token-level) on purpose: substring match against the
/// extracted `O=` value, lowercased.
const LEGITIMATE_BRAND_SIGNERS: &[(&str, &[&str])] = &[
    // eBay (`com.ebay.mobile` flagged as typosquat of BMO)
    ("com.ebay", &["ebay"]),
    // Etsy (`com.etsy.android` flagged as typosquat of Wise)
    ("com.etsy", &["etsy"]),
    // Pre-emptive coverage for adjacent globally-recognized e-commerce
    // brands that the same length-3 Levenshtein cap will flag against
    // similarly-structured fintech package names. These are
    // conservative additions: each brand's signer org is uniquely
    // identifiable and the package-prefix is distinctive.
    ("com.amazon", &["amazon"]),
    ("com.walmart", &["walmart"]),
    ("com.target", &["target corp"]),
    ("com.apple", &["apple"]),
    ("com.google", &["google llc", "google inc"]),
    ("com.microsoft", &["microsoft"]),
    ("com.facebook", &["facebook", "meta platforms"]),
    ("com.instagram", &["instagram", "meta platforms"]),
];

/// Check the legitimate-brand allowlist: returns `true` iff the package
/// matches a known non-fintech brand AND the signer cert's `O=` field
/// matches that brand's expected organization aliases. Used by the H.3
/// `PACKAGE_NAME_SQUAT` call site to suppress FPs.
///
/// Matching policy:
///   * Package match is by literal `==` OR by `package.starts_with(prefix + ".")`,
///     where `prefix` is the allowlist key. So `com.ebay.mobile` and
///     `com.ebay.x` both match the `"com.ebay"` entry, but `com.ebayhq`
///     does NOT (avoids accidental prefix match on a squat that happens
///     to begin with the brand).
///   * Signer match is via [`crate::signing::signer_org_matches_any`].
///     Aliases in the table are pre-lowercased.
///
/// Returns `false` when `signer_subject` is `None` — preserving the
/// "no-cert ⇒ no-suppression" invariant. Returns `false` when the
/// package doesn't match any allowlist entry.
fn is_legitimate_brand_signer(package: &str, signer_subject: Option<&str>) -> bool {
    let Some(subject) = signer_subject else {
        return false;
    };
    for (prefix, aliases) in LEGITIMATE_BRAND_SIGNERS {
        let prefix_match = package == *prefix
            || package
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('.'));
        if prefix_match && crate::signing::signer_org_matches_any(subject, aliases) {
            return true;
        }
    }
    false
}

fn squat_match(package: &str) -> Option<(&'static str, &'static str, &'static str)> {
    if package.is_empty() {
        return None;
    }

    let own_basename = package.rsplit('.').next().unwrap_or(package);
    let own_basename_generic = GENERIC_BASENAMES.contains(&own_basename);

    for (target, label) in SENSITIVE_PACKAGES {
        if package == *target {
            return None;
        }

        let target_basename = target.rsplit('.').next().unwrap_or(target);

        // Case 1: full-string Levenshtein ≤ 3. Length-difference
        // short-circuit avoids the DP when the strings can't
        // possibly be close.
        let len_diff = package.len().abs_diff(target.len());
        if len_diff <= 3 {
            let d = levenshtein(package, target);
            if d > 0 && d <= 3 {
                return Some((target, label, "typosquat"));
            }
        }

        // Case 2: exact basename match, different parent namespace.
        // Skip when either basename is a generic term — too many
        // legit apps end in `android` / `wallet` / `mobile` / etc.
        // to flag on leaf identity alone.
        let target_basename_generic = GENERIC_BASENAMES.contains(&target_basename);
        if own_basename == target_basename
            && own_basename.len() >= 6
            && !own_basename_generic
            && !target_basename_generic
            && package != *target
        {
            return Some((target, label, "basename-squat"));
        }
    }
    None
}

/// H.2 — does this `android:icon` / `android:roundIcon` value
/// point at the Android platform resource package? Two shapes are
/// considered platform-owned:
///
/// 1. `@0xPPTTEEEE` — our AXML decoder renders resource IDs this
///    way. The top byte `PP` is the package ID: `0x01` is the
///    android platform, `0x7f` is the app's own package. Package
///    `0x01` means the drawable ships with the platform, not the
///    APK — the user will see a generic placeholder.
/// 2. `@android:drawable/…` — literal string form of the same
///    thing, seen when the manifest was authored in text XML and
///    AAPT left the reference un-resolved. Treat identically.
///
/// Returns `false` for app-owned refs (`@0x7f…`), shared-library
/// refs (`@0x02…` – `@0x7e…`), absent values, and any other
/// unexpected format — we only flag on positive evidence of
/// platform ownership.
fn icon_ref_from_platform(value: &str) -> bool {
    if value.starts_with("@android:") {
        return true;
    }
    if let Some(hex) = value.strip_prefix("@0x")
        && hex.len() == 8
        && let Ok(id) = u32::from_str_radix(hex, 16)
    {
        // PROOF: `(id >> 24): u32` has value < 256 (top 8 bits only), so
        // `as u8` is the canonical "extract top byte" narrowing; truncation
        // is the desired operation per the 0xPPTTEEEE resource-ID format.
        #[allow(clippy::as_conversions, reason = "PROOF: top-byte extraction via `(u32 >> 24) as u8`; truncation is the desired operation.")]
        let package_byte = (id >> 24) as u8;
        return package_byte == 0x01;
    }
    false
}

/// Classic Levenshtein edit distance. Runs in `O(len_a * len_b)`
/// time and `O(len_b)` space. Inputs are bounded by package-name
/// length (typically < 60 chars), so the cost is negligible.
fn levenshtein(a: &str, b: &str) -> usize {
    let a_bytes = a.as_bytes();
    let b_bytes = b.as_bytes();
    if a_bytes.is_empty() {
        return b_bytes.len();
    }
    if b_bytes.is_empty() {
        return a_bytes.len();
    }
    let n = b_bytes.len();
    let mut prev: Vec<usize> = (0..=n).collect();
    let mut curr: Vec<usize> = vec![0; n.saturating_add(1)];
    // WHY: prev/curr are both sized n+1; index range [0..=n] is type-bounded by
    // construction. Inner loop uses j in 0..n so j+1 ≤ n < curr.len().
    #[allow(
        clippy::indexing_slicing,
        reason = "Levenshtein DP table indices type-bounded by curr.len() = prev.len() = n+1"
    )]
    for (i, &ai) in a_bytes.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &bj) in b_bytes.iter().enumerate() {
            let cost = if ai == bj { 0 } else { 1 };
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    #[allow(
        clippy::indexing_slicing,
        reason = "prev[n] type-bounded by Vec sizing above"
    )]
    {
        prev[n]
    }
}

/// Normalize an integer string that may be decimal or `0x`-prefixed hex.
/// Returns the decimal representation, or the original string on parse failure.
fn normalize_int_string(s: &str) -> String {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))
        && let Ok(n) = u32::from_str_radix(hex, 16)
    {
        return n.to_string();
    }
    s.to_string()
}

impl std::fmt::Display for ComponentKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ComponentKind::Activity => write!(f, "activity"),
            ComponentKind::Service => write!(f, "service"),
            ComponentKind::Receiver => write!(f, "receiver"),
            ComponentKind::Provider => write!(f, "provider"),
        }
    }
}

#[cfg(test)]
mod queries_sensitive_packages_tests {
    //! B.2 cluster-of-evidence gate for `QUERIES_SENSITIVE_PACKAGES`.
    //!
    //! Banking-context FP suppression: fidelity-shape manifests
    //! (legitimate financial app declaring
    //! `<queries>` for PayPal/Venmo via Mastercard Open Banking)
    //! demote to `Severity::Info` because the banking-trojan
    //! permission cluster (BIND_ACCESSIBILITY_SERVICE +
    //! SYSTEM_ALERT_WINDOW + (notif_listen | post_notif | recv_sms))
    //! is absent. Synthetic-trojan-shape manifests (queries + cluster)
    //! keep firing `Severity::High`. The cluster boolean is hoisted
    //! before B.2 and reused by H.4 `SUSPICIOUS_PERMISSION_CLUSTER`.
    use super::*;

    fn manifest_with_queries_and_perms(packages: &[&str], permissions: &[&str]) -> Manifest {
        Manifest {
            queries: packages
                .iter()
                .map(|p| QueryEntry::Package((*p).to_string()))
                .collect(),
            permissions: permissions.iter().map(|p| (*p).to_string()).collect(),
            ..Manifest::default()
        }
    }

    fn find_finding<'a>(findings: &'a [Finding], id: &str) -> Option<&'a Finding> {
        findings.iter().find(|f| f.id == id)
    }

    #[test]
    fn fidelity_shape_no_cluster_demotes_to_info() {
        // Real-world FP shape: financial
        // app enumerates PayPal + Venmo via <queries> for transfer
        // flow integration; no overlay/accessibility/SMS perms.
        let m = manifest_with_queries_and_perms(
            &["com.paypal.android.p2pmobile", "com.venmo"],
            &["android.permission.INTERNET"],
        );
        let findings = m.security_findings();
        let f = find_finding(&findings, "QUERIES_SENSITIVE_PACKAGES")
            .expect("QUERIES_SENSITIVE_PACKAGES must still surface (just demoted)");
        assert_eq!(
            f.severity,
            Severity::Info,
            "Fidelity-shape (queries + no trojan perm cluster) must demote to Info; got {:?}",
            f.severity
        );
        assert!(
            f.detail
                .contains("legitimate financial-app integration pattern"),
            "Info detail must explain the cluster-of-evidence gate; got {:?}",
            f.detail
        );
        // SUSPICIOUS_PERMISSION_CLUSTER must NOT fire on this shape.
        assert!(
            find_finding(&findings, "SUSPICIOUS_PERMISSION_CLUSTER").is_none(),
            "no perm cluster on Fidelity shape"
        );
    }

    #[test]
    fn synthetic_trojan_with_cluster_keeps_high() {
        // Synthetic banking trojan: queries enumerating PayPal +
        // Venmo PLUS the full overlay permission cluster
        // (accessibility + overlay + SMS).
        let m = manifest_with_queries_and_perms(
            &["com.paypal.android.p2pmobile", "com.venmo"],
            &[
                "android.permission.BIND_ACCESSIBILITY_SERVICE",
                "android.permission.SYSTEM_ALERT_WINDOW",
                "android.permission.RECEIVE_SMS",
            ],
        );
        let findings = m.security_findings();
        let f = find_finding(&findings, "QUERIES_SENSITIVE_PACKAGES")
            .expect("QUERIES_SENSITIVE_PACKAGES must fire on trojan shape");
        assert_eq!(
            f.severity,
            Severity::High,
            "trojan shape (queries + perm cluster) must remain High; got {:?}",
            f.severity
        );
        assert!(
            f.detail.contains("banking-trojan permission cluster"),
            "High detail must cite the cluster signal; got {:?}",
            f.detail
        );
        // SUSPICIOUS_PERMISSION_CLUSTER must also fire on this shape.
        assert!(
            find_finding(&findings, "SUSPICIOUS_PERMISSION_CLUSTER").is_some(),
            "perm cluster present → SUSPICIOUS_PERMISSION_CLUSTER should fire"
        );
    }

    #[test]
    fn trojan_with_overlay_and_post_notifications_keeps_high() {
        // Variant: cluster minor leg via POST_NOTIFICATIONS instead
        // of SMS. Still trojan shape; severity stays High.
        let m = manifest_with_queries_and_perms(
            &["com.chase.sig.android"],
            &[
                "android.permission.BIND_ACCESSIBILITY_SERVICE",
                "android.permission.SYSTEM_ALERT_WINDOW",
                "android.permission.POST_NOTIFICATIONS",
            ],
        );
        let findings = m.security_findings();
        let f = find_finding(&findings, "QUERIES_SENSITIVE_PACKAGES")
            .expect("QUERIES_SENSITIVE_PACKAGES must fire");
        assert_eq!(f.severity, Severity::High);
    }

    #[test]
    fn partial_cluster_accessibility_only_demotes_to_info() {
        // Only accessibility, no overlay → cluster predicate false
        // → Info (a single trojan-leg permission isn't enough).
        let m = manifest_with_queries_and_perms(
            &["io.metamask"],
            &["android.permission.BIND_ACCESSIBILITY_SERVICE"],
        );
        let findings = m.security_findings();
        let f = find_finding(&findings, "QUERIES_SENSITIVE_PACKAGES")
            .expect("queries finding must fire");
        assert_eq!(
            f.severity,
            Severity::Info,
            "single-leg cluster (accessibility only) must demote to Info"
        );
    }

    #[test]
    fn partial_cluster_overlay_and_accessibility_no_third_leg_demotes_to_info() {
        // Two legs of cluster but no notif/SMS → still not the full
        // trojan shape per existing SUSPICIOUS_PERMISSION_CLUSTER
        // semantics.
        let m = manifest_with_queries_and_perms(
            &["com.whatsapp"],
            &[
                "android.permission.BIND_ACCESSIBILITY_SERVICE",
                "android.permission.SYSTEM_ALERT_WINDOW",
            ],
        );
        let findings = m.security_findings();
        let f = find_finding(&findings, "QUERIES_SENSITIVE_PACKAGES")
            .expect("queries finding must fire");
        assert_eq!(
            f.severity,
            Severity::Info,
            "missing third cluster leg (notif/SMS) demotes to Info"
        );
    }

    #[test]
    fn no_sensitive_queries_no_finding() {
        // Empty queries → no QUERIES_SENSITIVE_PACKAGES at all.
        let m = manifest_with_queries_and_perms(&[], &["android.permission.INTERNET"]);
        let findings = m.security_findings();
        assert!(
            find_finding(&findings, "QUERIES_SENSITIVE_PACKAGES").is_none(),
            "no <queries> → no finding"
        );
    }

    #[test]
    fn non_sensitive_queries_no_finding() {
        // <queries> for non-watchlist packages → no finding.
        let m = manifest_with_queries_and_perms(
            &["com.example.helper", "com.android.chrome"],
            &["android.permission.INTERNET"],
        );
        let findings = m.security_findings();
        assert!(
            find_finding(&findings, "QUERIES_SENSITIVE_PACKAGES").is_none(),
            "non-watchlist queries → no finding"
        );
    }
}

#[cfg(test)]
mod protection_level_parse_tests {
    //! Unit coverage for `ProtectionLevel::parse`.
    //!
    //! The directionality invariant is load-bearing: parse may only ever
    //! over-report a guard as weak (Normal/Dangerous), never hide a weak
    //! guard by mis-classifying it as Signature/Internal. A string that
    //! merely CONTAINS a strong token (e.g. "notsignature") is not a
    //! signature level under Android's `|`-delimited grammar and must stay
    //! weak. The collision corpus below pins each input to its correct
    //! bucket by hand verification against that grammar — an independent
    //! oracle, not a mirror of `parse`'s own matching.
    use super::*;

    #[test]
    fn named_and_hex_forms_classify_correctly() {
        assert_eq!(ProtectionLevel::parse("internal"), ProtectionLevel::Internal);
        assert_eq!(
            ProtectionLevel::parse("signatureOrSystem"),
            ProtectionLevel::Internal
        );
        assert_eq!(ProtectionLevel::parse("0x12"), ProtectionLevel::Internal);
        assert_eq!(
            ProtectionLevel::parse("0x00000012"),
            ProtectionLevel::Internal
        );
        assert_eq!(
            ProtectionLevel::parse("signature|privileged"),
            ProtectionLevel::Internal
        );
        assert_eq!(
            ProtectionLevel::parse("signature"),
            ProtectionLevel::Signature
        );
        assert_eq!(ProtectionLevel::parse("normal"), ProtectionLevel::Normal);
        assert_eq!(
            ProtectionLevel::parse("dangerous"),
            ProtectionLevel::Dangerous
        );
        assert_eq!(
            ProtectionLevel::parse("0x00000001"),
            ProtectionLevel::Dangerous
        );
    }

    #[test]
    fn parse_rejects_substring_collisions_and_honors_grammar() {
        use ProtectionLevel::*;
        let cases = [
            // substring-collision strings that must NOT up-classify (the hide bug):
            ("notsignature", Normal),
            ("my_signature_thing", Normal),
            ("internalerror", Normal),
            ("signaturex", Normal),
            ("0x2abc", Normal),
            ("0xdeadbeef", Normal),
            // genuine weak:
            ("", Normal),
            ("normal", Normal),
            ("dangerous", Dangerous),
            ("0x0", Normal),
            ("0x1", Dangerous),
            // genuine strong (symbolic + numeric + flags):
            ("signature", Signature),
            ("0x2", Signature),
            ("signature|privileged", Internal),
            ("signatureorsystem", Internal),
            ("internal", Internal),
            ("0x12", Internal),
            ("0x00000012", Internal),
        ];
        for (input, want) in cases {
            assert_eq!(ProtectionLevel::parse(input), want, "parse({input:?})");
        }
    }
}

#[cfg(test)]
mod protected_broadcast_actions_tests {
    //! Membership pins for `PROTECTED_BROADCAST_ACTIONS` — the AOSP
    //! `<protected-broadcast>` set that demotes an exported, unguarded
    //! receiver to `Severity::Low` (only the OS can deliver them).
    //!
    //! Mirrors the `system_perms_classify_as_unreachable` precedent in
    //! `permissions.rs`: a few representative OS-protected actions must be
    //! present, and a known forgeable app/SDK broadcast
    //! (`com.android.vending.INSTALL_REFERRER`) must be absent — including
    //! it would mis-tier a real injectable receiver to Low (a hide).
    use super::*;

    #[test]
    fn representative_actions_are_protected() {
        let must_contain = [
            "android.intent.action.BOOT_COMPLETED",
            "android.intent.action.LOCKED_BOOT_COMPLETED",
            "android.intent.action.PACKAGE_ADDED",
            "android.intent.action.PACKAGE_REPLACED",
            "android.intent.action.TIMEZONE_CHANGED",
            "android.intent.action.USER_PRESENT",
            "android.provider.Telephony.SMS_RECEIVED",
            "android.app.action.DEVICE_ADMIN_ENABLED",
        ];
        for a in must_contain {
            assert!(
                PROTECTED_BROADCAST_ACTIONS.contains(&a),
                "{a} expected in PROTECTED_BROADCAST_ACTIONS"
            );
        }
    }

    #[test]
    fn forgeable_action_is_not_protected() {
        // None of these are AOSP <protected-broadcast> actions, so any
        // third-party app can forge them. Including one in
        // PROTECTED_BROADCAST_ACTIONS would demote an injectable receiver to
        // Low (a hide):
        //   - INSTALL_REFERRER is sent by the Play Store app.
        //   - MEDIA_SCANNER_STARTED/FINISHED are app-sendable media-scan
        //     broadcasts.
        //   - APPWIDGET_UPDATE (the base action) is not protected; only
        //     APPWIDGET_UPDATE_OPTIONS is.
        let must_not_contain = [
            "com.android.vending.INSTALL_REFERRER",
            "android.intent.action.MEDIA_SCANNER_STARTED",
            "android.intent.action.MEDIA_SCANNER_FINISHED",
            "android.appwidget.action.APPWIDGET_UPDATE",
        ];
        for a in must_not_contain {
            assert!(
                !PROTECTED_BROADCAST_ACTIONS.contains(&a),
                "{a} must NOT be in PROTECTED_BROADCAST_ACTIONS — it is a \
                 forgeable broadcast a third-party app can send"
            );
        }
    }

    #[test]
    fn appwidget_update_receiver_tiers_medium_not_low() {
        // An exported receiver whose only filter action is APPWIDGET_UPDATE
        // is reachable by any app (the action is not protected), so it must
        // stay Medium — not demote to Low. End-to-end pin for the fix.
        let c = Component {
            kind: ComponentKind::Receiver,
            name: ".WidgetReceiver".to_string(),
            exported: Some(true),
            intent_filters: vec![IntentFilter {
                actions: vec!["android.appwidget.action.APPWIDGET_UPDATE".to_string()],
                ..IntentFilter::default()
            }],
            ..Component::default()
        };
        assert_eq!(exported_no_perm_severity(&c), Severity::Medium);

        // Control: a receiver gated solely on a genuinely protected action
        // (BOOT_COMPLETED) still demotes to Low.
        let protected = Component {
            kind: ComponentKind::Receiver,
            name: ".BootReceiver".to_string(),
            exported: Some(true),
            intent_filters: vec![IntentFilter {
                actions: vec!["android.intent.action.BOOT_COMPLETED".to_string()],
                ..IntentFilter::default()
            }],
            ..Component::default()
        };
        assert_eq!(exported_no_perm_severity(&protected), Severity::Low);
    }
}
