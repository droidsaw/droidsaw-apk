//! SBOM Stream A — AndroidManifest `<meta-data>` SDK version + identifier
//! extraction.
//!
//! Production-typical convention: ~50% of Android SDKs ship a
//! `META-INF/<group>_<artifact>.version` file. The other ~50% surface SDK
//! identity through `<meta-data>` tags on `<application>` or per-component,
//! often as `@integer/...` or `@string/...` references that resolve through
//! the merged ARSC resource table.
//!
//! This module owns the curated `(meta_data_key, group_artifact)` lookup
//! plus the value-resolution path. Output is a `BTreeMap<group_artifact,
//! version_string>` consumed by the top-binary SBOM emit code; entries
//! whose resolved value is not a version (API keys, app IDs, DSNs) are
//! routed through [`ResolvedIdentifier`] instead so they do not poison
//! `component.version` for downstream OSV-Scanner matching.
//!
//! Sibling to [`crate::sdk_inventory`] (ZIP-path fingerprints, no content
//! read). This module reads already-parsed [`crate::manifest::Manifest`]
//! and [`crate::resources::ResourceTable`] surfaces — no new
//! untrusted-byte input is introduced.

use std::collections::BTreeMap;

use crate::manifest::{Manifest, MetaData};
use crate::resources::{ResourceTable, ResourceValue};

/// Integer-packing scheme for `@integer/...`-typed meta-data values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntegerPacking {
    /// Google Play Services convention: `MMNNNPPP` decimal packing where
    /// `MM` is major, `NNN` is minor, `PPP` is patch. Example:
    /// `22890000` → `"22.89.0"`. The trailing two zeros are a build-tag
    /// field reserved by AOSP and stripped.
    PlayServices,
}

/// Classification of a resolved meta-data value.
///
/// The curated table flags each rule so the SBOM emit code knows whether
/// to populate `component.version` (semver-shaped data) or just attach the
/// resolved value as `evidence.identity.methods[].value` (API keys, app
/// IDs, DSNs — useful for analyst review but a downstream poisoner for
/// `purl@version`-keyed vuln matchers).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetaDataValueKind {
    /// Resolved value IS a version string. Populates `component.version`.
    Version,
    /// Resolved value is an SDK identifier (API key, app ID, token, DSN).
    /// Populates `component.evidence.identity.methods[]` but NOT `version`.
    Identifier,
}

/// One curated AndroidManifest `<meta-data>` lookup rule.
#[derive(Debug, Clone, Copy)]
pub struct MetaDataEntry {
    /// The `android:name` of the `<meta-data>` tag to match exactly.
    pub meta_data_key: &'static str,
    /// Canonical Maven-style `"group:artifact"` this key identifies. Used
    /// as the lookup key into the resolved-versions map and (downstream)
    /// as the basis for `pkg:maven/<group>/<artifact>` purl emission.
    pub group_artifact: &'static str,
    /// Opportunistic CPE 2.3 `(vendor, product)` tuple. Emitted as
    /// `cpe:2.3:a:<vendor>:<product>:` (no version segment — the SBOM
    /// component builder appends `<version>:*:*:*:*:*:*:*` when a version
    /// is known). `None` when vendor/product mapping is ambiguous; prefer purl
    /// primary and CPE only when trivially derivable.
    pub cpe_vendor_product: Option<(&'static str, &'static str)>,
    /// Packing scheme for integer-typed resolved values. `None` when the
    /// value is a plain string. Hard-coded —
    /// generalize when a second packing convention surfaces.
    pub integer_packing: Option<IntegerPacking>,
    /// Whether the resolved value is a version (populates
    /// `component.version`) or an identifier (evidence only).
    pub value_kind: MetaDataValueKind,
}

/// Curated SDK-identifying `<meta-data>` table. Each row maps one
/// `android:name` to a canonical group:artifact + (optional) CPE +
/// classification of what the resolved value represents.
///
/// **Coverage gauge.** ≥20 rows per acceptance gate. Distinct
/// `group_artifact` count is the meaningful metric (single
/// `com.google.android.gms.version` meta-data key produces multiple Play
/// Services module rows because the shared integer covers the whole
/// suite).
pub const METADATA_RULES: &[MetaDataEntry] = &[
    // ── Google Play Services ── shared MMNNNPPP integer, one key, many modules
    MetaDataEntry {
        meta_data_key: "com.google.android.gms.version",
        group_artifact: "com.google.android.gms:play-services-base",
        cpe_vendor_product: Some(("google", "play_services")),
        integer_packing: Some(IntegerPacking::PlayServices),
        value_kind: MetaDataValueKind::Version,
    },
    MetaDataEntry {
        meta_data_key: "com.google.android.gms.version",
        group_artifact: "com.google.android.gms:play-services-maps",
        cpe_vendor_product: None,
        integer_packing: Some(IntegerPacking::PlayServices),
        value_kind: MetaDataValueKind::Version,
    },
    MetaDataEntry {
        meta_data_key: "com.google.android.gms.version",
        group_artifact: "com.google.android.gms:play-services-ads",
        cpe_vendor_product: None,
        integer_packing: Some(IntegerPacking::PlayServices),
        value_kind: MetaDataValueKind::Version,
    },
    MetaDataEntry {
        meta_data_key: "com.google.android.gms.version",
        group_artifact: "com.google.android.gms:play-services-auth",
        cpe_vendor_product: None,
        integer_packing: Some(IntegerPacking::PlayServices),
        value_kind: MetaDataValueKind::Version,
    },
    MetaDataEntry {
        meta_data_key: "com.google.android.gms.version",
        group_artifact: "com.google.android.gms:play-services-location",
        cpe_vendor_product: None,
        integer_packing: Some(IntegerPacking::PlayServices),
        value_kind: MetaDataValueKind::Version,
    },
    MetaDataEntry {
        meta_data_key: "com.google.android.gms.version",
        group_artifact: "com.google.android.gms:play-services-tasks",
        cpe_vendor_product: None,
        integer_packing: Some(IntegerPacking::PlayServices),
        value_kind: MetaDataValueKind::Version,
    },
    // ── Firebase ── app-ID / API-key meta-data (presence detect, not version)
    MetaDataEntry {
        meta_data_key: "google_app_id",
        group_artifact: "com.google.firebase:firebase-common",
        cpe_vendor_product: Some(("google", "firebase")),
        integer_packing: None,
        value_kind: MetaDataValueKind::Identifier,
    },
    MetaDataEntry {
        meta_data_key: "google_api_key",
        group_artifact: "com.google.firebase:firebase-common",
        cpe_vendor_product: None,
        integer_packing: None,
        value_kind: MetaDataValueKind::Identifier,
    },
    MetaDataEntry {
        meta_data_key: "firebase_messaging_auto_init_enabled",
        group_artifact: "com.google.firebase:firebase-messaging",
        cpe_vendor_product: None,
        integer_packing: None,
        value_kind: MetaDataValueKind::Identifier,
    },
    MetaDataEntry {
        meta_data_key: "firebase_analytics_collection_deactivated",
        group_artifact: "com.google.firebase:firebase-analytics",
        cpe_vendor_product: None,
        integer_packing: None,
        value_kind: MetaDataValueKind::Identifier,
    },
    // ── Crashlytics ── build_id is a per-build UUID, not a release
    // version; classified as Identifier so it does not flow into
    // component.version (which would poison OSV-Scanner's
    // purl@version index with build-unique UUIDs).
    MetaDataEntry {
        meta_data_key: "com.crashlytics.android.build_id",
        group_artifact: "com.google.firebase:firebase-crashlytics",
        cpe_vendor_product: None,
        integer_packing: None,
        value_kind: MetaDataValueKind::Identifier,
    },
    MetaDataEntry {
        meta_data_key: "io.fabric.ApiKey",
        group_artifact: "io.fabric.sdk.android:fabric",
        cpe_vendor_product: None,
        integer_packing: None,
        value_kind: MetaDataValueKind::Identifier,
    },
    // ── Facebook ──
    MetaDataEntry {
        meta_data_key: "com.facebook.sdk.ApplicationId",
        group_artifact: "com.facebook.android:facebook-core",
        cpe_vendor_product: Some(("facebook", "facebook_sdk_for_android")),
        integer_packing: None,
        value_kind: MetaDataValueKind::Identifier,
    },
    MetaDataEntry {
        meta_data_key: "com.facebook.sdk.ClientToken",
        group_artifact: "com.facebook.android:facebook-core",
        cpe_vendor_product: None,
        integer_packing: None,
        value_kind: MetaDataValueKind::Identifier,
    },
    // ── AppLovin / MAX ──
    MetaDataEntry {
        meta_data_key: "applovin.sdk.key",
        group_artifact: "com.applovin:applovin-sdk",
        cpe_vendor_product: Some(("applovin", "applovin_sdk")),
        integer_packing: None,
        value_kind: MetaDataValueKind::Identifier,
    },
    // ── ironSource ──
    MetaDataEntry {
        meta_data_key: "com.ironsource.mediationsdk.AppKey",
        group_artifact: "com.ironsource.sdk:mediationsdk",
        cpe_vendor_product: None,
        integer_packing: None,
        value_kind: MetaDataValueKind::Identifier,
    },
    // ── AppsFlyer ──
    MetaDataEntry {
        meta_data_key: "AppsFlyerDevKey",
        group_artifact: "com.appsflyer:af-android-sdk",
        cpe_vendor_product: Some(("appsflyer", "appsflyer_sdk")),
        integer_packing: None,
        value_kind: MetaDataValueKind::Identifier,
    },
    // ── Adjust ──
    MetaDataEntry {
        meta_data_key: "com.adjust.sdk.AppToken",
        group_artifact: "com.adjust.sdk:adjust-android",
        cpe_vendor_product: None,
        integer_packing: None,
        value_kind: MetaDataValueKind::Identifier,
    },
    // ── Branch ──
    MetaDataEntry {
        meta_data_key: "io.branch.sdk.BranchKey",
        group_artifact: "io.branch.sdk.android:library",
        cpe_vendor_product: None,
        integer_packing: None,
        value_kind: MetaDataValueKind::Identifier,
    },
    // ── Sentry ──
    MetaDataEntry {
        meta_data_key: "io.sentry.dsn",
        group_artifact: "io.sentry:sentry-android",
        cpe_vendor_product: Some(("sentry", "sentry")),
        integer_packing: None,
        value_kind: MetaDataValueKind::Identifier,
    },
    // ── Bugsnag ──
    MetaDataEntry {
        meta_data_key: "com.bugsnag.android.API_KEY",
        group_artifact: "com.bugsnag:bugsnag-android",
        cpe_vendor_product: Some(("bugsnag", "bugsnag")),
        integer_packing: None,
        value_kind: MetaDataValueKind::Identifier,
    },
    // ── OneSignal ──
    MetaDataEntry {
        meta_data_key: "onesignal_app_id",
        group_artifact: "com.onesignal:OneSignal",
        cpe_vendor_product: Some(("onesignal", "onesignal_sdk")),
        integer_packing: None,
        value_kind: MetaDataValueKind::Identifier,
    },
    MetaDataEntry {
        meta_data_key: "onesignal_google_project_number",
        group_artifact: "com.onesignal:OneSignal",
        cpe_vendor_product: None,
        integer_packing: None,
        value_kind: MetaDataValueKind::Identifier,
    },
    // ── Airship (Urban Airship) ──
    MetaDataEntry {
        meta_data_key: "com.urbanairship.autopilot",
        group_artifact: "com.urbanairship.android:urbanairship-core",
        cpe_vendor_product: None,
        integer_packing: None,
        value_kind: MetaDataValueKind::Identifier,
    },
    // ── Stripe ──
    MetaDataEntry {
        meta_data_key: "com.stripe.android.PUBLISHABLE_KEY",
        group_artifact: "com.stripe:stripe-android",
        cpe_vendor_product: Some(("stripe", "stripe_android_sdk")),
        integer_packing: None,
        value_kind: MetaDataValueKind::Identifier,
    },
    // ── Braintree ──
    MetaDataEntry {
        meta_data_key: "com.braintreepayments.api.ApiTokenizationKey",
        group_artifact: "com.braintreepayments.api:braintree",
        cpe_vendor_product: None,
        integer_packing: None,
        value_kind: MetaDataValueKind::Identifier,
    },
];

/// A meta-data resolution result, classified by `MetaDataValueKind` at the source
/// rule.
///
/// `Version` entries flow to `component.version` in the SBOM emit;
/// `Identifier` entries flow to `component.evidence.identity.methods[]`
/// only — never to `version`, to avoid poisoning OSV-Scanner's
/// `purl@version` match index with API keys / app IDs / DSNs.
#[derive(Debug, Clone)]
pub struct ResolvedValue {
    /// The original rule that matched.
    pub group_artifact: String,
    /// CPE template `cpe:2.3:a:<vendor>:<product>:` (no version segment;
    /// callers append the version field + the trailing
    /// `:*:*:*:*:*:*:*` per CPE 2.3 grammar). `None` when the rule did
    /// not carry an unambiguous vendor/product mapping.
    pub cpe_template: Option<String>,
    /// The resolved string value (either the literal `android:value` or
    /// the result of looking the `@0x...` reference up through the merged
    /// ARSC table). For integer-packed rules, this is the decoded dotted
    /// form (`22890000` → `"22.89.0"`).
    pub value: String,
    /// Whether the resolved value is a version (populates
    /// `component.version`) or an identifier (evidence only).
    pub value_kind: MetaDataValueKind,
    /// The `<meta-data android:name=...>` tag whose resolution produced
    /// this entry. Used by the SBOM emit to populate the
    /// `evidence.identity.methods[].value` field.
    pub meta_data_key: String,
}

/// Decode a Play Services-packed integer into a dotted version string.
///
/// AOSP has shipped two distinct decimal-packing layouts over time;
/// the layout is keyed off the major version:
///
/// * **Legacy (pre-15.x): `MMmPPPNN`** — `MM` major, `m` 1-digit minor,
///   `PP` 2-digit patch, `NNN` build tag. Examples:
///   * `12451000` → `"12.4.51"` (Play Services 12.4.51)
///   * `11800000` → `"11.8.0"`
///
/// * **Modern (15.x+): `MMmmPBBBBB`** — `MM` major, `mm` 2-digit minor,
///   `P` 1-digit patch, `BBBB` build tag. Examples:
///   * `22890000` → `"22.89.0"` (Play Services 22.89.0)
///   * `21030000` → `"21.3.0"`
///   * `17000000` → `"17.0.0"`
///
/// The 15_000_000 threshold is empirical: every real Play Services
/// release ≥ 15.0.0 packs with the modern layout, and every release
/// < 15.0.0 packs with the legacy layout. Versions exactly at the
/// boundary (multiples of 1_000_000) decode identically under both
/// layouts.
///
/// All-integer arithmetic with explicit modular reduction — adversarial
/// input (e.g. `u32::MAX`) renders as the modular decomposition without
/// panicking. Values outside the documented windows still produce a
/// usable dotted-form string for downstream consumers.
#[must_use]
pub fn decode_play_services_version(packed: u32) -> String {
    let major = packed / 1_000_000;
    if packed < 15_000_000 {
        // Legacy MMmPPPNN layout (Play Services < 15.0.0).
        let minor = (packed / 100_000) % 10;
        let patch = (packed / 1_000) % 100;
        format!("{major}.{minor}.{patch}")
    } else {
        // Modern MMmmPBBBBB layout (Play Services ≥ 15.0.0).
        let minor = (packed / 10_000) % 100;
        let patch = (packed / 1_000) % 10;
        format!("{major}.{minor}.{patch}")
    }
}

/// Parse the `@0x<8-hex>` reference form produced by AXML compilation
/// into a u32 resource ID. Returns `None` for malformed prefixes or
/// non-hex digits — bounds-clean, no panic on adversarial input.
fn parse_axml_resource_ref(raw: &str) -> Option<u32> {
    let hex = raw.strip_prefix("@0x")?;
    u32::from_str_radix(hex, 16).ok()
}

/// Resolve a meta-data raw value (literal or `@0x...` reference) through
/// the merged ARSC table, applying integer-packing decode when the rule
/// flags one.
///
/// Returns `None` when:
/// * the raw value is an `@0x...` reference and the table has no matching
///   entry (honest-absence per brief — never fabricate);
/// * the entry resolves to a `Bag` or `Other` value type (not a scalar);
/// * the entry resolves to a `Reference` chain longer than 8 hops (the
///   bound `ResourceTable::resolve_value` already enforces — we trust it);
/// * `integer_packing` is set but the resolved value is not an integer.
fn resolve_meta_data_value(
    table: &ResourceTable,
    raw: &str,
    packing: Option<IntegerPacking>,
) -> Option<String> {
    // Literal (non-reference) value — pass through directly.
    let Some(res_id) = parse_axml_resource_ref(raw) else {
        return if raw.is_empty() { None } else { Some(raw.to_owned()) };
    };

    let entry = table.get(res_id)?;
    let value = entry.best_value()?;

    match value {
        ResourceValue::Integer(n) => match packing {
            Some(IntegerPacking::PlayServices) => Some(decode_play_services_version(*n)),
            None => Some(n.to_string()),
        },
        ResourceValue::String(s) => Some(s.clone()),
        ResourceValue::Reference(_) => {
            // Follow the reference chain through resolve_value (which
            // bounds-checks recursion at depth 8). resolve_value returns
            // strings only — integer-packed rules that reach this arm
            // lose their packing semantics, which is honest: a meta-data
            // that ALIASES via @reference to a string entry was never
            // a packed integer to begin with.
            table.resolve_value(res_id).map(str::to_owned)
        }
        ResourceValue::Boolean(_) | ResourceValue::Bag(_) | ResourceValue::Other(_, _) => None,
    }
}

/// Walk a `Manifest`'s application + per-component `<meta-data>` tags
/// against the curated table. Returns the deduplicated list of resolved
/// entries — one per `(meta_data_key, group_artifact)` pair, keyed by
/// the rule's `group_artifact`.
///
/// Resolution preference: `android:value` is consulted first; falls back
/// to `android:resource` when value is absent (handles the two
/// AndroidManifest variants for typed-data attributes).
///
/// Honest-absence: rules whose key is present in the manifest but whose
/// resolved value is `None` (e.g. `@0xdeadbeef` reference into a table
/// that lacks that ID) do NOT appear in the output map. Downstream
/// consumers see absence, never fabrication.
#[must_use]
pub fn extract_meta_data_versions(
    manifest: &Manifest,
    resources: &ResourceTable,
) -> BTreeMap<String, ResolvedValue> {
    let mut out: BTreeMap<String, ResolvedValue> = BTreeMap::new();

    let mut walk = |md: &MetaData| {
        for rule in METADATA_RULES {
            if rule.meta_data_key != md.name {
                continue;
            }
            // Prefer android:value; fall back to android:resource.
            let raw = match (md.value.as_deref(), md.resource.as_deref()) {
                (Some(v), _) if !v.is_empty() => v,
                (_, Some(r)) if !r.is_empty() => r,
                _ => continue,
            };
            let Some(value) = resolve_meta_data_value(resources, raw, rule.integer_packing) else {
                continue;
            };
            let cpe_template = rule
                .cpe_vendor_product
                .map(|(vendor, product)| format!("cpe:2.3:a:{vendor}:{product}:"));
            out.entry(rule.group_artifact.to_owned()).or_insert(ResolvedValue {
                group_artifact: rule.group_artifact.to_owned(),
                cpe_template,
                value: value.clone(),
                value_kind: rule.value_kind,
                meta_data_key: md.name.clone(),
            });
        }
    };

    for md in &manifest.application_meta_data {
        walk(md);
    }
    for component in &manifest.components {
        for md in &component.meta_data {
            walk(md);
        }
    }

    out
}

/// Look up the curated rule for a given canonical `"group:artifact"`.
///
/// Returns the first matching [`MetaDataEntry`] from
/// [`METADATA_RULES`]. The SBOM emit code uses this to recover the rule's
/// CPE template + originating `meta_data_key` after consulting the flat
/// `Apk::manifest_meta_data_versions` map. O(N) over the table (≤30 rows
/// — well within a single cache line iteration).
#[must_use]
pub fn rule_for_group_artifact(group_artifact: &str) -> Option<&'static MetaDataEntry> {
    METADATA_RULES.iter().find(|r| r.group_artifact == group_artifact)
}

/// Project [`extract_meta_data_versions`] to the flat `group_artifact ->
/// version_string` map stored on `Apk::manifest_meta_data_versions`.
///
/// Only [`MetaDataValueKind::Version`]-flagged rules contribute to this map —
/// identifier-class entries (API keys, app IDs, DSNs) are accessible
/// through [`extract_meta_data_versions`] but excluded here so that
/// `component.version` consumers (OSV-Scanner, Grype) only see semver-
/// shaped data.
#[must_use]
pub fn project_to_version_map(
    resolved: &BTreeMap<String, ResolvedValue>,
) -> BTreeMap<String, String> {
    resolved
        .iter()
        .filter(|(_, rv)| rv.value_kind == MetaDataValueKind::Version)
        .map(|(k, rv)| (k.clone(), rv.value.clone()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{Component, ComponentKind};
    use crate::resources::{ResourceEntry, ResourceValue};

    // ── Integer-packing decoder ────────────────────────────────────────

    #[test]
    fn play_services_decoder_handles_aosp_canonical_values() {
        // Modern layout (≥ 15.0.0) — values seen on current Play Services.
        assert_eq!(decode_play_services_version(22_890_000), "22.89.0");
        assert_eq!(decode_play_services_version(21_030_000), "21.3.0");
        assert_eq!(decode_play_services_version(17_000_000), "17.0.0");
    }

    #[test]
    fn play_services_decoder_handles_legacy_pre_15_layout() {
        // Legacy MMmPPPNN layout — values < 15_000_000 use single-digit
        // minor + two-digit patch packing. Surfaced by the F-Droid
        // corpus sweep against an older client-library version.
        assert_eq!(decode_play_services_version(12_451_000), "12.4.51");
        assert_eq!(decode_play_services_version(11_800_000), "11.8.0");
        assert_eq!(decode_play_services_version(9_877_000), "9.8.77");
    }

    #[test]
    fn play_services_decoder_layout_boundary_is_consistent() {
        // At exact major-version boundaries (multiples of 1_000_000)
        // both layouts produce identical output, so the cutoff at
        // 15_000_000 introduces no discontinuity for clean major
        // releases.
        assert_eq!(decode_play_services_version(14_000_000), "14.0.0");
        assert_eq!(decode_play_services_version(15_000_000), "15.0.0");
    }

    #[test]
    fn play_services_decoder_saturates_on_extreme_inputs() {
        // No panic on adversarial input; modular decomposition stays sane.
        let decoded = decode_play_services_version(u32::MAX);
        assert!(decoded.contains('.'));
        // Zero is decoded as 0.0.0 — represents an uninitialized / stub
        // value rather than a real Play Services version.
        assert_eq!(decode_play_services_version(0), "0.0.0");
    }

    #[test]
    fn parse_axml_ref_rejects_non_reference_strings() {
        assert_eq!(parse_axml_resource_ref("hello"), None);
        assert_eq!(parse_axml_resource_ref("@string/foo"), None);
        assert_eq!(parse_axml_resource_ref("@0xZZZZZZZZ"), None);
        assert_eq!(parse_axml_resource_ref("@0x"), None);
        assert_eq!(parse_axml_resource_ref("@0x7f0a0001"), Some(0x7f0a0001));
    }

    // ── Resource resolution ─────────────────────────────────────────────

    fn table_with(entries: &[(u32, &str, ResourceValue)]) -> ResourceTable {
        let mut t = ResourceTable::default();
        for (id, key, val) in entries {
            t.insert(
                *id,
                ResourceEntry {
                    key: (*key).to_owned(),
                    values: vec![(Default::default(), val.clone())],
                },
            );
        }
        t
    }

    #[test]
    fn resolve_passes_through_literal_strings() {
        let t = ResourceTable::default();
        assert_eq!(
            resolve_meta_data_value(&t, "ca-app-pub-1234~5678", None).as_deref(),
            Some("ca-app-pub-1234~5678"),
        );
    }

    #[test]
    fn resolve_play_services_integer_via_reference() {
        let t = table_with(&[(
            0x7f0a0001,
            "integer/google_play_services_version",
            ResourceValue::Integer(22_890_000),
        )]);
        assert_eq!(
            resolve_meta_data_value(&t, "@0x7f0a0001", Some(IntegerPacking::PlayServices))
                .as_deref(),
            Some("22.89.0"),
        );
    }

    #[test]
    fn resolve_integer_without_packing_renders_decimal() {
        let t = table_with(&[(
            0x7f0a0002,
            "integer/some_count",
            ResourceValue::Integer(42),
        )]);
        assert_eq!(
            resolve_meta_data_value(&t, "@0x7f0a0002", None).as_deref(),
            Some("42"),
        );
    }

    #[test]
    fn resolve_string_via_reference() {
        let t = table_with(&[(
            0x7f110001,
            "string/sentry_dsn",
            ResourceValue::String("https://abc@sentry.io/123".to_owned()),
        )]);
        assert_eq!(
            resolve_meta_data_value(&t, "@0x7f110001", None).as_deref(),
            Some("https://abc@sentry.io/123"),
        );
    }

    #[test]
    fn resolve_returns_none_on_missing_id() {
        let t = ResourceTable::default();
        assert_eq!(resolve_meta_data_value(&t, "@0xdeadbeef", None), None);
    }

    #[test]
    fn resolve_returns_none_on_empty_input() {
        let t = ResourceTable::default();
        assert_eq!(resolve_meta_data_value(&t, "", None), None);
    }

    // ── Walk + extraction ───────────────────────────────────────────────

    fn manifest_with_application_meta(entries: Vec<MetaData>) -> Manifest {
        Manifest {
            application_meta_data: entries,
            ..Manifest::default()
        }
    }

    #[test]
    fn play_services_extracted_with_packed_integer_resolution() {
        let manifest = manifest_with_application_meta(vec![MetaData {
            name: "com.google.android.gms.version".to_owned(),
            value: Some("@0x7f0a0001".to_owned()),
            resource: None,
        }]);
        let table = table_with(&[(
            0x7f0a0001,
            "integer/google_play_services_version",
            ResourceValue::Integer(22_890_000),
        )]);
        let out = extract_meta_data_versions(&manifest, &table);
        let base = out
            .get("com.google.android.gms:play-services-base")
            .expect("base entry");
        assert_eq!(base.value, "22.89.0");
        assert_eq!(base.value_kind, MetaDataValueKind::Version);
        assert_eq!(
            base.cpe_template.as_deref(),
            Some("cpe:2.3:a:google:play_services:"),
        );
        // Same key fans out to every Play Services module row.
        assert!(out.contains_key("com.google.android.gms:play-services-maps"));
        assert!(out.contains_key("com.google.android.gms:play-services-ads"));
    }

    #[test]
    fn identifier_class_keys_classified_correctly() {
        let manifest = manifest_with_application_meta(vec![MetaData {
            name: "com.facebook.sdk.ApplicationId".to_owned(),
            value: Some("12345678".to_owned()),
            resource: None,
        }]);
        let out = extract_meta_data_versions(&manifest, &ResourceTable::default());
        let fb = out
            .get("com.facebook.android:facebook-core")
            .expect("facebook entry");
        assert_eq!(fb.value_kind, MetaDataValueKind::Identifier);
        assert_eq!(fb.value, "12345678");
    }

    #[test]
    fn version_map_projection_excludes_identifiers() {
        let mut resolved = BTreeMap::new();
        resolved.insert(
            "com.facebook.android:facebook-core".to_owned(),
            ResolvedValue {
                group_artifact: "com.facebook.android:facebook-core".to_owned(),
                cpe_template: None,
                value: "12345678".to_owned(),
                value_kind: MetaDataValueKind::Identifier,
                meta_data_key: "com.facebook.sdk.ApplicationId".to_owned(),
            },
        );
        resolved.insert(
            "com.google.android.gms:play-services-base".to_owned(),
            ResolvedValue {
                group_artifact: "com.google.android.gms:play-services-base".to_owned(),
                cpe_template: None,
                value: "22.89.0".to_owned(),
                value_kind: MetaDataValueKind::Version,
                meta_data_key: "com.google.android.gms.version".to_owned(),
            },
        );
        let versions = project_to_version_map(&resolved);
        assert_eq!(versions.len(), 1);
        assert_eq!(
            versions.get("com.google.android.gms:play-services-base").map(String::as_str),
            Some("22.89.0"),
        );
        assert!(!versions.contains_key("com.facebook.android:facebook-core"));
    }

    #[test]
    fn per_component_meta_data_also_walked() {
        let mut comp = Component {
            kind: ComponentKind::Service,
            name: "com.example.FCMService".to_owned(),
            ..Component::default()
        };
        comp.meta_data.push(MetaData {
            name: "firebase_messaging_auto_init_enabled".to_owned(),
            value: Some("false".to_owned()),
            resource: None,
        });
        let mut manifest = Manifest::default();
        manifest.components.push(comp);

        let out = extract_meta_data_versions(&manifest, &ResourceTable::default());
        assert!(out.contains_key("com.google.firebase:firebase-messaging"));
    }

    #[test]
    fn missing_reference_does_not_fabricate() {
        let manifest = manifest_with_application_meta(vec![MetaData {
            name: "com.google.android.gms.version".to_owned(),
            value: Some("@0xdeadbeef".to_owned()),
            resource: None,
        }]);
        let out = extract_meta_data_versions(&manifest, &ResourceTable::default());
        assert!(out.is_empty(), "absent reference must produce no entry");
    }

    #[test]
    fn unknown_meta_data_key_ignored() {
        let manifest = manifest_with_application_meta(vec![MetaData {
            name: "com.example.random.key".to_owned(),
            value: Some("value".to_owned()),
            resource: None,
        }]);
        let out = extract_meta_data_versions(&manifest, &ResourceTable::default());
        assert!(out.is_empty());
    }

    #[test]
    fn android_resource_attribute_used_when_value_absent() {
        let manifest = manifest_with_application_meta(vec![MetaData {
            name: "com.google.android.gms.version".to_owned(),
            value: None,
            resource: Some("@0x7f0a0001".to_owned()),
        }]);
        let table = table_with(&[(
            0x7f0a0001,
            "integer/google_play_services_version",
            ResourceValue::Integer(17_000_000),
        )]);
        let out = extract_meta_data_versions(&manifest, &table);
        assert_eq!(
            out.get("com.google.android.gms:play-services-base").map(|r| r.value.as_str()),
            Some("17.0.0"),
        );
    }

    #[test]
    fn curated_table_has_at_least_twenty_entries() {
        // Acceptance gate: ≥20 rows in the curated table covering the
        // SDK families in the curated table.
        assert!(
            METADATA_RULES.len() >= 20,
            "curated table must have ≥20 entries; got {}",
            METADATA_RULES.len(),
        );
    }

    #[test]
    fn curated_table_covers_required_sdk_families() {
        // Each family from the acceptance gate must appear at least once.
        let group_artifacts: Vec<&str> =
            METADATA_RULES.iter().map(|r| r.group_artifact).collect();
        for required in &[
            "play-services",
            "firebase",
            "facebook",
            "applovin",
            "ironsource",
            "appsflyer",
            "adjust",
            "branch",
            "sentry",
            "bugsnag",
            "OneSignal",
            "urbanairship",
            "stripe",
            "braintree",
            "crashlytics",
            "fabric",
        ] {
            assert!(
                group_artifacts.iter().any(|ga| ga.contains(required)),
                "curated table must cover {required}; got entries: {group_artifacts:?}",
            );
        }
    }
}
