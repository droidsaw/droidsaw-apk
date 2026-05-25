//! M.5 — Third-party SDK fingerprinting via ZIP entry paths.
//!
//! Most Android SDKs leave a deterministic filesystem trace inside the
//! APK: a `META-INF/services/*` ServiceLoader descriptor, a
//! `lib/<abi>/lib<name>.so`, an `assets/<sdk>/` blob, etc. Walking the
//! ZIP entry list and matching against a table of known markers gives
//! a fast, high-precision inventory of what's embedded.
//!
//! Value for recon: every SDK has its own CVE history, its own default
//! credential leaks, and its own backend (Firebase / Segment / Adjust
//! / etc). Knowing which SDKs are embedded drives pivot-tooling
//! selection downstream — same lens as M.6 backend vendors, but
//! keyed on ZIP paths instead of hostnames.
//!
//! **Scope discipline**: this module does **not** read file contents.
//! Path patterns only. If you want version strings, signatures, or
//! per-SDK config blobs, that's a follow-up session with a per-SDK
//! parser.

use std::collections::{BTreeMap, BTreeSet};

/// A detected SDK marker.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct SdkMarker {
    /// Canonical SDK name, e.g. `"Firebase Analytics"`, `"OneSignal"`.
    pub name: &'static str,
    /// Broad category (`"analytics"`, `"attribution"`, `"crash"`,
    /// `"auth"`, `"ads"`, `"push"`, `"runtime"`, `"payments"`,
    /// `"maps"`, `"database"`). Stable vocabulary so downstream
    /// filtering doesn't drift.
    pub category: &'static str,
    /// The ZIP path that tripped the match (first hit wins per SDK).
    pub evidence: String,
    /// The rule's `path_contains` substring that triggered this match.
    /// Useful for downstream consumers (e.g., version-file lookup:
    /// `META-INF/<group>_<artifact>.version` paths *contain* this value
    /// when the rule matched a `META-INF/` prefix pattern).
    pub path_contains: &'static str,
}

/// One entry in the path → SDK lookup table. A `path_contains` match
/// is a case-sensitive substring test against the ZIP entry name.
struct Rule {
    path_contains: &'static str,
    name: &'static str,
    category: &'static str,
}

/// Lookup table. Each rule matches a ZIP path substring that actually
/// exists at the archive level (not inside classes.dex). Matching is
/// case-sensitive via `str::contains`.
///
/// **What works at this layer.** Three kinds of markers show up:
///
/// 1. **`META-INF/<group>_<artifact>.version`** — Gradle plugin opt-in
///    version markers. Common for AndroidX, Kotlin coroutines, Dagger,
///    Sentry, some Firebase modules, Material. Not universal; Firebase
///    specifically may or may not emit these depending on the Gradle
///    plugin version the app built against.
/// 2. **`assets/<package>/...`** — bundled data files that ship outside
///    the DEX. AppsFlyer uses `assets/com/appsflyer/internal/`; Unity
///    ships `assets/bin/Data/`; Flutter ships `assets/flutter_assets/`.
/// 3. **`lib/<abi>/lib<name>.so`** — native libraries. Covers
///    Flutter/Hermes/React Native, Unity IL2CPP/Mono, Mapbox, Realm,
///    SQLCipher, Sentry native. Cheap and high-signal.
///
/// **What does NOT work here.** Java-only SDKs (OneSignal, Segment,
/// Amplitude, Mixpanel, Branch, Adjust when not shipping native libs)
/// compile into `classes.dex` and leave no ZIP-level trace. Their
/// fingerprints live in DEX class/string names — that's droidsaw-dex
/// + trufflehog/semgrep territory per the Phase M scope split.
const RULES: &[Rule] = &[
    // ── Cross-platform runtimes ────────────────────────────────────────
    Rule {
        path_contains: "assets/flutter_assets",
        name: "Flutter",
        category: "runtime",
    },
    Rule {
        path_contains: "libflutter.so",
        name: "Flutter",
        category: "runtime",
    },
    Rule {
        path_contains: "assets/www/cordova.js",
        name: "Cordova",
        category: "runtime",
    },
    Rule {
        path_contains: "assets/capacitor.config.json",
        name: "Capacitor",
        category: "runtime",
    },
    Rule {
        path_contains: "assets/index.android.bundle",
        name: "React Native",
        category: "runtime",
    },
    Rule {
        path_contains: "libhermes.so",
        name: "React Native (Hermes)",
        category: "runtime",
    },
    Rule {
        path_contains: "libreactnativejni.so",
        name: "React Native",
        category: "runtime",
    },
    Rule {
        path_contains: "libjsc.so",
        name: "React Native (JSC)",
        category: "runtime",
    },
    Rule {
        path_contains: "libil2cpp.so",
        name: "Unity (IL2CPP)",
        category: "runtime",
    },
    Rule {
        path_contains: "libmonosgen-2.0.so",
        name: "Unity (Mono)",
        category: "runtime",
    },
    Rule {
        path_contains: "assets/bin/Data/Managed",
        name: "Unity",
        category: "runtime",
    },
    Rule {
        path_contains: "libunity.so",
        name: "Unity",
        category: "runtime",
    },
    // ── Attribution (ship data assets) ─────────────────────────────────
    Rule {
        path_contains: "assets/com/appsflyer",
        name: "AppsFlyer",
        category: "attribution",
    },
    Rule {
        path_contains: "META-INF/com.appsflyer_af-android-sdk",
        name: "AppsFlyer",
        category: "attribution",
    },
    Rule {
        path_contains: "META-INF/com.adjust.sdk_adjust-android",
        name: "Adjust",
        category: "attribution",
    },
    Rule {
        path_contains: "META-INF/io.branch.sdk.android_library",
        name: "Branch",
        category: "attribution",
    },
    // ── Crash reporting ─────────────────────────────────────────────────
    Rule {
        path_contains: "META-INF/io.sentry_sentry-android",
        name: "Sentry",
        category: "crash",
    },
    Rule {
        path_contains: "assets/microgram/runtime/sentry",
        name: "Sentry (bundled JS)",
        category: "crash",
    },
    Rule {
        path_contains: "libsentry.so",
        name: "Sentry (native)",
        category: "crash",
    },
    Rule {
        path_contains: "META-INF/com.google.firebase_firebase-crashlytics",
        name: "Firebase Crashlytics",
        category: "crash",
    },
    Rule {
        path_contains: "libcrashlytics.so",
        name: "Firebase Crashlytics (native)",
        category: "crash",
    },
    Rule {
        path_contains: "META-INF/com.bugsnag_bugsnag-android",
        name: "Bugsnag",
        category: "crash",
    },
    Rule {
        path_contains: "libbugsnag-ndk.so",
        name: "Bugsnag (native)",
        category: "crash",
    },
    // ── Firebase (optional .version markers) ───────────────────────────
    Rule {
        path_contains: "META-INF/com.google.firebase_firebase-analytics",
        name: "Firebase Analytics",
        category: "analytics",
    },
    Rule {
        path_contains: "META-INF/com.google.firebase_firebase-messaging",
        name: "Firebase Messaging",
        category: "push",
    },
    Rule {
        path_contains: "META-INF/com.google.firebase_firebase-auth",
        name: "Firebase Auth",
        category: "auth",
    },
    Rule {
        path_contains: "META-INF/com.google.firebase_firebase-database",
        name: "Firebase Realtime DB",
        category: "database",
    },
    Rule {
        path_contains: "META-INF/com.google.firebase_firebase-firestore",
        name: "Cloud Firestore",
        category: "database",
    },
    Rule {
        path_contains: "META-INF/com.google.firebase_firebase-storage",
        name: "Firebase Storage",
        category: "storage",
    },
    Rule {
        path_contains: "META-INF/com.google.firebase_firebase-config",
        name: "Firebase Remote Config",
        category: "ops",
    },
    // ── Google Play services (version markers) ─────────────────────────
    Rule {
        path_contains: "META-INF/com.google.android.gms_play-services-maps",
        name: "Google Maps",
        category: "maps",
    },
    Rule {
        path_contains: "META-INF/com.google.android.gms_play-services-ads",
        name: "Google AdMob",
        category: "ads",
    },
    Rule {
        path_contains: "META-INF/com.google.android.gms_play-services-auth",
        name: "Google Sign-In",
        category: "auth",
    },
    Rule {
        path_contains: "META-INF/com.google.android.gms_play-services-location",
        name: "Google Location",
        category: "maps",
    },
    // ── Ads / mediation ────────────────────────────────────────────────
    Rule {
        path_contains: "META-INF/com.applovin_applovin-sdk",
        name: "AppLovin",
        category: "ads",
    },
    Rule {
        path_contains: "libapplovin_sdk.so",
        name: "AppLovin (native)",
        category: "ads",
    },
    Rule {
        path_contains: "META-INF/com.ironsource.sdk_mediationsdk",
        name: "ironSource",
        category: "ads",
    },
    Rule {
        path_contains: "libunityads.so",
        name: "Unity Ads",
        category: "ads",
    },
    Rule {
        path_contains: "libfmod.so",
        name: "FMOD (audio engine, often bundled with games)",
        category: "runtime",
    },
    // ── Payments (native-lib-shipping only) ────────────────────────────
    Rule {
        path_contains: "libstripe.so",
        name: "Stripe (native)",
        category: "payments",
    },
    Rule {
        path_contains: "META-INF/com.stripe_stripe-android",
        name: "Stripe",
        category: "payments",
    },
    Rule {
        path_contains: "META-INF/com.braintreepayments.api",
        name: "Braintree",
        category: "payments",
    },
    // ── Maps / location (native libs) ──────────────────────────────────
    Rule {
        path_contains: "libmapbox-gl.so",
        name: "Mapbox",
        category: "maps",
    },
    Rule {
        path_contains: "libmapbox-common.so",
        name: "Mapbox",
        category: "maps",
    },
    // ── Database / storage (native libs) ───────────────────────────────
    Rule {
        path_contains: "librealm-jni.so",
        name: "Realm",
        category: "database",
    },
    Rule {
        path_contains: "libsqlcipher.so",
        name: "SQLCipher",
        category: "database",
    },
    // ── Machine-learning / on-device inference ─────────────────────────
    Rule {
        path_contains: "libtensorflowlite_jni.so",
        name: "TensorFlow Lite",
        category: "ml",
    },
    Rule {
        path_contains: "libopencv_java",
        name: "OpenCV",
        category: "ml",
    },
    Rule {
        path_contains: "mlkit",
        name: "ML Kit",
        category: "ml",
    },
    // ── Push / messaging ───────────────────────────────────────────────
    Rule {
        path_contains: "META-INF/com.onesignal_OneSignal",
        name: "OneSignal",
        category: "push",
    },
    Rule {
        path_contains: "META-INF/com.urbanairship.android_urbanairship",
        name: "Airship (Urban Airship)",
        category: "push",
    },
    // ── Facebook ───────────────────────────────────────────────────────
    Rule {
        path_contains: "META-INF/com.facebook.android_facebook-login",
        name: "Facebook Login",
        category: "auth",
    },
    Rule {
        path_contains: "META-INF/com.facebook.android_facebook-core",
        name: "Facebook SDK",
        category: "analytics",
    },
];

/// Scan a list of ZIP entry paths and return the deduplicated SDK
/// inventory. First path that hits a given `(name, category)` is
/// recorded as the evidence — subsequent hits are folded.
///
/// The input can carry split-APK prefixes like `"base:lib/..."` from
/// `Apk::entries`; the matcher ignores the prefix and tests the full
/// string via `contains`.
pub fn scan_entries<I, S>(entries: I) -> Vec<SdkMarker>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut seen: BTreeSet<(&'static str, &'static str)> = BTreeSet::new();
    let mut out = Vec::new();
    for entry in entries {
        let s = entry.as_ref();
        for rule in RULES {
            if s.contains(rule.path_contains) && seen.insert((rule.name, rule.category)) {
                out.push(SdkMarker {
                    name: rule.name,
                    category: rule.category,
                    evidence: s.to_string(),
                    path_contains: rule.path_contains,
                });
            }
        }
    }
    // Stable ordering: category, then name.
    out.sort_by(|a, b| a.category.cmp(b.category).then_with(|| a.name.cmp(b.name)));
    out
}

/// Convert a [`SdkMarker`] into a `Finding` with severity `Info` and
/// `id_tag = "SDK_DETECTED"`. The `version` argument is populated from
/// a `META-INF/<group>_<artifact>.version` file when present; it is
/// `None` when absent (never invented).
///
/// Version lookup: walk `meta_inf_versions` (keyed by the full ZIP
/// entry name, e.g. `"META-INF/com.google.firebase_firebase-analytics.version"`)
/// and return the first entry whose key contains the marker's
/// `path_contains` substring. This mirrors the same substring matching
/// used in [`scan_entries`] so the lookup is consistent with detection.
pub fn to_finding(
    marker: &SdkMarker,
    meta_inf_versions: &BTreeMap<String, String>,
) -> droidsaw_common::Finding {
    // Find the matching version file entry (if any). A marker's
    // `path_contains` value like `"META-INF/com.google.firebase_firebase-analytics"`
    // is a prefix of the version file path
    // `"META-INF/com.google.firebase_firebase-analytics.version"`,
    // so `contains` will match correctly.
    let version: Option<&str> = meta_inf_versions
        .iter()
        .find(|(k, _)| k.contains(marker.path_contains))
        .map(|(_, v)| v.as_str());

    let detail = match version {
        Some(v) => format!(
            "SDK detected: {} (category: {}, version: {}, evidence: {})",
            marker.name, marker.category, v, marker.evidence
        ),
        None => format!(
            "SDK detected: {} (category: {}, evidence: {})",
            marker.name, marker.category, marker.evidence
        ),
    };

    let mut f = droidsaw_common::Finding::new(
        "SDK_DETECTED",
        droidsaw_common::Layer::Apk,
        droidsaw_common::Severity::Info,
        detail,
    );
    // Store version in `extra` for structured consumption (e.g. DB queries)
    if let Some(v) = version {
        f = f.with_extra(v.to_string());
    }
    f
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_firebase_analytics_via_version_marker() {
        let entries = [
            "classes.dex",
            "META-INF/com.google.firebase_firebase-analytics.version",
            "META-INF/com.onesignal_OneSignal.version",
            "AndroidManifest.xml",
        ];
        let inv = scan_entries(entries.iter());
        let names: Vec<&str> = inv.iter().map(|m| m.name).collect();
        assert!(names.contains(&"Firebase Analytics"));
        assert!(names.contains(&"OneSignal"));
    }

    #[test]
    fn flutter_and_rn_are_runtime_category() {
        let entries = [
            "assets/flutter_assets/AssetManifest.json",
            "assets/index.android.bundle",
        ];
        let inv = scan_entries(entries.iter());
        assert!(
            inv.iter()
                .any(|m| m.name == "Flutter" && m.category == "runtime")
        );
        assert!(
            inv.iter()
                .any(|m| m.name == "React Native" && m.category == "runtime")
        );
    }

    #[test]
    fn dedup_same_sdk_across_multiple_paths() {
        // Flutter has two markers (assets tree + libflutter.so). Both
        // firing simultaneously should still yield exactly one entry.
        let entries = [
            "assets/flutter_assets/AssetManifest.json",
            "lib/arm64-v8a/libflutter.so",
        ];
        let inv = scan_entries(entries.iter());
        let flutter_count = inv.iter().filter(|m| m.name == "Flutter").count();
        assert_eq!(flutter_count, 1);
    }

    #[test]
    fn native_lib_markers_fire_for_rn_hermes() {
        let entries = ["lib/arm64-v8a/libhermes.so", "lib/armeabi-v7a/libhermes.so"];
        let inv = scan_entries(entries.iter());
        assert!(inv.iter().any(|m| m.name == "React Native (Hermes)"));
        // Dedup: only one marker despite two ABIs shipping the lib.
        assert_eq!(
            inv.iter()
                .filter(|m| m.name == "React Native (Hermes)")
                .count(),
            1
        );
    }

    #[test]
    fn empty_input_returns_empty() {
        assert!(scan_entries(std::iter::empty::<&str>()).is_empty());
    }

    #[test]
    fn split_apk_prefix_does_not_break_matching() {
        // Apk::entries stores `<split>:<path>` for split APKs. The
        // `contains` match has to handle both forms.
        let entries = [
            "base:assets/flutter_assets/AssetManifest.json",
            "config.arm64_v8a:lib/arm64-v8a/libflutter.so",
        ];
        let inv = scan_entries(entries.iter());
        assert!(inv.iter().any(|m| m.name == "Flutter"));
    }
}
