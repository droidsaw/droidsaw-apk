//! M.1 — Firebase project extractor.
//!
//! The Firebase Gradle plugin processes `google-services.json` at build
//! time and inlines the project constants into `res/values/values.xml`
//! as string resources. By the time the APK ships, the raw JSON is
//! usually gone — what remains is a set of well-known string-resource
//! keys that we can recover via the already-parsed resource table.
//!
//! Recon value: the `firebase_database_url` and `project_id` fields
//! directly identify a Firebase project. Open-RTDB misconfiguration
//! (allowing unauthenticated read/write) is a perennial finding class;
//! surfacing the URL lets downstream probes actually check for it.
//! The API key is typically unrestricted-by-default on the web side
//! and drives its own follow-up.
//!
//! This module does **not** perform any network probe — it's a pure
//! static extractor. An external consumer decides whether to hit the
//! `firebase_database_url/.json` endpoint to check for public access.
//!
//! Keys consulted (matching the Firebase Gradle plugin's `processjson` task):
//! - `google_app_id`
//! - `gcm_defaultSenderId`
//! - `default_web_client_id`
//! - `google_api_key`
//! - `google_crash_reporting_api_key`
//! - `project_id`
//! - `firebase_database_url`
//! - `google_storage_bucket`

#![cfg_attr(
    test,
    allow(
        clippy::cast_possible_truncation,
        reason = "Test fixture synthesis (mod tests): byte-encoding hand-rolled fake resource IDs from small literal `usize` counts (`i as u32`); usize→u32 trivially lossless for these inputs."
    )
)]

use crate::resources::ResourceTable;

/// Constants extracted from a Firebase-enabled app.
///
/// All fields are `Option<String>` because an app may have only a
/// subset wired up (e.g., Auth + Crashlytics without Realtime DB).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FirebaseProject {
    /// `google_app_id` — the unique per-app identifier
    /// (`1:123456789:android:abc123`). Ties the app to a specific
    /// Firebase project instance.
    pub app_id: Option<String>,
    /// `gcm_defaultSenderId` — the GCM sender number, usually the
    /// numeric portion of `google_app_id`.
    pub sender_id: Option<String>,
    /// `project_id` — the human-readable Firebase project slug.
    pub project_id: Option<String>,
    /// `google_api_key` — the primary Firebase API key (often a
    /// Google Cloud API key with `AIza...` shape). Frequently
    /// unrestricted by default.
    pub api_key: Option<String>,
    /// `google_crash_reporting_api_key` — separate API key for
    /// Crashlytics, if distinct from `google_api_key`.
    pub crash_api_key: Option<String>,
    /// `firebase_database_url` — the Realtime DB endpoint
    /// (`https://<project>.firebaseio.com/`). Hitting `/.json` on
    /// this URL reveals public-read misconfiguration immediately.
    pub database_url: Option<String>,
    /// `google_storage_bucket` — the Firebase Storage bucket name,
    /// usually `<project>.appspot.com`.
    pub storage_bucket: Option<String>,
    /// `default_web_client_id` — the OAuth web client used for
    /// Google Sign-In flows.
    pub default_web_client_id: Option<String>,
}

impl FirebaseProject {
    /// Extract a `FirebaseProject` from a resource table. Returns
    /// `None` when no Firebase-related keys are present — callers
    /// should treat that as "this APK doesn't use Firebase."
    pub fn from_resources(resources: &ResourceTable) -> Option<Self> {
        let mut project = FirebaseProject::default();
        let mut any = false;

        for (field, key) in [
            (&mut project.app_id, "google_app_id"),
            (&mut project.sender_id, "gcm_defaultSenderId"),
            (&mut project.project_id, "project_id"),
            (&mut project.api_key, "google_api_key"),
            (&mut project.crash_api_key, "google_crash_reporting_api_key"),
            (&mut project.database_url, "firebase_database_url"),
            (&mut project.storage_bucket, "google_storage_bucket"),
            (&mut project.default_web_client_id, "default_web_client_id"),
        ] {
            if let Some(value) = resources.find_string_by_key(key) {
                *field = Some(value.to_string());
                any = true;
            }
        }

        if any { Some(project) } else { None }
    }

    /// Whether this project includes a Realtime Database endpoint.
    /// Used to gate `FIREBASE_RTDB_CONFIGURED` severity escalation
    /// and downstream probe generation.
    pub fn has_realtime_database(&self) -> bool {
        self.database_url.as_ref().is_some_and(|u| !u.is_empty())
    }

    /// Produce a short human-readable summary for finding details.
    pub fn summary(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        if let Some(p) = &self.project_id {
            parts.push(format!("project={}", p));
        }
        if let Some(d) = &self.database_url {
            parts.push(format!("rtdb={}", d));
        }
        if let Some(b) = &self.storage_bucket {
            parts.push(format!("bucket={}", b));
        }
        if self.api_key.is_some() {
            parts.push("api_key=present".into());
        }
        parts.join(" ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resources::{ResTableConfig, ResourceEntry, ResourceValue};

    fn make_table(pairs: &[(&str, &str)]) -> ResourceTable {
        let mut table = ResourceTable::default();
        for (i, (key, val)) in pairs.iter().enumerate() {
            let entry = ResourceEntry {
                key: (*key).to_string(),
                values: vec![(
                    ResTableConfig::default(),
                    ResourceValue::String((*val).to_string()),
                )],
            };
            // Synthetic IDs — real values don't matter for the
            // key-based lookup we test here.
            table.insert(0x7f100000 + i as u32, entry);
        }
        table
    }

    #[test]
    fn extracts_full_firebase_config() {
        let table = make_table(&[
            ("google_app_id", "1:123456789012:android:abc"),
            ("gcm_defaultSenderId", "123456789012"),
            ("project_id", "my-firebase-app"),
            ("google_api_key", "AIzaSyDSYNTHETICkeyXXXXXXXXXXXXXXXXXXXX"),
            (
                "firebase_database_url",
                "https://my-firebase-app.firebaseio.com",
            ),
            ("google_storage_bucket", "my-firebase-app.appspot.com"),
        ]);
        let project =
            FirebaseProject::from_resources(&table).expect("firebase config should be found");
        assert_eq!(project.project_id.as_deref(), Some("my-firebase-app"));
        assert_eq!(
            project.app_id.as_deref(),
            Some("1:123456789012:android:abc")
        );
        assert_eq!(
            project.database_url.as_deref(),
            Some("https://my-firebase-app.firebaseio.com")
        );
        assert!(project.has_realtime_database());
        let summary = project.summary();
        assert!(summary.contains("my-firebase-app"));
        assert!(summary.contains("rtdb=https://"));
        assert!(summary.contains("api_key=present"));
    }

    #[test]
    fn returns_none_when_no_firebase_keys() {
        let table = make_table(&[("app_name", "My App"), ("some_other_key", "value")]);
        assert!(FirebaseProject::from_resources(&table).is_none());
    }

    #[test]
    fn partial_firebase_config_still_returns_some() {
        // App that only uses Firebase Auth + Crashlytics (no RTDB).
        let table = make_table(&[
            ("google_app_id", "1:111:android:xyz"),
            ("project_id", "auth-only"),
            ("google_api_key", "AIzaSyDSYNTHETIC1234567890ABCDEFGHIJKLM"),
        ]);
        let project = FirebaseProject::from_resources(&table).expect("partial still qualifies");
        assert_eq!(project.project_id.as_deref(), Some("auth-only"));
        assert!(!project.has_realtime_database());
    }
}
