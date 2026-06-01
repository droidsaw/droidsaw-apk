//! Manifest application/component-class vendor-fingerprint wiring.
//!
//! `apk_layer_fingerprints` decodes the manifest and matches the
//! `<application android:name>` FQCN plus every declared component
//! class against the application-class fingerprint table by exact
//! equality. A hit attributes the vendor on
//! `ManifestObfuscationFlags::application_class_is_vendor_runtime`.
//!
//! Cases:
//!   (a) `<application android:name="...ApiGuard3...">` → AkamaiApiGuard3
//!   (b) `<application android:name="...ZDefend...">`   → ZimperiumMaps
//!   (c) component (service) named `com.secneo.apkwrapper.AW` →
//!       Bangcle (proves component-name matching, not just app@name)
//!   (d) clean manifest (com.example.* throughout) → None (no FP)
//!   (e) manifest fails to decode (garbage AXML) → None, no panic
//!
//! The vendor shielding-class FQCNs below are the detector's
//! functional fingerprint data (they are what the table matches), not
//! third-party application names.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap,
    reason = "Test fixture synthesis: hand-rolled wire-format byte encoding from small literal sizes."
)]

use droidsaw_apk::Apk;
use droidsaw_apk::obfuscation::apk_layer_fingerprints;
use droidsaw_dex::obfuscation_features::KnownVendor;

mod common;
use common::{Attr, AttrVal, Elem, NS_ANDROID_URI, encode_axml, raw_zip_with_duplicate_entries};

const TEST_PACKAGE: &str = "com.example.test";

fn attr_no_ns<'a>(name: &'a str, value: &'a str) -> Attr<'a> {
    Attr {
        ns: None,
        name,
        value: AttrVal::Str(value),
    }
}

fn attr_android_str<'a>(name: &'a str, value: &'a str) -> Attr<'a> {
    Attr {
        ns: Some(NS_ANDROID_URI),
        name,
        value: AttrVal::Str(value),
    }
}

/// Build an APK whose `<application>` has the given `android:name` and
/// whose `<application>` holds one `<activity>` and one `<service>`
/// with the given class names, then parse it into an `Apk`.
fn apk_with_app_and_components(
    app_name: Option<&str>,
    activity_name: &str,
    service_name: &str,
    dir: &std::path::Path,
) -> Apk {
    let mut app_attrs = Vec::new();
    if let Some(n) = app_name {
        app_attrs.push(attr_android_str("name", n));
    }
    let manifest = encode_axml(&Elem {
        name: "manifest",
        attrs: vec![attr_no_ns("package", TEST_PACKAGE)],
        children: vec![Elem {
            name: "application",
            attrs: app_attrs,
            children: vec![
                Elem {
                    name: "activity",
                    attrs: vec![attr_android_str("name", activity_name)],
                    children: vec![],
                },
                Elem {
                    name: "service",
                    attrs: vec![attr_android_str("name", service_name)],
                    children: vec![],
                },
            ],
        }],
    });
    let bytes = raw_zip_with_duplicate_entries(&[("AndroidManifest.xml", &manifest)]);
    let path = dir.join("app.apk");
    std::fs::write(&path, &bytes).expect("write apk");
    Apk::parse(&path).expect("parse apk")
}

#[test]
fn application_name_matches_apiguard3() {
    // (a) <application android:name> is the Akamai ApiGuard3 entry point.
    let dir = tempfile::tempdir().expect("tempdir");
    let apk = apk_with_app_and_components(
        Some("com.apiguard3.runtime.ApplicationWrapper"),
        "com.example.test.MainActivity",
        "com.example.test.MyService",
        dir.path(),
    );
    let features = apk_layer_fingerprints(&apk);
    assert_eq!(
        features
            .manifest_obfuscation_flags
            .application_class_is_vendor_runtime,
        Some(KnownVendor::AkamaiApiGuard3),
        "application@name == ApiGuard3 entry point must attribute AkamaiApiGuard3"
    );
}

#[test]
fn application_name_matches_zimperium() {
    // (b) <application android:name> is the Zimperium MAPS entry point.
    let dir = tempfile::tempdir().expect("tempdir");
    let apk = apk_with_app_and_components(
        Some("com.zimperium.zdefend.ZDefendApplication"),
        "com.example.test.MainActivity",
        "com.example.test.MyService",
        dir.path(),
    );
    let features = apk_layer_fingerprints(&apk);
    assert_eq!(
        features
            .manifest_obfuscation_flags
            .application_class_is_vendor_runtime,
        Some(KnownVendor::ZimperiumMaps),
        "application@name == ZDefend entry point must attribute ZimperiumMaps"
    );
}

#[test]
fn component_name_matches_bangcle() {
    // (c) A vendor entry-point class declared as a component (here a
    // <service>), not as the application@name. Proves the candidate
    // set includes component classes. The application@name is a clean
    // com.example.* class, so only the component can produce the hit.
    let dir = tempfile::tempdir().expect("tempdir");
    let apk = apk_with_app_and_components(
        Some("com.example.test.App"),
        "com.example.test.MainActivity",
        "com.secneo.apkwrapper.AW",
        dir.path(),
    );
    let features = apk_layer_fingerprints(&apk);
    assert_eq!(
        features
            .manifest_obfuscation_flags
            .application_class_is_vendor_runtime,
        Some(KnownVendor::Bangcle),
        "component class == Bangcle wrapper must attribute Bangcle via component-name matching"
    );
}

#[test]
fn clean_manifest_produces_no_attribution() {
    // (d) Ordinary application + components, all com.example.* — no
    // candidate matches the fingerprint table; no false positive.
    let dir = tempfile::tempdir().expect("tempdir");
    let apk = apk_with_app_and_components(
        Some("com.example.test.App"),
        "com.example.test.MainActivity",
        "com.example.test.MyService",
        dir.path(),
    );
    let features = apk_layer_fingerprints(&apk);
    assert_eq!(
        features
            .manifest_obfuscation_flags
            .application_class_is_vendor_runtime,
        None,
        "a clean manifest must not produce a vendor attribution"
    );
}

#[test]
fn undecodable_manifest_produces_no_attribution_and_no_panic() {
    // (e) Adversarial: the APK contains an AndroidManifest.xml that is
    // not valid binary XML, so decode_manifest() returns None. The
    // extractor must keep the conservative default (no attribution)
    // and must not panic.
    let dir = tempfile::tempdir().expect("tempdir");
    let garbage = b"not a valid AXML chunk \x00\x01\x02\x03 \xff\xff\xff\xff";
    let bytes = raw_zip_with_duplicate_entries(&[("AndroidManifest.xml", garbage)]);
    let path = dir.path().join("garbage.apk");
    std::fs::write(&path, &bytes).expect("write apk");
    let apk = Apk::parse(&path).expect("parse apk (container parses; manifest decode fails later)");
    // Precondition: the manifest genuinely fails to decode on this APK.
    assert!(
        apk.decode_manifest().is_none(),
        "fixture precondition: garbage AndroidManifest.xml must not decode"
    );
    let features = apk_layer_fingerprints(&apk);
    assert_eq!(
        features
            .manifest_obfuscation_flags
            .application_class_is_vendor_runtime,
        None,
        "an undecodable manifest must leave the flags at their default (None), with no panic"
    );
}
