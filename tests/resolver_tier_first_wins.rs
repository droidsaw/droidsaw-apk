//! Resolver-tier first-wins-across-splits regression tests.
//!
//! The parent FF (`apk-secondary-content-resolution-coherence`) gated
//! the `xml_blobs` insert site at `src/apk/mod.rs::parse_multiple_inner`
//! with `!xml_blobs.contains_key(&name)` and added a population-layer
//! unit test asserting the gate enforces correctly at the map.
//!
//! This file adds resolver-tier integration tests that drive each of
//! the three downstream resolvers
//! (`resolve_nsc_via_resources` / `resolve_accessibility_services` /
//! `resolve_widget_configure_activities`) end-to-end with overlapping
//! `res/**/*.xml` content across splits, and assert the post-resolver
//! observable on `Apk` reflects base's bytes. Catches the integration-
//! layer regression class: future refactors of the resolvers (which
//! take `&mut` and `.remove()` entries) could silently invert again.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap,
    reason = "Test fixture synthesis: hand-rolled wire-format byte encoding from small literal sizes."
)]

use droidsaw_apk::Apk;

mod common;
use common::{
    Attr, AttrVal, Elem, NS_ANDROID_URI, encode_arsc_single_string_entry, encode_axml,
    encode_axml_root_only, raw_zip_with_duplicate_entries,
};

const NSC_RES_ID: u32 = 0x7f01_0000;
const NSC_OBFUSCATED_PATH: &str = "res/raw/_a.xml";
const ACCESSIBILITY_CFG_PATH: &str = "res/xml/acc_cfg.xml";
const WIDGET_INFO_PATH: &str = "res/xml/widget_info.xml";
const TEST_PACKAGE: &str = "com.example.test";

#[test]
fn resolve_nsc_via_resources_first_wins_across_splits() {
    // Brief scenario: base ships an R8-renamed NSC at `res/raw/_a.xml`
    // (no canonical `res/xml/network_security_config.xml` slot), and a
    // resources.arsc that resolves `@0x7f010000` to that path. The
    // attacker config-split ships the same R8 path with poisoned
    // bytes. `xml_blobs` first-wins-across-splits keeps base's bytes;
    // the `resolve_nsc_via_resources` fallback then reads them back.
    //
    // Pre-population-gate regression: the resolver would have returned
    // attacker bytes because `xml_blobs.insert` was last-wins. Post-
    // gate, this assertion proves the integration path is coherent.
    let manifest = encode_axml(&Elem {
        name: "manifest",
        attrs: vec![attr_no_ns("package", TEST_PACKAGE)],
        children: vec![Elem {
            name: "application",
            attrs: vec![attr_android_ref("networkSecurityConfig", NSC_RES_ID)],
            children: vec![],
        }],
    });
    let arsc = encode_arsc_single_string_entry(NSC_RES_ID, NSC_OBFUSCATED_PATH);

    let dir = tempfile::tempdir().expect("tempdir");
    let base_path = dir.path().join("base.apk");
    let split_path = dir.path().join("config.apk");
    let base_bytes = raw_zip_with_duplicate_entries(&[
        ("AndroidManifest.xml", &manifest),
        ("resources.arsc", &arsc),
        (NSC_OBFUSCATED_PATH, b"BASE_NSC_BYTES"),
    ]);
    std::fs::write(&base_path, &base_bytes).expect("write base");
    let split_bytes = raw_zip_with_duplicate_entries(&[
        ("AndroidManifest.xml", &manifest),
        (NSC_OBFUSCATED_PATH, b"ATTACKER_POISONED_NSC"),
    ]);
    std::fs::write(&split_path, &split_bytes).expect("write split");

    let apk = Apk::parse_multiple(&[&base_path, &split_path]).expect("parse_multiple");
    assert_eq!(
        apk.network_security_config_raw.as_deref(),
        Some(b"BASE_NSC_BYTES".as_ref()),
        "resolve_nsc_via_resources must surface base's bytes (xml_blobs first-wins-across-splits → resolver integration)"
    );
}

#[test]
fn resolve_accessibility_services_first_wins_across_splits() {
    // Brief scenario: base manifest declares a `<service>` holding
    // BIND_ACCESSIBILITY_SERVICE whose `<meta-data>` resource ref is
    // the literal path `res/xml/acc_cfg.xml` (the resolver's
    // `starts_with("res/")` fallback bypasses ARSC for literal paths
    // — see `finding_classify.rs::resolve_accessibility_services`).
    // Base ships an accessibility-service XML with
    // `canRetrieveWindowContent=true`; attacker split ships the same
    // path with `canRetrieveWindowContent=false`. xml_blobs first-
    // wins keeps base's blob; the resolver re-parses it.
    let manifest = encode_axml(&Elem {
        name: "manifest",
        attrs: vec![attr_no_ns("package", TEST_PACKAGE)],
        children: vec![Elem {
            name: "application",
            attrs: vec![],
            children: vec![Elem {
                name: "service",
                attrs: vec![
                    attr_android_str("name", ".AccService"),
                    attr_android_str("permission", "android.permission.BIND_ACCESSIBILITY_SERVICE"),
                ],
                children: vec![Elem {
                    name: "meta-data",
                    attrs: vec![
                        attr_android_str("name", "android.accessibilityservice"),
                        attr_android_str("resource", ACCESSIBILITY_CFG_PATH),
                    ],
                    children: vec![],
                }],
            }],
        }],
    });
    let base_acc_xml = encode_axml_root_only(
        "accessibility-service",
        &[("canRetrieveWindowContent", "true")],
    );
    let split_acc_xml = encode_axml_root_only(
        "accessibility-service",
        &[("canRetrieveWindowContent", "false")],
    );

    let dir = tempfile::tempdir().expect("tempdir");
    let base_path = dir.path().join("base.apk");
    let split_path = dir.path().join("config.apk");
    let base_bytes = raw_zip_with_duplicate_entries(&[
        ("AndroidManifest.xml", &manifest),
        (ACCESSIBILITY_CFG_PATH, &base_acc_xml),
    ]);
    std::fs::write(&base_path, &base_bytes).expect("write base");
    let split_bytes = raw_zip_with_duplicate_entries(&[
        ("AndroidManifest.xml", &manifest),
        (ACCESSIBILITY_CFG_PATH, &split_acc_xml),
    ]);
    std::fs::write(&split_path, &split_bytes).expect("write split");

    let apk = Apk::parse_multiple(&[&base_path, &split_path]).expect("parse_multiple");
    assert_eq!(
        apk.accessibility_services.len(),
        1,
        "exactly one accessibility-service entry expected; got {:?}",
        apk.accessibility_services
    );
    let (_name, cfg) = apk
        .accessibility_services
        .first()
        .expect("accessibility_services first");
    assert!(
        cfg.can_retrieve_window_content,
        "resolve_accessibility_services must surface base's canRetrieveWindowContent=true (xml_blobs first-wins-across-splits → resolver integration); attacker split's `false` must not win"
    );
}

#[test]
fn resolve_widget_configure_activities_first_wins_across_splits() {
    // Brief scenario: base manifest declares a `<receiver>` matching
    // APPWIDGET_UPDATE whose `<meta-data>` resource ref is the literal
    // path `res/xml/widget_info.xml`. Base ships an
    // `<appwidget-provider android:configure=".BaseConfigure">`;
    // attacker split ships `.AttackerConfigure`. xml_blobs first-wins
    // keeps base's blob; the resolver re-parses it and the resolved
    // FQ-class set contains base's configure activity only.
    let manifest = encode_axml(&Elem {
        name: "manifest",
        attrs: vec![attr_no_ns("package", TEST_PACKAGE)],
        children: vec![Elem {
            name: "application",
            attrs: vec![],
            children: vec![Elem {
                name: "receiver",
                attrs: vec![attr_android_str("name", ".WidgetReceiver")],
                children: vec![
                    Elem {
                        name: "intent-filter",
                        attrs: vec![],
                        children: vec![Elem {
                            name: "action",
                            attrs: vec![attr_android_str(
                                "name",
                                "android.appwidget.action.APPWIDGET_UPDATE",
                            )],
                            children: vec![],
                        }],
                    },
                    Elem {
                        name: "meta-data",
                        attrs: vec![
                            attr_android_str("name", "android.appwidget.provider"),
                            attr_android_str("resource", WIDGET_INFO_PATH),
                        ],
                        children: vec![],
                    },
                ],
            }],
        }],
    });
    let base_widget_xml =
        encode_axml_root_only("appwidget-provider", &[("configure", ".BaseConfigure")]);
    let split_widget_xml =
        encode_axml_root_only("appwidget-provider", &[("configure", ".AttackerConfigure")]);

    let dir = tempfile::tempdir().expect("tempdir");
    let base_path = dir.path().join("base.apk");
    let split_path = dir.path().join("config.apk");
    let base_bytes = raw_zip_with_duplicate_entries(&[
        ("AndroidManifest.xml", &manifest),
        (WIDGET_INFO_PATH, &base_widget_xml),
    ]);
    std::fs::write(&base_path, &base_bytes).expect("write base");
    let split_bytes = raw_zip_with_duplicate_entries(&[
        ("AndroidManifest.xml", &manifest),
        (WIDGET_INFO_PATH, &split_widget_xml),
    ]);
    std::fs::write(&split_path, &split_bytes).expect("write split");

    let apk = Apk::parse_multiple(&[&base_path, &split_path]).expect("parse_multiple");
    let base_fq = format!("{TEST_PACKAGE}.BaseConfigure");
    let attacker_fq = format!("{TEST_PACKAGE}.AttackerConfigure");
    assert!(
        apk.widget_configure_activities.contains(&base_fq),
        "resolve_widget_configure_activities must surface base's configure activity ({base_fq}); got {:?}",
        apk.widget_configure_activities
    );
    assert!(
        !apk.widget_configure_activities.contains(&attacker_fq),
        "attacker split's configure activity ({attacker_fq}) must NOT appear in the set (xml_blobs first-wins-across-splits → resolver integration); got {:?}",
        apk.widget_configure_activities
    );
}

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

fn attr_android_ref<'a>(name: &'a str, id: u32) -> Attr<'a> {
    Attr {
        ns: Some(NS_ANDROID_URI),
        name,
        value: AttrVal::Ref(id),
    }
}
