//! Tier-1 fixture ratchet for `droidsaw-apk`.
//!
//! Single-file hand-rolled driver (the 5-stage `Runner` trait doesn't
//! fit a parse-only analyzer). For each entry in
//! `tests/fixtures/apk_matrix/manifest.toml`:
//!
//!   1. Synthesize the APK bytes via `zip::ZipWriter` into
//!      `$CARGO_TARGET_TMPDIR/apk_matrix/<name>/input.apk`.
//!   2. Call `Apk::parse(path)` + `apk.signing_info()` + `apk.decode_manifest()`.
//!   3. Flatten the parsed state into `ApkFixtureSummary` and serialize as JSON.
//!   4. Compare against the committed `expected.json` under
//!      `tests/fixtures/apk_matrix/<name>/`.
//!   5. Record a `FixtureOutcome`; feed all outcomes into
//!      `droidsaw_fixture_harness::check_ratchet`. Ratchet fails on any
//!      `SemanticFail` or unexpected `CompileFail` classification drift.
//!
//! Fixtures are synthesized at test-time (not committed) to keep the
//! git tree free of opaque .apk blobs — the adversarial tests set the
//! precedent. The synthesis functions live at the bottom of this file;
//! each fixture's `README.md` points back to its synth fn name.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    clippy::cast_possible_wrap,
    reason = "Test fixture synthesis: byte-encoding hand-rolled wire structures from small literal sizes; truncation/sign are deliberately bounded by the test author's chosen constants."
)]

use std::io::Write;
use std::marker::PhantomData;
use std::path::{Path, PathBuf};

use droidsaw_apk::Apk;
use droidsaw_fixture_harness::{
    CompileStatus, FixtureOutcome, Manifest, ParseRunner, Regression, check_ratchet,
    run_parse_fixture,
};
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

// ---- ApkFixtureSummary ------------------------------------------------
//
// 23 fields, flat struct. Field order is load-bearing: serde_json emits
// in declaration order, so the golden JSON diff stays line-oriented.
// `Option<T>` fields use `skip_serializing_if = "Option::is_none"` so
// absent values are omitted rather than rendered as `"package": null`.

fn default_v1_pkcs7_validity() -> String {
    "absent".into()
}

#[derive(serde::Serialize, serde::Deserialize, Debug, PartialEq, Eq)]
struct ApkFixtureSummary {
    // Container shape
    entry_count: usize,
    split_count: usize,
    dex_count: usize,
    arsc_count: usize,
    native_lib_count: usize,
    resource_parse_errors: usize,
    zip_anomaly_count: usize,

    // Manifest identity + triage flags (via `decode_manifest`)
    #[serde(skip_serializing_if = "Option::is_none")]
    package: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    version_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    version_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_sdk_int: Option<u32>,
    debuggable: bool,
    exported_component_count: usize,
    permission_count: usize,

    // Presence flags
    manifest_present: bool,
    nsc_present: bool,

    // Signing scheme presence (via `signing_info`)
    v1_present: bool,
    v2_present: bool,
    v3_present: bool,
    v4_present: bool,
    source_stamp_present: bool,
    signing_validity: String,
    /// v1 PKCS#7 SignerInfo signature verification outcome.
    /// `"absent"` when no v1 signing is present; one of `"verified"`,
    /// `"signerinfo_invalid"`, `"algorithm_unsupported"`, `"not_verified"`
    /// otherwise. Locked into the ratchet so adversarial fixtures (tampered
    /// SignerInfo digest) and the canonical v1_signed fixture round-trip
    /// the new gate stably across regen.
    #[serde(default = "default_v1_pkcs7_validity")]
    v1_pkcs7_validity: String,

    // AAB-only: non-base feature/dynamic module names. Empty Vec on plain
    // APK inputs + AABs with only a base module; `skip_serializing_if`
    // keeps the field absent in those cases so plain-APK goldens don't
    // drift.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    aab_feature_modules: Vec<String>,
}

impl ApkFixtureSummary {
    fn from_apk(apk: &Apk) -> Self {
        let manifest = apk.decode_manifest();
        let (
            package,
            version_code,
            version_name,
            target_sdk_int,
            debuggable,
            exported_component_count,
            permission_count,
        ) = match manifest.as_ref() {
            Some(m) => (
                Some(m.package.clone()),
                Some(m.version_code.clone()),
                Some(m.version_name.clone()),
                Some(m.target_sdk_int),
                m.debuggable,
                m.components
                    .iter()
                    .filter(|c| c.exported == Some(true))
                    .count(),
                m.permissions.len(),
            ),
            None => (None, None, None, None, false, 0, 0),
        };

        let signing = apk.signing_info().ok();
        let (v1, v2, v3, v4, stamp, validity, v1_pkcs7_validity) = match signing.as_ref() {
            Some(info) => {
                let validity = info
                    .signers
                    .iter()
                    .map(|s| match &s.signature_verified {
                        droidsaw_apk::signing::SignatureValidity::Valid => "valid".to_string(),
                        droidsaw_apk::signing::SignatureValidity::Invalid { reason } => {
                            format!("invalid:{reason:?}")
                        }
                        droidsaw_apk::signing::SignatureValidity::Unsupported { scheme } => {
                            format!("unsupported:{scheme}")
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(",");
                let validity = if validity.is_empty() {
                    "no_signers".to_string()
                } else {
                    validity
                };
                let v1_pkcs7_validity = match info.v1_signature_validity.as_ref() {
                    None => "absent".to_string(),
                    Some(droidsaw_apk::signing::V1SignatureValidity::Verified(_)) => "verified".into(),
                    Some(droidsaw_apk::signing::V1SignatureValidity::SignerInfoInvalid {
                        ..
                    }) => "signerinfo_invalid".into(),
                    Some(droidsaw_apk::signing::V1SignatureValidity::AlgorithmUnsupported {
                        ..
                    }) => "algorithm_unsupported".into(),
                    Some(droidsaw_apk::signing::V1SignatureValidity::NotVerified { .. }) => {
                        "not_verified".into()
                    }
                    // V1SignatureValidity is `#[non_exhaustive]` for forward
                    // compat; future variants land as `unknown` in the
                    // ratchet until the test-side mapping is updated.
                    Some(_) => "unknown".into(),
                };
                (
                    info.v1_cert.is_some(),
                    info.v2_present,
                    info.v3_present,
                    info.v4_present,
                    info.source_stamp_present,
                    validity,
                    v1_pkcs7_validity,
                )
            }
            None => (
                false,
                false,
                false,
                false,
                false,
                "signing_error".into(),
                "absent".into(),
            ),
        };

        Self {
            entry_count: apk.entries.len(),
            split_count: apk.resources_arsc_origin.len(),
            dex_count: apk.dex.len(),
            arsc_count: apk.resources_arsc.len(),
            native_lib_count: apk.native_libs.values().map(|v| v.len()).sum(),
            resource_parse_errors: apk.resource_parse_errors.len(),
            zip_anomaly_count: apk.zip_anomalies.len(),
            package,
            version_code,
            version_name,
            target_sdk_int,
            debuggable,
            exported_component_count,
            permission_count,
            manifest_present: apk.manifest_raw.is_some() || apk.manifest_tree.is_some(),
            nsc_present: apk.network_security_config_raw.is_some(),
            v1_present: v1,
            v2_present: v2,
            v3_present: v3,
            v4_present: v4,
            source_stamp_present: stamp,
            signing_validity: validity,
            v1_pkcs7_validity,
            aab_feature_modules: apk.aab_feature_modules.clone(),
        }
    }
}

// ---- ParseRunner wire-up ---------------------------------------------

// `synth_fixture` writes `<scratch>/<name>/input.apk`; concurrent writes
// from two tests to the same scratch path would race at the ZIP writer
// boundary. The marker types pin each test's scratch to a distinct
// subdir under `CARGO_TARGET_TMPDIR`, preserving the pre-migration
// race-free shape without cross-test Mutex serialization.
trait ApkScratchRoot {
    fn path() -> PathBuf;
}

struct DefaultScratch;
impl ApkScratchRoot for DefaultScratch {
    fn path() -> PathBuf {
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("apk_matrix")
    }
}

struct MutatedScratch;
impl ApkScratchRoot for MutatedScratch {
    fn path() -> PathBuf {
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("apk_matrix_mutated")
    }
}

struct ApkRunner<S: ApkScratchRoot>(PhantomData<S>);

impl<S: ApkScratchRoot> ParseRunner for ApkRunner<S> {
    type Summary = ApkFixtureSummary;

    const RUNNER_NAME: &'static str = "droidsaw-apk";
    // Unused — `prepare_input` synthesizes under scratch, not
    // `<fixtures_root>/<name>/input.apk`. Consts can't vary across
    // generic params; keep a placeholder for trait completeness.
    const INPUT_FILENAME: &'static str = "input.apk";

    fn parse(path: &Path) -> Result<Self::Summary, String> {
        let apk = Apk::parse(path).map_err(|e| e.to_string())?;
        Ok(ApkFixtureSummary::from_apk(&apk))
    }

    fn prepare_input(_dir: &Path, name: &str) -> Result<PathBuf, String> {
        let scratch = S::path();
        std::fs::create_dir_all(&scratch).map_err(|e| format!("mkdir scratch: {e}"))?;
        synth_fixture(name, &scratch).map_err(|e| format!("synth: {e}"))
    }
}

#[test]
fn fixture_ratchet() {
    let fixtures_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/apk_matrix");
    let manifest_path = fixtures_root.join("manifest.toml");
    let manifest = Manifest::load(&manifest_path)
        .unwrap_or_else(|e| panic!("load manifest at {manifest_path:?}: {e}"));

    let outcomes: Vec<FixtureOutcome> = manifest
        .fixtures
        .iter()
        .map(|entry| run_parse_fixture::<ApkRunner<DefaultScratch>>(&entry.name, &fixtures_root))
        .collect();
    let result = check_ratchet(&manifest, &outcomes);
    assert!(
        result.is_clean(),
        "apk fixture ratchet: {} regression(s), {} improvement(s):\n{:#?}\n{:#?}",
        result.regressions.len(),
        result.improvements.len(),
        result.regressions,
        result.improvements,
    );
    eprintln!(
        "apk fixture ratchet: {}/{} clean",
        result.unchanged,
        manifest.fixtures.len()
    );
}

/// Regenerates `expected.json` goldens from live `Apk::parse` output.
/// Run with `--ignored` when promoting the baseline after an
/// intentional parse-semantics change — never from CI.
#[test]
#[ignore = "baseline-promotion tool: run with `--ignored` to regenerate goldens after an intentional parse-semantics change. Never from CI."]
fn regen_fixtures() {
    let fixtures_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/apk_matrix");
    let manifest_path = fixtures_root.join("manifest.toml");
    let manifest = Manifest::load(&manifest_path)
        .unwrap_or_else(|e| panic!("load manifest at {manifest_path:?}: {e}"));

    let scratch_root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("apk_matrix_regen");
    std::fs::create_dir_all(&scratch_root).expect("mkdir scratch");

    for entry in &manifest.fixtures {
        let apk_path = synth_fixture(&entry.name, &scratch_root).expect("synth");
        let apk = Apk::parse(&apk_path).expect("parse");
        let summary = ApkFixtureSummary::from_apk(&apk);
        let json = serde_json::to_string_pretty(&summary).expect("serialize") + "\n";
        let dst = fixtures_root.join(&entry.name).join("expected.json");
        std::fs::create_dir_all(dst.parent().expect("parent")).expect("mkdir");
        std::fs::write(&dst, json).expect("write golden");
        eprintln!("regen: {}", entry.name);
    }
}

/// `<appwidget-provider>` configure activity is required by the
/// Android widget framework to be exported and unguarded so the
/// launcher process (system UID, not the owning app) can launch it.
/// `audit_security` must therefore swap `EXPORTED_NO_PERMISSION`
/// Medium → `WIDGET_CONFIGURE_ACTIVITY` Info on those activities,
/// while preserving `EXPORTED_NO_PERMISSION` on every other exported
/// no-perm activity (anti-regression).
///
/// Synthesizes a minimal APK carrying:
///   * `AndroidManifest.xml` declaring two activities (one widget
///     configure, one ordinary exported no-perm) plus a `<receiver>`
///     with `APPWIDGET_UPDATE` intent-filter and `<meta-data
///     android:name="android.appwidget.provider"
///     android:resource="res/xml/widget_info.xml">` meta-data.
///   * `res/xml/widget_info.xml` carrying `<appwidget-provider
///     android:configure=".WidgetConfigActivity">`.
///   * `resources.arsc` (empty) so APK parse succeeds.
///
/// Asserts:
///   1. `audit_security` emits `WIDGET_CONFIGURE_ACTIVITY` Info on
///      `com.example.widget.WidgetConfigActivity`.
///   2. NO `EXPORTED_NO_PERMISSION` finding for the configure activity.
///   3. `EXPORTED_NO_PERMISSION` Medium fires on the unrelated
///      `com.example.widget.OtherActivity` (negative case anti-regression).
#[test]
fn widget_configure_activity_swap_replaces_exported_no_permission() {
    use droidsaw_apk::{Apk, Severity};
    let scratch = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("widget_configure_swap");
    std::fs::create_dir_all(&scratch).expect("mkdir scratch");
    let apk_path = scratch.join("input.apk");
    write_zip(
        &apk_path,
        &[
            (
                "AndroidManifest.xml",
                &axml_widget_configure_manifest("res/xml/widget_info.xml"),
            ),
            (
                "res/xml/widget_info.xml",
                &axml_appwidget_provider(".WidgetConfigActivity"),
            ),
            ("resources.arsc", &arsc_valid_empty()),
        ],
    )
    .expect("write zip");

    let apk = Apk::parse(&apk_path).expect("parse apk");
    let findings = apk.audit_security();

    let widget_info = findings
        .iter()
        .find(|f| {
            f.id == "WIDGET_CONFIGURE_ACTIVITY"
                && f.detail.contains("com.example.widget.WidgetConfigActivity")
        })
        .unwrap_or_else(|| {
            panic!(
                "expected WIDGET_CONFIGURE_ACTIVITY Info on configure activity; got {:#?}",
                findings
                    .iter()
                    .map(|f| (&f.id, &f.severity, &f.detail))
                    .collect::<Vec<_>>()
            )
        });
    assert_eq!(widget_info.severity, Severity::Info);

    // Configure activity must NOT carry the false-positive Medium.
    let no_fp = findings.iter().find(|f| {
        f.id == "EXPORTED_NO_PERMISSION"
            && f.detail.contains("com.example.widget.WidgetConfigActivity")
    });
    assert!(
        no_fp.is_none(),
        "configure activity should not have EXPORTED_NO_PERMISSION; got {:#?}",
        no_fp,
    );

    // Negative: the unrelated exported-no-perm activity is still flagged.
    let other_flagged = findings.iter().find(|f| {
        f.id == "EXPORTED_NO_PERMISSION" && f.detail.contains("com.example.widget.OtherActivity")
    });
    assert!(
        other_flagged.is_some(),
        "unrelated exported-no-perm activity should still emit EXPORTED_NO_PERMISSION; got {:#?}",
        findings
            .iter()
            .map(|f| (&f.id, &f.detail))
            .collect::<Vec<_>>(),
    );
}

#[test]
fn sanity_mutation_fires_semantic_fail() {
    // Copy fixtures_root + manifest into a tempdir, mutate one golden,
    // confirm the ratchet surfaces a `NewSemanticFail` — proves the gate
    // is load-bearing.
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/apk_matrix");
    let tmp = tempfile::tempdir().expect("tempdir");
    copy_dir_all(&src, tmp.path()).expect("copy fixtures_root");

    // Pick the first manifest entry; mutate its expected.json to an
    // obviously-wrong payload.
    let manifest = Manifest::load(&tmp.path().join("manifest.toml")).expect("load tmp manifest");
    let victim_name = manifest
        .fixtures
        .iter()
        .find(|e| e.status == CompileStatus::CompilePass)
        .map(|e| e.name.clone())
        .expect("at least one compile_pass fixture");
    let victim = tmp.path().join(&victim_name).join("expected.json");
    std::fs::write(&victim, "{\n  \"entry_count\": 99999\n}\n").expect("mutate golden");

    let outcomes: Vec<FixtureOutcome> = manifest
        .fixtures
        .iter()
        .map(|entry| run_parse_fixture::<ApkRunner<MutatedScratch>>(&entry.name, tmp.path()))
        .collect();
    let result = check_ratchet(&manifest, &outcomes);
    let saw_semantic_fail = result
        .regressions
        .iter()
        .any(|r| matches!(r, Regression::NewSemanticFail { name, .. } if name == &victim_name));
    assert!(
        saw_semantic_fail,
        "mutating {victim_name}/expected.json should fire NewSemanticFail; got {:#?}",
        result.regressions,
    );
}

fn copy_dir_all(src: &Path, dst: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        let dst_entry = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_all(&entry.path(), &dst_entry)?;
        } else {
            std::fs::copy(entry.path(), dst_entry)?;
        }
    }
    Ok(())
}

// ---- Synthesis helpers ------------------------------------------------

/// Router from `FixtureEntry.name` to a synth fn.
///
/// Fixture names are stable keys — renaming them invalidates committed
/// goldens. The router is a `match` rather than a registry so refactors
/// keep the compile-time coupling between names and synth fns.
fn synth_fixture(name: &str, scratch_root: &Path) -> std::io::Result<PathBuf> {
    let dir = scratch_root.join(name);
    std::fs::create_dir_all(&dir)?;
    let primary = dir.join("input.apk");
    match name {
        "minimal_valid" => write_zip(&primary, &[("resources.arsc", &arsc_valid_empty())])?,
        "with_raw_manifest" => write_zip(
            &primary,
            &[
                ("AndroidManifest.xml", b""),
                ("resources.arsc", &arsc_valid_empty()),
            ],
        )?,
        "with_dex" => write_zip(
            &primary,
            &[
                ("classes.dex", &dex_minimal_header()),
                ("resources.arsc", &arsc_valid_empty()),
            ],
        )?,
        "with_native_lib" => write_zip(
            &primary,
            &[
                ("lib/arm64-v8a/libhello.so", &elf_minimal_header()),
                ("resources.arsc", &arsc_valid_empty()),
            ],
        )?,
        "unknown_chunk_arsc" => write_zip(&primary, &[("resources.arsc", &arsc_unknown_chunk())])?,
        "v1_signing_garbage" => write_zip(
            &primary,
            &[
                ("META-INF/CERT.RSA", b"not a pkcs7 signedData"),
                ("resources.arsc", &arsc_valid_empty()),
            ],
        )?,
        "v1_signed" => {
            let dex = dex_minimal_header();
            let arsc = arsc_valid_empty();
            let bytes = v1_signed_apk_bytes(&[("classes.dex", &dex), ("resources.arsc", &arsc)])
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            std::fs::write(&primary, &bytes)?;
        }
        "v1_signed_tampered" => {
            // Adversarial fixture for the v1 PKCS#7 SignerInfo verify path.
            // Builds a v1-signed APK with intact cert + corrupt SignerInfo
            // `encryptedDigest`. Without the guard this APK silently passed droidsaw's
            // v1 audit (`v1_present = true`); with the guard the verifier emits
            // `V1_PKCS7_SIGNERINFO_INVALID`, captured in the ratchet via
            // `v1_pkcs7_validity = "signerinfo_invalid"`.
            let dex = dex_minimal_header();
            let arsc = arsc_valid_empty();
            let bytes =
                v1_signed_apk_bytes_tampered(&[("classes.dex", &dex), ("resources.arsc", &arsc)])
                    .map_err(|e| std::io::Error::other(e.to_string()))?;
            std::fs::write(&primary, &bytes)?;
        }
        "v1_signed_signedattrs_unsorted" => {
            // Fixture for the CMS signedAttrs canonical-sort guard.
            // v1-signed APK whose CERT.RSA SignerInfo carries signedAttrs PRESENT
            // with two attributes on the wire in non-canonical order
            // (messageDigest before contentType). Signature is computed
            // over the canonical-sorted SET form per RFC 5652 §5.4 +
            // X.690 §11.6. Without the guard: extract_first_signerinfo re-tags wire
            // body verbatim → verifier digests non-canonical → RSA verify
            // fails → V1_PKCS7_NOT_VERIFIED. With the guard: walker canonical-
            // sorts → digest matches → verifies.
            let dex = dex_minimal_header();
            let arsc = arsc_valid_empty();
            let bytes = v1_signed_apk_bytes_signedattrs_unsorted(&[
                ("classes.dex", &dex),
                ("resources.arsc", &arsc),
            ])
            .map_err(|e| std::io::Error::other(e.to_string()))?;
            std::fs::write(&primary, &bytes)?;
        }
        "with_baseline_profile" => write_zip(
            &primary,
            &[
                ("assets/dexopt/baseline.prof", &baseline_prof_minimal()),
                ("resources.arsc", &arsc_valid_empty()),
            ],
        )?,
        "manifest_not_first" => write_zip(
            &primary,
            &[
                ("resources.arsc", &arsc_valid_empty()),
                ("AndroidManifest.xml", b""),
            ],
        )?,
        "multi_native_libs" => write_zip(
            &primary,
            &[
                ("lib/arm64-v8a/libhello.so", &elf_minimal_header()),
                ("lib/x86_64/libhello.so", &elf_minimal_header()),
                ("lib/armeabi-v7a/libhello.so", &elf_minimal_header()),
                ("resources.arsc", &arsc_valid_empty()),
            ],
        )?,
        "multidex" => write_zip(
            &primary,
            &[
                ("classes.dex", &dex_minimal_header()),
                ("classes2.dex", &dex_minimal_header()),
                ("classes3.dex", &dex_minimal_header()),
                ("resources.arsc", &arsc_valid_empty()),
            ],
        )?,
        "v4_signed" => {
            write_zip(&primary, &[("resources.arsc", &arsc_valid_empty())])?;
            let sidecar = dir.join("input.apk.idsig");
            std::fs::write(&sidecar, v4_sidecar_stub())?;
        }
        "packer_zip_comment_smuggle" => {
            write_zip(&primary, &[("resources.arsc", &arsc_valid_empty())])?;
            let mut bytes = std::fs::read(&primary)?;
            splice_eocd_comment(&mut bytes, b"SMUGGLED PACKER STRING");
            std::fs::write(&primary, &bytes)?;
        }
        "packer_double_eocd" => {
            write_zip(&primary, &[("resources.arsc", &arsc_valid_empty())])?;
            let mut bytes = std::fs::read(&primary)?;
            append_second_eocd(&mut bytes);
            std::fs::write(&primary, &bytes)?;
        }
        "packer_eocd_comment_false_positive" => {
            write_zip(&primary, &[("resources.arsc", &arsc_valid_empty())])?;
            let mut bytes = std::fs::read(&primary)?;
            let mut comment = vec![b'A'; 4096];
            comment[2000..2004].copy_from_slice(b"PK\x05\x06");
            splice_eocd_comment(&mut bytes, &comment);
            std::fs::write(&primary, &bytes)?;
        }
        "packer_eocd_magic_flood" => {
            write_zip(&primary, &[("resources.arsc", &arsc_valid_empty())])?;
            let mut bytes = std::fs::read(&primary)?;
            for _ in 0..16 {
                bytes.extend_from_slice(b"PK\x05\x06");
            }
            std::fs::write(&primary, &bytes)?;
        }
        "packer_eocd_disk_number_nonzero" => {
            // Fixture name historical: original target was `disk_number = 1`
            // but `zip::ZipArchive` rejects multi-disk outright, AND
            // mutating `entries_on_this_disk` breaks the CDFH loop. We
            // mutate `total_entries = 2` while `entries_on_this_disk`
            // stays at 1 — structurally just as anomalous per APPNOTE
            // §4.4.24 (single-volume requires the two to match) and
            // tolerated by the zip crate's parse.
            write_zip(&primary, &[("resources.arsc", &arsc_valid_empty())])?;
            let mut bytes = std::fs::read(&primary)?;
            patch_eocd_total_entries(&mut bytes, 2);
            std::fs::write(&primary, &bytes)?;
        }
        "debuggable_true" => write_zip(
            &primary,
            &[
                ("AndroidManifest.xml", &axml_debuggable_true()),
                ("resources.arsc", &arsc_valid_empty()),
            ],
        )?,
        "many_permissions" => write_zip(
            &primary,
            &[
                ("AndroidManifest.xml", &axml_many_permissions(30)),
                ("resources.arsc", &arsc_valid_empty()),
            ],
        )?,
        "exported_component_heavy" => write_zip(
            &primary,
            &[
                ("AndroidManifest.xml", &axml_exported_components(10)),
                ("resources.arsc", &arsc_valid_empty()),
            ],
        )?,
        "locale_fallback_manifest" => write_zip(
            &primary,
            &[
                ("AndroidManifest.xml", &axml_locale_fallback()),
                ("resources.arsc", &arsc_valid_empty()),
            ],
        )?,
        "aab_base_module" => write_zip(
            &primary,
            &[
                ("BundleConfig.pb", &aab_bundle_config_stub()),
                (
                    "base/manifest/AndroidManifest.xml",
                    &aab_manifest_xmlnode("com.example.aab"),
                ),
                ("base/dex/classes.dex", &dex_minimal_header()),
            ],
        )?,
        "aab_feature_module" => write_zip(
            &primary,
            &[
                ("BundleConfig.pb", &aab_bundle_config_stub()),
                (
                    "base/manifest/AndroidManifest.xml",
                    &aab_manifest_xmlnode("com.example.aab.feature"),
                ),
                ("base/dex/classes.dex", &dex_minimal_header()),
                (
                    "feature1/manifest/AndroidManifest.xml",
                    &aab_manifest_xmlnode("com.example.aab.feature1"),
                ),
                ("feature1/dex/classes.dex", &dex_minimal_header()),
            ],
        )?,
        "packer_aab_slash_bomb" => {
            let slash_bomb_name = format!("{}classes.dex", "/".repeat(65000));
            write_zip(
                &primary,
                &[
                    ("BundleConfig.pb", &aab_bundle_config_stub()),
                    (
                        "base/manifest/AndroidManifest.xml",
                        &aab_manifest_xmlnode("com.example.aab.slashbomb"),
                    ),
                    ("base/dex/classes.dex", &dex_minimal_header()),
                    (slash_bomb_name.as_str(), &dex_minimal_header()),
                ],
            )?
        }
        other => {
            return Err(std::io::Error::other(format!(
                "no synth fn registered for fixture {other}"
            )));
        }
    }
    Ok(primary)
}

fn write_zip(path: &Path, entries: &[(&str, &[u8])]) -> std::io::Result<()> {
    let f = std::fs::File::create(path)?;
    let mut zw = ZipWriter::new(f);
    let opts: SimpleFileOptions =
        SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    for (name, bytes) in entries {
        zw.start_file(*name, opts)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        zw.write_all(bytes)?;
    }
    zw.finish()
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    Ok(())
}

/// Valid 12-byte ResTable header with `package_count = 0`.
fn arsc_valid_empty() -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&0x0002_u16.to_le_bytes()); // RES_TABLE_TYPE
    v.extend_from_slice(&12_u16.to_le_bytes()); // header_size
    v.extend_from_slice(&12_u32.to_le_bytes()); // total_size
    v.extend_from_slice(&0_u32.to_le_bytes()); // package_count
    v
}

/// ResTable header + an unknown chunk type — strict-mode
/// `append_parse` bails, parse_multiple records a `ResourceParseError`.
fn arsc_unknown_chunk() -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&0x0002_u16.to_le_bytes()); // RES_TABLE_TYPE
    v.extend_from_slice(&12_u16.to_le_bytes()); // header_size
    v.extend_from_slice(&20_u32.to_le_bytes()); // total_size
    v.extend_from_slice(&0_u32.to_le_bytes()); // package_count
    // Unknown chunk (type 0xBEEF, size 8 bytes).
    v.extend_from_slice(&0xBEEF_u16.to_le_bytes());
    v.extend_from_slice(&8_u16.to_le_bytes());
    v.extend_from_slice(&8_u32.to_le_bytes());
    v
}

/// Minimal DEX header: 8-byte "dex\n035\0" magic. Apk::parse checks the
/// 4-byte prefix only; downstream stats are best-effort.
fn dex_minimal_header() -> Vec<u8> {
    let mut v = Vec::with_capacity(112);
    v.extend_from_slice(b"dex\n035\0");
    v.resize(112, 0);
    v
}

/// Minimal 64-bit ELF header. `parse_elf` may or may not extract
/// section data — for the fixture we only need `lib/<abi>/*.so` to
/// populate `native_libs`.
fn elf_minimal_header() -> Vec<u8> {
    let mut v = vec![0u8; 64];
    v[0..4].copy_from_slice(b"\x7fELF");
    v[4] = 2; // 64-bit
    v[5] = 1; // little-endian
    v[6] = 1; // EI_VERSION
    // e_type at 0x10 = 3 (ET_DYN)
    v[0x10..0x12].copy_from_slice(&3_u16.to_le_bytes());
    v
}

/// Minimal baseline.prof body. 8-byte magic+version + num_dex_files=0.
/// `Apk::parse` just stashes the raw bytes under `baseline_profile_raw`.
fn baseline_prof_minimal() -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(b"pro\0");
    v.extend_from_slice(b"010\0");
    v.push(0); // num_dex_files
    // uncompressed_size + compressed_size (both zero)
    v.extend_from_slice(&0_u32.to_le_bytes());
    v.extend_from_slice(&0_u32.to_le_bytes());
    v
}

// ---- V4 signing sidecar (.idsig stub) ---------------------------------

/// Minimal v4 signature blob that `V4Signature::parse` accepts. Content
/// is stubs — hashing_info + signing_info with zero-byte inner fields.
/// Flips `v4_present=true` on the Apk summary after `signing_info()`
/// attaches the sidecar.
fn v4_sidecar_stub() -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&2_u32.to_le_bytes()); // version
    // hashing_info (length-prefixed u32): hash_algo u32 + log2_block u8 + lp(salt) + lp(root_hash)
    let mut hi = Vec::new();
    hi.extend_from_slice(&1_u32.to_le_bytes()); // hash_algorithm (SHA-256 marker; stub)
    hi.push(12); // log2_block_size (typical 4 KB)
    hi.extend_from_slice(&0_u32.to_le_bytes()); // lp(salt) = empty
    hi.extend_from_slice(&0_u32.to_le_bytes()); // lp(raw_root_hash) = empty
    v.extend_from_slice(&(hi.len() as u32).to_le_bytes());
    v.extend_from_slice(&hi);
    // signing_info: lp(apk_digest) + lp(certificate) + lp(additional_data)
    //              + lp(public_key) + signature_algorithm_id u32 + lp(signature)
    let mut si = Vec::new();
    for _ in 0..4 {
        si.extend_from_slice(&0_u32.to_le_bytes()); // 4 empty length-prefixed fields
    }
    si.extend_from_slice(&0x0103_u32.to_le_bytes()); // signature_algorithm_id (stub)
    si.extend_from_slice(&0_u32.to_le_bytes()); // lp(signature) = empty
    v.extend_from_slice(&(si.len() as u32).to_le_bytes());
    v.extend_from_slice(&si);
    v
}

// ---- ZIP post-processing helpers --------------------------------------

/// Locate the EOCD (end-of-central-directory) record signature `PK\x05\x06`
/// scanning backward from `bytes.len()`. Returns the offset or panics
/// (every well-formed ZIP has one). 22-byte minimum EOCD length.
fn find_eocd(bytes: &[u8]) -> usize {
    let sig: [u8; 4] = [0x50, 0x4b, 0x05, 0x06];
    let min_eocd = 22;
    if bytes.len() < min_eocd {
        panic!("zip too small for EOCD");
    }
    // Max comment length is 0xFFFF, so EOCD magic is within last 0xFFFF+22 bytes.
    let scan_start = bytes.len().saturating_sub(0xFFFF + min_eocd);
    for i in (scan_start..=bytes.len() - min_eocd).rev() {
        if bytes[i..i + 4] == sig {
            return i;
        }
    }
    panic!("no EOCD magic found in zip bytes");
}

/// Append `comment` to the EOCD comment field (replaces whatever was
/// there). Updates the EOCD's comment-length field at offset 20. Packer
/// anti-analysis shape: non-parseable trailing bytes are smuggled past
/// naive ZIP readers.
fn splice_eocd_comment(bytes: &mut Vec<u8>, comment: &[u8]) {
    let eocd = find_eocd(bytes);
    let comment_len_offset = eocd + 20;
    // Truncate any existing comment.
    let old_comment_len =
        u16::from_le_bytes([bytes[comment_len_offset], bytes[comment_len_offset + 1]]) as usize;
    bytes.truncate(eocd + 22 + old_comment_len);
    // Patch new comment length.
    let new_len = comment.len() as u16;
    bytes[comment_len_offset..comment_len_offset + 2].copy_from_slice(&new_len.to_le_bytes());
    // Append comment bytes.
    bytes.extend_from_slice(comment);
}

/// Patch the EOCD `total_entries` field (offset 10) so it differs from
/// `entries_on_this_disk` (offset 8). Used by the
/// `packer_eocd_disk_number_nonzero` fixture to exercise the
/// `ZipAnomalyKind::NonZeroDiskNumber` detector. We mutate
/// `total_entries` (not `entries_on_this_disk` or `disk_number`)
/// because the `zip` crate (a) rejects `disk_number != 0` outright as
/// "multi-disk files not implemented", and (b) drives its CDFH-iteration
/// loop off `entries_on_this_disk` — bumping that to N>1 makes it try
/// to read a non-existent second CDFH. `total_entries` is read but not
/// load-bearing for the loop; the mismatch survives parse and the
/// droidsaw detector sees it. Structurally just as anomalous per
/// APPNOTE §4.4.24 (single-volume APKs require
/// `entries_on_this_disk == total_entries`).
fn patch_eocd_total_entries(bytes: &mut [u8], total_entries: u16) {
    let eocd = find_eocd(bytes);
    bytes[eocd + 10..eocd + 12].copy_from_slice(&total_entries.to_le_bytes());
}

/// Append a duplicate EOCD record after the existing one. Packer
/// anti-analysis shape: ZIP readers that search-forward for the first
/// EOCD see one layout; readers that search-backward (spec-compliant)
/// see the trailing duplicate. Apk::parse uses `zip::ZipArchive::new`
/// which is spec-compliant (backward scan). Summary should still
/// reflect the trailing-EOCD shape — if the parser doesn't flag it, the
/// fixture documents current behavior as the close-summary note.
fn append_second_eocd(bytes: &mut Vec<u8>) {
    let eocd = find_eocd(bytes);
    // Copy the existing 22-byte EOCD (ignoring any comment) and append
    // it unchanged. Two EOCDs, both pointing at the same CD.
    let copy: Vec<u8> = bytes[eocd..eocd + 22].to_vec();
    // Ensure the existing EOCD has zero-length comment so backward scan
    // finds our appended copy first.
    bytes[eocd + 20..eocd + 22].copy_from_slice(&0_u16.to_le_bytes());
    bytes.truncate(eocd + 22);
    bytes.extend_from_slice(&copy);
}

// ---- Minimal AXML encoder ---------------------------------------------
//
// Enough to emit a syntactically-valid AndroidManifest.xml that
// `binary_xml::decode` accepts and `manifest::Manifest::from_binary_xml`
// parses. UTF-8 string pool (flag 0x100). One namespace (android). All
// attributes are string-typed; booleans are encoded as typed ints via
// `attr_bool` (data_type 0x12). Not a general-purpose AXML writer —
// shaped for the 4 fixtures' needs.

const AXML_MAGIC: u32 = 0x0008_0003;
const CHUNK_STRING_POOL: u16 = 0x0001;
const CHUNK_RESOURCE_IDS: u16 = 0x0180;
const CHUNK_START_NAMESPACE: u16 = 0x0100;
const CHUNK_END_NAMESPACE: u16 = 0x0101;
const CHUNK_START_ELEMENT: u16 = 0x0102;
const CHUNK_END_ELEMENT: u16 = 0x0103;

const NS_ANDROID_URI: &str = "http://schemas.android.com/apk/res/android";
const NS_ANDROID_PREFIX: &str = "android";

// Android framework resource IDs for common attrs. Needed because the
// decoder (manifest.rs) matches on attribute name, but the AXML format
// requires a resource-id map for namespaced attrs; droidsaw-apk is
// name-driven, so these can be stubs.
const RESID_STUB: u32 = 0x0101_0000;

/// Attribute value: either a raw string or a typed boolean. (No int
/// variants yet — add one if a fixture needs typed ints.)
enum AttrVal<'a> {
    Str(&'a str),
    Bool(bool),
}

struct Attr<'a> {
    /// Namespace URI; None means no namespace (e.g. `package`).
    ns: Option<&'static str>,
    name: &'a str,
    value: AttrVal<'a>,
}

struct Elem<'a> {
    name: &'a str,
    attrs: Vec<Attr<'a>>,
    children: Vec<Elem<'a>>,
}

fn encode_axml(root: &Elem<'_>) -> Vec<u8> {
    // Collect all unique strings in insertion order.
    let mut pool: Vec<String> = Vec::new();
    let mut intern = |pool: &mut Vec<String>, s: &str| -> u32 {
        if let Some(i) = pool.iter().position(|x| x == s) {
            i as u32
        } else {
            pool.push(s.to_string());
            (pool.len() - 1) as u32
        }
    };
    // Root namespace declaration comes first — prefix + uri.
    let ns_prefix_idx = intern(&mut pool, NS_ANDROID_PREFIX);
    let ns_uri_idx = intern(&mut pool, NS_ANDROID_URI);

    // Recurse to intern every string used.
    fn walk<'a>(
        e: &Elem<'a>,
        pool: &mut Vec<String>,
        intern_fn: &mut impl FnMut(&mut Vec<String>, &str) -> u32,
    ) {
        intern_fn(pool, e.name);
        for a in &e.attrs {
            intern_fn(pool, a.name);
            if let AttrVal::Str(s) = a.value {
                intern_fn(pool, s);
            }
        }
        for c in &e.children {
            walk(c, pool, intern_fn);
        }
    }
    walk(root, &mut pool, &mut intern);

    // Resource ID map: one entry per attribute name that belongs to the
    // android namespace. Droidsaw-apk is name-driven so stubs work.
    let mut attr_name_indexes: Vec<u32> = Vec::new();
    fn collect_attr_names<'a>(e: &Elem<'a>, pool: &[String], out: &mut Vec<u32>) {
        for a in &e.attrs {
            if a.ns == Some(NS_ANDROID_URI)
                && let Some(i) = pool.iter().position(|x| x == a.name)
            {
                let i = i as u32;
                if !out.contains(&i) {
                    out.push(i);
                }
            }
        }
        for c in &e.children {
            collect_attr_names(c, pool, out);
        }
    }
    collect_attr_names(root, &pool, &mut attr_name_indexes);

    // ------ string pool chunk ------
    let mut sp_body: Vec<u8> = Vec::new();
    let mut offsets: Vec<u32> = Vec::with_capacity(pool.len());
    for s in &pool {
        offsets.push(sp_body.len() as u32);
        let utf8 = s.as_bytes();
        // UTF-8 string: [utf16_len varint][utf8_len varint][utf8 bytes][\0]
        write_utf8_lp(&mut sp_body, utf8.len());
        write_utf8_lp(&mut sp_body, utf8.len());
        sp_body.extend_from_slice(utf8);
        sp_body.push(0);
    }
    // String pool header: 28 bytes + offset table + body; pad to 4-byte align.
    let sp_offset_table_size = 4 * pool.len();
    let mut sp_chunk_size = 28 + sp_offset_table_size + sp_body.len();
    while !sp_chunk_size.is_multiple_of(4) {
        sp_body.push(0);
        sp_chunk_size += 1;
    }
    let strings_start = (28 + sp_offset_table_size) as u32;

    let mut sp = Vec::new();
    sp.extend_from_slice(&CHUNK_STRING_POOL.to_le_bytes());
    sp.extend_from_slice(&28_u16.to_le_bytes()); // header_size
    sp.extend_from_slice(&(sp_chunk_size as u32).to_le_bytes());
    sp.extend_from_slice(&(pool.len() as u32).to_le_bytes()); // string_count
    sp.extend_from_slice(&0_u32.to_le_bytes()); // style_count
    sp.extend_from_slice(&0x100_u32.to_le_bytes()); // flags: UTF-8
    sp.extend_from_slice(&strings_start.to_le_bytes());
    sp.extend_from_slice(&0_u32.to_le_bytes()); // styles_start
    for off in &offsets {
        sp.extend_from_slice(&off.to_le_bytes());
    }
    sp.extend_from_slice(&sp_body);

    // ------ resource map chunk ------
    let rm_chunk_size = 8 + 4 * attr_name_indexes.len();
    let mut rm = Vec::new();
    rm.extend_from_slice(&CHUNK_RESOURCE_IDS.to_le_bytes());
    rm.extend_from_slice(&8_u16.to_le_bytes()); // header_size
    rm.extend_from_slice(&(rm_chunk_size as u32).to_le_bytes());
    for _ in &attr_name_indexes {
        rm.extend_from_slice(&RESID_STUB.to_le_bytes());
    }

    // ------ namespace + elements ------
    let mut body: Vec<u8> = Vec::new();

    // Start namespace
    body.extend_from_slice(&CHUNK_START_NAMESPACE.to_le_bytes());
    body.extend_from_slice(&16_u16.to_le_bytes()); // header_size
    body.extend_from_slice(&24_u32.to_le_bytes()); // chunk_size
    body.extend_from_slice(&0_u32.to_le_bytes()); // line_number
    body.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes()); // comment
    body.extend_from_slice(&ns_prefix_idx.to_le_bytes());
    body.extend_from_slice(&ns_uri_idx.to_le_bytes());

    fn pool_idx(pool: &[String], s: &str) -> u32 {
        pool.iter()
            .position(|x| x == s)
            .expect("string not interned") as u32
    }

    fn write_element(body: &mut Vec<u8>, e: &Elem<'_>, pool: &[String]) {
        let name_idx = pool_idx(pool, e.name);
        // Start element chunk
        let attr_count = e.attrs.len() as u16;
        let chunk_size = 36 + 20 * u32::from(attr_count);
        body.extend_from_slice(&CHUNK_START_ELEMENT.to_le_bytes());
        body.extend_from_slice(&16_u16.to_le_bytes()); // header_size
        body.extend_from_slice(&chunk_size.to_le_bytes());
        body.extend_from_slice(&0_u32.to_le_bytes()); // line_number
        body.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes()); // comment
        body.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes()); // ns_ref (element has no ns)
        body.extend_from_slice(&name_idx.to_le_bytes());
        body.extend_from_slice(&20_u16.to_le_bytes()); // attr_start
        body.extend_from_slice(&20_u16.to_le_bytes()); // attr_size
        body.extend_from_slice(&attr_count.to_le_bytes());
        body.extend_from_slice(&0_u16.to_le_bytes()); // id_index
        body.extend_from_slice(&0_u16.to_le_bytes()); // class_index
        body.extend_from_slice(&0_u16.to_le_bytes()); // style_index
        for a in &e.attrs {
            let ns_ref: u32 = match a.ns {
                Some(NS_ANDROID_URI) => pool_idx(pool, NS_ANDROID_URI),
                _ => 0xFFFF_FFFF,
            };
            let name_ref = pool_idx(pool, a.name);
            let (raw_ref, dtype, data) = match &a.value {
                AttrVal::Str(s) => (pool_idx(pool, s), 0x03_u8, pool_idx(pool, s)),
                AttrVal::Bool(b) => (0xFFFF_FFFF_u32, 0x12_u8, if *b { 0xFFFF_FFFF } else { 0 }),
            };
            body.extend_from_slice(&ns_ref.to_le_bytes());
            body.extend_from_slice(&name_ref.to_le_bytes());
            body.extend_from_slice(&raw_ref.to_le_bytes());
            // typed_value: size u16=8, res0 u8=0, data_type u8, data u32
            body.extend_from_slice(&8_u16.to_le_bytes());
            body.push(0);
            body.push(dtype);
            body.extend_from_slice(&data.to_le_bytes());
        }
        for c in &e.children {
            write_element(body, c, pool);
        }
        // End element chunk
        body.extend_from_slice(&CHUNK_END_ELEMENT.to_le_bytes());
        body.extend_from_slice(&16_u16.to_le_bytes());
        body.extend_from_slice(&24_u32.to_le_bytes());
        body.extend_from_slice(&0_u32.to_le_bytes()); // line_number
        body.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes()); // comment
        body.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes()); // ns_ref
        body.extend_from_slice(&name_idx.to_le_bytes());
    }
    write_element(&mut body, root, &pool);

    // End namespace
    body.extend_from_slice(&CHUNK_END_NAMESPACE.to_le_bytes());
    body.extend_from_slice(&16_u16.to_le_bytes());
    body.extend_from_slice(&24_u32.to_le_bytes());
    body.extend_from_slice(&0_u32.to_le_bytes());
    body.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes());
    body.extend_from_slice(&ns_prefix_idx.to_le_bytes());
    body.extend_from_slice(&ns_uri_idx.to_le_bytes());

    // ------ assemble header ------
    let total = 8 + sp.len() + rm.len() + body.len();
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&AXML_MAGIC.to_le_bytes());
    out.extend_from_slice(&(total as u32).to_le_bytes());
    out.extend_from_slice(&sp);
    out.extend_from_slice(&rm);
    out.extend_from_slice(&body);
    out
}

/// Write a UTF-8 string-pool length prefix. Spec: if >= 0x80, high bit of
/// first byte set; length = ((b0 & 0x7f) << 8) | b1. Else single byte.
fn write_utf8_lp(out: &mut Vec<u8>, n: usize) {
    if n < 0x80 {
        out.push(n as u8);
    } else {
        out.push(((n >> 8) as u8) | 0x80);
        out.push((n & 0xff) as u8);
    }
}

fn axml_debuggable_true() -> Vec<u8> {
    let root = Elem {
        name: "manifest",
        attrs: vec![Attr {
            ns: None,
            name: "package",
            value: AttrVal::Str("com.example.debuggable"),
        }],
        children: vec![Elem {
            name: "application",
            attrs: vec![Attr {
                ns: Some(NS_ANDROID_URI),
                name: "debuggable",
                value: AttrVal::Bool(true),
            }],
            children: vec![],
        }],
    };
    encode_axml(&root)
}

fn axml_many_permissions(n: usize) -> Vec<u8> {
    // Need to materialize permission names as owned Strings so the Attr<'_>
    // references have a stable lifetime scope.
    let names: Vec<String> = (0..n)
        .map(|i| format!("android.permission.DROIDSAW_PERM_{i:03}"))
        .collect();
    let children: Vec<Elem<'_>> = names
        .iter()
        .map(|name| Elem {
            name: "uses-permission",
            attrs: vec![Attr {
                ns: Some(NS_ANDROID_URI),
                name: "name",
                value: AttrVal::Str(name.as_str()),
            }],
            children: vec![],
        })
        .collect();
    let root = Elem {
        name: "manifest",
        attrs: vec![Attr {
            ns: None,
            name: "package",
            value: AttrVal::Str("com.example.perms"),
        }],
        children,
    };
    encode_axml(&root)
}

fn axml_exported_components(n: usize) -> Vec<u8> {
    let activity_names: Vec<String> = (0..n)
        .map(|i| format!("com.example.exported.Activity{i}"))
        .collect();
    let activity_children: Vec<Elem<'_>> = activity_names
        .iter()
        .map(|name| Elem {
            name: "activity",
            attrs: vec![
                Attr {
                    ns: Some(NS_ANDROID_URI),
                    name: "name",
                    value: AttrVal::Str(name.as_str()),
                },
                Attr {
                    ns: Some(NS_ANDROID_URI),
                    name: "exported",
                    value: AttrVal::Bool(true),
                },
            ],
            children: vec![],
        })
        .collect();
    let root = Elem {
        name: "manifest",
        attrs: vec![Attr {
            ns: None,
            name: "package",
            value: AttrVal::Str("com.example.exports"),
        }],
        children: vec![Elem {
            name: "application",
            attrs: vec![],
            children: activity_children,
        }],
    };
    encode_axml(&root)
}

fn axml_locale_fallback() -> Vec<u8> {
    let root = Elem {
        name: "manifest",
        attrs: vec![Attr {
            ns: None,
            name: "package",
            value: AttrVal::Str("com.example.locale"),
        }],
        children: vec![Elem {
            name: "application",
            attrs: vec![Attr {
                ns: Some(NS_ANDROID_URI),
                name: "localeConfig",
                value: AttrVal::Str("@0x7f040000"),
            }],
            children: vec![Elem {
                name: "meta-data",
                attrs: vec![
                    Attr {
                        ns: Some(NS_ANDROID_URI),
                        name: "name",
                        value: AttrVal::Str("android.app.locale_config"),
                    },
                    Attr {
                        ns: Some(NS_ANDROID_URI),
                        name: "resource",
                        value: AttrVal::Str("@0x7f040000"),
                    },
                ],
                children: vec![],
            }],
        }],
    };
    encode_axml(&root)
}

/// Synthesize an `AndroidManifest.xml` for the widget-configure-activity
/// FP fixture. Two activities — one configure, one ordinary — and
/// one widget receiver pointing at `<resource_path>` (a literal `res/`
/// path so the cross-reference works without a populated resource table).
///
/// The literal `res/` form bypasses the `@0xRESID`-via-arsc resolver in
/// `resolve_widget_configure_activities`; the test confirms suppression
/// works on the literal-path code path. (Resource-table resolution is
/// the same code path as B.7 accessibility-services, already exercised
/// in production parsing.)
fn axml_widget_configure_manifest(resource_path: &str) -> Vec<u8> {
    // Activities under <application>: configure (the FP) + ordinary (the
    // anti-regression negative case). Both `exported=true` with no
    // permission guard, no MAIN intent filter — so without the swap they
    // would both fire EXPORTED_NO_PERMISSION.
    let configure_activity = Elem {
        name: "activity",
        attrs: vec![
            Attr {
                ns: Some(NS_ANDROID_URI),
                name: "name",
                value: AttrVal::Str("com.example.widget.WidgetConfigActivity"),
            },
            Attr {
                ns: Some(NS_ANDROID_URI),
                name: "exported",
                value: AttrVal::Bool(true),
            },
        ],
        children: vec![],
    };
    let other_activity = Elem {
        name: "activity",
        attrs: vec![
            Attr {
                ns: Some(NS_ANDROID_URI),
                name: "name",
                value: AttrVal::Str("com.example.widget.OtherActivity"),
            },
            Attr {
                ns: Some(NS_ANDROID_URI),
                name: "exported",
                value: AttrVal::Bool(true),
            },
        ],
        children: vec![],
    };
    // The widget receiver: APPWIDGET_UPDATE intent-filter + meta-data
    // pointing at `<appwidget-provider>` resource XML.
    let widget_receiver = Elem {
        name: "receiver",
        attrs: vec![
            Attr {
                ns: Some(NS_ANDROID_URI),
                name: "name",
                value: AttrVal::Str("com.example.widget.WidgetReceiver"),
            },
            Attr {
                ns: Some(NS_ANDROID_URI),
                name: "exported",
                value: AttrVal::Bool(true),
            },
        ],
        children: vec![
            Elem {
                name: "intent-filter",
                attrs: vec![],
                children: vec![Elem {
                    name: "action",
                    attrs: vec![Attr {
                        ns: Some(NS_ANDROID_URI),
                        name: "name",
                        value: AttrVal::Str("android.appwidget.action.APPWIDGET_UPDATE"),
                    }],
                    children: vec![],
                }],
            },
            Elem {
                name: "meta-data",
                attrs: vec![
                    Attr {
                        ns: Some(NS_ANDROID_URI),
                        name: "name",
                        value: AttrVal::Str("android.appwidget.provider"),
                    },
                    Attr {
                        ns: Some(NS_ANDROID_URI),
                        name: "resource",
                        value: AttrVal::Str(resource_path),
                    },
                ],
                children: vec![],
            },
        ],
    };

    let root = Elem {
        name: "manifest",
        attrs: vec![Attr {
            ns: None,
            name: "package",
            value: AttrVal::Str("com.example.widget"),
        }],
        children: vec![Elem {
            name: "application",
            attrs: vec![],
            children: vec![configure_activity, other_activity, widget_receiver],
        }],
    };
    encode_axml(&root)
}

/// Synthesize an `<appwidget-provider>` resource XML carrying
/// `android:configure="<configure>"`. Other widget attributes
/// (initialLayout, minWidth, …) are omitted — the parser ignores them.
fn axml_appwidget_provider(configure: &str) -> Vec<u8> {
    let root = Elem {
        name: "appwidget-provider",
        attrs: vec![Attr {
            ns: Some(NS_ANDROID_URI),
            name: "configure",
            value: AttrVal::Str(configure),
        }],
        children: vec![],
    };
    encode_axml(&root)
}

// ---- AAB protobuf XmlNode helpers -------------------------------------
//
// `aab::decode_xml_node` (src/aab.rs) parses a protobuf `XmlNode` message
// with a nested `XmlElement` (tag 2, length-delimited) whose tag-name
// field (tag 1) carries the element name. For the fixture we just need
// a minimal XmlNode that encodes `<manifest package="..."><application/></manifest>`.
// Protobuf encoders are private in src/aab.rs; re-implemented here for testing.

fn proto_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn proto_len_delim(out: &mut Vec<u8>, tag: u64, bytes: &[u8]) {
    proto_varint(out, (tag << 3) | 2); // wire type 2 (length-delimited)
    proto_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

/// Encode a protobuf XmlAttribute for tag 3 inside an XmlElement.
/// Fields: tag 1 = namespace_uri (string, absent), tag 2 = name (string),
/// tag 3 = value (string), tag 4 = value_source (skipped).
fn proto_xml_attribute(namespace: &str, name: &str, value: &str) -> Vec<u8> {
    let mut attr = Vec::new();
    if !namespace.is_empty() {
        proto_len_delim(&mut attr, 1, namespace.as_bytes());
    }
    proto_len_delim(&mut attr, 2, name.as_bytes());
    proto_len_delim(&mut attr, 3, value.as_bytes());
    attr
}

/// Encode a protobuf XmlElement per AOSP `Resources.proto`: tag 1 =
/// namespace_declaration (skip), tag 2 = namespace_uri (skip), tag 3 =
/// name, tag 4 = attribute (repeated), tag 5 = child (repeated XmlNode).
fn proto_xml_element(name: &str, attrs: &[(&str, &str, &str)], children: &[Vec<u8>]) -> Vec<u8> {
    let mut elem = Vec::new();
    proto_len_delim(&mut elem, 3, name.as_bytes()); // tag 3 = name
    for (ns, n, v) in attrs {
        let a = proto_xml_attribute(ns, n, v);
        proto_len_delim(&mut elem, 4, &a); // tag 4 = attribute
    }
    for child in children {
        proto_len_delim(&mut elem, 5, child); // tag 5 = child (XmlNode)
    }
    elem
}

/// Encode a protobuf XmlNode: tag 1 = element (XmlElement, oneof node).
fn proto_xml_node(element_bytes: &[u8]) -> Vec<u8> {
    let mut node = Vec::new();
    proto_len_delim(&mut node, 1, element_bytes); // tag 1 = element
    node
}

fn aab_manifest_xmlnode(package: &str) -> Vec<u8> {
    let application = proto_xml_element("application", &[], &[]);
    let application_node = proto_xml_node(&application);
    let manifest = proto_xml_element("manifest", &[("", "package", package)], &[application_node]);
    proto_xml_node(&manifest)
}

/// `BundleConfig.pb` presence is checked by `parse_aab` to flag the
/// container as an AAB. The content isn't parsed — any non-empty bytes
/// marked as BundleConfig satisfy the check.
fn aab_bundle_config_stub() -> Vec<u8> {
    // Minimal protobuf BundleConfig with tag 1 (version) = "0.14.0"
    let mut v = Vec::new();
    proto_len_delim(&mut v, 1, b"0.14.0");
    v
}

// ── Android v1 signing synth ──────────────────────────────────────────
//
// Produces a minimal valid v1-signed APK: MANIFEST.MF + CERT.SF +
// PKCS#7 CERT.RSA. Ephemeral RSA-2048 per-call; summary is deterministic
// because `ApkFixtureSummary` captures only presence/validity enums, not
// raw crypto bytes. Reference: <https://source.android.com/security/apksigning#v1>.

fn v1_signed_apk_bytes(entries: &[(&str, &[u8])]) -> anyhow::Result<Vec<u8>> {
    v1_signed_apk_bytes_inner(entries, /*tamper=*/ false)
}

/// Adversarial variant: produces a v1-signed APK whose SignerInfo
/// `encryptedDigest` is a single byte off from the valid signature.
/// Used by `v1_signed_tampered` fixture — without the fix, the byte-
/// flipped APK silently verifies; with the guard the verifier rejects.
fn v1_signed_apk_bytes_tampered(entries: &[(&str, &[u8])]) -> anyhow::Result<Vec<u8>> {
    v1_signed_apk_bytes_inner(entries, /*tamper=*/ true)
}

fn v1_signed_apk_bytes_inner(entries: &[(&str, &[u8])], tamper: bool) -> anyhow::Result<Vec<u8>> {
    use rsa::RsaPrivateKey;
    use rsa::pkcs1v15::Pkcs1v15Sign;
    use sha2::{Digest, Sha256};

    let mut rng = rand::rng();
    let sk = RsaPrivateKey::new(&mut rng, 2048)?;
    let cert_der = build_self_signed_cert_der(&sk)?;
    let (manifest_mf, cert_sf) = build_manifest_and_cert_sf(entries);
    let cert_sf_digest = Sha256::digest(cert_sf.as_bytes());
    let mut signature = sk.sign(Pkcs1v15Sign::new::<Sha256>(), &cert_sf_digest)?;
    if tamper {
        // Flip a byte in the middle of the signature so RSA verification
        // fails. The cert is unchanged so the fingerprint pin still
        // matches; the SignerInfo digest is the load-bearing tamper signal.
        if let Some(b) = signature.get_mut(42) {
            *b ^= 0xFF;
        }
    }
    let cert_rsa = build_pkcs7_signeddata(&cert_der, &signature)?;

    // Assemble ZIP. Order: META-INF first (Android convention), then
    // user entries. Using STORED so entry digests match uncompressed
    // bytes (Android v1 spec computes SHA over uncompressed content).
    let mut out = Vec::new();
    {
        let mut zw = ZipWriter::new(std::io::Cursor::new(&mut out));
        let opts: SimpleFileOptions =
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
        let meta = [
            ("META-INF/MANIFEST.MF", manifest_mf.as_bytes()),
            ("META-INF/CERT.SF", cert_sf.as_bytes()),
            ("META-INF/CERT.RSA", cert_rsa.as_slice()),
        ];
        for (name, bytes) in meta {
            zw.start_file(name, opts)
                .map_err(|e| anyhow::anyhow!(e.to_string()))?;
            zw.write_all(bytes)?;
        }
        for (name, bytes) in entries {
            zw.start_file(*name, opts)
                .map_err(|e| anyhow::anyhow!(e.to_string()))?;
            zw.write_all(bytes)?;
        }
        zw.finish().map_err(|e| anyhow::anyhow!(e.to_string()))?;
    }
    Ok(out)
}

fn build_manifest_and_cert_sf(entries: &[(&str, &[u8])]) -> (String, String) {
    use base64::Engine as _;
    use sha2::{Digest, Sha256};
    let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);

    let mut mf = String::from("Manifest-Version: 1.0\r\nCreated-By: droidsaw-fixture\r\n\r\n");
    let mut sections: Vec<String> = Vec::with_capacity(entries.len());
    for (name, bytes) in entries {
        let section = format!(
            "Name: {name}\r\nSHA-256-Digest: {}\r\n\r\n",
            b64(&Sha256::digest(bytes))
        );
        mf.push_str(&section);
        sections.push(section);
    }
    let mf_digest = b64(&Sha256::digest(mf.as_bytes()));
    let mut sf = format!(
        "Signature-Version: 1.0\r\nCreated-By: droidsaw-fixture\r\nSHA-256-Digest-Manifest: {mf_digest}\r\n\r\n"
    );
    for ((name, _), section) in entries.iter().zip(sections.iter()) {
        sf.push_str(&format!(
            "Name: {name}\r\nSHA-256-Digest: {}\r\n\r\n",
            b64(&Sha256::digest(section.as_bytes()))
        ));
    }
    (mf, sf)
}

/// Minimal BuilderProfile that emits a self-signed cert with NO X.509v3
/// extensions — matches the original hand-rolled fixture cert (which had
/// `extensions: None`). Standard profiles like `cabf::Root` auto-emit
/// SubjectKeyIdentifier + AuthorityKeyIdentifier + BasicConstraints +
/// KeyUsage, and the AKI requires elements not present in our minimal
/// signing-only setup. This profile is **fixture-only** — never use for
/// real certs.
struct FixtureSelfSignedProfile {
    name: x509_cert::name::Name,
}

impl x509_cert::builder::profile::BuilderProfile for FixtureSelfSignedProfile {
    fn get_issuer(&self, _subject: &x509_cert::name::Name) -> x509_cert::name::Name {
        self.name.clone()
    }
    fn get_subject(&self) -> x509_cert::name::Name {
        self.name.clone()
    }
    fn build_extensions(
        &self,
        _spk: x509_cert::spki::SubjectPublicKeyInfoRef<'_>,
        _issuer_spk: x509_cert::spki::SubjectPublicKeyInfoRef<'_>,
        _tbs: &x509_cert::TbsCertificate,
    ) -> x509_cert::builder::Result<Vec<x509_cert::ext::Extension>> {
        Ok(Vec::new())
    }
}

fn build_self_signed_cert_der(sk: &rsa::RsaPrivateKey) -> anyhow::Result<Vec<u8>> {
    use der::Encode;
    use rsa::pkcs1v15::SigningKey;
    use rsa::signature::Keypair;
    use sha2::Sha256;
    use std::str::FromStr;
    use std::time::Duration;
    use x509_cert::Certificate;
    use x509_cert::builder::{Builder, CertificateBuilder};
    use x509_cert::name::Name;
    use x509_cert::serial_number::SerialNumber;
    use x509_cert::spki::SubjectPublicKeyInfo;
    use x509_cert::time::Validity;

    // x509-cert 0.3 made TbsCertificate/Certificate fields private; the only
    // public construction path is via CertificateBuilder + a profile + a
    // signature::Signer-implementing keypair. Use a custom no-extensions
    // profile (FixtureSelfSignedProfile above) to match the original
    // hand-rolled cert shape exactly.
    let signing_key: SigningKey<Sha256> = SigningKey::new(sk.clone());
    let spki = SubjectPublicKeyInfo::from_key(&signing_key.verifying_key())?;

    let name = Name::from_str("CN=droidsaw-fixture")?;
    let profile = FixtureSelfSignedProfile { name };
    let serial = SerialNumber::from(1u32);
    let validity = Validity::from_now(Duration::from_secs(7 * 365 * 24 * 3600))?;

    let builder = CertificateBuilder::new(profile, serial, validity, spki)?;
    let cert: Certificate = builder.build::<_, rsa::pkcs1v15::Signature>(&signing_key)?;

    Ok(cert.to_der()?)
}

fn build_pkcs7_signeddata(cert_der: &[u8], cert_sf_signature: &[u8]) -> anyhow::Result<Vec<u8>> {
    // Hand-rolled CMS SignedData matching the minimum shape that
    // `droidsaw-apk::signing::extract_cert_from_pkcs7` walks:
    //
    //   ContentInfo SEQUENCE {
    //     OID signedData (1.2.840.113549.1.7.2),
    //     [0] EXPLICIT SignedData SEQUENCE {
    //       INTEGER version=1,
    //       SET digestAlgorithms { SEQUENCE { OID sha256, NULL } },
    //       SEQUENCE encapContentInfo { OID id-data (1.2.840.113549.1.7.1) },
    //       [0] IMPLICIT certs { <cert_der> },
    //       SET signerInfos { SEQUENCE SignerInfo { ... } }
    //     }
    //   }
    //
    // The extractor reads only up through the certs field; signerInfos
    // is included for CMS-well-formedness.
    fn enc_len(n: usize, out: &mut Vec<u8>) {
        if n < 0x80 {
            out.push(n as u8);
        } else {
            let mut buf = Vec::new();
            let mut v = n;
            while v > 0 {
                buf.push(v as u8);
                v >>= 8;
            }
            buf.reverse();
            out.push(0x80 | buf.len() as u8);
            out.extend_from_slice(&buf);
        }
    }
    fn wrap(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut v = vec![tag];
        enc_len(body.len(), &mut v);
        v.extend_from_slice(body);
        v
    }
    // OID encodings
    const OID_SIGNED_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02]; // 1.2.840.113549.1.7.2
    const OID_ID_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01]; // 1.2.840.113549.1.7.1
    const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]; // 2.16.840.1.101.3.4.2.1
    const OID_RSA_ENC: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01]; // 1.2.840.113549.1.1.1

    let oid_wrap = |oid: &[u8]| wrap(0x06, oid);
    let null = vec![0x05, 0x00];

    // digestAlgorithms: SET { SEQUENCE { OID sha256, NULL } }
    let sha256_alg = {
        let mut body = oid_wrap(OID_SHA256);
        body.extend_from_slice(&null);
        wrap(0x30, &body)
    };
    let digest_algorithms = wrap(0x31, &sha256_alg);

    // encapContentInfo: SEQUENCE { OID id-data } — detached (no content)
    let encap_content = wrap(0x30, &oid_wrap(OID_ID_DATA));

    // certs [0] IMPLICIT: raw tag 0xA0 + length + cert DER
    let certs = wrap(0xA0, cert_der);

    // SignerInfo SEQUENCE: version=1, sid=IssuerAndSerialNumber,
    // digestAlgorithm, (no signedAttrs), signatureAlgorithm, signature
    let version_1 = vec![0x02, 0x01, 0x01];
    // IssuerAndSerialNumber: SEQUENCE { issuer Name, serialNumber INTEGER }
    // Minimal issuer: empty SEQUENCE (RDNSequence of zero RDNs). Parsers
    // that strictly validate would reject; the extractor doesn't read
    // SignerInfo at all.
    let empty_rdn_seq = wrap(0x30, &[]);
    let serial_1 = vec![0x02, 0x01, 0x01];
    let issuer_serial = {
        let mut body = empty_rdn_seq;
        body.extend_from_slice(&serial_1);
        wrap(0x30, &body)
    };
    let sig_alg_rsa = {
        let mut body = oid_wrap(OID_RSA_ENC);
        body.extend_from_slice(&null);
        wrap(0x30, &body)
    };
    let signer_info = {
        let mut body = version_1;
        body.extend_from_slice(&issuer_serial);
        body.extend_from_slice(&sha256_alg);
        body.extend_from_slice(&sig_alg_rsa);
        body.extend_from_slice(&wrap(0x04, cert_sf_signature)); // OCTET STRING
        wrap(0x30, &body)
    };
    let signer_infos = wrap(0x31, &signer_info);

    // SignedData SEQUENCE
    let signed_data = {
        let mut body = vec![0x02, 0x01, 0x01]; // version=1
        body.extend_from_slice(&digest_algorithms);
        body.extend_from_slice(&encap_content);
        body.extend_from_slice(&certs);
        body.extend_from_slice(&signer_infos);
        wrap(0x30, &body)
    };

    // [0] EXPLICIT wrapper
    let signed_data_tagged = wrap(0xA0, &signed_data);

    // ContentInfo SEQUENCE { OID signedData, [0] EXPLICIT signedData }
    let mut content_info_body = oid_wrap(OID_SIGNED_DATA);
    content_info_body.extend_from_slice(&signed_data_tagged);
    Ok(wrap(0x30, &content_info_body))
}

/// Build a v1-signed APK whose CERT.RSA's SignerInfo carries
/// `signedAttrs` PRESENT and emits its two attributes on the wire in
/// NON-canonical order (messageDigest before contentType). The signature
/// is computed over the canonical-sorted SET form per RFC 5652 §5.4 +
/// X.690 §11.6 — without the guard, droidsaw's `extract_first_signerinfo` re-tags
/// the wire body verbatim → the verifier digests non-canonical → the RSA
/// verify fails → `V1_PKCS7_NOT_VERIFIED`. With the guard, the walker
/// canonical-sorts before re-tagging → digest matches → verifies.
///
/// Fixture for the CMS signedAttrs canonical-sort guard.
fn v1_signed_apk_bytes_signedattrs_unsorted(
    entries: &[(&str, &[u8])],
) -> anyhow::Result<Vec<u8>> {
    use rsa::RsaPrivateKey;
    use rsa::pkcs1v15::Pkcs1v15Sign;
    use sha2::{Digest, Sha256};

    let mut rng = rand::rng();
    let sk = RsaPrivateKey::new(&mut rng, 2048)?;
    let cert_der = build_self_signed_cert_der(&sk)?;
    let (manifest_mf, cert_sf) = build_manifest_and_cert_sf(entries);

    // SHA-256 of the *.SF bytes — goes inside the messageDigest attribute.
    let sf_digest = Sha256::digest(cert_sf.as_bytes());

    // Local hand-rolled TLV helpers (same shape as build_pkcs7_signeddata).
    fn enc_len(n: usize, out: &mut Vec<u8>) {
        if n < 0x80 {
            out.push(n as u8);
        } else {
            let mut buf = Vec::new();
            let mut v = n;
            while v > 0 {
                buf.push(v as u8);
                v >>= 8;
            }
            buf.reverse();
            out.push(0x80 | buf.len() as u8);
            out.extend_from_slice(&buf);
        }
    }
    fn wrap(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut v = vec![tag];
        enc_len(body.len(), &mut v);
        v.extend_from_slice(body);
        v
    }

    // OID encodings
    const OID_SIGNED_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02];
    const OID_ID_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01];
    const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
    const OID_RSA_ENC: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
    // PKCS#9 attribute OIDs (CMS signedAttrs).
    const OID_PKCS9_CONTENT_TYPE: &[u8] =
        &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x03];
    const OID_PKCS9_MESSAGE_DIGEST: &[u8] =
        &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x04];

    let oid_wrap = |oid: &[u8]| wrap(0x06, oid);
    let null = vec![0x05, 0x00];

    // digestAlgorithms: SET { SEQUENCE { OID sha256, NULL } }
    let sha256_alg = {
        let mut body = oid_wrap(OID_SHA256);
        body.extend_from_slice(&null);
        wrap(0x30, &body)
    };
    let digest_algorithms = wrap(0x31, &sha256_alg);
    let encap_content = wrap(0x30, &oid_wrap(OID_ID_DATA));
    let certs = wrap(0xA0, &cert_der);

    // contentType attribute: SEQUENCE { OID id-contentType, SET { OID id-data } }
    let attr_content_type = {
        let value_set = wrap(0x31, &oid_wrap(OID_ID_DATA));
        let mut body = oid_wrap(OID_PKCS9_CONTENT_TYPE);
        body.extend_from_slice(&value_set);
        wrap(0x30, &body)
    };
    // messageDigest attribute: SEQUENCE { OID id-messageDigest,
    //   SET { OCTET STRING sha256(cert_sf) } }
    let attr_message_digest = {
        let octet_str = wrap(0x04, &sf_digest);
        let value_set = wrap(0x31, &octet_str);
        let mut body = oid_wrap(OID_PKCS9_MESSAGE_DIGEST);
        body.extend_from_slice(&value_set);
        wrap(0x30, &body)
    };

    // Canonical order per X.690 §11.6: contentType (OID ends ..09.03) sorts
    // before messageDigest (OID ends ..09.04). The SET-form digest input
    // concatenates them in that order.
    let mut canonical_body = Vec::new();
    canonical_body.extend_from_slice(&attr_content_type);
    canonical_body.extend_from_slice(&attr_message_digest);
    let canonical_set = wrap(0x31, &canonical_body);

    // Sign SHA-256 of the canonical SET form. This is what the verifier
    // will digest with the guard (when the walker canonical-sorts before
    // re-tagging). Without the guard the walker re-tags the wire bytes verbatim,
    // and the verifier digests the non-canonical form → RSA verify fails.
    let digest_input_hash = Sha256::digest(&canonical_set);
    let signature = sk.sign(Pkcs1v15Sign::new::<Sha256>(), &digest_input_hash)?;

    // Wire signedAttrs body: NON-canonical order (messageDigest first).
    // The [0] IMPLICIT tag is 0xA0.
    let mut wire_signed_attrs_body = Vec::new();
    wire_signed_attrs_body.extend_from_slice(&attr_message_digest);
    wire_signed_attrs_body.extend_from_slice(&attr_content_type);
    let wire_signed_attrs = wrap(0xA0, &wire_signed_attrs_body);

    // SignerInfo SEQUENCE: version=1, sid=IssuerAndSerialNumber,
    // digestAlgorithm, signedAttrs (wire/non-canonical), signatureAlgorithm,
    // signature.
    let version_1 = vec![0x02, 0x01, 0x01];
    let empty_rdn_seq = wrap(0x30, &[]);
    let serial_1 = vec![0x02, 0x01, 0x01];
    let issuer_serial = {
        let mut body = empty_rdn_seq;
        body.extend_from_slice(&serial_1);
        wrap(0x30, &body)
    };
    let sig_alg_rsa = {
        let mut body = oid_wrap(OID_RSA_ENC);
        body.extend_from_slice(&null);
        wrap(0x30, &body)
    };
    let signer_info = {
        let mut body = version_1;
        body.extend_from_slice(&issuer_serial);
        body.extend_from_slice(&sha256_alg);
        body.extend_from_slice(&wire_signed_attrs);
        body.extend_from_slice(&sig_alg_rsa);
        body.extend_from_slice(&wrap(0x04, &signature));
        wrap(0x30, &body)
    };
    let signer_infos = wrap(0x31, &signer_info);

    // SignedData SEQUENCE
    let signed_data = {
        let mut body = vec![0x02, 0x01, 0x01];
        body.extend_from_slice(&digest_algorithms);
        body.extend_from_slice(&encap_content);
        body.extend_from_slice(&certs);
        body.extend_from_slice(&signer_infos);
        wrap(0x30, &body)
    };
    let signed_data_tagged = wrap(0xA0, &signed_data);
    let mut content_info_body = oid_wrap(OID_SIGNED_DATA);
    content_info_body.extend_from_slice(&signed_data_tagged);
    let cert_rsa = wrap(0x30, &content_info_body);

    // Assemble ZIP — same shape as `v1_signed_apk_bytes_inner`.
    let mut out = Vec::new();
    {
        let mut zw = ZipWriter::new(std::io::Cursor::new(&mut out));
        let opts: SimpleFileOptions =
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
        let meta = [
            ("META-INF/MANIFEST.MF", manifest_mf.as_bytes()),
            ("META-INF/CERT.SF", cert_sf.as_bytes()),
            ("META-INF/CERT.RSA", cert_rsa.as_slice()),
        ];
        for (name, bytes) in meta {
            zw.start_file(name, opts)
                .map_err(|e| anyhow::anyhow!(e.to_string()))?;
            zw.write_all(bytes)?;
        }
        for (name, bytes) in entries {
            zw.start_file(*name, opts)
                .map_err(|e| anyhow::anyhow!(e.to_string()))?;
            zw.write_all(bytes)?;
        }
        zw.finish().map_err(|e| anyhow::anyhow!(e.to_string()))?;
    }
    Ok(out)
}
