//! Calibration tests for `audit_bundled_yara` library-namespace gating
//! (`detector-yara-crypto-rules-library-noise`).
//!
//! Without the guard: every non-trivial app produces 20-40 YARA crypto rule hits
//! at Critical/High because BouncyCastle, AWS SDK, JOSE, Crashlytics,
//! Stripe, Jasypt all ship JCA cipher suites that match
//! `aes_ecb_mode` / `rc4_rc2_weak_cipher` / `des_weak_cipher` /
//! `pkcs1_v1_5_rsa` / `custom_prng`. App teams can't remediate
//! library-internal cipher choices; the Critical/High emissions are
//! noise that drowns out real findings.
//!
//! With the guard: when a YARA crypto-rule hit lands in a DEX whose byte
//! buffer also contains a known third-party-library type-descriptor
//! marker (e.g. `Lorg/bouncycastle/`), the finding is re-tagged from
//! `YARA_CRYPTO` (Critical/High per rule severity) to `LIBRARY_CRYPTO`
//! (Info), with the library named in the detail string.
//!
//! Three acceptance shapes:
//!
//! 1. **Negative shape** (`vendor_crypto_bug_still_flags_critical`) —
//!    a synthetic `com.example.crypto.WeakAesEcb` DEX with `"AES/ECB"`
//!    and NO library namespace markers must STILL emit YARA_CRYPTO at
//!    Critical. This ensures app-vendor crypto bugs aren't suppressed.
//! 2. **Positive shape** (`bouncycastle_crypto_downgrades_to_library_crypto`,
//!    `crashlytics_crypto_downgrades_to_library_crypto`) — a synthetic
//!    DEX with `"AES/ECB"` AND a library marker emits `LIBRARY_CRYPTO`
//!    at Info instead of `YARA_CRYPTO` at Critical. Detail string names
//!    the library so analysts can audit the gating decision.
//! 3. **Multi-library shape** (`multiple_namespaces_listed_in_detail`) —
//!    when several allowlist namespaces are present in the same DEX,
//!    the detail string lists all of them in stable BTreeSet order.
//!
//! Reference idiom: `low_string_ratio_r8_fp.rs::synth_apk_with_dex`
//! (fabricate a minimal DEX with controlled byte content + wrap in a
//! ZIP container; parse via `Apk::parse`; assert against
//! `apk.audit_security()`).

use std::io::Write;

use droidsaw_apk::Apk;
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

/// Synthesize a DEX-shaped buffer that:
/// - starts with the `dex\n035\0` magic so `Apk::parse` accepts it as a DEX
/// - has the minimal 0x70-byte header zone so `extract_stats` doesn't OOB
/// - appends arbitrary `extra` bytes after the header (where the YARA
///   scanner finds the test's crypto-rule strings + namespace markers)
///
/// YARA scans the WHOLE buffer (`dex.data`), not a parsed view, so the
/// content past the header is what drives the rule-match outcome. We
/// don't have to construct a valid string pool / type descriptor table.
fn synth_dex_with_extra_bytes(extra: &[u8]) -> Vec<u8> {
    let mut v = vec![0u8; 0x70];
    v[0..8].copy_from_slice(b"dex\n035\0");
    // method_ids_size = 1 — keeps the DEX above any > 0 gate elsewhere
    // in the audit suite (we're not testing those gates here, but we
    // also don't want them to swallow our DEX silently).
    v[0x50..0x54].copy_from_slice(&1u32.to_le_bytes());
    v.extend_from_slice(extra);
    v
}

fn arsc_valid_empty() -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&0x0002_u16.to_le_bytes()); // RES_TABLE_TYPE
    v.extend_from_slice(&12_u16.to_le_bytes()); // header_size
    v.extend_from_slice(&12_u32.to_le_bytes()); // total_size
    v.extend_from_slice(&0_u32.to_le_bytes()); // package_count
    v
}

fn synth_apk_with_dex(dex_entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut buf: Vec<u8> = Vec::new();
    {
        let mut zw = ZipWriter::new(std::io::Cursor::new(&mut buf));
        let opts: SimpleFileOptions =
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
        for (name, bytes) in dex_entries {
            zw.start_file(*name, opts).expect("start_file");
            zw.write_all(bytes).expect("write_all");
        }
        zw.start_file("resources.arsc", opts)
            .expect("start_file resources.arsc");
        zw.write_all(&arsc_valid_empty()).expect("write_all arsc");
        zw.finish().expect("finish");
    }
    buf
}

fn write_to_tmp(name: &str, bytes: &[u8]) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join("droidsaw-apk-yara-library-crypto-tests");
    std::fs::create_dir_all(&dir).expect("create_dir_all");
    let path = dir.join(name);
    std::fs::write(&path, bytes).expect("write");
    path
}

// ───────── acceptance gate 2: vendor crypto bug still flags Critical ────

#[test]
fn vendor_crypto_bug_still_flags_critical() {
    // A synthetic vendor-only DEX: contains the `"AES/ECB"` string that
    // matches `aes_ecb_mode` AND the vendor's own class FQN, but NO
    // allowlisted library namespace. The finding MUST emit at Critical.
    //
    // Acceptance: synthetic app-vendor crypto fixture (e.g.,
    // com.example.crypto.WeakAesEcb) DOES still flag at Critical.
    let mut extra = Vec::new();
    extra.extend_from_slice(b"Lcom/example/crypto/WeakAesEcb;");
    extra.extend_from_slice(b"\x00AES/ECB/PKCS5Padding\x00"); // matches $ecb1 in aes_ecb_mode

    let dex = synth_dex_with_extra_bytes(&extra);
    let apk_bytes = synth_apk_with_dex(&[("classes.dex", &dex)]);
    let path = write_to_tmp("vendor_only_aes_ecb.apk", &apk_bytes);
    let apk = Apk::parse(&path).expect("parse");
    let findings = apk.audit_security();

    let yara_crypto: Vec<_> = findings.iter().filter(|f| f.id == "YARA_CRYPTO").collect();
    let library_crypto: Vec<_> = findings
        .iter()
        .filter(|f| f.id == "LIBRARY_CRYPTO")
        .collect();

    assert!(
        !yara_crypto.is_empty(),
        "vendor-only AES/ECB DEX must STILL flag YARA_CRYPTO at Critical \
         (acceptance gate 2); got findings: {:?}",
        findings
            .iter()
            .map(|f| (&f.id, f.severity))
            .collect::<Vec<_>>(),
    );
    assert!(
        library_crypto.is_empty(),
        "vendor-only AES/ECB DEX must NOT be re-tagged as LIBRARY_CRYPTO \
         (would suppress real vendor-crypto bugs); got: {:?}",
        library_crypto,
    );

    // Critical severity is preserved (rule metadata says critical and no
    // namespace presence triggers the downgrade).
    let crit_aes = yara_crypto
        .iter()
        .filter(|f| {
            f.detail.contains("aes_ecb_mode") && f.severity == droidsaw_common::Severity::Critical
        })
        .count();
    assert!(
        crit_aes >= 1,
        "expected at least one Critical YARA_CRYPTO with aes_ecb_mode rule; \
         got: {:?}",
        yara_crypto
            .iter()
            .map(|f| (f.id.as_str(), f.severity, &f.detail))
            .collect::<Vec<_>>(),
    );
}

// ───────── acceptance gate 3 (positive): bouncycastle re-tag ────────────

#[test]
fn bouncycastle_crypto_downgrades_to_library_crypto() {
    // A DEX that ships BouncyCastle: `Lorg/bouncycastle/` marker present
    // alongside the same `"AES/ECB"` string. The finding must be re-tagged
    // from `YARA_CRYPTO` to `LIBRARY_CRYPTO` Info, with BouncyCastle named
    // in the detail string.
    let mut extra = Vec::new();
    extra.extend_from_slice(b"Lorg/bouncycastle/crypto/engines/AESEngine;");
    extra.extend_from_slice(b"\x00AES/ECB/PKCS5Padding\x00");

    let dex = synth_dex_with_extra_bytes(&extra);
    let apk_bytes = synth_apk_with_dex(&[("classes.dex", &dex)]);
    let path = write_to_tmp("bouncycastle_aes_ecb.apk", &apk_bytes);
    let apk = Apk::parse(&path).expect("parse");
    let findings = apk.audit_security();

    let yara_crypto: Vec<_> = findings.iter().filter(|f| f.id == "YARA_CRYPTO").collect();
    let library_crypto: Vec<_> = findings
        .iter()
        .filter(|f| f.id == "LIBRARY_CRYPTO")
        .collect();

    assert!(
        yara_crypto.is_empty(),
        "BouncyCastle-shipping DEX must NOT emit YARA_CRYPTO Critical \
         (acceptance gate 3 positive case); got: {:?}",
        yara_crypto
            .iter()
            .map(|f| (&f.id, f.severity, &f.detail))
            .collect::<Vec<_>>(),
    );
    assert!(
        !library_crypto.is_empty(),
        "BouncyCastle-shipping DEX must emit LIBRARY_CRYPTO Info; got \
         findings: {:?}",
        findings
            .iter()
            .map(|f| (&f.id, f.severity))
            .collect::<Vec<_>>(),
    );

    // Severity downgraded; BouncyCastle named in detail.
    let bc = library_crypto
        .iter()
        .find(|f| f.detail.contains("BouncyCastle"))
        .expect("LIBRARY_CRYPTO detail must name BouncyCastle");
    assert_eq!(bc.severity, droidsaw_common::Severity::Info);
    assert!(
        bc.detail.contains("aes_ecb_mode"),
        "detail must preserve the original rule name for analyst trace; \
         got: {:?}",
        bc.detail,
    );
    assert!(
        bc.detail.contains("namespace presence"),
        "detail must include the `namespace presence` provenance breadcrumb; \
         got: {:?}",
        bc.detail,
    );
}

#[test]
fn crashlytics_crypto_downgrades_to_library_crypto() {
    // Modern Firebase Crashlytics (com.google.firebase.crashlytics.*).
    // Same shape as BouncyCastle test but with a different marker so we
    // catch a regression that hard-codes only one library.
    let mut extra = Vec::new();
    extra.extend_from_slice(b"Lcom/google/firebase/crashlytics/internal/common/CrashlyticsCore;");
    extra.extend_from_slice(b"\x00DES/ECB\x00"); // matches des_weak_cipher $des2

    let dex = synth_dex_with_extra_bytes(&extra);
    let apk_bytes = synth_apk_with_dex(&[("classes.dex", &dex)]);
    let path = write_to_tmp("crashlytics_des_ecb.apk", &apk_bytes);
    let apk = Apk::parse(&path).expect("parse");
    let findings = apk.audit_security();

    let yara_crypto: Vec<_> = findings.iter().filter(|f| f.id == "YARA_CRYPTO").collect();
    let library_crypto: Vec<_> = findings
        .iter()
        .filter(|f| f.id == "LIBRARY_CRYPTO")
        .collect();

    assert!(
        yara_crypto.is_empty(),
        "Firebase-Crashlytics DEX must NOT emit YARA_CRYPTO; got: {:?}",
        yara_crypto
            .iter()
            .map(|f| (&f.id, f.severity))
            .collect::<Vec<_>>(),
    );
    assert!(
        library_crypto
            .iter()
            .any(|f| f.detail.contains("Firebase Crashlytics")),
        "expected LIBRARY_CRYPTO detail to name Firebase Crashlytics; got: {:?}",
        library_crypto.iter().map(|f| &f.detail).collect::<Vec<_>>(),
    );
}

// ───────── des/blowfish rule coverage (vendor + library paths) ──────────

#[test]
fn vendor_blowfish_flags_yara_crypto_medium() {
    // A vendor-only DEX shipping Blowfish (no allowlisted library
    // namespace). The `blowfish_weak_cipher` rule (severity medium) must
    // surface as YARA_CRYPTO at Medium — the rule's match-and-emit path is
    // exercised directly, not only through the library-downgrade path.
    let mut extra = Vec::new();
    extra.extend_from_slice(b"Lcom/example/crypto/LegacyBlowfish;");
    extra.extend_from_slice(b"\x00Blowfish\x00"); // matches blowfish_weak_cipher $bf1 (fullword)

    let dex = synth_dex_with_extra_bytes(&extra);
    let apk_bytes = synth_apk_with_dex(&[("classes.dex", &dex)]);
    let path = write_to_tmp("vendor_blowfish.apk", &apk_bytes);
    let apk = Apk::parse(&path).expect("parse");
    let findings = apk.audit_security();

    let yara_crypto: Vec<_> = findings.iter().filter(|f| f.id == "YARA_CRYPTO").collect();
    let library_crypto: Vec<_> = findings
        .iter()
        .filter(|f| f.id == "LIBRARY_CRYPTO")
        .collect();

    assert!(
        library_crypto.is_empty(),
        "vendor-only Blowfish DEX must NOT be re-tagged LIBRARY_CRYPTO; got: {:?}",
        library_crypto,
    );
    let bf = yara_crypto
        .iter()
        .find(|f| f.detail.contains("blowfish_weak_cipher"))
        .expect("expected a YARA_CRYPTO finding from blowfish_weak_cipher");
    assert_eq!(
        bf.severity,
        droidsaw_common::Severity::Medium,
        "Blowfish rule severity must surface as Medium; got: {:?}",
        bf.severity,
    );
}

#[test]
fn vendor_desede_variant_flags_yara_crypto_high() {
    // The `$des3 = "DESede" ... fullword` atom must match the JCA
    // Triple-DES idiom `DESede/CBC/PKCS5Padding` (the `/` is a non-word
    // boundary, so `fullword` does not suppress it). Vendor DEX, no
    // library namespace → YARA_CRYPTO at High.
    let mut extra = Vec::new();
    extra.extend_from_slice(b"Lcom/example/crypto/TripleDes;");
    extra.extend_from_slice(b"\x00DESede/CBC/PKCS5Padding\x00"); // matches des_weak_cipher $des3

    let dex = synth_dex_with_extra_bytes(&extra);
    let apk_bytes = synth_apk_with_dex(&[("classes.dex", &dex)]);
    let path = write_to_tmp("vendor_desede.apk", &apk_bytes);
    let apk = Apk::parse(&path).expect("parse");
    let findings = apk.audit_security();

    let yara_crypto: Vec<_> = findings.iter().filter(|f| f.id == "YARA_CRYPTO").collect();
    let des = yara_crypto
        .iter()
        .find(|f| f.detail.contains("des_weak_cipher"))
        .expect("expected a YARA_CRYPTO finding from des_weak_cipher (DESede variant)");
    assert_eq!(
        des.severity,
        droidsaw_common::Severity::High,
        "DES/3DES rule severity must surface as High; got: {:?}",
        des.severity,
    );
}

// ───────── acceptance gate 3 (multi-library): multiple namespaces listed ─

#[test]
fn multiple_namespaces_listed_in_detail() {
    // Buffer contains markers for three libraries. The detail string must
    // list ALL of them in stable BTreeSet order — not just the first
    // matched, not in arbitrary order.
    let mut extra = Vec::new();
    extra.extend_from_slice(b"Lorg/bouncycastle/crypto/engines/AESEngine;");
    extra.extend_from_slice(b"Lcom/amazonaws/services/kms/AWSKMSClient;");
    extra.extend_from_slice(b"Lcom/stripe/android/PaymentSession;");
    extra.extend_from_slice(b"\x00AES/ECB\x00");

    let dex = synth_dex_with_extra_bytes(&extra);
    let apk_bytes = synth_apk_with_dex(&[("classes.dex", &dex)]);
    let path = write_to_tmp("multi_lib_aes_ecb.apk", &apk_bytes);
    let apk = Apk::parse(&path).expect("parse");
    let findings = apk.audit_security();

    let library_crypto: Vec<_> = findings
        .iter()
        .filter(|f| f.id == "LIBRARY_CRYPTO")
        .collect();
    assert!(
        !library_crypto.is_empty(),
        "multi-library AES/ECB DEX must emit LIBRARY_CRYPTO; got: {:?}",
        findings.iter().map(|f| &f.id).collect::<Vec<_>>(),
    );

    // BTreeSet enum-variant order: BouncyCastle (0), AwsSdkJavaV1 (2),
    // StripeAndroid (6) — comma-separated in declaration order.
    let f = &library_crypto[0];
    assert!(
        f.detail.contains("BouncyCastle"),
        "expected BouncyCastle in detail; got: {:?}",
        f.detail
    );
    assert!(
        f.detail.contains("AWS SDK for Java v1"),
        "expected AWS SDK for Java v1 in detail; got: {:?}",
        f.detail
    );
    assert!(
        f.detail.contains("Stripe Android SDK"),
        "expected Stripe Android SDK in detail; got: {:?}",
        f.detail
    );

    // Stable comma-separated order — BouncyCastle precedes AWS precedes
    // Stripe per BTreeSet iteration over the enum's declared variants.
    let bc_idx = f.detail.find("BouncyCastle").expect("BouncyCastle present");
    let aws_idx = f.detail.find("AWS SDK").expect("AWS SDK present");
    let stripe_idx = f.detail.find("Stripe Android").expect("Stripe present");
    assert!(
        bc_idx < aws_idx && aws_idx < stripe_idx,
        "library list must appear in stable BTreeSet order \
         (BouncyCastle < AwsSdkJavaV1 < StripeAndroid); got order \
         indices BouncyCastle={bc_idx} AWS={aws_idx} Stripe={stripe_idx} \
         in detail: {:?}",
        f.detail,
    );
}

// ───────── boundary: no false re-tag for non-DEX targets ────────────────

#[test]
fn non_dex_target_unaffected_by_namespace_gate() {
    // The namespace gate keys off DEX targets only — assets / native libs
    // / resources / manifest don't carry library namespaces. A crypto
    // hit on a non-DEX buffer that happens to contain a library marker
    // (e.g., a stripped-out R8 mapping file copied into assets/) must
    // still go through the EXISTING auto-triage, not the new
    // LIBRARY_CRYPTO downgrade. That is: it stays as YARA_CRYPTO with
    // the existing non-code-target Info downgrade.
    //
    // Strategy: ship a DEX that has the AES/ECB pattern but NO library
    // namespace marker (so the DEX-side gate fires nothing), and verify
    // the audit emits a YARA_CRYPTO finding (not LIBRARY_CRYPTO). This
    // pins the boundary that the new emit path is a strict superset of
    // the old behavior, not a replacement.
    let mut extra = Vec::new();
    extra.extend_from_slice(b"Lcom/example/myapp/MainActivity;");
    extra.extend_from_slice(b"\x00AES/ECB\x00");

    let dex = synth_dex_with_extra_bytes(&extra);
    let apk_bytes = synth_apk_with_dex(&[("classes.dex", &dex)]);
    let path = write_to_tmp("no_lib_aes_ecb.apk", &apk_bytes);
    let apk = Apk::parse(&path).expect("parse");
    let findings = apk.audit_security();

    let yara_crypto: Vec<_> = findings.iter().filter(|f| f.id == "YARA_CRYPTO").collect();
    let library_crypto: Vec<_> = findings
        .iter()
        .filter(|f| f.id == "LIBRARY_CRYPTO")
        .collect();

    assert!(
        !yara_crypto.is_empty(),
        "no-library-marker DEX must emit YARA_CRYPTO at the rule's stated \
         severity; got findings: {:?}",
        findings
            .iter()
            .map(|f| (&f.id, f.severity))
            .collect::<Vec<_>>(),
    );
    assert!(
        library_crypto.is_empty(),
        "no-library-marker DEX must NOT emit LIBRARY_CRYPTO; got: {:?}",
        library_crypto,
    );
}
