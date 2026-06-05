//! Evasion-regression + calibration tests for `audit_bundled_yara` crypto
//! downgrade.
//!
//! The crypto downgrade is decided by per-class attribution: a YARA crypto-rule
//! hit downgrades to `LIBRARY_CRYPTO` Info only when every class that LOADS the
//! cipher string (via the DEX `const-string` xref relation) is library /
//! framework / third-party code, not app code. Byte-presence of a library
//! type-descriptor marker anywhere in the DEX buffer is NOT sufficient — that
//! was a spoofable evasion vector (a dead `Lorg/bouncycastle/` string flipped
//! AES-ECB Critical→Info regardless of who actually used the cipher).
//!
//! These synthetic DEXes carry markers + cipher strings in raw bytes only, with
//! no parseable string-pool / class table, so the xref build finds no loader for
//! the cipher string. Under per-class attribution that means "no attribution
//! evidence → keep the match": the finding stays `YARA_CRYPTO` at the rule's
//! stated severity. The marker bytes cannot move attribution.
//!
//! Shapes:
//!
//! 1. **Vendor-bug shape** (`vendor_crypto_bug_still_flags_critical`) —
//!    a synthetic vendor DEX with `"AES/ECB"` and NO library marker STILL
//!    emits YARA_CRYPTO at Critical. App-vendor crypto bugs aren't suppressed.
//! 2. **Evasion-regression shape**
//!    (`marker_alone_does_not_downgrade_bouncycastle`,
//!    `marker_alone_does_not_downgrade_crashlytics`,
//!    `multiple_markers_alone_do_not_downgrade`) — a DEX with a library marker
//!    byte-string but NO class loading the cipher must NOT downgrade: it stays
//!    `YARA_CRYPTO` at the rule severity, and there is NO `LIBRARY_CRYPTO`.
//!    This pins the evasion fix (marker-presence alone is no longer authority).
//! 3. **Non-DEX boundary** (`non_dex_target_unaffected_by_namespace_gate`).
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

// ───────── evasion regression: marker bytes alone must NOT downgrade ─────

#[test]
fn marker_alone_does_not_downgrade_bouncycastle() {
    // Evasion regression (PoC: appending a dead `Lorg/bouncycastle/` string
    // used to flip AES-ECB Critical→Info). The DEX carries a BouncyCastle
    // type-descriptor marker AND the `"AES/ECB"` cipher string in raw bytes,
    // but NO parseable class loads the cipher — so per-class attribution finds
    // no loader and KEEPS the match. Marker-presence alone is no longer the
    // crypto-downgrade authority: the finding must stay YARA_CRYPTO at the
    // rule severity, with NO LIBRARY_CRYPTO emitted.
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
        library_crypto.is_empty(),
        "marker bytes with no loader must NOT downgrade to LIBRARY_CRYPTO \
         (evasion fix); got: {:?}",
        library_crypto
            .iter()
            .map(|f| (&f.id, f.severity, &f.detail))
            .collect::<Vec<_>>(),
    );
    let aes = yara_crypto
        .iter()
        .find(|f| f.detail.contains("aes_ecb_mode"))
        .expect("AES/ECB DEX must still emit a YARA_CRYPTO aes_ecb_mode finding");
    assert_eq!(
        aes.severity,
        droidsaw_common::Severity::Critical,
        "marker-with-no-loader must keep aes_ecb_mode at Critical; got: {:?}",
        aes.severity,
    );
}

#[test]
fn marker_alone_does_not_downgrade_crashlytics() {
    // Same evasion regression with a different library marker (Firebase
    // Crashlytics) and the `DES/ECB` cipher string. No class loads the cipher
    // → kept at the des_weak_cipher rule severity (High); NO LIBRARY_CRYPTO.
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
        library_crypto.is_empty(),
        "Crashlytics marker bytes with no loader must NOT downgrade to \
         LIBRARY_CRYPTO (evasion fix); got: {:?}",
        library_crypto.iter().map(|f| &f.detail).collect::<Vec<_>>(),
    );
    let des = yara_crypto
        .iter()
        .find(|f| f.detail.contains("des_weak_cipher"))
        .expect("DES/ECB DEX must still emit a YARA_CRYPTO des_weak_cipher finding");
    assert_eq!(
        des.severity,
        droidsaw_common::Severity::High,
        "marker-with-no-loader must keep des_weak_cipher at High; got: {:?}",
        des.severity,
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

// ───────── evasion regression (multi-marker): still no downgrade ────────

#[test]
fn multiple_markers_alone_do_not_downgrade() {
    // Several library marker byte-strings in one DEX still do not downgrade
    // when no class loads the cipher. Marker count is irrelevant — attribution
    // is per loading class, and there is no loader here. The finding must stay
    // YARA_CRYPTO at the rule severity, with NO LIBRARY_CRYPTO emitted.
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

    let yara_crypto: Vec<_> = findings.iter().filter(|f| f.id == "YARA_CRYPTO").collect();
    let library_crypto: Vec<_> = findings
        .iter()
        .filter(|f| f.id == "LIBRARY_CRYPTO")
        .collect();

    assert!(
        library_crypto.is_empty(),
        "multiple marker byte-strings with no loader must NOT downgrade to \
         LIBRARY_CRYPTO (evasion fix); got: {:?}",
        library_crypto
            .iter()
            .map(|f| (&f.id, f.severity, &f.detail))
            .collect::<Vec<_>>(),
    );
    let aes = yara_crypto
        .iter()
        .find(|f| f.detail.contains("aes_ecb_mode"))
        .expect("multi-marker AES/ECB DEX must still emit YARA_CRYPTO aes_ecb_mode");
    assert_eq!(
        aes.severity,
        droidsaw_common::Severity::Critical,
        "multi-marker-with-no-loader must keep aes_ecb_mode at Critical; got: {:?}",
        aes.severity,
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
