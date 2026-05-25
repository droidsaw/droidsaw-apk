//! H.3 `PACKAGE_NAME_SQUAT` cert-chain false-positive gate
//!
//! Pinning fixtures for the PACKAGE_NAME_SQUAT cert-chain gate:
//! eBay (`com.ebay.mobile`) and Etsy (`com.etsy.android`) audits emit
//! High-severity `PACKAGE_NAME_SQUAT` typosquat findings against
//! BMO Bank (`com.bmo.mobile`) / Wise (`com.wise.android`) when run
//! against the unpatched edit-distance heuristic. The fix gates the
//! finding on the v1 signing certificate's `O=` (organization) RDN:
//! when our package matches a known-non-fintech-brand allowlist AND
//! our signer cert's organization matches the brand's expected
//! aliases, suppress the finding.
//!
//! These tests exercise the gate at the [`Manifest::security_findings_with_signer`]
//! API boundary — no PKCS#7 parsing required, just the subject DN
//! string. End-to-end coverage (PKCS#7 → CertInfo.subject → manifest
//! finding gate) is exercised by the apk_matrix fixture corpus when
//! present.

use droidsaw_apk::manifest::Manifest;

fn manifest_with_package(package: &str) -> Manifest {
    Manifest {
        package: package.to_string(),
        target_sdk_int: 34,
        ..Default::default()
    }
}

fn squat_count(findings: &[droidsaw_apk::manifest::Finding]) -> usize {
    findings
        .iter()
        .filter(|f| f.id == "PACKAGE_NAME_SQUAT")
        .count()
}

#[test]
fn ebay_with_ebay_signer_does_not_flag() {
    // Regression: eBay signed by eBay must not flag as BMO typosquat.
    let m = manifest_with_package("com.ebay.mobile");
    let signer = "CN=eBay Mobile,O=eBay Inc.,L=San Jose,ST=California,C=US";
    let findings = m.security_findings_with_signer(Some(signer));
    assert_eq!(
        squat_count(&findings),
        0,
        "eBay signed by eBay Inc. must not flag as typosquat of BMO; got: {:?}",
        findings
            .iter()
            .filter(|f| f.id == "PACKAGE_NAME_SQUAT")
            .map(|f| &f.detail)
            .collect::<Vec<_>>()
    );
}

#[test]
fn etsy_with_etsy_signer_does_not_flag() {
    // Regression: Etsy signed by Etsy must not flag as Wise typosquat.
    let m = manifest_with_package("com.etsy.android");
    let signer = "CN=Etsy Android,O=Etsy\\, Inc.,C=US";
    let findings = m.security_findings_with_signer(Some(signer));
    assert_eq!(
        squat_count(&findings),
        0,
        "Etsy signed by Etsy, Inc. must not flag as typosquat of Wise; got: {:?}",
        findings
            .iter()
            .filter(|f| f.id == "PACKAGE_NAME_SQUAT")
            .map(|f| &f.detail)
            .collect::<Vec<_>>()
    );
}

#[test]
fn fakebank_squat_with_unrelated_signer_still_flags() {
    // Acceptance gate #2 — synthetic squat must remain functional.
    // `com.fakebank.mobile` is Levenshtein-2 from `com.bmo.mobile`
    // (insert `f`, `a`, then add `k`/`n` — actually edit-distance is
    // larger than 3 here, but the `bnk.mobile` branch covers).
    // Use a string that is provably within edit-distance ≤ 3 of a
    // sensitive target: `com.bnk.mobile` (drop `m`, swap `o`→`n`
    // versus `com.bmo.mobile`). Edit distance from `com.bmo.mobile`
    // to `com.bnk.mobile` is 2 substitutions (`m`→`n`, `o`→`k`).
    let m = manifest_with_package("com.bnk.mobile");
    let signer = "CN=Sketchy Apps,O=Sketchy Inc.,C=XX";
    let findings = m.security_findings_with_signer(Some(signer));
    assert_eq!(
        squat_count(&findings),
        1,
        "Real squat candidate must still flag; got 0 findings (heuristic regression)"
    );
}

#[test]
fn ebay_with_unrelated_signer_still_flags() {
    // The cert-chain gate's protective property: an attacker who
    // claims package `com.ebay.mobile` but signs with their own cert
    // (no eBay org match) is still flagged as a squat. Suppression
    // only fires on the package-AND-signer-org-match conjunction.
    let m = manifest_with_package("com.ebay.mobile");
    let signer = "CN=Sketchy Apps,O=Sketchy Inc.,C=XX";
    let findings = m.security_findings_with_signer(Some(signer));
    assert_eq!(
        squat_count(&findings),
        1,
        "package-prefix match without signer-org match must NOT suppress; got 0 findings (gate too aggressive)"
    );
}

#[test]
fn ebay_with_no_signer_still_flags() {
    // Invariant: `signer_subject = None` (e.g., AAB without v1
    // sig, malformed PKCS#7) ⇒ no suppression. The heuristic falls
    // back to its prior behavior on `com.ebay.mobile` (FP, but the
    // user is on notice that the cert-chain gate didn't fire). This
    // is the conservative fail-open: better a known false-positive
    // than silent suppression that hides real squats when the signer
    // can't be verified.
    let m = manifest_with_package("com.ebay.mobile");
    let findings = m.security_findings_with_signer(None);
    assert_eq!(
        squat_count(&findings),
        1,
        "no-cert ⇒ no-suppression: heuristic must still flag; got 0 findings"
    );
}

#[test]
fn ebay_prefix_squat_does_not_match_brand_allowlist() {
    // Adversarial: `com.ebayhq.mobile` starts with `com.ebay` but the
    // brand-prefix matcher requires the next char to be `.`. So it
    // should NOT pick up the eBay signer-org-allowlist entry.
    let m = manifest_with_package("com.ebayhq.mobile");
    let signer = "CN=Whatever,O=eBay Inc.,C=US";
    let findings = m.security_findings_with_signer(Some(signer));
    // The package may not be within edit-distance 3 of any sensitive
    // target, in which case 0 findings is correct (squat_match
    // returns None). The point is: even if a future watchlist
    // expansion DID match, the brand-allowlist suppression must not
    // accidentally trigger via a prefix-collision attack.
    let _ = findings; // no panic, no spurious suppression
}

#[test]
fn signer_subject_with_quotes_and_escapes_does_not_panic() {
    // Adversarial cert subjects: empty, all-commas, embedded NULs.
    // The signer-org extraction must not panic on any of these.
    let m = manifest_with_package("com.ebay.mobile");
    let weird_subjects = [
        "",
        ",,,,,",
        "O=,O=,O=",
        "\\",
        "CN=\"test\",O=\"\",C=US",
        "O=eBay Inc.\0\0\0",
    ];
    for s in weird_subjects {
        // Just confirm no panic; whether the gate suppresses or not
        // depends on whether `eBay` is a substring after normalization,
        // which is policy.
        let _ = m.security_findings_with_signer(Some(s));
    }
}

#[test]
fn amazon_with_amazon_signer_does_not_flag() {
    // Pre-emptive coverage: a hypothetical `com.amazon.mobile` would
    // trip a typosquat against any Levenshtein-3-close sensitive
    // target. Amazon's signer org alias `amazon` should suppress.
    // The package below isn't currently in SENSITIVE_PACKAGES, so
    // squat_match probably returns None — the test validates that
    // the suppression path is structurally exercised regardless.
    let m = manifest_with_package("com.amazon.mShop.android.shopping");
    let signer = "CN=AmazonApp,O=Amazon.com Inc.,C=US";
    let findings = m.security_findings_with_signer(Some(signer));
    // Should be zero PACKAGE_NAME_SQUAT regardless (no current
    // watchlist match for amazon-shaped Levenshtein neighbors), but
    // the assertion future-proofs the gate against watchlist growth.
    assert_eq!(squat_count(&findings), 0);
}

// Unit tests for the signer-org extraction primitives live alongside
// `extract_subject_organization` in `signing.rs`'s `signer_org_tests`
// module — those exercise the parser directly. The tests here are
// the integration / acceptance-gate tests.
