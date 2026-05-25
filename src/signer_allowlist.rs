//! Signer-cert-organization allowlist for known-legitimate background-only
//! dev / system signers.
//!
//! ## Coordination with the cert-chain head
//!
//! The cert-chain layer landed `signing::extract_subject_organization`
//! + `signing::signer_org_matches_any` to gate H.3 PACKAGE_NAME_SQUAT
//!   on a known-non-fintech-brand alias table. That module owns the
//!   **DN parser**.
//!
//! This module owns the **dev-tool-publisher allowlist** for H.5
//! NO_LAUNCHER. The two are sibling-coordinated:
//!
//! - DN parsing: delegated to `signing::extract_subject_organization`
//!   (lowercased, stripped) — the head's parser is the single source
//!   of truth for "extract `O=` from a subject DN".
//! - Match policy: this module uses **exact equality on the lowercased
//!   `O=` value**, not substring. Substring is the head's policy because
//!   fintech aliases need to tolerate `O=eBay Inc.` vs `O=eBay Inc`.
//!   The dev-tool publishers we list here have stable canonical forms
//!   (`O=Genymobile`, `O=The F-Droid project`), so exact-equality is
//!   safer — it prevents impostor `O=Genymobile Corp` from riding the
//!   gate.
//!
//! Three detectors share this knob: cert-chain, no-launcher,
//! and queries-sensitive-packages. The DN parser
//! is shared in `signing.rs`; per-detector match policy lives next to
//! the detector.
//!
//! ## Why detector-local rather than absorbed into the umbrella
//!
//! The umbrella `provenance-aware-suppression-layer` operates on
//! **content/path-based provenance** (SQLite magic bytes,
//! `org.bouncycastle.*` path prefix, `.glb` extension, Expo content-
//! addressable paths). It gates detectors *before* classification on
//! the content's own shape.
//!
//! Signer-cert-organization is orthogonal: it's the artist, not the
//! canvas. Two detectors using the same DN-parser primitive but
//! different alias-policies is the right shape; folding signer-org
//! into `Provenance` would conflate axes.

/// One entry on the signer-org allowlist. Public so related detectors
/// (cert-chain, queries-sensitive-packages) can consume the same list
/// or extend it via composition.
#[derive(Debug, Clone, Copy)]
pub struct AllowlistedSigner {
    /// The lowercased `O=` (organization) RDN value to match. We
    /// store lowercase because `signing::extract_subject_organization`
    /// normalizes its output to lowercase; comparison is then a
    /// straightforward string equality.
    pub organization_lc: &'static str,
    /// Human-readable label for findings (e.g. `"Genymobile dev tools"`).
    pub label: &'static str,
    /// Citation: where this signer was confirmed legitimate (upstream
    /// URL, GitHub releases page, F-Droid signing key page, AOSP source,
    /// or other audit reference).
    pub citation: &'static str,
}

/// Allowlist of signer organizations whose APKs are known-legitimate
/// background-only dev / system tools. Adding to this list requires:
///
/// 1. The signer org appears in the wild on a published, source-available
///    or widely-audited tool (not closed-source).
/// 2. A citation to the upstream source / signing-key page.
/// 3. Sibling-stream consensus when the entry would change behavior on
///    a heuristic outside `NO_LAUNCHER`.
///
/// Entries are stored lowercase to match the canonicalization in
/// `signing::extract_subject_organization`. Order is non-load-bearing
/// — match function does linear search.
const SIGNER_ALLOWLIST: &[AllowlistedSigner] = &[
    AllowlistedSigner {
        organization_lc: "genymobile",
        label: "Genymobile dev tools",
        // Genymobile ships scrcpy + gnirehtet, both Apache-2.0,
        // ~10-year-old signing keys.
        citation: "github.com/Genymobile (gnirehtet, scrcpy)",
    },
    AllowlistedSigner {
        organization_lc: "the f-droid project",
        label: "F-Droid client / repository components",
        // F-Droid client and core components signed by the F-Droid
        // project key. The repository signs index metadata, not APKs;
        // included for completeness against client-app fixture shape.
        citation: "f-droid.org/docs/Signing_Process",
    },
    AllowlistedSigner {
        organization_lc: "android",
        label: "AOSP system components",
        // AOSP "platform" / "test-keys" signers commonly carry
        // `O=Android, C=US`. Real platform-signed system apps are
        // background-only by design (e.g. SystemUI, Settings).
        citation: "android.googlesource.com/platform/build/+/refs/heads/main/target/product/security/",
    },
];

/// Look up a subject DN against the allowlist. Returns the matched
/// entry when the subject's `O=` value (after the lowercase / trim
/// normalization performed by `signing::extract_subject_organization`)
/// exactly equals one of the allowlist's lowercase `organization_lc`
/// strings. Returns `None` otherwise.
///
/// Exact match (not substring / prefix) is deliberate — see module
/// header. The cert-chain detector uses substring match for fintech
/// brand aliases; this module uses exact match for dev-tool publishers
/// because the canonical forms are stable and impostor signers
/// (`O=Genymobile Corp`) must not ride the gate.
pub fn match_subject(subject: &str) -> Option<&'static AllowlistedSigner> {
    let org_lc = crate::signing::extract_subject_organization(subject)?;
    SIGNER_ALLOWLIST
        .iter()
        .find(|s| s.organization_lc == org_lc)
}

/// Pure transformation: given a list of findings and a signer
/// subject DN, re-classify every `NO_LAUNCHER` Medium finding into
/// `BACKGROUND_ONLY_DEV_TOOL` Info **iff** the subject's `O=`
/// matches the allowlist. No-op otherwise.
///
/// Extracted as a free function so it's directly unit-testable
/// without spinning up a real APK + v1 signing block. The
/// `apk.rs` caller threads the v1 cert subject through after
/// parsing PKCS#7.
///
/// Called from `Apk::apply_signer_allowlist_to_no_launcher`. Both
/// sites share the invariant that we never *suppress* the finding
/// — we re-classify it. An analyst still sees the no-launcher
/// shape; they just see it tagged Info rather than Medium with
/// the signer attribution explicit in the detail field.
pub fn reclassify_no_launcher_for_allowlisted_signer(
    findings: &mut [droidsaw_common::Finding],
    subject: &str,
) {
    let Some(matched) = match_subject(subject) else {
        return;
    };

    // Find any `NO_LAUNCHER` Medium finding and re-classify in
    // place. Multiple NO_LAUNCHER findings in one audit shouldn't
    // occur (heuristic emits at most once per APK), but if they
    // do, treat each independently.
    for f in findings.iter_mut() {
        if f.id != "NO_LAUNCHER" {
            continue;
        }
        f.id = "BACKGROUND_ONLY_DEV_TOOL".to_string();
        f.severity = droidsaw_common::Severity::Info;
        // Original detail format from manifest.rs H.5:
        //   "app ships no launcher activity but has N background component(s) — stalkerware / pure-background pattern"
        // New framing replaces stalkerware framing with signer attribution.
        f.detail = format!(
            "app ships no launcher activity but is signed by {} (O={}) — known background-only dev/system tool, not stalkerware",
            matched.label, matched.organization_lc
        );
        // NB: gauge_class is not recomputed — both NO_LAUNCHER and the new
        // BACKGROUND_ONLY_DEV_TOOL id resolve to GaugeClass::Semantic via
        // `GaugeClass::of`, so the original value is correct. If a future
        // edit to `GaugeClass::of` changes the mapping for either id, that
        // edit's sweep must recompute (or the post-construction patch
        // pattern is reintroduced here, against the gauge-class autofill
        // discipline).
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn match_subject_hits_genymobile_canonical_form() {
        let entry = match_subject("CN=Romain Vimont,O=Genymobile").expect("hit");
        assert_eq!(entry.organization_lc, "genymobile");
        assert_eq!(entry.label, "Genymobile dev tools");
    }

    #[test]
    fn match_subject_hits_genymobile_with_space_after_comma() {
        // signing::extract_subject_organization tolerates leading
        // whitespace on each component; verify the round-trip.
        let entry = match_subject("CN=Romain Vimont, O=Genymobile").expect("hit");
        assert_eq!(entry.organization_lc, "genymobile");
    }

    #[test]
    fn match_subject_hits_fdroid_with_country_component() {
        let entry = match_subject("CN=fdroid,O=The F-Droid project,C=DE").expect("hit");
        assert_eq!(entry.organization_lc, "the f-droid project");
    }

    #[test]
    fn match_subject_hits_genymobile_lowercase_input() {
        // Defensive: confirm match works even if the DN is rendered all
        // lowercase by some non-canonical formatter.
        let entry = match_subject("cn=romain vimont,o=genymobile").expect("hit");
        assert_eq!(entry.organization_lc, "genymobile");
    }

    #[test]
    fn match_subject_misses_unknown_org() {
        assert!(match_subject("CN=Sketchy,O=Sketchy Inc.").is_none());
    }

    #[test]
    fn match_subject_misses_substring_imposter() {
        // Strict equality: `Genymobile Corp` must NOT match `Genymobile`.
        // The cert-chain detector uses substring match for its
        // fintech-brand aliases; we deliberately don't, because dev-tool
        // publishers have stable canonical forms.
        assert!(match_subject("CN=Imposter,O=Genymobile Corp").is_none());
    }

    #[test]
    fn match_subject_misses_when_no_org() {
        assert!(match_subject("CN=Romain Vimont").is_none());
    }

    #[test]
    fn match_subject_misses_on_empty_dn() {
        assert!(match_subject("").is_none());
    }

    #[test]
    fn match_subject_misses_on_empty_o_value() {
        assert!(match_subject("CN=Foo,O=,C=US").is_none());
    }
}
