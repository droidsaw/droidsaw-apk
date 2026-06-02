//! Audit: v1 `.SF` → `MANIFEST.MF` digest-chain verification.
//!
//! Closes the middle link of the v1 signing chain. Sibling
//! `manifest_mf_audit` verifies entry bytes → MANIFEST.MF stanza;
//! this audit verifies MANIFEST.MF (whole) → .SF main-attrs
//! `SHA-256-Digest-Manifest` and MANIFEST.MF stanza → .SF per-`Name:`
//! `SHA-256-Digest`. Without this, an attacker swaps MANIFEST.MF
//! wholesale (recomputing per-entry digests against swapped entries)
//! and droidsaw reports `V1_MANIFEST_VERIFIED` while Android refuses
//! to install — CWE-345 crypto-bypass class.
//!
//! Operates on the in-memory `v1_signing_sf` + `manifest_mf_raw`
//! buffers captured during the ZIP walk — no disk reopen.

use sha2::{Digest, Sha256};

impl super::Apk {
    /// Verify the `.SF` → `MANIFEST.MF` digest chain. No-op when the APK
    /// has no v1 signing artifacts (`v1_signing_sf` or `manifest_mf_raw`
    /// absent) or when the `.SF` declares no `SHA-256-Digest-Manifest`
    /// (legacy SHA-1-only signers — flagged by the existing
    /// `V1_MANIFEST_SHA1_DIGEST` finding path).
    pub fn audit_v1_sf_manifest_binding(&self) -> Vec<crate::manifest::Finding> {
        let Some(sf_bytes) = self.v1_signing_sf.as_ref() else {
            return Vec::new();
        };
        let Some(mf_bytes) = self.manifest_mf_raw.as_ref() else {
            return Vec::new();
        };
        audit_sf_chain(sf_bytes, mf_bytes)
    }
}

/// Audit the `.SF` → `MANIFEST.MF` digest chain over the raw `.SF` and
/// whole-`MANIFEST.MF` buffers. The `Apk` method extracts the two buffers
/// from the ZIP walk and delegates here; the fuzz target
/// (`fuzz_v1_sf_chain_audit`) drives this same path through
/// `__fuzz_audit_v1_sf_chain` so the detection invariant — not just parser
/// panic-freedom — is exercised.
fn audit_sf_chain(sf_bytes: &[u8], mf_bytes: &[u8]) -> Vec<crate::manifest::Finding> {
    let mut findings = Vec::new();

    let (sf, sf_had_lossy) = crate::signing_sf::parse(sf_bytes);
    if sf_had_lossy {
        findings.push(
            crate::manifest::Finding::new(
                "APK_V1_SF_LOSSY_DECODE",
                droidsaw_common::Layer::Apk,
                crate::manifest::Severity::Medium,
                "META-INF/*.SF contains non-UTF-8 bytes; lossy substitution applied. \
                 Digest lines affected by the substitution may not match what apksigner / jarsigner see.",
            )
            .with_cwe(116),
        );
    }

    // Chain link 1: SHA-256(whole MANIFEST.MF) vs .SF
    // `SHA-256-Digest-Manifest`.
    if let Some(claimed) = sf.sha256_digest_manifest.as_ref() {
        let actual = Sha256::digest(mf_bytes).to_vec();
        if actual.as_slice() != claimed.as_slice() {
            findings.push(
                crate::manifest::Finding::new(
                    "V1_SF_MANIFEST_DIGEST_MISMATCH",
                    droidsaw_common::Layer::Apk,
                    crate::manifest::Severity::Critical,
                    format!(
                        "META-INF/*.SF declares SHA-256-Digest-Manifest that does not match SHA-256(MANIFEST.MF). \
                         Whole-MANIFEST.MF post-sign tamper (CVE-2017-13156 / Janus class). \
                         observed_mf_sha256={} declared={}",
                        hex(&actual),
                        hex(claimed),
                    ),
                )
                .with_cwe(345),
            );
        }
    }

    // Chain link 2: SHA-256(MANIFEST.MF stanza bytes) vs .SF per-
    // `Name:` `SHA-256-Digest` for each entry the `.SF` declares.
    let mf_stanzas = crate::signing_sf::slice_manifest_mf_stanzas(mf_bytes);
    let mut mismatched: Vec<String> = Vec::new();
    let mut missing_from_mf: Vec<String> = Vec::new();
    for (name, sf_entry) in &sf.entries {
        // The `.SF` per-entry digest is over the corresponding
        // MANIFEST.MF stanza bytes including the trailing blank
        // line. If the `.SF` claims a digest for a `Name:` that
        // doesn't appear in MANIFEST.MF, that is also a tamper
        // signal (stanza removed post-sign).
        let Some(range) = mf_stanzas.get(name) else {
            missing_from_mf.push(name.clone());
            continue;
        };
        let Some(stanza_bytes) = mf_bytes.get(range.clone()) else {
            // Unreachable: range comes from slicing the same
            // buffer. Defensive against future refactors.
            continue;
        };
        let actual = match sf_entry.digest_algo.as_str() {
            "SHA-256" => Sha256::digest(stanza_bytes).to_vec(),
            "SHA-1" => sha1::Sha1::digest(stanza_bytes).to_vec(),
            _ => continue,
        };
        if actual != sf_entry.digest_bytes {
            mismatched.push(name.clone());
        }
    }

    // Inverse direction: a MANIFEST.MF stanza with no matching `.SF`
    // per-`Name:` entry. Chain link 1 (whole-MF digest) catches an
    // attacker who recomputes the `.SF` against a swapped
    // MANIFEST.MF; this covers the residual build-pipeline shape where
    // a stanza is present in MANIFEST.MF but never bound by a `.SF`
    // declaration (silently un-signed entry). AOSP `StrictJarVerifier`
    // rejects this shape.
    let mut missing_from_sf: Vec<String> = Vec::new();
    for name in mf_stanzas.keys() {
        if !sf.entries.contains_key(name) {
            missing_from_sf.push(name.clone());
        }
    }

    if !mismatched.is_empty() {
        findings.push(
            crate::manifest::Finding::new(
                "V1_SF_STANZA_DIGEST_MISMATCH",
                droidsaw_common::Layer::Apk,
                crate::manifest::Severity::Critical,
                format!(
                    "{} MANIFEST.MF stanza digest(s) disagree with the .SF binding (e.g. {}). \
                     Per-stanza post-sign tamper (CWE-345). Android refuses to install.",
                    mismatched.len(),
                    mismatched.iter().take(3).cloned().collect::<Vec<_>>().join(", ")
                ),
            )
            .with_cwe(345),
        );
    }

    if !missing_from_mf.is_empty() {
        findings.push(
            crate::manifest::Finding::new(
                "V1_SF_STANZA_MISSING_FROM_MANIFEST",
                droidsaw_common::Layer::Apk,
                crate::manifest::Severity::Critical,
                format!(
                    "{} entries declared in .SF have no matching MANIFEST.MF stanza (e.g. {}). \
                     Post-sign manifest tamper (stanza removed) — CWE-345.",
                    missing_from_mf.len(),
                    missing_from_mf
                        .iter()
                        .take(3)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            )
            .with_cwe(345),
        );
    }

    if !missing_from_sf.is_empty() {
        findings.push(
            crate::manifest::Finding::new(
                "V1_MF_STANZA_MISSING_FROM_SF",
                droidsaw_common::Layer::Apk,
                crate::manifest::Severity::Critical,
                format!(
                    "{} MANIFEST.MF stanza(s) have no matching .SF per-Name binding (e.g. {}). \
                     Entry declared in the manifest but never bound by a .SF digest — \
                     AOSP StrictJarVerifier rejects this shape (CWE-345).",
                    missing_from_sf.len(),
                    missing_from_sf
                        .iter()
                        .take(3)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            )
            .with_cwe(345),
        );
    }

    findings
}

/// Audit-equivalent fuzz entrypoint for the `.SF` → `MANIFEST.MF` chain.
/// Drives the same `audit_sf_chain` production path the `Apk` method
/// delegates to, over structured `(mf_bytes, sf_bytes)` input, so the
/// fuzz target exercises the detection invariant rather than a
/// re-implementation. `#[doc(hidden)]` — not a stable public API; only the
/// fuzz binary reaches it.
#[doc(hidden)]
#[must_use]
pub fn __fuzz_audit_v1_sf_chain(
    sf_bytes: &[u8],
    mf_bytes: &[u8],
) -> Vec<crate::manifest::Finding> {
    audit_sf_chain(sf_bytes, mf_bytes)
}

/// Lowercase hex encoding of a byte slice. Short helper local to this
/// audit so the finding detail strings have a stable, copy-pasteable
/// observed/declared pair.
fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        // PROOF: `format!("{b:02x}")` writes exactly two ASCII chars
        // per byte; the capacity reserve above is exact.
        s.push_str(&format!("{b:02x}"));
    }
    s
}
