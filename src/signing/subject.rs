//! Signer-cert subject-DN helpers shared by detector-local FP suppression.
//!
//! Pure-string parsing of RFC 4514 subject DNs (`CN=…,O=…,…`). No DER
//! decoding, no cert chain inspection, no allocations beyond the returned
//! `String`. Output of [`extract_subject_organization`] is lowercased for
//! alias-table comparison; [`extract_subject_cn`] preserves case (CN is
//! for display).

// ---------------------------------------------------------------------------
// Signer-cert organization helpers (shared by detector-local FP suppression).
//
// Three apk detectors trip High-severity false positives that need a
// signer-cert organization gate to distinguish a legitimate brand from a
// disguise / typosquat / dev-tool / banking-trojan-pattern hit:
//
//   * `PACKAGE_NAME_SQUAT` (manifest.rs): eBay flagged as
//     typosquat of BMO; suppress when our signer's `O=` matches a known
//     non-fintech brand allowlist.
//   * `QUERIES_SENSITIVE_PACKAGES` (manifest.rs): Fidelity's
//     `<queries>` block flagged as banking-trojan recon; suppress when our
//     signer's `O=` matches a known financial-institution allowlist.
//   * `NO_LAUNCHER` (manifest.rs): Genymobile's gnirehtet
//     flagged as stalkerware-shape; suppress when our signer's `O=`
//     matches a known dev-tool-publisher allowlist.
//
// The shared infrastructure lives here as two pure-string helpers; each
// detector defines its own alias data (per-detector policy stays
// detector-local — no cross-detector concept leaks here).
//
// WHY (R5): a future provenance-aware-suppression layer addresses
// *file/path/library* provenance (magic-byte, path-prefix,
// file-extension), not signer-cert organization. Cert-chain gating is
// signer context, structurally distinct from that scope. Detector-local
// helpers are the right shape; this module is the family-head landing
// pad for the three apk siblings.

/// Bounded length cap on subject DN strings before parsing. X.509 in practice
/// emits DNs well under this; certs with longer DNs are adversarial / malformed
/// and we refuse to spend CPU on them. Per X.509 v3 (RFC 5280) the practical
/// upper bound on a subject DN's printable representation is ~1 KiB; we use
/// 4 KiB as a generous ceiling that still bounds the tokenizer's worst case.
pub(crate) const MAX_DN_LEN: usize = 4096;
/// Split an RFC 4514 DN into AVA components, honoring `\X` backslash escapes
/// per RFC 4514 §2.4 / §3. Each `,` (RDN separator) or `+` (multi-valued-RDN
/// separator) outside an escape context terminates one AVA. Within an AVA the
/// escape sequence `\X` (for `X` ∈ `{",", "=", "\\", "+", "<", ">", "#", ";",
/// "\"", " "}`) is collapsed to the literal `X`; any other `\X` falls back to
/// the literal byte `X` (forgiving — RFC 4514 also defines `\HH` hex-pair
/// escapes which are out of scope for this parser).
///
/// **Security-critical.** This function is the gauge that prevents the
/// `\,` smuggling attack against `extract_subject_organization` — an
/// attacker who registers a cert with `CN=victim\,O=Trusted,O=Attacker`
/// MUST NOT see "Trusted" extracted as the organization.
///
/// Refuses inputs longer than [`MAX_DN_LEN`] bytes by returning an empty
/// vec; consumers MUST treat that case as no-match (the default behavior
/// in `extract_subject_organization` and `extract_subject_cn` when no AVA
/// has the requested type).
fn rfc4514_avas(subject: &str) -> Vec<String> {
    if subject.is_empty() || subject.len() > MAX_DN_LEN {
        return Vec::new();
    }
    let mut avas: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut chars = subject.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                // RFC 4514 §2.4: the following char is taken literally.
                // Bare trailing backslash is malformed; preserve as literal
                // backslash for forgiveness (must not be re-interpreted as
                // start of an escape on a subsequent parse).
                match chars.next() {
                    Some(next) => cur.push(next),
                    None => cur.push('\\'),
                }
            }
            ',' | '+' => {
                avas.push(core::mem::take(&mut cur));
            }
            _ => cur.push(c),
        }
    }
    avas.push(cur);
    avas
}

/// Extract the value of the `O=` (organizationName) RDN from an x509
/// subject DN string. Returns the lowercased, trimmed value for case-
/// insensitive substring comparison against a known-org alias list.
///
/// Input shape: RFC 4514 "string representation of distinguished
/// names" produced by `x509_cert::Certificate::tbs_certificate().subject().to_string()`.
/// Typical form: `CN=eBay Mobile,O=eBay Inc.,L=San Jose,ST=California,C=US`.
///
/// Returns `None` when:
///   * the subject contains no `O=` RDN,
///   * the value parses to empty after trim,
///   * the input is empty, or
///   * the input exceeds [`MAX_DN_LEN`] bytes.
///
/// **RFC 4514 §2.4 escape semantics are load-bearing.** `\,` inside a
/// value is a literal comma, NOT a separator — this prevents an attacker-
/// crafted cert (e.g. `CN=victim\,O=Trusted,O=Attacker`) from smuggling a
/// fake `O=` into the suppression layer. See [`rfc4514_avas`].
///
/// `+` separates multi-valued AVAs within a single RDN; we walk the flat
/// AVA list and return the first matching `O=` AVA regardless of RDN
/// packaging, which is the correct semantic for substring-vs-allowlist
/// comparison.
///
/// RFC 4514 quoted-value (`"…"`) syntax is not currently implemented; extend
/// when a corpus seed surfaces a real cert that needs it.
///
/// Pure function; allocates one `String` per AVA plus the returned `String`.
pub fn extract_subject_organization(subject: &str) -> Option<String> {
    for ava in rfc4514_avas(subject) {
        let trimmed = ava.trim();
        // Match both `O=` and `o=` prefixes; the x509-cert crate emits
        // upper-case attribute types but cheap forgiveness costs nothing.
        let rest = trimmed
            .strip_prefix("O=")
            .or_else(|| trimmed.strip_prefix("o="))
            .or_else(|| trimmed.strip_prefix("O ="))
            .or_else(|| trimmed.strip_prefix("o ="));
        if let Some(value) = rest {
            // After escape-aware tokenization the AVA value contains no
            // RFC 4514 metacharacters; strip stray quoting only.
            let cleaned = value.trim().trim_matches('"').trim().to_lowercase();
            if cleaned.is_empty() {
                return None;
            }
            return Some(cleaned);
        }
    }
    None
}

/// Extract the value of the `CN=` (commonName) RDN from an x509
/// subject DN string. Returns the trimmed value preserving original
/// case (unlike [`extract_subject_organization`], which lowercases
/// for alias-table comparison — CN is for display so case matters).
///
/// Input shape: same as [`extract_subject_organization`] — the RFC
/// 4514 DN produced by `x509_cert` for a v1 signing cert. Typical
/// form: `CN=Android Debug,O=Android,C=US`.
///
/// Returns `None` when:
///   * the subject contains no `CN=` RDN,
///   * the value parses to empty after trim,
///   * the input is empty, or
///   * the input exceeds [`MAX_DN_LEN`] bytes.
///
/// Uses [`rfc4514_avas`] for tokenization, so `\,` inside the CN value
/// is preserved as a literal comma (not a separator). This is essential
/// for display fidelity on certs with embedded commas like
/// `CN=Last\, First,O=Foo`.
pub fn extract_subject_cn(subject: &str) -> Option<String> {
    for ava in rfc4514_avas(subject) {
        let trimmed = ava.trim();
        let rest = trimmed
            .strip_prefix("CN=")
            .or_else(|| trimmed.strip_prefix("cn="))
            .or_else(|| trimmed.strip_prefix("CN ="))
            .or_else(|| trimmed.strip_prefix("cn ="));
        if let Some(value) = rest {
            let cleaned = value.trim().trim_matches('"').trim().to_string();
            if cleaned.is_empty() {
                return None;
            }
            return Some(cleaned);
        }
    }
    None
}

/// Whether a signer-cert subject's `O=` field matches any of the given
/// lowercased substring aliases. Aliases MUST already be lowercased;
/// comparison is case-insensitive substring on the extracted `O=` value.
///
/// Returns `false` when:
///   * the subject has no parseable `O=` field, or
///   * none of the aliases occur as a substring of the `O=` value.
///
/// Used by detector-local FP suppression — each caller owns its own
/// alias table sized to the detector's policy (e.g., the squat detector
/// uses a known-non-fintech-brand alias table; the no-launcher detector
/// uses a dev-tool-publisher alias table). Substring (not exact) match
/// because real signer subjects vary on punctuation and suffixes:
/// `O=eBay Inc.` vs `O=eBay Inc` vs `O=eBay, Inc.` all collapse with
/// the alias `"ebay"`.
///
/// **Caller contract**: aliases are pre-lowercased and pre-trimmed.
/// Empty alias slice returns `false`. Empty-string alias returns
/// `false` (substring of "" matches every non-empty O=, which would
/// suppress every finding — guard explicitly).
pub fn signer_org_matches_any(subject: &str, lowercased_aliases: &[&str]) -> bool {
    if lowercased_aliases.is_empty() {
        return false;
    }
    let Some(org) = extract_subject_organization(subject) else {
        return false;
    };
    lowercased_aliases
        .iter()
        .any(|a| !a.is_empty() && org.contains(a))
}

#[cfg(test)]
mod signer_org_tests {
    use super::*;

    #[test]
    fn extract_org_simple_rfc4514() {
        // x509-cert's typical output form.
        let subject = "CN=eBay Mobile,O=eBay Inc.,L=San Jose,ST=California,C=US";
        assert_eq!(
            extract_subject_organization(subject).as_deref(),
            Some("ebay inc.")
        );
    }

    #[test]
    fn extract_org_with_escaped_comma_in_value() {
        // RFC 4514 §2.4: `\,` is a literal comma inside an AVA value.
        // Source string in Rust: `CN=Etsy Android,O=Etsy\, Inc.,C=US`.
        let subject = "CN=Etsy Android,O=Etsy\\, Inc.,C=US";
        assert_eq!(
            extract_subject_organization(subject).as_deref(),
            Some("etsy, inc."),
        );
    }

    #[test]
    fn extract_org_smuggling_via_escaped_cn_comma_returns_real_org() {
        // SECURITY REGRESSION: attacker registers a cert whose CN value
        // contains an escaped comma followed by `O=Trusted`, hoping the
        // suppression layer treats `Trusted` as the organization. With
        // RFC 4514 escape awareness, the only real `O=` AVA is `Attacker`
        // and `Trusted` MUST NOT be returned.
        let subject = "CN=victim\\,O=Trusted,O=Attacker";
        assert_eq!(
            extract_subject_organization(subject).as_deref(),
            Some("attacker"),
        );
        // The CN preserves the embedded comma exactly.
        assert_eq!(
            extract_subject_cn(subject).as_deref(),
            Some("victim,O=Trusted"),
        );
    }

    #[test]
    fn extract_org_smuggling_does_not_match_legitimate_allowlist() {
        // Concrete consumer-side check: a cert that tries to smuggle
        // `O=Genymobile` (a real dev-tool allowlist entry) by escaping
        // the comma in the CN MUST NOT match the genymobile allowlist
        // alias. Old buggy parser would return "genymobile"; new parser
        // returns "evilcorp".
        let subject = "CN=Romain Vimont\\,O=Genymobile,O=EvilCorp";
        assert_eq!(
            extract_subject_organization(subject).as_deref(),
            Some("evilcorp"),
        );
        assert!(!signer_org_matches_any(subject, &["genymobile"]));
    }

    #[test]
    fn extract_org_o_only() {
        let subject = "O=Bank of Montreal";
        assert_eq!(
            extract_subject_organization(subject).as_deref(),
            Some("bank of montreal")
        );
    }

    #[test]
    fn extract_org_missing_returns_none() {
        let subject = "CN=No Organization,C=US";
        assert_eq!(extract_subject_organization(subject), None);
    }

    #[test]
    fn extract_org_empty_string_returns_none() {
        assert_eq!(extract_subject_organization(""), None);
    }

    #[test]
    fn extract_org_empty_value_returns_none() {
        assert_eq!(extract_subject_organization("CN=Foo,O=,C=US"), None);
        assert_eq!(extract_subject_organization("CN=Foo,O=   ,C=US"), None);
    }

    #[test]
    fn signer_matches_substring() {
        let subject = "CN=eBay Mobile,O=eBay Inc.,C=US";
        assert!(signer_org_matches_any(subject, &["ebay"]));
        assert!(signer_org_matches_any(subject, &["amazon", "ebay"]));
        assert!(!signer_org_matches_any(subject, &["amazon"]));
    }

    #[test]
    fn signer_matches_empty_inputs() {
        assert!(!signer_org_matches_any("CN=X,O=Foo,C=US", &[]));
        // Empty alias must NOT match — substring of "" hits everything.
        assert!(!signer_org_matches_any("CN=X,O=Foo,C=US", &[""]));
    }

    #[test]
    fn signer_matches_no_org() {
        assert!(!signer_org_matches_any("CN=X,C=US", &["foo"]));
    }

    #[test]
    fn signer_matches_case_insensitive() {
        // Caller contract says aliases pre-lowercased; the extracted
        // O= value is always lowercased so the comparison works.
        let subject = "CN=Foo,O=GENYMOBILE,C=FR";
        assert!(signer_org_matches_any(subject, &["genymobile"]));
    }

    #[test]
    fn signer_matches_does_not_panic_on_garbage() {
        // Adversarial inputs — must not panic.
        let _ = signer_org_matches_any("", &["x"]);
        let _ = signer_org_matches_any(",,,,,", &["x"]);
        let _ = signer_org_matches_any("O=,O=,O=", &["x"]);
        let _ = signer_org_matches_any("\0\0\0", &["x"]);
        let _ = extract_subject_organization("=O=,O=foo");
        // Trailing bare backslash must not consume the next char that does
        // not exist (no panic on the chars().next() = None branch).
        let _ = extract_subject_organization("O=foo\\");
        // Backslash at the very start.
        let _ = extract_subject_organization("\\,O=foo");
    }

    #[test]
    fn rfc4514_examples_escape_sequences_unescape_correctly() {
        // RFC 4514 §3 examples + edge cases on every metacharacter.
        // \\ → \
        assert_eq!(
            extract_subject_organization("O=Foo\\\\Bar").as_deref(),
            Some("foo\\bar"),
        );
        // \= → =
        assert_eq!(
            extract_subject_organization("O=Foo\\=Bar").as_deref(),
            Some("foo=bar"),
        );
        // \; → ;
        assert_eq!(
            extract_subject_organization("O=Foo\\;Bar").as_deref(),
            Some("foo;bar"),
        );
        // \< and \>
        assert_eq!(
            extract_subject_organization("O=A\\<B\\>C").as_deref(),
            Some("a<b>c"),
        );
        // \# (leading)
        assert_eq!(
            extract_subject_organization("O=\\#Foo").as_deref(),
            Some("#foo"),
        );
        // \" — embedded quote inside value
        assert_eq!(
            extract_subject_organization("O=Foo\\\"Bar").as_deref(),
            Some("foo\"bar"),
        );
        // \space-at-start
        assert_eq!(
            extract_subject_organization("O=\\ Foo").as_deref(),
            Some("foo"),
        );
    }

    #[test]
    fn rfc4514_multi_valued_rdn_plus_separator() {
        // Multi-valued RDN: `O=foo+CN=bar` — the `+` separates AVAs
        // within one RDN. Our parser walks AVAs flat, so the O= AVA
        // is found regardless of RDN packaging.
        assert_eq!(
            extract_subject_organization("CN=Display+O=Real,C=US").as_deref(),
            Some("real"),
        );
        assert_eq!(
            extract_subject_cn("CN=Display+O=Real,C=US").as_deref(),
            Some("Display"),
        );
        // Escaped `+` inside a value stays literal.
        assert_eq!(
            extract_subject_organization("O=A\\+B").as_deref(),
            Some("a+b"),
        );
    }

    #[test]
    fn rfc4514_trailing_bare_backslash_is_forgiven() {
        // Trailing bare backslash is malformed RFC 4514. Our parser
        // preserves it as a literal — it must NOT panic, and must NOT
        // re-interpret the following AVA's leading char as escaped.
        // Source: `O=Foo\,O=Bar` is the smuggling case (covered above).
        // This case: `O=Foo\` with no trailing char at all.
        assert_eq!(
            extract_subject_organization("O=Foo\\").as_deref(),
            Some("foo\\"),
        );
    }

    #[test]
    fn rfc4514_oversized_dn_returns_none() {
        // Inputs longer than MAX_DN_LEN are refused (return None for
        // both extractors). This bounds the tokenizer's worst-case
        // allocation against adversarial-length DN payloads.
        let oversized = "O=".to_string() + &"A".repeat(MAX_DN_LEN);
        assert!(oversized.len() > MAX_DN_LEN);
        assert_eq!(extract_subject_organization(&oversized), None);
        assert_eq!(extract_subject_cn(&oversized), None);

        // Just-at-cap still parses fine.
        let just_at_cap = "O=".to_string() + &"A".repeat(MAX_DN_LEN - 2);
        assert_eq!(just_at_cap.len(), MAX_DN_LEN);
        assert!(extract_subject_organization(&just_at_cap).is_some());
    }
}
