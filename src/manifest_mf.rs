//! A.4 — JAR `META-INF/MANIFEST.MF` parser for v1 signing verification.
//!
//! `MANIFEST.MF` is the per-entry digest manifest for JAR / APK v1
//! signing. It lists every file inside the container alongside a
//! cryptographic digest (SHA-256 on modern builds, SHA-1 on legacy
//! ones, rarely MD5 on ancient ones). The v1 PKCS#7 envelope signs
//! `CERT.SF`, which in turn signs `MANIFEST.MF`, so the chain is:
//!
//! ```text
//! entry bytes    ──SHA-256──▶ MANIFEST.MF stanza
//! MANIFEST.MF    ──SHA-256──▶ CERT.SF digest of manifest
//! CERT.SF        ──RSA/ECDSA─▶ CERT.RSA PKCS#7 signature
//! ```
//!
//! We already verify the outer PKCS#7 envelope, the v2/v3 digest, and
//! the v2/v3 signatures elsewhere in this crate. What was missing until
//! A.4 is the innermost link: "did the bytes we read off disk actually
//! match what MANIFEST.MF claimed?". A mismatch there is evidence of
//! post-sign tampering (Janus / zip-slip attacks, manual repackaging,
//! or build-time corruption).
//!
//! ## File format (RFC 1421 adjacent)
//!
//! MANIFEST.MF is a sequence of stanzas separated by blank lines. The
//! first stanza is the "main attributes" and is not tied to any entry:
//!
//! ```text
//! Manifest-Version: 1.0
//! Created-By: 1.0 (Android)
//! ```
//!
//! Each subsequent stanza describes exactly one entry:
//!
//! ```text
//! Name: classes.dex
//! SHA-256-Digest: ZaDmMo+CzSXNOBVo2tg+pjt8vDvLk4Vjon9Un3YaB8A=
//!
//! Name: resources.arsc
//! SHA-256-Digest: abc…
//! ```
//!
//! Long values may be continued on a following line that starts with
//! a single space — the JAR spec caps lines at 72 bytes for historical
//! reasons. This parser unfolds those before splitting on `: `.
//!
//! ## Scope
//!
//! - We don't verify `CERT.SF` → `MANIFEST.MF` binding here; that's a
//!   separate Phase A.4 follow-up. The outer PKCS#7 verify we already
//!   do catches any tampering of `CERT.SF`, and `CERT.SF`'s digest of
//!   `MANIFEST.MF` catches tampering there — so the marginal value of
//!   re-verifying the chain is small compared to verifying the entry-
//!   level digests, which nothing else covers.
//! - We accept SHA-256 and SHA-1 digests. MD5 entries are flagged as
//!   weak via the existing `WEAK_PKCS7_DIGEST` finding path.

#![allow(clippy::arithmetic_side_effects, reason = "The flagged arithmetic is a hand-rolled base64 decoder operating on a bounded, text-length-filtered buffer (`chunks(4)` iter over a base64 string that has already been filtered to ASCII-whitespace-free and multiple-of-4; `val <<= 6 | val |= (b - b'A') as u32` on 6-bit sextet values). Input is a SHA-256 / SHA-1 / MD5 digest base64 string (≤ ~44 chars). Not attacker-scaled: the input length is bounded by the digest size, and the 6-bit sextet values cannot overflow a u32 accumulator under a 4-chunk loop.")]

use std::collections::BTreeMap;

/// A parsed `MANIFEST.MF` entry stanza.
#[derive(Debug, Clone)]
pub struct ManifestMfEntry {
    /// `Name:` value — ZIP entry path inside the APK.
    pub name: String,
    /// Digest algorithm reported by the stanza (e.g. "SHA-256", "SHA-1").
    pub digest_algo: String,
    /// Base64-decoded digest bytes.
    pub digest_bytes: Vec<u8>,
}

/// Parse a `MANIFEST.MF` text blob into a map keyed by entry name.
///
/// Returns `(map, had_lossy)` where `had_lossy` is `true` when the
/// input bytes were not valid UTF-8 and `from_utf8_lossy` substitution
/// was applied. When `had_lossy` is true the caller should emit an
/// `APK_MANIFEST_MF_LOSSY_DECODE` finding: non-UTF-8 bytes in a JAR
/// signing manifest can change a digest line's content, causing droidsaw
/// to see different digest bytes than `apksigner` / `jarsigner`.
///
/// The first stanza ("main attributes") is intentionally discarded —
/// the caller doesn't need it for per-entry verification. Stanzas
/// without a recognized digest header are silently dropped (nothing
/// to verify against).
pub fn parse(bytes: &[u8]) -> (BTreeMap<String, ManifestMfEntry>, bool) {
    let had_lossy;
    let owned;
    let text = match std::str::from_utf8(bytes) {
        Ok(s) => {
            had_lossy = false;
            std::borrow::Cow::Borrowed(s)
        }
        Err(_) => {
            had_lossy = true;
            owned = String::from_utf8_lossy(bytes).into_owned();
            std::borrow::Cow::Owned(owned)
        }
    };
    let unfolded = unfold_continuations(&text);

    let mut out = BTreeMap::new();
    let mut first_stanza = true;

    for stanza in unfolded.split("\n\n") {
        let stanza = stanza.trim_matches(|c: char| c == '\r' || c == '\n');
        if stanza.is_empty() {
            continue;
        }
        if first_stanza {
            first_stanza = false;
            // Main attributes — no `Name:` header. Drop it.
            if !stanza.split('\n').any(|l| l.starts_with("Name:")) {
                continue;
            }
        }

        let mut name: Option<String> = None;
        let mut algo: Option<String> = None;
        let mut digest_b64: Option<String> = None;

        for line in stanza.split('\n') {
            let line = line.trim_end_matches('\r');
            let Some((k, v)) = line.split_once(':') else {
                continue;
            };
            let v = v.trim();
            match k {
                "Name" => name = Some(v.to_string()),
                // Prefer SHA-256 when both SHA-1 and SHA-256 are present
                // (legacy builds sometimes emit both for compat).
                "SHA-256-Digest" => {
                    algo = Some("SHA-256".to_string());
                    digest_b64 = Some(v.to_string());
                }
                "SHA1-Digest" | "SHA-1-Digest" if algo.is_none() => {
                    algo = Some("SHA-1".to_string());
                    digest_b64 = Some(v.to_string());
                }
                _ => {}
            }
        }

        if let (Some(name), Some(algo), Some(b64)) = (name, algo, digest_b64)
            && let Some(bytes) = base64_decode(&b64)
        {
            out.insert(
                name.clone(),
                ManifestMfEntry {
                    name,
                    digest_algo: algo,
                    digest_bytes: bytes,
                },
            );
        }
    }

    (out, had_lossy)
}

/// SBOM Stream H — parse the MAIN ATTRIBUTES stanza (first stanza of
/// `MANIFEST.MF`, no `Name:` header) into a key→value map. Used to
/// recover build-toolchain provenance (`Created-By`, `Built-By`,
/// `Build-Jdk`, `Build-Jdk-Spec`) that the per-entry signing parser
/// drops. Returns an empty map when no main-attributes stanza is
/// present.
#[must_use]
pub fn parse_main_attributes(bytes: &[u8]) -> BTreeMap<String, String> {
    let text = match std::str::from_utf8(bytes) {
        Ok(s) => std::borrow::Cow::Borrowed(s),
        Err(_) => std::borrow::Cow::Owned(String::from_utf8_lossy(bytes).into_owned()),
    };
    let unfolded = unfold_continuations(&text);
    let mut out = BTreeMap::new();
    let Some(first_stanza) = unfolded.split("\n\n").next() else {
        return out;
    };
    let stanza = first_stanza.trim_matches(|c: char| c == '\r' || c == '\n');
    if stanza.is_empty() {
        return out;
    }
    // Main-attributes stanza is the one WITHOUT a `Name:` header.
    if stanza.split('\n').any(|l| l.starts_with("Name:")) {
        return out;
    }
    for line in stanza.split('\n') {
        let line = line.trim_end_matches('\r');
        if let Some((k, v)) = line.split_once(':') {
            let v = v.trim();
            if !v.is_empty() {
                out.insert(k.trim().to_owned(), v.to_owned());
            }
        }
    }
    out
}

/// A toolchain identifier parsed from a `Created-By` value. The most
/// common shapes:
///
/// * `Created-By: 8.5.2 (Gradle)` → `(name="Gradle", version="8.5.2")`
/// * `Created-By: 1.0 (Android Gradle 7.4.2)` → `(name="Android Gradle", version="7.4.2")`
/// * `Created-By: Apache Maven 3.9.0` → `(name="Apache Maven", version="3.9.0")`
/// * `Created-By: 1.8.0_392 (Eclipse Adoptium)` → `(name="Eclipse Adoptium", version="1.8.0_392")`
///
/// Returns `None` when the input doesn't match a recognized shape.
#[must_use]
pub fn parse_toolchain_created_by(value: &str) -> Option<(String, String)> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Pattern 1: `<version> (<name>)` — most common AGP/Gradle output.
    if let Some(open) = trimmed.find(" (")
        && let Some(close) = trimmed.rfind(')')
        && close > open.saturating_add(2)
    {
        let version_part = trimmed.get(..open)?.trim();
        let inner = trimmed.get(open.saturating_add(2)..close)?.trim();
        // The parenthetical may itself be `<name> <version>` (the
        // "Android Gradle 7.4.2" shape). Prefer the more specific
        // inner-parenthetical version when it parses as a version
        // token; otherwise use the outer version_part.
        if let Some((inner_name, inner_version)) = split_name_version(inner) {
            return Some((inner_name, inner_version));
        }
        // Bare `(name)` with the version outside.
        if !inner.is_empty() && !version_part.is_empty() && looks_like_version(version_part) {
            return Some((inner.to_owned(), version_part.to_owned()));
        }
    }
    // Pattern 2: `<name> <version>` — e.g., `Apache Maven 3.9.0`.
    if let Some((name, version)) = split_name_version(trimmed) {
        return Some((name, version));
    }
    None
}

/// Split a string of the shape `<name> <version>` on the last
/// space-separated token, where the trailing token is version-shaped
/// (`<digits>.<digits>...` or with an underscore variant).
fn split_name_version(s: &str) -> Option<(String, String)> {
    let s = s.trim();
    let (head, tail) = s.rsplit_once(' ')?;
    if looks_like_version(tail) && !head.trim().is_empty() {
        Some((head.trim().to_owned(), tail.to_owned()))
    } else {
        None
    }
}

/// A bare version-token check: starts with a digit, contains at least
/// one `.`, and contains only digit/`.`/`_`/letter characters.
fn looks_like_version(token: &str) -> bool {
    if token.is_empty() {
        return false;
    }
    let mut chars = token.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_digit() {
        return false;
    }
    let mut has_dot = false;
    for c in token.chars() {
        if c == '.' {
            has_dot = true;
        } else if !(c.is_ascii_digit() || c == '_' || c.is_ascii_alphabetic() || c == '-') {
            return false;
        }
    }
    has_dot
}

/// MANIFEST.MF wraps long values by starting continuation lines with
/// a single space. This un-wraps them so we can split on `: ` safely.
///
/// Shared with `signing_sf::parse` — `.SF` files use the same JAR
/// header grammar (RFC 822-adjacent, 72-byte line cap, single-space
/// continuation marker).
pub(crate) fn unfold_continuations(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut lines = text.lines().peekable();
    while let Some(line) = lines.next() {
        out.push_str(line);
        while let Some(next) = lines.peek() {
            if let Some(rest) = next.strip_prefix(' ') {
                // A leading space is the continuation marker; append
                // the rest of the line (after the marker) without a
                // newline in between.
                out.push_str(rest);
                lines.next();
            } else {
                break;
            }
        }
        out.push('\n');
    }
    out
}

/// Minimal standard-base64 decoder. The crate already pulls in no
/// general-purpose base64 dependency and I'd rather keep it that way —
/// MANIFEST.MF digests never use the URL-safe alphabet and are always
/// padded, so the ~30 lines of decoding here cover every real input.
///
/// **RFC 4648 §4 positional `=` enforcement is load-bearing.** Padding
/// `=` is only legal at positions 2-3 of the FINAL quartet; earlier
/// quartets MUST contain no `=`; positions 0 and 1 of any quartet MUST
/// NOT be `=`; if position 2 of the final quartet is `=`, position 3
/// MUST also be `=`. Without these checks the decoder accepts shapes
/// like `=AAA`, `A=BC`, `===A`, `====`, and `AAAA=AAA` — each of which
/// decodes to a zero-prefixed byte string under the buggy
/// `pad += 1; val |= 0` lump path, an exploitable digest-bypass
/// primitive when the output is compared against an actual SHA-256 /
/// SHA-1 digest in `manifest_mf_audit`.
pub(crate) fn base64_decode(input: &str) -> Option<Vec<u8>> {
    let trimmed: String = input.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let bytes = trimmed.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return None;
    }
    // Positional `=` enforcement per RFC 4648 §4.
    let Some((prior, last)) = bytes.split_last_chunk::<4>() else {
        // Unreachable: `bytes.len()` is a non-zero multiple of 4 above.
        return None;
    };
    if prior.contains(&b'=') {
        return None;
    }
    let [last0, last1, last2, last3] = *last;
    if last0 == b'=' || last1 == b'=' {
        return None;
    }
    if last2 == b'=' && last3 != b'=' {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.chunks(4) {
        let mut val: u32 = 0;
        let mut pad: u8 = 0;
        for &b in chunk {
            val <<= 6;
            val |= match b {
                b'A'..=b'Z' => u32::from(b - b'A'),
                b'a'..=b'z' => u32::from(b - b'a' + 26),
                b'0'..=b'9' => u32::from(b - b'0' + 52),
                b'+' => 62,
                b'/' => 63,
                b'=' => {
                    pad += 1;
                    0
                }
                _ => return None,
            };
        }
        // PROOF: `& 0xff` masks to 8 bits before the `as u8` cast; the
        // narrowing is the desired byte-extraction operation in the base64
        // decoder.
        #[allow(clippy::as_conversions, reason = "PROOF: byte extraction via `(u32 & 0xff) as u8`; masked-then-cast is exact, not truncating.")]
        {
            out.push(((val >> 16) & 0xff) as u8);
            if pad < 2 {
                out.push(((val >> 8) & 0xff) as u8);
            }
            if pad < 1 {
                out.push((val & 0xff) as u8);
            }
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_single_sha256_stanza() {
        // Real MANIFEST.MF stanza from a signed APK (digest is base64
        // of the SHA-256 of 32 null bytes, chosen because it's trivial
        // to hand-verify). b"ZaDmMo+..." = base64(SHA-256(32 × 0x00)).
        let txt = b"Manifest-Version: 1.0\r\nCreated-By: 1.0 (Android)\r\n\r\nName: classes.dex\r\nSHA-256-Digest: PWUhK9xjNi/OMaA/VoitzWwpKdt7C4NjUEFr4zzjiwo=\r\n\r\n";
        let (map, had_lossy) = parse(txt);
        assert!(!had_lossy, "clean ASCII must not set had_lossy");
        let entry = map.get("classes.dex").expect("classes.dex parsed");
        assert_eq!(entry.digest_algo, "SHA-256");
        assert_eq!(entry.digest_bytes.len(), 32);
    }

    #[test]
    fn parse_dropped_main_attributes_stanza() {
        // The first stanza has no `Name:` and must be dropped.
        let txt = b"Manifest-Version: 1.0\r\nCreated-By: droidsaw test\r\n\r\nName: foo.txt\r\nSHA-256-Digest: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\r\n";
        let (map, had_lossy) = parse(txt);
        assert!(!had_lossy);
        assert!(map.contains_key("foo.txt"));
        assert!(!map.contains_key("Manifest-Version"));
    }

    #[test]
    fn unfold_continuation_lines() {
        // A long `Name:` split across two lines via leading-space
        // continuation must be re-joined before the digest pairing.
        let txt = b"Name: assets/long/path/to/a/very/long/file/name/that/ex\r\n ceeds/72/bytes/easily.dat\r\nSHA-256-Digest: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\r\n";
        let (map, _) = parse(txt);
        assert!(map.contains_key(
            "assets/long/path/to/a/very/long/file/name/that/exceeds/72/bytes/easily.dat"
        ));
    }

    #[test]
    fn base64_decodes_standard_alphabet() {
        // "ZGVjb2RlIG1lIQ==" = "decode me!" — covers one-byte padding.
        assert_eq!(base64_decode("ZGVjb2RlIG1lIQ==").unwrap(), b"decode me!");
        // "ZGVjb2RlIQ==" = "decode!" — single-byte remainder.
        assert_eq!(base64_decode("ZGVjb2RlIQ==").unwrap(), b"decode!");
    }

    // RFC 4648 §4 positional `=` enforcement — well-formed shapes succeed.

    #[test]
    fn base64_well_formed_empty_input_is_none() {
        // `bytes.is_empty()` short-circuits before the positional check.
        // Documented as `None` for empty input.
        assert_eq!(base64_decode(""), None);
    }

    #[test]
    fn base64_well_formed_single_pad_decodes() {
        // `AA==` is the canonical single-byte-tail base64 shape; one byte
        // of output. Positions 0-1 are non-`=`, position 2 is `=`, position
        // 3 is `=` — accepted by the positional gate.
        assert_eq!(base64_decode("AA==").unwrap(), vec![0]);
    }

    #[test]
    fn base64_well_formed_two_pad_decodes() {
        // `AAA=` is the canonical two-byte-tail base64 shape; two bytes
        // of output. Positions 0-1-2 are non-`=`, position 3 is `=` —
        // accepted by the positional gate.
        assert_eq!(base64_decode("AAA=").unwrap(), vec![0, 0]);
    }

    // RFC 4648 §4 positional `=` enforcement — malformed shapes rejected.

    #[test]
    fn base64_malformed_leading_equals_rejected() {
        // `=AAA` — `=` at position 0 of the final (and only) quartet.
        // MUST be rejected: leading `=` is positionally invalid.
        assert_eq!(base64_decode("=AAA"), None);
    }

    #[test]
    fn base64_malformed_position_1_equals_rejected() {
        // `A=BC` — `=` at position 1 of the final (and only) quartet.
        // MUST be rejected: `=` is only valid at positions 2 and 3.
        assert_eq!(base64_decode("A=BC"), None);
    }

    #[test]
    fn base64_malformed_three_pad_rejected() {
        // `===A` — three padding chars at positions 0-1-2 with a data
        // char at position 3. Not a valid base64 quartet shape under any
        // padding rule.
        assert_eq!(base64_decode("===A"), None);
    }

    #[test]
    fn base64_malformed_full_pad_quartet_rejected() {
        // `====` — entire quartet is padding. Not a valid base64 shape.
        assert_eq!(base64_decode("===="), None);
    }

    #[test]
    fn base64_malformed_equals_in_non_final_quartet_rejected() {
        // `AAAA=AAA` — `=` inside the FIRST (non-final) quartet at
        // position 0 of the second quartet. Padding may only appear in
        // the final quartet.
        assert_eq!(base64_decode("AAAA=AAA"), None);
    }

    #[test]
    fn base64_malformed_position_2_pad_without_position_3_pad_rejected() {
        // `AA=A` — `=` at position 2 without `=` at position 3 is
        // structurally invalid (single-byte tail requires the pair "==").
        assert_eq!(base64_decode("AA=A"), None);
    }

    /// Adversarial: a MANIFEST.MF with a 0xFF byte injected into a
    /// digest line. The parse must:
    /// 1. Return `had_lossy = true`.
    /// 2. Still succeed (no panic, returns `Ok`-equivalent BTreeMap).
    /// 3. Skip the stanza containing the bad bytes (the base64 decoder
    ///    rejects the replacement-character U+FFFD) so the digest line
    ///    with non-UTF-8 bytes does NOT appear in the output map.
    ///    A clean entry AFTER the poisoned stanza is still parsed.
    #[test]
    fn non_utf8_byte_in_digest_line_sets_had_lossy_and_skips_stanza() {
        // Build a MANIFEST.MF that has:
        //  - stanza 1 (poisoned): Name: poisoned.dex, SHA-256-Digest has 0xFF
        //  - stanza 2 (clean):    Name: classes.dex, valid SHA-256 digest
        let mut txt: Vec<u8> = b"Manifest-Version: 1.0\r\nCreated-By: droidsaw test\r\n\r\n".to_vec();
        // Poisoned stanza: inject 0xFF in the digest value.
        txt.extend_from_slice(b"Name: poisoned.dex\r\nSHA-256-Digest: ");
        txt.push(0xFF); // non-UTF-8 byte in the digest base64
        txt.extend_from_slice(b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\r\n\r\n");
        // Clean stanza.
        txt.extend_from_slice(b"Name: classes.dex\r\nSHA-256-Digest: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\r\n");

        let (map, had_lossy) = parse(&txt);
        assert!(had_lossy, "0xFF byte must set had_lossy");
        // The poisoned digest base64 now contains U+FFFD which is not
        // a valid base64 character, so base64_decode fails → stanza is dropped.
        assert!(!map.contains_key("poisoned.dex"), "poisoned stanza must be dropped");
        // The clean stanza after the poisoned one is unaffected.
        assert!(map.contains_key("classes.dex"), "clean stanza must still be parsed");
    }

    /// Adversarial: 0xFF byte in the entry Name field. The name itself
    /// becomes unrecognizable (lossy substituted), so the stanza fails
    /// to pair with any ZIP entry. The map must not contain the garbled name,
    /// and had_lossy must be set.
    #[test]
    fn non_utf8_byte_in_name_line_sets_had_lossy() {
        let mut txt: Vec<u8> = b"Manifest-Version: 1.0\r\n\r\nName: foo".to_vec();
        txt.push(0xFF); // bad byte in name
        txt.extend_from_slice(b".dex\r\nSHA-256-Digest: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\r\n");

        let (map, had_lossy) = parse(&txt);
        assert!(had_lossy, "0xFF in Name field must set had_lossy");
        // The name with the replacement character is unlikely to match
        // any real ZIP entry. We just verify the map doesn't contain the
        // clean ASCII name "foo.dex" — the substitution changed it.
        assert!(!map.contains_key("foo.dex"), "name with substituted byte must not match clean name");
    }

    // ── SBOM Stream H — toolchain extraction ──────────────────────────

    #[test]
    fn parse_main_attributes_returns_first_stanza_kv() {
        let txt = b"Manifest-Version: 1.0\r\nCreated-By: 8.5.2 (Gradle)\r\nBuild-Jdk-Spec: 17\r\n\r\nName: foo.dex\r\nSHA-256-Digest: AAAA\r\n";
        let m = parse_main_attributes(txt);
        assert_eq!(m.get("Manifest-Version").map(String::as_str), Some("1.0"));
        assert_eq!(m.get("Created-By").map(String::as_str), Some("8.5.2 (Gradle)"));
        assert_eq!(m.get("Build-Jdk-Spec").map(String::as_str), Some("17"));
        // The per-entry Name stanza must not leak into main attributes.
        assert!(!m.contains_key("Name"));
    }

    #[test]
    fn parse_main_attributes_handles_no_main_stanza() {
        // First stanza starts with `Name:` — entry, not main attributes.
        let txt = b"Name: foo.dex\r\nSHA-256-Digest: AAAA\r\n";
        let m = parse_main_attributes(txt);
        assert!(m.is_empty());
    }

    #[test]
    fn parse_toolchain_gradle_canonical_shape() {
        let (name, version) = parse_toolchain_created_by("8.5.2 (Gradle)").expect("parsed");
        assert_eq!(name, "Gradle");
        assert_eq!(version, "8.5.2");
    }

    #[test]
    fn parse_toolchain_android_gradle_nested_shape() {
        // `1.0 (Android Gradle 7.4.2)` — prefer the more specific
        // inner-parenthetical version over the outer placeholder.
        let (name, version) = parse_toolchain_created_by("1.0 (Android Gradle 7.4.2)")
            .expect("parsed");
        assert_eq!(name, "Android Gradle");
        assert_eq!(version, "7.4.2");
    }

    #[test]
    fn parse_toolchain_apache_maven_shape() {
        let (name, version) = parse_toolchain_created_by("Apache Maven 3.9.0").expect("parsed");
        assert_eq!(name, "Apache Maven");
        assert_eq!(version, "3.9.0");
    }

    #[test]
    fn parse_toolchain_eclipse_adoptium_shape() {
        let (name, version) = parse_toolchain_created_by("1.8.0_392 (Eclipse Adoptium)")
            .expect("parsed");
        assert_eq!(name, "Eclipse Adoptium");
        assert_eq!(version, "1.8.0_392");
    }

    #[test]
    fn parse_toolchain_rejects_empty_and_invalid() {
        assert!(parse_toolchain_created_by("").is_none());
        assert!(parse_toolchain_created_by("just text no version").is_none());
    }

    #[test]
    fn looks_like_version_filters_noise() {
        assert!(looks_like_version("8.5.2"));
        assert!(looks_like_version("1.8.0_392"));
        assert!(looks_like_version("7.4.2"));
        assert!(!looks_like_version("text"));
        assert!(!looks_like_version(""));
        assert!(!looks_like_version("8"));
    }
}
