//! `META-INF/*.SF` signature-file parser for v1 (JAR) signing chain
//! verification.
//!
//! A `.SF` file is the middle link of the v1 signing chain. Its main
//! attributes carry `SHA-256-Digest-Manifest:` — the SHA-256 of the
//! whole `MANIFEST.MF` file — and `X-Android-APK-Signed:` (rollback
//! indicator consumed by the v1 rollback-header detector). Its per-`Name:`
//! stanzas carry `SHA-256-Digest:` — the SHA-256 of the corresponding
//! `MANIFEST.MF` stanza bytes including the trailing blank line.
//!
//! ```text
//! manifest.mf section ─SHA-256─▶ SF "Name:" stanza digest
//! whole MANIFEST.MF   ─SHA-256─▶ SF main-attrs "SHA-256-Digest-Manifest"
//! whole CERT.SF       ─SHA-256─▶ PKCS#7 SignerInfo.encryptedDigest
//! ```
//!
//! AOSP `StrictJarVerifier.verifyManifestMainSection` checks both digest
//! links. Today droidsaw's `manifest_mf_audit` verifies the entry-bytes
//! → MANIFEST.MF stanza link but never the MANIFEST.MF → `.SF` link.
//! An attacker swaps `MANIFEST.MF` wholesale (recomputing per-entry
//! digests against swapped entries) and droidsaw reports
//! `V1_MANIFEST_VERIFIED` while Android refuses to install — that bypass
//! primitive is closed by this parser plus `apk/signing_sf_audit.rs`.

use std::collections::BTreeMap;

/// Parsed `.SF` file (signature file).
///
/// `sha256_digest_manifest` is the base64-decoded digest of the whole
/// `MANIFEST.MF`; `x_android_apk_signed` is the continuation-unfolded
/// value (`"2"`, `"2,3"`, etc.) of the rollback header — de-folded per the
/// JAR grammar, so not a raw byte-slice of the input; `entries` are the
/// per-`Name:` stanzas with their declared digests.
#[derive(Debug, Clone, Default)]
pub struct SignatureFile {
    /// `SHA-256-Digest-Manifest:` value from main attributes,
    /// base64-decoded. `None` when the header is absent (legacy
    /// SHA-1-only signers) or the base64 is malformed.
    pub sha256_digest_manifest: Option<Vec<u8>>,
    /// `X-Android-APK-Signed:` value from main attributes,
    /// continuation-unfolded per the JAR grammar (e.g. `"2"`, `"2,3"`).
    /// Consumed by the v1 rollback-header detector.
    pub x_android_apk_signed: Option<String>,
    /// Per-`Name:` stanzas keyed by entry name.
    pub entries: BTreeMap<String, SignatureFileEntry>,
}

/// A `.SF` per-`Name:` stanza.
#[derive(Debug, Clone)]
pub struct SignatureFileEntry {
    /// ZIP entry path the `.SF` stanza describes.
    pub name: String,
    /// Digest algorithm reported by the stanza (`"SHA-256"` / `"SHA-1"`).
    pub digest_algo: String,
    /// Base64-decoded digest bytes.
    pub digest_bytes: Vec<u8>,
}

/// Parse a `.SF` text blob.
///
/// Returns `(parsed, had_lossy)` where `had_lossy` is `true` when input
/// bytes were not valid UTF-8 and lossy-substitution was applied —
/// callers emit an `APK_V1_SF_LOSSY_DECODE` finding so an analyst knows
/// the parsed digests may not match what apksigner / jarsigner see.
///
/// The first stanza (the `Signature-Version:` main attributes) carries
/// `SHA-256-Digest-Manifest:` + `X-Android-APK-Signed:` and is captured
/// into the corresponding `SignatureFile` fields. Subsequent stanzas
/// are per-`Name:` and decode into `entries`.
///
/// Stanzas missing a recognized digest header are silently dropped —
/// there is nothing for the binding verifier to compare against.
pub fn parse(bytes: &[u8]) -> (SignatureFile, bool) {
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
    let unfolded = crate::manifest_mf::unfold_continuations(&text);

    let mut out = SignatureFile::default();
    let mut first_stanza = true;

    for stanza in unfolded.split("\n\n") {
        let stanza = stanza.trim_matches(|c: char| c == '\r' || c == '\n');
        if stanza.is_empty() {
            continue;
        }

        if first_stanza {
            first_stanza = false;
            // Header keys are case-insensitive per the JAR spec
            // (java.util.jar.Attributes). Folding to lowercase here
            // closes a rollback-detector bypass: an attacker who writes
            // `x-android-apk-signed: 2` (lowercase) gets past a
            // case-sensitive match while AOSP still reads the header.
            // The value was continuation-unfolded upstream (JAR line-
            // folding); it's surfaced in finding details.
            for line in stanza.split('\n') {
                let line = line.trim_end_matches('\r');
                let Some((k, v)) = line.split_once(':') else {
                    continue;
                };
                let v = v.trim();
                match k.to_ascii_lowercase().as_str() {
                    "sha-256-digest-manifest" => {
                        out.sha256_digest_manifest = crate::manifest_mf::base64_decode(v);
                    }
                    "x-android-apk-signed" => {
                        out.x_android_apk_signed = Some(v.to_string());
                    }
                    _ => {}
                }
            }
            // Sanity: a real .SF main-attrs always has
            // `Signature-Version:` and no `Name:`. If a hand-crafted
            // file shoves a `Name:` into the first stanza, treat it as
            // a per-entry stanza by falling through. This matches
            // jarsigner's tolerance.
            if !stanza
                .split('\n')
                .any(|l| l.trim_start().to_ascii_lowercase().starts_with("name:"))
            {
                continue;
            }
            // Fall-through: the first stanza is a per-entry stanza.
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
            match k.to_ascii_lowercase().as_str() {
                "name" => name = Some(v.to_string()),
                // Prefer SHA-256 when both SHA-1 and SHA-256 are present
                // (legacy builds sometimes emit both for compat).
                "sha-256-digest" => {
                    algo = Some("SHA-256".to_string());
                    digest_b64 = Some(v.to_string());
                }
                "sha1-digest" | "sha-1-digest" if algo.is_none() => {
                    algo = Some("SHA-1".to_string());
                    digest_b64 = Some(v.to_string());
                }
                _ => {}
            }
        }

        if let (Some(name), Some(algo), Some(b64)) = (name, algo, digest_b64)
            && let Some(bytes) = crate::manifest_mf::base64_decode(&b64)
        {
            out.entries.insert(
                name.clone(),
                SignatureFileEntry {
                    name,
                    digest_algo: algo,
                    digest_bytes: bytes,
                },
            );
        }
    }

    (out, had_lossy)
}

/// Slice raw `MANIFEST.MF` bytes into per-`Name:` stanzas, returning a
/// map from entry name to the byte range of that stanza. The byte range
/// INCLUDES the trailing blank-line terminator (or runs to EOF for the
/// final stanza if no trailing blank exists) — that is exactly the byte
/// range AOSP `StrictJarVerifier` hashes for the per-stanza digest
/// check.
///
/// The leading main-attributes stanza (the one without a `Name:` header)
/// is excluded. Stanzas without a `Name:` header are silently skipped.
/// Duplicate `Name:` stanzas keep the last occurrence — matches Android's
/// dedup discipline on the consumed manifest.
///
/// Operates on raw bytes (no UTF-8 decode) so that continuation lines,
/// non-canonical line endings (LF vs CRLF), and any other byte-exact
/// shape preserve the hashable range.
///
/// `#[doc(hidden)] pub` so the fuzz target binary can reach it; the
/// audit (`signing_sf_audit.rs`) is the only intended caller in the
/// crate API surface.
#[doc(hidden)]
#[must_use]
pub fn slice_manifest_mf_stanzas(
    bytes: &[u8],
) -> BTreeMap<String, std::ops::Range<usize>> {
    let mut out = BTreeMap::new();
    let mut cursor = 0usize;
    let mut first_stanza = true;

    while cursor < bytes.len() {
        let stanza_start = cursor;
        // Find the next blank-line terminator. The terminator is a
        // sequence of `\r?\n\r?\n` — i.e., two consecutive line endings
        // with optional CR before each LF. We scan byte-by-byte to find
        // it without UTF-8 decoding.
        let stanza_end = find_stanza_terminator(bytes, cursor).unwrap_or(bytes.len());
        let stanza_bytes = bytes.get(stanza_start..stanza_end).unwrap_or(&[]);

        // Extract the Name: line value from the stanza, if present.
        // Per JAR spec the `Name:` header is the FIRST line of a
        // per-entry stanza (continuation handling is parse-time only;
        // we slice the raw stanza here for hashing, not parse it).
        let entry_name = extract_first_name_header(stanza_bytes);

        if first_stanza {
            first_stanza = false;
            // Main attributes: no Name: header. Skip.
            if entry_name.is_none() {
                cursor = stanza_end;
                continue;
            }
            // First stanza HAS a Name: — fall through and record it.
        }

        if let Some(name) = entry_name {
            out.insert(name, stanza_start..stanza_end);
        }

        cursor = stanza_end;
    }

    out
}

/// Find the byte offset immediately after the next blank-line stanza
/// terminator (`\r\n\r\n` or `\n\n` or `\r\n\n` or `\n\r\n`) starting at
/// `start`. Returns `None` if no terminator is found before EOF.
fn find_stanza_terminator(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start;
    while i < bytes.len() {
        let b = *bytes.get(i)?;
        if b == b'\n' {
            // We just saw an LF — check whether the next byte (or pair)
            // forms a blank-line terminator.
            //
            //   "...\n\n..."       — terminator at i+2
            //   "...\n\r\n..."     — terminator at i+3
            //   "...\r\n\r\n..."   — terminator at i+2 (we're at the
            //                        second `\n`)
            //
            // Rule: terminator = `\n` followed by `\n` OR `\r\n`.
            let next = bytes.get(i.saturating_add(1)).copied();
            match next {
                Some(b'\n') => return Some(i.saturating_add(2)),
                Some(b'\r') => {
                    if let Some(b'\n') = bytes.get(i.saturating_add(2)).copied() {
                        return Some(i.saturating_add(3));
                    }
                }
                _ => {}
            }
        }
        i = i.saturating_add(1);
    }
    None
}

/// Extract the first `Name:` header value from a stanza's raw bytes.
/// Handles `\r\n` and `\n` line endings. Returns `None` if no `Name:`
/// header is present on the first non-blank line.
///
/// Continuation lines on the `Name:` value are unfolded — JAR signers
/// wrap long entry names at 72 bytes per the JAR spec.
fn extract_first_name_header(stanza: &[u8]) -> Option<String> {
    // Find the first line that begins with `Name:` (case-insensitive per
    // JAR spec — see the case-fold rationale at the main-attrs lookup)
    // and accumulate it plus any single-space-prefixed continuation lines.
    let mut lines = split_lines(stanza);
    let first = lines.next()?;
    // ASCII case-insensitive prefix match on the 5-byte "Name:" header.
    let prefix_len = b"Name:".len();
    let head = first.get(..prefix_len)?;
    if !head.eq_ignore_ascii_case(b"Name:") {
        return None;
    }
    let value = first.get(prefix_len..)?;
    let mut out = trim_leading_space(value).to_vec();
    for line in lines {
        if let Some(rest) = line.strip_prefix(b" ") {
            out.extend_from_slice(rest);
        } else {
            break;
        }
    }
    // Strip trailing CR if any (raw byte view of `\r\n`-terminated line).
    while out.last() == Some(&b'\r') {
        out.pop();
    }
    // Names are ASCII per the spec; if invalid UTF-8 surfaces in a real
    // APK, lossy-substitution would shift bytes and break digest match,
    // which IS the signal we want — let downstream emit the digest-
    // mismatch finding. Return the lossy form so the consumer can still
    // attempt the lookup.
    Some(String::from_utf8_lossy(&out).into_owned())
}

/// Yield each line of `bytes` (excluding the line terminator), handling
/// both `\r\n` and `\n` endings.
fn split_lines(bytes: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut cursor = 0usize;
    std::iter::from_fn(move || {
        if cursor >= bytes.len() {
            return None;
        }
        let start = cursor;
        while cursor < bytes.len() && *bytes.get(cursor)? != b'\n' {
            cursor = cursor.saturating_add(1);
        }
        let end = cursor;
        if cursor < bytes.len() {
            cursor = cursor.saturating_add(1); // step past the \n
        }
        // Strip trailing \r if any.
        let end = if end > start && bytes.get(end.saturating_sub(1)) == Some(&b'\r') {
            end.saturating_sub(1)
        } else {
            end
        };
        bytes.get(start..end)
    })
}

fn trim_leading_space(bytes: &[u8]) -> &[u8] {
    let mut i = 0;
    while bytes.get(i) == Some(&b' ') {
        i = i.saturating_add(1);
    }
    bytes.get(i..).unwrap_or(&[])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_sf_with_manifest_digest_and_entries() {
        let txt = b"Signature-Version: 1.0\r\n\
                   Created-By: droidsaw-fixture\r\n\
                   SHA-256-Digest-Manifest: PWUhK9xjNi/OMaA/VoitzWwpKdt7C4NjUEFr4zzjiwo=\r\n\
                   X-Android-APK-Signed: 2,3\r\n\
                   \r\n\
                   Name: classes.dex\r\n\
                   SHA-256-Digest: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\r\n\
                   \r\n";
        let (sf, had_lossy) = parse(txt);
        assert!(!had_lossy);
        assert_eq!(sf.sha256_digest_manifest.as_ref().map(Vec::len), Some(32));
        assert_eq!(sf.x_android_apk_signed.as_deref(), Some("2,3"));
        assert_eq!(sf.entries.len(), 1);
        let entry = sf.entries.get("classes.dex").expect("classes.dex parsed");
        assert_eq!(entry.digest_algo, "SHA-256");
        assert_eq!(entry.digest_bytes.len(), 32);
    }

    #[test]
    fn parse_sf_with_no_manifest_digest_yields_none() {
        let txt = b"Signature-Version: 1.0\r\nCreated-By: x\r\n\r\nName: a\r\nSHA-256-Digest: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\r\n\r\n";
        let (sf, _) = parse(txt);
        assert!(sf.sha256_digest_manifest.is_none());
        assert!(sf.entries.contains_key("a"));
    }

    #[test]
    fn parse_sf_lossy_utf8_sets_flag() {
        let mut txt = b"Signature-Version: 1.0\r\nSHA-256-Digest-Manifest: ".to_vec();
        txt.push(0xFF);
        txt.extend_from_slice(b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\r\n\r\n");
        let (_sf, had_lossy) = parse(&txt);
        assert!(had_lossy);
    }

    #[test]
    fn slice_yields_one_stanza_per_name_excluding_main_attrs() {
        let txt = b"Manifest-Version: 1.0\r\n\r\n\
                   Name: a.dex\r\nSHA-256-Digest: A\r\n\r\n\
                   Name: b.dex\r\nSHA-256-Digest: B\r\n\r\n";
        let map = slice_manifest_mf_stanzas(txt);
        assert_eq!(map.len(), 2);
        assert!(map.contains_key("a.dex"));
        assert!(map.contains_key("b.dex"));
        // a.dex stanza starts after the main-attrs blank line.
        let a_range = map.get("a.dex").expect("a.dex range");
        let a_bytes = txt.get(a_range.clone()).expect("a.dex slice");
        assert!(a_bytes.starts_with(b"Name: a.dex"));
        assert!(a_bytes.ends_with(b"\r\n\r\n"));
    }

    #[test]
    fn slice_handles_lf_only_line_endings() {
        let txt = b"Manifest-Version: 1.0\n\n\
                   Name: classes.dex\nSHA-256-Digest: A\n\n";
        let map = slice_manifest_mf_stanzas(txt);
        assert_eq!(map.len(), 1);
        let r = map.get("classes.dex").expect("classes.dex range");
        let s = txt.get(r.clone()).expect("slice");
        assert!(s.starts_with(b"Name: classes.dex"));
        assert!(s.ends_with(b"\n\n"));
    }

    #[test]
    fn slice_handles_final_stanza_without_trailing_blank() {
        // A real .MF that ends mid-stanza without a trailing blank line.
        // The final stanza's byte range runs to EOF; the digest computed
        // over those bytes is what apksigner would compute.
        let txt = b"Manifest-Version: 1.0\r\n\r\n\
                   Name: tail.dex\r\nSHA-256-Digest: A\r\n";
        let map = slice_manifest_mf_stanzas(txt);
        assert_eq!(map.len(), 1);
        let r = map.get("tail.dex").expect("tail.dex range");
        let s = txt.get(r.clone()).expect("slice");
        assert!(s.starts_with(b"Name: tail.dex"));
        // No `\r\n\r\n` terminator: the range covers up to EOF.
        assert_eq!(r.end, txt.len());
    }

    #[test]
    fn slice_unfolds_name_continuation_for_lookup_key() {
        // A `Name:` whose value wraps over a 72-byte boundary uses the
        // leading-space continuation marker. The lookup key must be the
        // unfolded name; the hashable byte range must include the raw
        // wrapped bytes.
        let txt = b"Manifest-Version: 1.0\r\n\r\n\
                   Name: assets/long/path/to/very/long/file/name/that/exc\r\n eeds/72/bytes.dat\r\nSHA-256-Digest: A\r\n\r\n";
        let map = slice_manifest_mf_stanzas(txt);
        assert_eq!(map.len(), 1);
        assert!(map.contains_key("assets/long/path/to/very/long/file/name/that/exceeds/72/bytes.dat"));
    }

    #[test]
    fn slice_keeps_last_when_name_duplicated() {
        let txt = b"Manifest-Version: 1.0\r\n\r\n\
                   Name: dup.dex\r\nSHA-256-Digest: A\r\n\r\n\
                   Name: dup.dex\r\nSHA-256-Digest: B\r\n\r\n";
        let map = slice_manifest_mf_stanzas(txt);
        assert_eq!(map.len(), 1);
        let r = map.get("dup.dex").expect("dup.dex range");
        let s = txt.get(r.clone()).expect("slice");
        // Last-wins: the second stanza's bytes contain "Digest: B".
        assert!(s.contains(&b'B'));
    }

    /// JAR spec attribute names are case-insensitive. An attacker who
    /// emits `x-android-apk-signed: 2` (lowercase) must not bypass the
    /// rollback detector.
    #[test]
    fn parses_x_android_apk_signed_lowercase() {
        let (sf, _) = parse(b"Signature-Version: 1.0\r\nx-android-apk-signed: 2\r\n\r\n");
        assert_eq!(sf.x_android_apk_signed.as_deref(), Some("2"));
    }

    /// Mixed case (`X-ANDROID-APK-Signed`) — same expectation.
    #[test]
    fn parses_x_android_apk_signed_mixed_case() {
        let (sf, _) = parse(b"Signature-Version: 1.0\r\nX-ANDROID-APK-Signed: 2,3\r\n\r\n");
        assert_eq!(sf.x_android_apk_signed.as_deref(), Some("2,3"));
    }

    /// A folded `X-Android-APK-Signed` value (JAR continuation: a line break
    /// + single leading space) is unfolded and trimmed by `parse`. The
    /// captured value is therefore NOT a verbatim substring of the raw input,
    /// but — since unfold/trim only delete bytes — it remains a substring once
    /// ASCII whitespace is stripped from both sides. Documents why the
    /// `fuzz_signing_sf` Invariant-5 verbatim-substring check was unsound and
    /// is now a whitespace-stripped check.
    #[test]
    fn x_android_apk_signed_folded_value_unfolds_and_is_strip_derivable() {
        let data = b"Signature-Version: 1.0\r\nX-Android-APK-Signed: ab\r\n cd\r\n\r\n";
        let (sf, _) = parse(data);
        let adv = sf
            .x_android_apk_signed
            .as_deref()
            .expect("folded header captured");
        // Continuation unfolded: "ab" + "cd" -> "abcd".
        assert_eq!(adv, "abcd");
        let text = std::str::from_utf8(data).unwrap();
        // Verbatim-substring is FALSE (the raw bytes carry "ab\r\n cd")...
        assert!(
            !text.contains(adv),
            "raw input must not contain the unfolded value verbatim"
        );
        // ...but the whitespace-stripped no-fabrication ratchet HOLDS.
        let strip =
            |s: &str| s.chars().filter(|c| !c.is_ascii_whitespace()).collect::<String>();
        assert!(strip(text).contains(&strip(adv)));
    }

    /// `sha-256-digest-manifest:` (lowercase) — also case-insensitive
    /// per the JAR spec. The digest bytes themselves are base64-decoded
    /// verbatim from the value.
    #[test]
    fn parses_sha256_digest_manifest_lowercase() {
        let (sf, _) = parse(b"Signature-Version: 1.0\r\nsha-256-digest-manifest: dGVzdA==\r\n\r\n");
        assert_eq!(sf.sha256_digest_manifest.as_deref(), Some(&b"test"[..]));
    }

    /// Per-entry `name:` + `sha-256-digest:` (lowercase). The case-fold
    /// must reach the entries map too, not just main-attrs.
    #[test]
    fn parses_per_entry_headers_lowercase() {
        let (sf, _) = parse(
            b"Signature-Version: 1.0\r\n\r\n\
              name: classes.dex\r\nsha-256-digest: dGVzdA==\r\n\r\n",
        );
        let entry = sf.entries.get("classes.dex").expect("classes.dex entry");
        assert_eq!(entry.digest_algo, "SHA-256");
        assert_eq!(entry.digest_bytes, b"test");
    }

    /// MANIFEST.MF stanza slicer must also recognize lowercase `name:`.
    #[test]
    fn slice_handles_lowercase_name_header() {
        let txt = b"Manifest-Version: 1.0\r\n\r\n\
                   name: classes.dex\r\nsha-256-digest: A\r\n\r\n";
        let map = slice_manifest_mf_stanzas(txt);
        assert!(map.contains_key("classes.dex"));
    }
}
