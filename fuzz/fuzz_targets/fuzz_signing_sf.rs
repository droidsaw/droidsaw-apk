#![no_main]

// Panic-freedom + length-bound target on the v1 `.SF` signature-file
// parser at `droidsaw_apk::signing_sf::{parse, slice_manifest_mf_stanzas}`.
//
// The parser sees attacker-controlled bytes: every JAR-signed APK ships
// a `META-INF/*.SF` whose contents are byte-attacker-shaped during the
// adversarial-input phase. A panic on malformed bytes is a denial-of-
// service surface; a length-unbounded output is a memory-exhaustion
// surface.
//
// Invariant 1 (panic-freedom): both entry points must return on any
// input. No panic, no unbounded loop (the libfuzzer input length cap
// bounds the inner walks; we still assert no panic on the inputs we
// pass).
//
// Invariant 2 (length bound on parsed digests): every decoded
// SignatureFileEntry.digest_bytes is shorter than the input — the
// parser does not synthesize data; it base64-decodes a slice of the
// input.
//
// Invariant 3 (stanza-slice bound): every stanza byte-range returned by
// `slice_manifest_mf_stanzas` is contained within the input slice.
// `range.end <= bytes.len()` and `range.start <= range.end`.
//
// Invariant 4 (idempotence of parse): parsing the same bytes twice
// produces the same set of entry names (under BTreeMap iteration).
//
// Invariant 5 (header value is input-derived and bounded): when
// `x_android_apk_signed` is `Some(v)`, the parser does not synthesize it,
// but the value is continuation-unfolded (JAR line-folding), so it is NOT
// a verbatim byte-slice of the input. Length cannot exceed input length;
// the no-fabrication ratchet is the whitespace-stripped substring check
// in the inline Invariant-5 note below.

use droidsaw_apk::signing_sf::{parse, slice_manifest_mf_stanzas};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Invariant 1a: SF parser never panics on arbitrary bytes.
    let (sf, _had_lossy) = parse(data);

    // Invariant 2: every decoded digest is shorter than the input.
    for (_name, entry) in &sf.entries {
        assert!(
            entry.digest_bytes.len() <= data.len(),
            "decoded digest exceeded input length"
        );
    }
    if let Some(d) = sf.sha256_digest_manifest.as_ref() {
        assert!(d.len() <= data.len(), "sha256_digest_manifest exceeded input length");
    }

    // Invariant 1b: stanza slicer never panics on arbitrary bytes.
    let stanzas = slice_manifest_mf_stanzas(data);

    // Invariant 3: every stanza byte-range is within bounds.
    for (_name, range) in &stanzas {
        assert!(range.start <= range.end, "stanza range start > end");
        assert!(range.end <= data.len(), "stanza range end > input length");
    }

    // Invariant 4: parse is deterministic on the same input.
    let (sf2, _) = parse(data);
    let names1: Vec<&String> = sf.entries.keys().collect();
    let names2: Vec<&String> = sf2.entries.keys().collect();
    assert_eq!(names1, names2, "parse not deterministic");

    // Invariant 5: x_android_apk_signed, when present, is derived from the
    // input — the parser does not synthesize header values.
    //
    // The captured value is NOT a verbatim contiguous substring of the raw
    // input: the parser unfolds JAR continuation lines (a "\n "/"\r\n "
    // sequence joining a folded value) and trims the result. Both transforms
    // only DELETE bytes, so the no-fabrication ratchet holds after ASCII
    // whitespace is stripped from both sides. The length bound and the
    // strip-substring check are asserted only for valid UTF-8 input; for
    // non-UTF-8 the parser works on a `from_utf8_lossy` decode whose U+FFFD
    // substitutions can make the value longer than and not a byte-substring
    // of the raw input.
    if let Some(adv) = sf.x_android_apk_signed.as_deref() {
        if let Ok(text) = std::str::from_utf8(data) {
            assert!(
                adv.len() <= data.len(),
                "x_android_apk_signed value longer than input"
            );
            let strip =
                |s: &str| s.chars().filter(|c| !c.is_ascii_whitespace()).collect::<String>();
            assert!(
                strip(text).contains(&strip(adv)),
                "x_android_apk_signed value not derivable from UTF-8 input"
            );
        }
    }
});
