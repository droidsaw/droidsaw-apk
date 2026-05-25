#![no_main]

// Panic-freedom + length-bound target on the cert-subject DN parser at
// `droidsaw_apk::signing::{extract_subject_organization, extract_subject_cn,
// signer_org_matches_any}`. Smuggling-regression coverage lives in the
// unit-test suite (`subject.rs`) and the Kani proofs at
// `proofs/subject_dn_escape.rs`; this fuzz target's job is the broad
// fuzz-coverage sweep across the parser's adversarial byte surface.
//
// Invariant 1 (panic-freedom): every entry point must return either `Some`
// or `None` (or `bool`) on arbitrary input. No panic, no infinite loop
// (input is length-bounded by libfuzzer).
//
// Invariant 2 (length bound): extracted org / cn values cannot exceed the
// input length — the parser cannot synthesize a value out of thin air.
//
// Input format: the libfuzzer byte stream is interpreted as a UTF-8 lossy
// subject string. Non-UTF-8 bytes are replaced with U+FFFD, which is the
// behavior the production `x509_cert` -> `to_string()` path would also
// produce.

use libfuzzer_sys::fuzz_target;
use droidsaw_apk::signing::{extract_subject_cn, extract_subject_organization, signer_org_matches_any};

fuzz_target!(|data: &[u8]| {
    let subject = String::from_utf8_lossy(data);

    // Invariant 1a: extractors never panic.
    let org = extract_subject_organization(&subject);
    let cn = extract_subject_cn(&subject);

    // Invariant 1b: matcher never panics, regardless of alias shape.
    // Use a small representative alias list — both empty and populated.
    let _ = signer_org_matches_any(&subject, &[]);
    let _ = signer_org_matches_any(&subject, &["genymobile"]);
    let _ = signer_org_matches_any(&subject, &["", "trusted", "attacker"]);

    // Invariant 2: extracted values are length-bounded by the input.
    // The parser cannot synthesize a longer value than the input itself.
    if let Some(v) = org.as_deref() {
        assert!(v.len() <= subject.len(), "extracted org longer than input");
    }
    if let Some(v) = cn.as_deref() {
        assert!(v.len() <= subject.len(), "extracted cn longer than input");
    }
});
