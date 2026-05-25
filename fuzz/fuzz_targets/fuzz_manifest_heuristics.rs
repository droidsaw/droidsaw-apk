#![no_main]

//! Fuzz target for `droidsaw_apk::manifest::Manifest::security_findings` —
//! the manifest-heuristic compositional layer (above the AXML parser).
//!
//! Sibling pattern: `fuzz_binary_xml.rs` at the parser layer below.
//!
//! Input shape: raw AXML bytes are parsed first via
//! `Manifest::from_binary_xml(data)`; if the parse fails the iteration
//! is a no-op (parse-layer panic-freedom is the upstream `fuzz_binary_xml`
//! target's lane). On parse success the heuristic layer runs and we assert
//! four invariants.
//!
//! Invariants asserted per iteration:
//!   1. **Panic-freedom**: `security_findings()` never panics on any
//!      successfully-parsed manifest.
//!   2. **Finding well-formedness**: every emitted `Finding` has
//!      non-empty `id` and `detail`.
//!   3. **Idempotency**: a second call on the same `Manifest` produces
//!      an equal `Vec<Finding>`.
//!   4. **Bounded enumeration**: `findings.len() <= 4 * element_count + 16`
//!      where `element_count` is the recursive count of `XmlElement`
//!      nodes in the parsed tree. The `4×` factor accommodates up to
//!      4 finding classes per element; `+16` is a per-document floor.

use droidsaw_apk::binary_xml::{BinaryXml, XmlElement};
use droidsaw_apk::manifest::Manifest;
use libfuzzer_sys::fuzz_target;

/// Amplification bounds: limits finding emission to prevent quadratic blowup.
const FINDINGS_PER_ELEMENT_BOUND: usize = 4;
const FINDINGS_FLOOR: usize = 16;

fuzz_target!(|data: &[u8]| {
    // Parse-layer panic-freedom is `fuzz_binary_xml`'s lane. If the parse
    // errors, this iteration has nothing to test; skip.
    let manifest = match Manifest::from_binary_xml(data) {
        Ok(m) => m,
        Err(_) => return,
    };

    // (1) Panic-freedom: must complete without panicking.
    let findings = manifest.security_findings();

    // (2) Finding well-formedness.
    for (i, f) in findings.iter().enumerate() {
        assert!(
            !f.id.is_empty(),
            "manifest finding [{i}] has empty id; rest={f:?}"
        );
        assert!(
            !f.detail.is_empty(),
            "manifest finding [{i}] has empty detail; id={}",
            f.id
        );
    }

    // (3) Idempotency — second call on the same parsed Manifest must
    //     produce structurally-equal findings (same id+detail in order).
    let findings_repeat = manifest.security_findings();
    assert_eq!(
        findings.len(),
        findings_repeat.len(),
        "non-idempotent finding count: {} vs {}",
        findings.len(),
        findings_repeat.len()
    );
    for (i, (a, b)) in findings.iter().zip(findings_repeat.iter()).enumerate() {
        assert_eq!(
            a.id, b.id,
            "non-idempotent finding [{i}] id: {} vs {}",
            a.id, b.id
        );
        assert_eq!(
            a.detail, b.detail,
            "non-idempotent finding [{i}] detail: {} vs {}",
            a.detail, b.detail
        );
    }

    // (4) Bounded enumeration — needs element_count from the parsed
    //     BinaryXml tree. Re-parse the AXML at the lower layer to count
    //     elements; the parse already succeeded above so this must not
    //     fail on the same bytes.
    // Both `Manifest::from_binary_xml` and `BinaryXml::decode` invoke
    // `decode_with_config(data, &strict())` — same config, same parse.
    // The `let-Some` below cannot fail on bytes the manifest parse just
    // accepted. **Forward-guard**: if `Manifest::from_binary_xml` ever
    // gains a lenient fallback (today it strictly uses strict()), the
    // two parses can diverge and this branch silently skips the
    // bounded-enumeration check — file a follow-up to assert
    // parse-config equivalence at type-level if that ever lands.
    let Ok(xml) = BinaryXml::decode(data) else {
        return;
    };
    let element_count = xml.root.as_ref().map(count_elements).unwrap_or(0);
    let bound = element_count
        .saturating_mul(FINDINGS_PER_ELEMENT_BOUND)
        .saturating_add(FINDINGS_FLOOR);
    assert!(
        findings.len() <= bound,
        "manifest findings exceed amplification bound: \
         findings.len()={} > {bound} ({FINDINGS_PER_ELEMENT_BOUND} * element_count={element_count} + {FINDINGS_FLOOR})",
        findings.len()
    );
});

/// Recursive element count over the parsed `BinaryXml` tree. Bounded by
/// production's `MAX_AXML_ELEMENTS` cap (currently 4096) + `MAX_AXML_DEPTH`
/// cap (currently 64) on the input side. The fuzz target itself enforces
/// an in-target depth cap of 256 (4x the production cap of 64) so a future
/// production-cap raise does not silently push this recursion deeper than
/// the call stack can hold.
fn count_elements(elt: &XmlElement) -> usize {
    fn inner(elt: &XmlElement, depth: usize) -> usize {
        // In-target depth cap. Production currently caps at 64; 256 gives
        // 4x headroom while staying well inside any reasonable call stack.
        if depth >= 256 {
            return 1;
        }
        let mut n = 1usize;
        for child in &elt.children {
            n = n.saturating_add(inner(child, depth + 1));
        }
        n
    }
    inner(elt, 0)
}
