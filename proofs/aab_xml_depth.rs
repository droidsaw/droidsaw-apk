// SPDX-License-Identifier: BSD-3-Clause

//! Kani Tier-1 proof — AAB protobuf `XmlNode` recursion-depth cap.
//!
//! Proves: for every input buffer `buf` (over a symbolic byte-window) and
//! every `depth >= MAX_AAB_XML_NODE_DEPTH`, the production
//! `aab::decode_xml_node_inner` returns the typed
//! `ApkError::AabXmlNodeRecursionDepth` variant on the FIRST action,
//! without entering the protobuf parse loop. Pre-cap, a recursive
//! `XmlNode → XmlElement.child → XmlNode` chain overflowed the stack on
//! any sufficiently deep adversarial AAB; with the cap, the path
//! becomes a bounded typed `Err`.
//!
//! **What this proof actually verifies (production-code gauge):**
//! The proof body calls `droidsaw_apk::aab::decode_xml_node_inner`
//! directly. The cap constant
//! `MAX_AAB_XML_NODE_DEPTH` is imported from `aab` (production), not
//! redeclared. A regression that weakens the cap-check (drops the
//! `if depth >= MAX_AAB_XML_NODE_DEPTH` guard, swaps the variant returned,
//! or moves the check below other work that may panic on adversarial
//! input) causes immediate proof failure.
//!
//! **Why this proof is Kani-amenable:**
//! The cap-check is the FIRST action in `decode_xml_node_inner`. When
//! `depth >= MAX` is assumed, no protobuf-parse logic executes — the
//! function returns at the guard with a typed `Err`. There is no loop
//! to unwind, no recursion to traverse, and no `.get()` slice path to
//! sweep. The proof formalizes a structural invariant (the guard is
//! present AND returns the dedicated variant), not a claim on disciplined
//! coding discipline alone.
//!
//! Run with:
//!   cargo kani --package droidsaw-apk --harness \
//!     aab_xml_node_inner_at_or_above_cap_returns_typed_err

#![allow(
    clippy::expect_used,
    reason = "PROOF: Kani test-class code; lint floor relaxed via cfg(kani)."
)]

use crate::aab::{decode_xml_node_inner, MAX_AAB_XML_NODE_DEPTH};
use crate::error::ApkError;

/// BOUNDS: symbolic buffer width = 16 bytes; reason = at depth >= MAX,
/// the cap-check returns BEFORE any byte of the input is read, so the
/// proof is buffer-content-independent in principle. A small fixed-width
/// symbolic buffer keeps Kani's symbolic-input state-space tractable
/// while exercising the function signature exactly as production calls
/// it (slice reference, arbitrary contents). No `kani::unwind` attribute
/// is required because the proof exercises no loop body.
#[kani::proof]
fn aab_xml_node_inner_at_or_above_cap_returns_typed_err() {
    let buf: [u8; 16] = kani::any();
    let depth: usize = kani::any();
    kani::assume(depth >= MAX_AAB_XML_NODE_DEPTH);
    // Saturating `cap` check below tolerates `depth == usize::MAX`
    // (Kani enumerates the full usize space when `kani::any::<usize>()`
    // is sampled — no `assume(depth < some_bound)` clamp needed because
    // the guard is structural).
    let result = decode_xml_node_inner(&buf, depth);
    match result {
        Err(ApkError::AabXmlNodeRecursionDepth { depth: d, cap }) => {
            kani::assert(
                cap == MAX_AAB_XML_NODE_DEPTH,
                "cap field must equal the production constant",
            );
            kani::assert(
                d == depth,
                "depth field must equal the depth passed at the cap trip",
            );
        }
        Err(_) => kani::assert(
            false,
            "depth >= MAX_AAB_XML_NODE_DEPTH must return AabXmlNodeRecursionDepth, not another ApkError variant",
        ),
        Ok(_) => kani::assert(
            false,
            "depth >= MAX_AAB_XML_NODE_DEPTH must return Err, never Ok",
        ),
    }
}
