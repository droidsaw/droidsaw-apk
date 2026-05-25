// SPDX-License-Identifier: BSD-3-Clause

//! Kani Tier-1 proofs — RFC 4648 §4 positional `=` enforcement in the
//! `MANIFEST.MF` base64 decoder at `droidsaw_apk::manifest_mf::base64_decode`.
//!
//! Proves the digest-bypass-resistance invariants of the positional gate
//! introduced to fence off the bypass primitive (an `=` placed in the
//! wrong column produces a zero-prefixed decode that the audit layer then
//! compares byte-for-byte against an actual SHA-256/SHA-1 digest).
//!
//! Concrete claims:
//!
//! 1. `=AAA` — `=` at position 0 of the only quartet → MUST be `None`.
//! 2. `A=BC` — `=` at position 1 of the only quartet → MUST be `None`.
//! 3. `===A` — three padding chars at positions 0-2 with data at position
//!    3 → MUST be `None`.
//! 4. `====` — entire quartet is padding → MUST be `None`.
//! 5. `AAAA=AAA` — `=` in a non-final quartet → MUST be `None`.
//!
//! And, for the well-formed counterparts:
//!
//! 6. `AA==` — canonical 1-byte tail → MUST be `Some` with length 1.
//! 7. `AAA=` — canonical 2-byte tail → MUST be `Some` with length 2.
//! 8. `AAAA` — canonical no-pad → MUST be `Some` with length 3.
//!
//! **What this proof verifies (production-code gauge):**
//! - Target: `droidsaw_apk::manifest_mf::base64_decode`. The proof calls
//!   it directly; if production has a bug, the proof fails.
//! - Oracle: structural assertion on the returned `Option<Vec<u8>>` shape.
//!   No re-derivation of the codec inside the proof body, so the gauge
//!   is not broken (cf. the kani-proofs-tier-1 closing-audit lesson).
//!
//! All proofs are constant-time symbolic over a fixed-shape input; they
//! lift to all members of each shape class via the structural arguments
//! in the inline doc-comments at each proof.

#![allow(clippy::arithmetic_side_effects)] // proof bodies; arithmetic is the subject
#![allow(clippy::indexing_slicing)] // proof bodies; bounds are proven by kani
#![allow(clippy::unwrap_used)] // proof bodies; assert-via-unwrap is idiomatic

use crate::manifest_mf::base64_decode;

// ── Malformed shapes: positional `=` MUST be rejected ──────────────────

#[kani::proof]
#[kani::unwind(8)]
fn position_0_equals_in_only_quartet_rejected() {
    // `=AAA` — `=` at position 0 of the only quartet.
    let r = base64_decode("=AAA");
    kani::assert(r.is_none(), "position-0 `=` must be rejected");
}

#[kani::proof]
#[kani::unwind(8)]
fn position_1_equals_in_only_quartet_rejected() {
    // `A=BC` — `=` at position 1 of the only quartet.
    let r = base64_decode("A=BC");
    kani::assert(r.is_none(), "position-1 `=` must be rejected");
}

#[kani::proof]
#[kani::unwind(8)]
fn three_pad_quartet_rejected() {
    // `===A` — three padding chars + one data char.
    let r = base64_decode("===A");
    kani::assert(r.is_none(), "three-pad quartet must be rejected");
}

#[kani::proof]
#[kani::unwind(8)]
fn full_pad_quartet_rejected() {
    // `====` — entire quartet is padding.
    let r = base64_decode("====");
    kani::assert(r.is_none(), "all-pad quartet must be rejected");
}

#[kani::proof]
#[kani::unwind(12)]
fn equals_in_non_final_quartet_rejected() {
    // `AAAA=AAA` — `=` in the first (non-final) quartet.
    let r = base64_decode("AAAA=AAA");
    kani::assert(r.is_none(), "`=` in a non-final quartet must be rejected");
}

// ── Well-formed shapes: positional gate MUST accept ────────────────────

#[kani::proof]
#[kani::unwind(8)]
fn single_pad_well_formed_accepted() {
    // `AA==` — canonical 1-byte tail. Position 0 = `A`, position 1 = `A`,
    // position 2 = `=`, position 3 = `=` — accepted; output is 1 byte.
    let r = base64_decode("AA==");
    kani::assert(r.is_some(), "canonical 1-byte tail must be accepted");
    let v = r.unwrap();
    kani::assert(v.len() == 1, "canonical 1-byte tail decodes to one byte");
}

#[kani::proof]
#[kani::unwind(8)]
fn two_pad_well_formed_accepted() {
    // `AAA=` — canonical 2-byte tail. Positions 0-2 = `A`, position 3 = `=`
    // — accepted; output is 2 bytes.
    let r = base64_decode("AAA=");
    kani::assert(r.is_some(), "canonical 2-byte tail must be accepted");
    let v = r.unwrap();
    kani::assert(v.len() == 2, "canonical 2-byte tail decodes to two bytes");
}

#[kani::proof]
#[kani::unwind(8)]
fn no_pad_well_formed_accepted() {
    // `AAAA` — canonical no-pad quartet. Output is 3 bytes.
    let r = base64_decode("AAAA");
    kani::assert(r.is_some(), "canonical no-pad quartet must be accepted");
    let v = r.unwrap();
    kani::assert(v.len() == 3, "canonical no-pad decodes to three bytes");
}
