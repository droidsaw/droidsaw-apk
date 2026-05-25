// SPDX-License-Identifier: BSD-3-Clause

//! Kani Tier-1 proof — DER SET-OF member ordering total-order obligations.
//!
//! The DER (X.690 §11.6) canonical ordering of SET-OF members is the
//! load-bearing sort key for PKCS#7 signed-attributes canonicalization.
//! A bug in this comparator silently corrupts the bytes that flow into
//! the signature verifier — the verify pass would then fail to
//! reconstruct the signer-canonical attribute stream, but the failure
//! would surface as a generic "signature does not verify" rather than
//! as a sort bug.
//!
//! This proof asserts the comparator satisfies the three obligations
//! every total order must:
//!   1. **Reflexive**: `cmp(a, a) == Equal` for every symbolic `a`.
//!   2. **Antisymmetric**: `cmp(a, b).reverse() == cmp(b, a)` for every
//!      pair `(a, b)`.
//!   3. **Agrees with an independent oracle**: per-byte loop with
//!      explicit length-handling — computationally distinct from
//!      production's `slice::cmp` + `len.cmp(&len)` short-circuit.
//!
//! **Transitivity is intentionally out of scope.** Asserting transitivity
//! over three symbolic inputs cubes the state space; the equivalence
//! claim against the oracle already implies transitivity (the oracle is
//! a proper lexicographic order, so production agreeing with it is a
//! total order by equivalence).
//!
//! **Independent oracle.** The byte-by-byte loop walks both inputs in
//! lockstep, returning at the first divergence or at end-of-input. No
//! `slice::cmp` (which goes through `memcmp` / SIMD); no `min`/`max`
//! length short-circuit. The shape mirrors what a hand-rolled C
//! implementation would do — a regression in either `slice::cmp` or
//! the `a.len().cmp(&b.len())` fallback would diverge from the loop.

#![allow(clippy::arithmetic_side_effects)] // proof body
#![allow(clippy::indexing_slicing)] // bounds proven by kani
#![allow(clippy::unwrap_used)] // proof bodies; assert-via-unwrap is idiomatic

use crate::signing::der_walker::der_set_member_cmp;
use std::cmp::Ordering;

// Independent oracle: per-byte loop with explicit length handling.
// Computationally distinct from production's `slice::cmp` short-circuit.
fn oracle_cmp(a: &[u8], b: &[u8]) -> Ordering {
    let max_len = if a.len() > b.len() { a.len() } else { b.len() };
    let mut i = 0;
    while i < max_len {
        let ax = if i < a.len() { Some(a[i]) } else { None };
        let bx = if i < b.len() { Some(b[i]) } else { None };
        match (ax, bx) {
            (Some(x), Some(y)) => {
                if x < y {
                    return Ordering::Less;
                }
                if x > y {
                    return Ordering::Greater;
                }
            }
            (Some(_), None) => return Ordering::Greater,
            (None, Some(_)) => return Ordering::Less,
            (None, None) => return Ordering::Equal,
        }
        i += 1;
    }
    Ordering::Equal
}

// BOUNDS: unwind-depth = 5; reason = production's `slice::cmp` walks
// `min(a.len(), b.len())` bytes (≤ 4 here); oracle_cmp walks
// `max(a.len(), b.len())` bytes (≤ 4 here).
#[kani::proof]
#[kani::unwind(5)]
fn der_set_member_cmp_agrees_with_oracle() {
    let a: [u8; 4] = kani::any();
    let b: [u8; 4] = kani::any();
    // Symbolic lengths: explore both inputs at all lengths 0..=4 to
    // exercise the length-tiebreaker arm and the "shorter is less" arm.
    let a_len: usize = kani::any();
    let b_len: usize = kani::any();
    kani::assume(a_len <= 4);
    kani::assume(b_len <= 4);

    let a_slice = &a[..a_len];
    let b_slice = &b[..b_len];

    let prod = der_set_member_cmp(a_slice, b_slice);
    let oracle = oracle_cmp(a_slice, b_slice);
    kani::assert(
        prod == oracle,
        "production der_set_member_cmp agrees with byte-by-byte oracle",
    );
}

// BOUNDS: unwind-depth = 5; same reason as above. Reflexive: any
// slice compared with itself must be Equal.
#[kani::proof]
#[kani::unwind(5)]
fn der_set_member_cmp_reflexive() {
    let a: [u8; 4] = kani::any();
    let a_len: usize = kani::any();
    kani::assume(a_len <= 4);
    let a_slice = &a[..a_len];
    kani::assert(
        der_set_member_cmp(a_slice, a_slice) == Ordering::Equal,
        "der_set_member_cmp(a, a) == Equal for every a",
    );
}

// BOUNDS: unwind-depth = 5; same as above. Antisymmetric: swapping
// the operands reverses the comparison result.
#[kani::proof]
#[kani::unwind(5)]
fn der_set_member_cmp_antisymmetric() {
    let a: [u8; 4] = kani::any();
    let b: [u8; 4] = kani::any();
    let a_len: usize = kani::any();
    let b_len: usize = kani::any();
    kani::assume(a_len <= 4);
    kani::assume(b_len <= 4);

    let a_slice = &a[..a_len];
    let b_slice = &b[..b_len];

    kani::assert(
        der_set_member_cmp(a_slice, b_slice).reverse() == der_set_member_cmp(b_slice, a_slice),
        "cmp(a, b).reverse() == cmp(b, a)",
    );
}
