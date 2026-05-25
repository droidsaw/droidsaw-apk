// SPDX-License-Identifier: BSD-3-Clause

//! Kani Tier-1 proof — ARSC `RES_TABLE_TYPE::type_id` non-zero invariant.
//!
//! Proves: for every byte `raw: u8`, the production
//! `droidsaw_apk::resources::validate_type_id(raw)` function returns
//! - `Err(ApkError::ResourcesTypeIdZero)` iff `raw == 0`;
//! - `Ok(NonZeroU8)` carrying `raw` verbatim otherwise.
//!
//! Without the guard the `type_id` byte was consumed with no validation; the
//! prefix-resolution at `type_strings.get((type_id as usize).
//! wrapping_sub(1))` underflowed to `usize::MAX` on `type_id = 0` and
//! silently produced an empty `type_name`. The typed `Err` surfaces
//! the spec violation at the parse boundary so the caller can
//! record-and-skip.
//!
//! **What this proof actually verifies (production-code gauge):**
//! The proof body calls `droidsaw_apk::resources::validate_type_id`
//! directly. The `ApkError::ResourcesTypeIdZero` variant is imported
//! from the production error module, not redeclared. A regression that
//! weakens the guard (drops the `NonZeroU8::new(raw).ok_or(...)`,
//! swaps the variant, or accepts a zero byte through a different
//! path) causes immediate proof failure.
//!
//! **Why this proof is Kani-amenable:**
//! The validation is a single `NonZeroU8::new` constructor call. The
//! state space is `u8` (256 cases); Kani exhausts it. There is no loop
//! to unwind and no slice-bounds path to sweep. The proof formalizes
//! a structural invariant (the gauge is present AND returns the
//! dedicated variant on the violation).
//!
//! Run with:
//!   cargo kani --package droidsaw-apk --harness \
//!     validate_type_id_rejects_zero_and_accepts_nonzero

#![allow(
    clippy::expect_used,
    reason = "PROOF: Kani test-class code; lint floor relaxed via cfg(kani)."
)]

use crate::error::ApkError;
use crate::resources::validate_type_id;

/// BOUNDS: full `u8` state space (256 cases). The proof partitions
/// into two disjoint sub-claims (zero → Err, nonzero → Ok) so a single
/// harness covers the entire input domain.
#[kani::proof]
fn validate_type_id_rejects_zero_and_accepts_nonzero() {
    let raw: u8 = kani::any();
    let result = validate_type_id(raw);
    match (raw, result) {
        (0, Err(ApkError::ResourcesTypeIdZero)) => {}
        (0, Err(_)) => kani::assert(
            false,
            "type_id = 0 must return ResourcesTypeIdZero, not another ApkError variant",
        ),
        (0, Ok(_)) => kani::assert(false, "type_id = 0 must return Err, never Ok"),
        (n, Ok(t)) if n != 0 => {
            kani::assert(
                t.get() == n,
                "nonzero type_id must round-trip through NonZeroU8::get verbatim",
            );
        }
        (_, Ok(_)) => kani::assert(false, "Ok arm unreachable for raw = 0"),
        (_, Err(_)) => kani::assert(
            false,
            "nonzero raw must return Ok, never any Err variant",
        ),
    }
}
