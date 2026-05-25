// SPDX-License-Identifier: BSD-3-Clause

//! Kani Tier-1 proof — `ResTable_config::parse` minimum-size bound.
//!
//! Proves: for every input byte buffer of length `n < ResTableConfig::MIN_SIZE`
//! (28 bytes), the production `ResTableConfig::parse` function returns the
//! typed `ApkError::ResTableConfigTruncated` variant with `declared_size`
//! equal to `n as u32`, and never a different variant or a default
//! `ResTableConfig`. Without the guard the same input collapsed silently to
//! `ResTableConfig::default()`, letting an adversarial type-chunk with
//! `header_size = 36` (config region = 16 bytes) shadow legitimate
//! per-locale resources with the default-config key.
//!
//! **What this proof actually verifies (production-code gauge):**
//! The proof body calls `droidsaw_apk::resources::ResTableConfig::parse`
//! directly. `ResTableConfig::MIN_SIZE` is imported from `resources`
//! (production constant), not redeclared. A regression that weakens the
//! length check (drops the `if data.len() < MIN_SIZE` guard, swaps the
//! Err variant, or routes back through `unwrap_or_default()`) causes
//! immediate proof failure.
//!
//! **Why this proof is Kani-amenable:**
//! The length check is the FIRST action in `parse`. Below `MIN_SIZE`,
//! no `u32_le` read executes — the function returns at the guard with
//! a typed `Err`. There is no loop to unwind and no slice-bounds path
//! to sweep. The proof formalizes a structural invariant (the guard is
//! present AND returns the dedicated variant with `declared_size`
//! carried verbatim).
//!
//! Run with:
//!   cargo kani --package droidsaw-apk --harness \
//!     restableconfig_parse_below_min_size_returns_typed_err
//!   cargo kani --package droidsaw-apk --harness \
//!     restableconfig_parse_at_min_size_returns_ok

#![allow(
    clippy::expect_used,
    reason = "PROOF: Kani test-class code; lint floor relaxed via cfg(kani)."
)]

use crate::error::ApkError;
use crate::resources::ResTableConfig;

/// BOUNDS: symbolic length `n` in `[0, MIN_SIZE)`; buffer of fixed
/// width `MIN_SIZE - 1` so Kani can prove the claim across the full
/// truncation range without ranging over input bytes. The byte
/// contents are irrelevant — the guard returns before any read.
#[kani::proof]
fn restableconfig_parse_below_min_size_returns_typed_err() {
    const MAX: usize = ResTableConfig::MIN_SIZE - 1;
    let buf: [u8; MAX] = kani::any();
    let n: usize = kani::any();
    kani::assume(n <= MAX);

    let result = ResTableConfig::parse(&buf[..n]);
    match result {
        Err(ApkError::ResTableConfigTruncated { declared_size }) => {
            // Sibling proofs avoid `as` casts; `n <= MAX = MIN_SIZE - 1 = 27`
            // is bounded well under `u32::MAX`, so `u32::try_from(n)` is
            // always `Ok(_)` and the equality compares two `Result<u32, _>`s.
            kani::assert(
                u32::try_from(n) == Ok(declared_size),
                "declared_size must equal data.len() at the boundary",
            );
        }
        Err(_) => kani::assert(
            false,
            "below MIN_SIZE must return ResTableConfigTruncated, not another ApkError variant",
        ),
        Ok(_) => kani::assert(false, "below MIN_SIZE must return Err, never Ok"),
    }
}

/// Dual claim: at-or-above `MIN_SIZE` the parser does NOT return
/// `ResTableConfigTruncated`. Bounds the proof to the smallest legal
/// buffer (`MIN_SIZE` bytes) to keep symbolic state tractable; the
/// claim generalizes because the truncation guard at byte 0 has no
/// dependence on bytes past index 27.
#[kani::proof]
fn restableconfig_parse_at_min_size_returns_ok() {
    let buf: [u8; ResTableConfig::MIN_SIZE] = kani::any();
    let result = ResTableConfig::parse(&buf);
    match result {
        Ok(_) => {}
        Err(ApkError::ResTableConfigTruncated { .. }) => kani::assert(
            false,
            "at MIN_SIZE the truncation guard must NOT fire",
        ),
        Err(_) => kani::assert(false, "at MIN_SIZE no Err variant should fire"),
    }
}
