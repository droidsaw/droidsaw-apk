// SPDX-License-Identifier: BSD-3-Clause

//! Kani Tier-1 proof — `V4Signature::build_signed_data` byte layout.
//!
//! Proves that the AOSP `V4DataForSigning` blob produced by
//! `build_signed_data` decodes back, via an independent byte-weighted
//! walker, to the original input field values — for every input in a
//! bounded model (each LP field bounded to 2 bytes).
//!
//! ## Properties proven
//!
//! For every `(file_size, hash_algorithm, log2_block_size, salt,
//! raw_root_hash, apk_digest, certificate, additional_data)` in the
//! bounded input space, the output blob `B = build_signed_data(...)`
//! satisfies:
//!
//! 1. `B[0..4]` decoded as LE u32 equals `B.len()` (self-inclusive
//!    total_size).
//! 2. `B[4..12]` decoded as LE u64 equals `file_size`.
//! 3. `B[12..16]` decoded as LE u32 equals `hash_algorithm`.
//! 4. `B[16]` equals `log2_block_size`.
//! 5. The five LP fields starting at offset 17 walk contiguously: each
//!    `B[cursor..cursor+4]` decodes to the corresponding field length;
//!    `B[cursor+4..cursor+4+len]` equals the field bytes; cursor
//!    advances by `4+len`.
//! 6. After the last LP field, cursor equals `B.len()` — no trailing
//!    bytes, no gap.
//!
//! ## Independent oracle (gauge-avoidance)
//!
//! Production code in `build_signed_data` uses `u64::to_le_bytes()` /
//! `u32::to_le_bytes()` (LLVM intrinsics → byte shuffle on the target
//! endianness) for encoding, plus `Vec::extend_from_slice` for
//! concatenation. The proof's oracle uses **pure byte-weighted
//! multiplication-by-256 accumulation** (`b0 + b1*256 + b2*65536 +
//! ...`) for decoding — mathematically equivalent under the input-range
//! assumes but computationally distinct.
//!
//! Specifically, the oracle does NOT call:
//! - `u32::from_le_bytes` / `u64::from_le_bytes` (same intrinsic
//!   family as production's `to_le_bytes`)
//! - `droidsaw_common::encoding::read_lp` (the production sidecar
//!   parser's LP walker, which `Cursor::read_lp` delegates to —
//!   sharing offset-computation primitives between proof and
//!   production would degrade the proof to a tautology)
//!
//! A regression in either `to_le_bytes` (compiler intrinsic), the LP
//! prefix accounting, or the field-ordering in `build_signed_data`
//! surfaces as oracle divergence.
//!
//! ## Dominator proven (lint + types don't enforce)
//!
//! The exact field ordering of the AOSP `V4DataForSigning` blob:
//! `total_size(u32) | file_size(u64) | hash_algorithm(u32) |
//! log2_block_size(u8) | LP(salt) | LP(raw_root_hash) |
//! LP(apk_digest) | LP(certificate) | LP(additional_data)`. A typo
//! swapping field order, dropping a field, or using big-endian
//! encoding in a future refactor diverges from the oracle's read-back.

#![allow(clippy::arithmetic_side_effects)] // proof body; arithmetic IS the oracle
#![allow(clippy::indexing_slicing)] // bounds proven by kani
#![allow(clippy::unwrap_used)] // proof bodies; assert-via-unwrap is idiomatic
#![allow(clippy::as_conversions)] // u8 → u64 widening for the oracle

use crate::v4_sidecar::{HashingInfo, SigningInfo, V4Signature};

/// Byte-weighted arithmetic LE u32 decode — independent of
/// `u32::from_le_bytes`. Returns u64 to keep the comparison domain
/// distinct from any production usize cast.
fn arithmetic_decode_le_u32(b: [u8; 4]) -> u64 {
    let mut acc: u64 = 0;
    let mut multiplier: u64 = 1;
    for byte in b.iter() {
        acc += (*byte as u64) * multiplier;
        multiplier *= 256;
    }
    acc
}

/// Byte-weighted arithmetic LE u64 decode — independent of
/// `u64::from_le_bytes`.
fn arithmetic_decode_le_u64(b: [u8; 8]) -> u128 {
    let mut acc: u128 = 0;
    let mut multiplier: u128 = 1;
    for byte in b.iter() {
        acc += (*byte as u128) * multiplier;
        multiplier *= 256;
    }
    acc
}

/// Read 4 bytes at `cursor` and decode via the arithmetic oracle.
/// Returns the u64 decode result.
fn oracle_lp_prefix(blob: &[u8], cursor: usize) -> u64 {
    let bytes: [u8; 4] = [
        blob[cursor],
        blob[cursor + 1],
        blob[cursor + 2],
        blob[cursor + 3],
    ];
    arithmetic_decode_le_u32(bytes)
}

// BOUNDS: unwind-depth = 9 covers the arithmetic_decode_le_u64 loop
// (8 iterations) + a small margin. The build_signed_data body has no
// internal loops beyond Vec::extend_from_slice (which Kani models as
// straight-line code). The LP-walk in the assertion is unrolled
// manually (one block per field), so no extra unwind beyond u64
// decode is needed.
#[kani::proof]
#[kani::unwind(9)]
fn build_signed_data_layout_matches_arithmetic_oracle() {
    // Bounded input model: each LP field is 2 bytes (a small fixed
    // size that exercises the LP walk without exploding Kani's symbolic
    // state). Scalar header fields are fully symbolic.
    let file_size: u64 = kani::any();
    let hash_algorithm: u32 = kani::any();
    let log2_block_size: u8 = kani::any();
    let salt: [u8; 2] = kani::any();
    let raw_root_hash: [u8; 2] = kani::any();
    let apk_digest: [u8; 2] = kani::any();
    let certificate: [u8; 2] = kani::any();
    let additional_data: [u8; 2] = kani::any();

    let sig = V4Signature {
        version: 2,
        hashing: HashingInfo {
            hash_algorithm,
            log2_block_size,
            salt: salt.to_vec(),
            raw_root_hash: raw_root_hash.to_vec(),
        },
        signing: SigningInfo {
            apk_digest: apk_digest.to_vec(),
            certificate: certificate.to_vec(),
            additional_data: additional_data.to_vec(),
            public_key: Vec::new(),
            signature_algorithm_id: 0,
            signature: Vec::new(),
        },
    };

    let blob = sig.build_signed_data(file_size).unwrap();

    // ---- Property 1: total_size at offset 0 is self-inclusive ----
    let total_size_oracle = arithmetic_decode_le_u32([blob[0], blob[1], blob[2], blob[3]]);
    kani::assert(
        total_size_oracle == blob.len() as u64,
        "total_size u32 LE at offset 0 must equal blob.len() (self-inclusive)",
    );

    // ---- Property 2: file_size at offset 4 round-trips ----
    let file_size_oracle = arithmetic_decode_le_u64([
        blob[4], blob[5], blob[6], blob[7], blob[8], blob[9], blob[10], blob[11],
    ]);
    kani::assert(
        file_size_oracle == file_size as u128,
        "file_size u64 LE at offset 4 must round-trip",
    );

    // ---- Property 3: hash_algorithm at offset 12 round-trips ----
    let algo_oracle = arithmetic_decode_le_u32([blob[12], blob[13], blob[14], blob[15]]);
    kani::assert(
        algo_oracle == hash_algorithm as u64,
        "hash_algorithm u32 LE at offset 12 must round-trip",
    );

    // ---- Property 4: log2_block_size at offset 16 round-trips ----
    kani::assert(
        blob[16] == log2_block_size,
        "log2_block_size u8 at offset 16 must round-trip",
    );

    // ---- Property 5: five LP fields walk contiguously starting at offset 17 ----
    // Field ordering per AOSP V4Signature.getSignedData():
    //   salt, raw_root_hash, apk_digest, certificate, additional_data
    let mut cursor = 17usize;

    // LP(salt) — 4 + 2 = 6 bytes
    let salt_len = oracle_lp_prefix(&blob, cursor);
    kani::assert(salt_len == 2, "salt LP prefix must equal salt.len() = 2");
    kani::assert(blob[cursor + 4] == salt[0], "salt[0] round-trips");
    kani::assert(blob[cursor + 5] == salt[1], "salt[1] round-trips");
    cursor += 6;

    // LP(raw_root_hash) — 4 + 2 = 6 bytes
    let root_len = oracle_lp_prefix(&blob, cursor);
    kani::assert(root_len == 2, "raw_root_hash LP prefix must equal len = 2");
    kani::assert(blob[cursor + 4] == raw_root_hash[0], "root_hash[0] round-trips");
    kani::assert(blob[cursor + 5] == raw_root_hash[1], "root_hash[1] round-trips");
    cursor += 6;

    // LP(apk_digest) — 4 + 2 = 6 bytes
    let digest_len = oracle_lp_prefix(&blob, cursor);
    kani::assert(digest_len == 2, "apk_digest LP prefix must equal len = 2");
    kani::assert(blob[cursor + 4] == apk_digest[0], "apk_digest[0] round-trips");
    kani::assert(blob[cursor + 5] == apk_digest[1], "apk_digest[1] round-trips");
    cursor += 6;

    // LP(certificate) — 4 + 2 = 6 bytes
    let cert_len = oracle_lp_prefix(&blob, cursor);
    kani::assert(cert_len == 2, "certificate LP prefix must equal len = 2");
    kani::assert(blob[cursor + 4] == certificate[0], "certificate[0] round-trips");
    kani::assert(blob[cursor + 5] == certificate[1], "certificate[1] round-trips");
    cursor += 6;

    // LP(additional_data) — 4 + 2 = 6 bytes
    let addl_len = oracle_lp_prefix(&blob, cursor);
    kani::assert(addl_len == 2, "additional_data LP prefix must equal len = 2");
    kani::assert(blob[cursor + 4] == additional_data[0], "addl[0] round-trips");
    kani::assert(blob[cursor + 5] == additional_data[1], "addl[1] round-trips");
    cursor += 6;

    // ---- Property 6: cursor exactly hits blob.len() — no trailing bytes, no gap ----
    // Expected: 17 (header) + 5 × 6 (each LP field) = 47 bytes total.
    kani::assert(
        cursor == blob.len(),
        "all blob bytes accounted for by header + 5 LP fields",
    );
    kani::assert(blob.len() == 47, "expected blob size for 2-byte LP fields: 17 + 5*6 = 47");
}
