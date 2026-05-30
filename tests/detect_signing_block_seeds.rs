//! Synthetic APK Signing Block seed corpus for `fuzz_detect_signing_block`,
//! plus the proof that each seed reaches the branch it is meant to seed.
//!
//! `detect_signing_block` is gated behind two hard constraints libFuzzer cannot
//! synthesize from raw bytes without a seed: a ZIP EOCD record (`PK\x05\x06`)
//! and an exact 16-byte `"APK Sig Block 42"` magic at `cd_offset - 16`. Without
//! a seed the v2/v3 pair-walk, size-narrowing, verity-padding, and head/tail
//! checks are never reached. These seeds carry a well-formed block so coverage-
//! guided mutation starts *past* the gate.
//!
//! The bytes are fully synthetic — no real APK, no real certificates. The
//! detector sets `v2_present`/`v3_present` on pair-ID match alone (the signer
//! parse is best-effort and does not gate the flag), so a dummy value suffices
//! to exercise the structural path.
//!
//! ## APK Signing Block layout (AOSP `ApkSigningBlockUtils`)
//!
//! ```text
//! <prefix?> | head size_of_block:u64 | {pair: len:u64 id:u32 value:[len-4]}…
//!           | tail size_of_block:u64 | "APK Sig Block 42":[16]
//! <central directory (empty here)>
//! EOCD: PK\x05\x06 | …(12 bytes)… | cd_offset:u32 | comment_len:u16=0
//! ```
//!
//! `size_of_block` counts every byte after the head field: the pairs, the tail
//! size field (8), and the magic (16). `cd_offset` (at EOCD+16) points at the
//! byte just past the magic, so `cd_offset - 16` is the magic and
//! `cd_offset - size_of_block - 8` is the head field.
//!
//! Regenerate the committed corpus files with:
//!   cargo test --test detect_signing_block_seeds -- --ignored regenerate

use droidsaw_apk::signing::SigningInfo;

// Pair IDs, mirrored from `src/signing/mod.rs::detect_signing_block`.
const ID_V2: u32 = 0x7109_871a;
const ID_V3: u32 = 0xf053_68c0;
const ID_SOURCE_STAMP: u32 = 0x2b09_189e;
const ID_VERITY_PADDING: u32 = 0x4272_6577;

struct Pair {
    id: u32,
    value: Vec<u8>,
}

/// Assemble a complete `<prefix><signing block><EOCD>` byte blob.
///
/// `head_delta` perturbs only the *head* `size_of_block` field (leaving the
/// layout and the tail field consistent), so a nonzero delta forces the
/// head/tail mismatch that AOSP — and `detect_signing_block` — reject.
fn build(pairs: &[Pair], head_delta: i64, prefix: &[u8]) -> Vec<u8> {
    let mut pairs_buf = Vec::new();
    for p in pairs {
        let len = 4u64 + p.value.len() as u64; // id(4) + value
        pairs_buf.extend_from_slice(&len.to_le_bytes());
        pairs_buf.extend_from_slice(&p.id.to_le_bytes());
        pairs_buf.extend_from_slice(&p.value);
    }
    // size_of_block = pairs + tail size field (8) + magic (16).
    let size_of_block = pairs_buf.len() as u64 + 8 + 16;
    let head_val = (size_of_block as i64 + head_delta) as u64;

    let mut block = Vec::new();
    block.extend_from_slice(&head_val.to_le_bytes());
    block.extend_from_slice(&pairs_buf);
    block.extend_from_slice(&size_of_block.to_le_bytes()); // tail
    block.extend_from_slice(b"APK Sig Block 42");

    let mut out = Vec::new();
    out.extend_from_slice(prefix);
    out.extend_from_slice(&block);
    let cd_offset = out.len() as u32; // empty central directory starts here

    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&[0u8; 2]); // disk number
    out.extend_from_slice(&[0u8; 2]); // cd start disk
    out.extend_from_slice(&[0u8; 2]); // cd entries this disk
    out.extend_from_slice(&[0u8; 2]); // cd entries total
    out.extend_from_slice(&0u32.to_le_bytes()); // cd size
    out.extend_from_slice(&cd_offset.to_le_bytes()); // cd offset
    out.extend_from_slice(&[0u8; 2]); // comment length
    out
}

fn v2_pair() -> Pair {
    Pair { id: ID_V2, value: vec![0xA5; 8] }
}
fn v3_pair() -> Pair {
    Pair { id: ID_V3, value: vec![0x5A; 8] }
}

/// The seed table: (filename, bytes). Single source for both the proof test
/// and the corpus generator.
fn seeds() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("v2-block", build(&[v2_pair()], 0, b"")),
        ("v3-block", build(&[v3_pair()], 0, b"")),
        ("v2-v3-block", build(&[v2_pair(), v3_pair()], 0, b"")),
        (
            "v2-v3-source-stamp",
            build(
                &[
                    v2_pair(),
                    v3_pair(),
                    Pair { id: ID_SOURCE_STAMP, value: vec![0x11; 6] },
                ],
                0,
                b"",
            ),
        ),
        (
            "v2-verity-padding",
            build(
                &[
                    v2_pair(),
                    Pair { id: ID_VERITY_PADDING, value: vec![0xFF; 12] },
                ],
                0,
                b"",
            ),
        ),
        // head/tail size_of_block mismatch → AOSP rejects; walk must abort.
        ("head-tail-mismatch", build(&[v2_pair()], 1, b"")),
        // Janus (CVE-2017-13156): dex\n prefix in front of a valid block.
        ("janus-dex-prefix", build(&[v2_pair()], 0, b"dex\n")),
        // Two v2 blocks under the same ID — an AOSP-tolerated first-wins state
        // (NOT a re-read; the walk advances ≥ 8 bytes per pair). Surfaced as
        // DUPLICATE_SIGNING_BLOCK_ID. The walk records the ID twice.
        ("dup-v2-id", build(&[v2_pair(), v2_pair()], 0, b"")),
    ]
}

fn detect(bytes: &[u8]) -> SigningInfo {
    let mut state = SigningInfo::default();
    state.detect_signing_block(bytes);
    state
}

/// Proof: each seed reaches the branch it is meant to seed. If any of these
/// fails, the corresponding corpus file is a dead seed (does not pass the gate
/// or does not set the intended flag) — poc||gtfo.
#[test]
fn each_seed_reaches_its_intended_branch() {
    let by = |name: &str| -> SigningInfo {
        let (_, bytes) = seeds()
            .into_iter()
            .find(|(n, _)| *n == name)
            .expect("seed present");
        detect(&bytes)
    };

    let s = by("v2-block");
    assert!(s.v2_present, "v2-block must set v2_present (passed the gate)");
    assert!(!s.v3_present);

    let s = by("v3-block");
    assert!(s.v3_present, "v3-block must set v3_present");
    assert!(!s.v2_present);

    let s = by("v2-v3-block");
    assert!(s.v2_present && s.v3_present, "v2-v3-block must set both");

    let s = by("v2-v3-source-stamp");
    assert!(s.v2_present && s.v3_present);
    assert!(
        s.source_stamp_present,
        "source-stamp pair must set source_stamp_present"
    );

    let s = by("v2-verity-padding");
    assert!(s.v2_present);
    assert_eq!(
        s.verity_padding_nonzero_bytes,
        Some(12),
        "verity-padding pair (value = 12 nonzero bytes) must record the exact count"
    );

    let s = by("head-tail-mismatch");
    assert_eq!(
        (s.signing_block_size_head.is_some(), s.signing_block_size_tail.is_some()),
        (true, true),
        "both size fields read before the mismatch abort"
    );
    assert_ne!(
        s.signing_block_size_head, s.signing_block_size_tail,
        "head/tail must actually differ"
    );
    assert!(
        !s.v2_present && !s.v3_present,
        "mismatch must abort the pair walk (no vN_present)"
    );

    let s = by("janus-dex-prefix");
    assert!(s.dex_prefix_detected, "dex\\n prefix must set dex_prefix_detected");
    assert!(s.v2_present, "block after the prefix must still parse v2");
}

/// Every seed parses without panicking, and the seed corpus exercises the
/// duplicate-ID path: a repeated block ID is an AOSP-tolerated first-wins state
/// (NOT a parser re-read — the pair-walk advances ≥ 8 bytes per pair), so the
/// walk records the duplicate rather than rejecting or looping. The `dup-v2-id`
/// seed pins that the duplicate IS recorded in `signing_block_ids`.
#[test]
fn seeds_do_not_panic_and_dup_is_recorded() {
    for (_, bytes) in seeds() {
        // detect() would panic on a bounds bug; reaching the next iteration is
        // the assertion.
        let _ = detect(&bytes);
    }

    let dup = detect(
        &seeds()
            .into_iter()
            .find(|(n, _)| *n == "dup-v2-id")
            .expect("dup-v2-id seed present")
            .1,
    );
    let v2_count = dup
        .signing_block_ids
        .iter()
        .filter(|&&id| id == ID_V2)
        .count();
    assert_eq!(
        v2_count, 2,
        "dup-v2-id seed must record the repeated v2 id twice (first-wins, not \
         deduped); got signing_block_ids = {:#010x?}",
        dup.signing_block_ids
    );
}

/// Generator (ignored by default): writes the seed table to the fuzz corpus.
/// Run with `--ignored regenerate` to (re)materialize the committed files.
#[test]
#[ignore = "corpus generator; run explicitly to regenerate seed files"]
fn regenerate() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fuzz/corpus/fuzz_detect_signing_block");
    std::fs::create_dir_all(&dir).expect("create corpus dir");
    for (name, bytes) in seeds() {
        std::fs::write(dir.join(format!("{name}.bin")), &bytes).expect("write seed");
    }
}
