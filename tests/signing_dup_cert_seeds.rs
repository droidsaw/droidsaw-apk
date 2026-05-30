//! Synthetic dual-certificate APK Signing Block fixtures for the
//! interpretation-conflict findings (`DUPLICATE_SIGNING_BLOCK_ID`,
//! `CERT_ATTRIBUTION_AMBIGUOUS`), plus the proof that each fixture drives the
//! finding it is meant to drive.
//!
//! The APK Signing Block is an ID→value store. AOSP/apksigner act on the FIRST
//! occurrence of a block ID; dict-backed analysis tools (e.g. androguard) keep
//! the LAST. Appending a second v2 block under the same ID, carrying a different
//! certificate, makes the two ecosystems attribute the APK to different signing
//! keys (CWE-436, the obfusk fakesigner shape). These fixtures reproduce that
//! shape with fully synthetic bytes — no real APK, no real certificates.
//!
//! ## APK Signing Block layout (AOSP `ApkSigningBlockUtils`)
//!
//! ```text
//! head size_of_block:u64 | {pair: len:u64 id:u32 value:[len-4]}…
//! | tail size_of_block:u64 | "APK Sig Block 42":[16]
//! EOCD: PK\x05\x06 | …(12 bytes)… | cd_offset:u32 | comment_len:u16=0
//! ```
//!
//! ## v2 signer value layout (what `parse_v2v3_signers` walks)
//!
//! Every field is a 4-byte little-endian length prefix followed by its payload:
//! ```text
//! value     := lp(signers_seq)
//! signers_seq := lp(signer)
//! signer    := lp(signed_data) || lp(signatures) || lp(public_key)
//! signed_data := lp(digests_seq) || lp(certs_seq) || lp(attrs_seq)
//! certs_seq := lp(cert_der)            # cert_sha256 = SHA-256(cert_der)
//! ```
//! (`certs_seq` is wrapped once more inside `signed_data`, so the source bytes
//! are `lp(lp(cert_der))`: the outer lp is the field in `signed_data`, the inner
//! lp is the first cert entry the parser fingerprints.)
//! The cert fingerprint is the SHA-256 of the first cert entry's bytes, so two
//! blocks with different `cert_der` slabs yield different fingerprints — the
//! attribution divergence — without needing a valid X.509 structure.
//!
//! Regenerate the committed corpus files with:
//!   cargo test --test signing_dup_cert_seeds -- --ignored regenerate

use droidsaw_apk::signing::SigningInfo;

const ID_V2: u32 = 0x7109_871a;
const ID_V3: u32 = 0xf053_68c0;

/// 4-byte little-endian length-prefix wrapper (`read_lp` inverse).
fn lp(bytes: &[u8]) -> Vec<u8> {
    let mut v = (bytes.len() as u32).to_le_bytes().to_vec();
    v.extend_from_slice(bytes);
    v
}

/// Build a v2 block `value` whose single signer carries `cert_der` as its leaf
/// certificate. Only the certs-sequence is populated (empty digests / attrs /
/// signatures / public-key) — enough for the parser to compute `cert_sha256`.
fn v2_value_with_cert(cert_der: &[u8]) -> Vec<u8> {
    // certs_seq is itself length-prefixed (the parser strips one lp layer to
    // reach the sequence, then a second to reach the first cert entry).
    let signers_seq = lp(&v2_signer_with_cert(cert_der)); // signers_seq := lp(signer)
    lp(&signers_seq) // value := lp(signers_seq)
}

/// Build one v2 signer's bytes (`lp(signer)` payload, unwrapped) carrying
/// `cert_der` as its leaf certificate. Shared by the single- and multi-signer
/// value builders.
fn v2_signer_with_cert(cert_der: &[u8]) -> Vec<u8> {
    let certs_seq = lp(&lp(cert_der)); // certs_seq := lp(lp(cert_der))
    let mut signed_data = Vec::new();
    signed_data.extend(lp(&[])); // digests_seq (empty)
    signed_data.extend(certs_seq); // certs_seq
    signed_data.extend(lp(&[])); // attrs_seq (empty)

    let mut signer = Vec::new();
    signer.extend(lp(&signed_data)); // signed_data
    signer.extend(lp(&[])); // signatures (empty)
    signer.extend(lp(&[])); // public_key (empty)
    signer
}

/// Build a v2 block `value` whose SINGLE signers-sequence contains TWO signers,
/// each with its own distinct cert — a legitimately co-signed single block. AOSP
/// accepts a multi-signer set in one v2/v3 block; both apksigner and last-wins
/// tools read the same single block, so there is no interpretation conflict and
/// CERT_ATTRIBUTION_AMBIGUOUS must NOT fire (the false-positive guard for FIX 1).
fn v2_value_with_two_signers(cert_a: &[u8], cert_b: &[u8]) -> Vec<u8> {
    let mut signers_seq = Vec::new();
    signers_seq.extend(lp(&v2_signer_with_cert(cert_a)));
    signers_seq.extend(lp(&v2_signer_with_cert(cert_b)));
    lp(&signers_seq) // value := lp(signers_seq)
}

struct Pair {
    id: u32,
    value: Vec<u8>,
}

/// Assemble `<signing block><EOCD>` with head == tail `size_of_block`.
/// `truncate_value_by` shrinks the LAST pair's stored value vs. its declared
/// `pair_size` (without touching `size_of_block`), forging a malformed dup
/// block whose inner signer parse runs off the end — the no-panic case.
fn build(pairs: &[Pair]) -> Vec<u8> {
    let mut pairs_buf = Vec::new();
    for p in pairs {
        let len = 4u64 + p.value.len() as u64; // id(4) + value
        pairs_buf.extend_from_slice(&len.to_le_bytes());
        pairs_buf.extend_from_slice(&p.id.to_le_bytes());
        pairs_buf.extend_from_slice(&p.value);
    }
    // size_of_block counts every byte after the head field: pairs + tail (8) +
    // magic (16).
    let size_of_block = pairs_buf.len() as u64 + 8 + 16;

    let mut block = Vec::new();
    block.extend_from_slice(&size_of_block.to_le_bytes()); // head
    block.extend_from_slice(&pairs_buf);
    block.extend_from_slice(&size_of_block.to_le_bytes()); // tail
    block.extend_from_slice(b"APK Sig Block 42");

    let cd_offset = block.len() as u32; // empty central directory starts here
    let mut out = block;
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&[0u8; 12]); // disk + counts + cd_size
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&[0u8; 2]); // comment length
    out
}

/// Two v2 blocks under the same ID, carrying DIFFERENT synthetic certs.
fn dual_cert_v2() -> Vec<u8> {
    let cert_a = vec![0xAAu8; 40]; // synthetic "cert-a" DER bytes
    let cert_b = vec![0xBBu8; 56]; // synthetic "cert-b" DER bytes (distinct)
    build(&[
        Pair { id: ID_V2, value: v2_value_with_cert(&cert_a) },
        Pair { id: ID_V2, value: v2_value_with_cert(&cert_b) },
    ])
}

/// Two v2 blocks under the same ID carrying the SAME cert — a duplicate ID with
/// no attribution divergence (dup-ID fires, attribution-ambiguous does not).
fn dual_same_cert_v2() -> Vec<u8> {
    let cert = vec![0xCCu8; 48];
    build(&[
        Pair { id: ID_V2, value: v2_value_with_cert(&cert) },
        Pair { id: ID_V2, value: v2_value_with_cert(&cert) },
    ])
}

/// Two v3 blocks under the same ID, carrying DIFFERENT synthetic certs. The
/// v3 signer's cert sequence sits at the same offset as v2 (the min/max-SDK
/// fields follow the certs), so the same value builder applies.
fn dual_cert_v3() -> Vec<u8> {
    let cert_a = vec![0xAAu8; 40];
    let cert_b = vec![0xBBu8; 56];
    build(&[
        Pair { id: ID_V3, value: v2_value_with_cert(&cert_a) },
        Pair { id: ID_V3, value: v2_value_with_cert(&cert_b) },
    ])
}

/// A malformed dup block: a second v2 block whose declared `pair_size` claims
/// more bytes than the buffer holds, so the inner signer parse must not panic.
fn dual_cert_v2_truncated() -> Vec<u8> {
    let cert_a = vec![0xAAu8; 40];
    let mut bytes = build(&[
        Pair { id: ID_V2, value: v2_value_with_cert(&cert_a) },
        // Declared-large value (the length prefix says 200 bytes of nested LP
        // structure) but the actual bytes are short — overrun on every inner
        // read_lp; the parser must continue/return, never panic.
        Pair { id: ID_V2, value: lp(&[0xEE; 4]) },
    ]);
    // Chop the tail so the last value's nested length prefixes point past EOF.
    bytes.truncate(bytes.len().saturating_sub(8));
    bytes
}

fn detect(bytes: &[u8]) -> Vec<droidsaw_common::Finding> {
    let mut state = SigningInfo::default();
    state.detect_signing_block(bytes);
    let now = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_767_225_600);
    state.security_findings_at(now)
}

fn ids(findings: &[droidsaw_common::Finding]) -> Vec<&str> {
    findings.iter().map(|f| f.id.as_str()).collect()
}

/// The fixture table: (filename, bytes). Single source for the proof tests and
/// the corpus generator.
fn fixtures() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("dual-cert-v2", dual_cert_v2()),
        ("dual-cert-v3", dual_cert_v3()),
        ("dual-same-cert-v2", dual_same_cert_v2()),
        ("dual-cert-v2-truncated", dual_cert_v2_truncated()),
    ]
}

/// Both findings fire on the dual-cert input: the duplicated ID is flagged, and
/// the divergent certs raise the attribution-ambiguity finding.
#[test]
fn dual_cert_v2_fires_both_findings() {
    let findings = detect(&dual_cert_v2());
    let id_list = ids(&findings);

    let dup = findings
        .iter()
        .find(|f| f.id == "DUPLICATE_SIGNING_BLOCK_ID")
        .unwrap_or_else(|| panic!("DUPLICATE_SIGNING_BLOCK_ID must fire, got: {id_list:?}"));
    assert_eq!(dup.severity, droidsaw_common::Severity::High);
    assert_eq!(dup.cwe, Some(436));
    assert!(
        dup.detail.contains("0x7109871a") && dup.detail.contains("2 times"),
        "dup detail must name the id + count: {}",
        dup.detail
    );
    assert!(
        dup.detail.contains("different certificate"),
        "dup detail must flag the divergent certs: {}",
        dup.detail
    );

    let amb = findings
        .iter()
        .find(|f| f.id == "CERT_ATTRIBUTION_AMBIGUOUS")
        .unwrap_or_else(|| panic!("CERT_ATTRIBUTION_AMBIGUOUS must fire, got: {id_list:?}"));
    assert_eq!(amb.severity, droidsaw_common::Severity::High);
    assert_eq!(amb.cwe, Some(436));
    assert!(
        amb.detail.contains("v2") && amb.detail.contains("2 distinct"),
        "attribution detail must name scheme + distinct count: {}",
        amb.detail
    );
}

/// The v3 dual-cert input fires both findings, scoped to the v3 scheme.
#[test]
fn dual_cert_v3_fires_both_findings() {
    let findings = detect(&dual_cert_v3());
    let id_list = ids(&findings);

    let dup = findings
        .iter()
        .find(|f| f.id == "DUPLICATE_SIGNING_BLOCK_ID")
        .unwrap_or_else(|| panic!("DUPLICATE_SIGNING_BLOCK_ID must fire, got: {id_list:?}"));
    assert_eq!(dup.cwe, Some(436));
    assert!(
        dup.detail.contains("0xf05368c0") && dup.detail.contains("different certificate"),
        "v3 dup detail must name the v3 id + divergent certs: {}",
        dup.detail
    );

    let amb = findings
        .iter()
        .find(|f| f.id == "CERT_ATTRIBUTION_AMBIGUOUS")
        .unwrap_or_else(|| panic!("CERT_ATTRIBUTION_AMBIGUOUS must fire, got: {id_list:?}"));
    assert_eq!(amb.severity, droidsaw_common::Severity::High);
    assert!(
        amb.detail.contains("v3 signing certificates"),
        "attribution detail must name the v3 scheme: {}",
        amb.detail
    );
}

/// Same-cert duplicate: the ID is still flagged, but no attribution divergence.
#[test]
fn dual_same_cert_v2_flags_dup_only() {
    let findings = detect(&dual_same_cert_v2());
    let id_list = ids(&findings);
    assert!(
        id_list.contains(&"DUPLICATE_SIGNING_BLOCK_ID"),
        "duplicate ID must still fire: {id_list:?}"
    );
    assert!(
        !id_list.contains(&"CERT_ATTRIBUTION_AMBIGUOUS"),
        "same cert must not raise attribution ambiguity: {id_list:?}"
    );
    let dup = findings
        .iter()
        .find(|f| f.id == "DUPLICATE_SIGNING_BLOCK_ID")
        .expect("dup finding present");
    assert!(
        dup.detail.contains("same certificate"),
        "same-cert dup detail must say so: {}",
        dup.detail
    );
}

/// A single, well-formed v2 block raises NEITHER finding (false-positive guard).
#[test]
fn single_v2_block_raises_no_conflict_finding() {
    let single = build(&[Pair {
        id: ID_V2,
        value: v2_value_with_cert(&[0xAAu8; 40]),
    }]);
    let findings = detect(&single);
    let id_list = ids(&findings);
    assert!(
        !id_list.contains(&"DUPLICATE_SIGNING_BLOCK_ID"),
        "no duplicate ID on a single block: {id_list:?}"
    );
    assert!(
        !id_list.contains(&"CERT_ATTRIBUTION_AMBIGUOUS"),
        "no attribution ambiguity on a single cert: {id_list:?}"
    );
}

/// A SINGLE v2 block legitimately co-signed by TWO signers (two distinct certs
/// in ONE 0x7109871a block) raises NEITHER finding. This is the FIX-1
/// false-positive guard: a benign co-signed APK presents ≥2 distinct v2 certs,
/// but the block ID is NOT duplicated, so apksigner and last-wins tools read the
/// same single block — there is no interpretation conflict. The dup-ID predicate
/// must suppress CERT_ATTRIBUTION_AMBIGUOUS here (the older `single_v2_block_*`
/// guard used only ONE signer and would not have caught a regression that fired
/// purely on the ≥2-distinct-certs condition).
#[test]
fn cosigned_single_v2_block_raises_no_conflict_finding() {
    let cert_a = vec![0xAAu8; 40];
    let cert_b = vec![0xBBu8; 56];
    let cosigned = build(&[Pair {
        id: ID_V2,
        value: v2_value_with_two_signers(&cert_a, &cert_b),
    }]);
    let findings = detect(&cosigned);
    let id_list = ids(&findings);
    assert!(
        !id_list.contains(&"DUPLICATE_SIGNING_BLOCK_ID"),
        "a single co-signed block is not a duplicate ID: {id_list:?}"
    );
    assert!(
        !id_list.contains(&"CERT_ATTRIBUTION_AMBIGUOUS"),
        "≥2 distinct certs in ONE block is legitimate co-signing, not an \
         attribution conflict — must not fire: {id_list:?}"
    );
}

/// No-panic on a malformed / truncated dup block: the inner signer parse runs
/// off the end of the buffer; the findings pass must complete without panicking.
#[test]
fn truncated_dup_block_does_not_panic() {
    // The assertion is reaching this line at all: detect() would panic on a
    // bounds bug. The duplicate ID is still structurally observable, so the
    // dup-ID finding may or may not fire depending on how far the walk gets —
    // either way, no panic.
    let _ = detect(&dual_cert_v2_truncated());
}

/// Generator (ignored by default): writes the fixture table to a corpus dir.
/// Run with `--ignored regenerate` to (re)materialize the committed files.
/// The bytes themselves are gitignored; only the generator + `.gitkeep` land.
#[test]
#[ignore = "fixture generator; run explicitly to regenerate fixture bytes"]
fn regenerate() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/adversarial/signing_dup_cert");
    std::fs::create_dir_all(&dir).expect("create fixture dir");
    for (name, bytes) in fixtures() {
        std::fs::write(dir.join(format!("{name}.bin")), &bytes).expect("write fixture");
    }
}
