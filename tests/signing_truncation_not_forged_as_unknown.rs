//! Regression: a truncated v2/v3 signing-block digest or signature entry is
//! dropped from the parse, never surfaced as an algorithm in the output.
//!
//! The audit relies on a distinction:
//!   - a genuine on-wire unknown/0 algorithm id  -> "unknown" in the list
//!   - a truncated entry                          -> absent from the list
//! so a tampered (truncated) block is distinguishable from a well-formed
//! signer that merely uses an algorithm droidsaw does not name.
//!
//! This holds because every `le_u32` algorithm-id read in `parse_v2v3_signers`
//! is guarded by a `len() >= 4` check, and `read_lp` is strict (a length
//! prefix that outruns the available bytes yields `None`, ending the loop).
//! If a future change drops one of those guards, a short entry would begin
//! reading `le_u32`'s zero fallback and surface as "unknown"; this test fails
//! on that regression.

use droidsaw_apk::signing::__fuzz_parse_v2v3_signers;

/// `LP(x) = u32_le(x.len()) || x` — a well-formed length-prefixed element.
fn lp(b: &[u8]) -> Vec<u8> {
    let mut v = (b.len() as u32).to_le_bytes().to_vec();
    v.extend_from_slice(b);
    v
}

/// A length-prefix header whose declared length exceeds the bytes carried —
/// models a mid-field truncation where the prefix outruns what is present.
fn lp_overlong(declared: u32, actual: &[u8]) -> Vec<u8> {
    let mut v = declared.to_le_bytes().to_vec();
    v.extend_from_slice(actual);
    v
}

/// digest_entry / sig_entry wire shape: `u32_le(algo_id) || LP(payload)`.
fn entry(algo_id: u32, payload: &[u8]) -> Vec<u8> {
    let mut v = algo_id.to_le_bytes().to_vec();
    v.extend_from_slice(&lp(payload));
    v
}

/// A sequence is a flat concat of `LP(entry)`.
fn seq(entries: &[Vec<u8>]) -> Vec<u8> {
    let mut v = Vec::new();
    for e in entries {
        v.extend_from_slice(&lp(e));
    }
    v
}

/// Assemble the byte buffer `parse_v2v3_signers` consumes from a digests
/// sequence and a signatures sequence:
///   data        = LP(signers_data)
///   signers_data= LP(signer)
///   signer      = LP(signed_data) || LP(sigs_seq) || LP(public_key=empty)
///   signed_data = LP(digests_seq) || LP(certs=empty) || LP(attrs=empty)
fn data_for(digests_seq: &[u8], sigs_seq: &[u8]) -> Vec<u8> {
    let mut signed_data = Vec::new();
    signed_data.extend_from_slice(&lp(digests_seq));
    signed_data.extend_from_slice(&lp(&[])); // certificates
    signed_data.extend_from_slice(&lp(&[])); // additional attributes
    let mut signer = Vec::new();
    signer.extend_from_slice(&lp(&signed_data));
    signer.extend_from_slice(&lp(sigs_seq));
    signer.extend_from_slice(&lp(&[])); // public key
    let signers_data = lp(&signer);
    lp(&signers_data)
}

/// Returns (digest_algorithms, signature_algorithms, content_digest_count) for
/// the first parsed signer, or empties if no signer was produced.
fn parse(digests_seq: &[u8], sigs_seq: &[u8]) -> (Vec<String>, Vec<String>, usize) {
    let signers = __fuzz_parse_v2v3_signers(&data_for(digests_seq, sigs_seq));
    match signers.first() {
        Some(s) => (
            s.digest_algorithms.clone(),
            s.signature_algorithms.clone(),
            s.content_digests.len(),
        ),
        None => (vec![], vec![], 0),
    }
}

#[test]
fn wellformed_known_algorithm_is_named() {
    // 0x0103 = RSA-PKCS1-v1_5-SHA2-256. Confirms the parse reaches the
    // algorithm-id read for a well-formed signer.
    let (digs, sigs, ncd) = parse(
        &seq(&[entry(0x0103, &[0xAA; 32])]),
        &seq(&[entry(0x0103, &[0xBB; 64])]),
    );
    assert_eq!(sigs, vec!["RSA-PKCS1-v1_5-SHA2-256".to_string()]);
    assert_eq!(digs, vec!["SHA-256".to_string()]);
    assert_eq!(ncd, 1);
}

#[test]
fn wellformed_zero_algorithm_id_is_unknown() {
    // A real on-wire algorithm id of 0 is the legitimate "unknown" case.
    let (_digs, sigs, ncd) = parse(
        &seq(&[entry(0, &[0xAA; 32])]),
        &seq(&[entry(0, &[0xBB; 8])]),
    );
    assert_eq!(sigs, vec!["unknown".to_string()]);
    assert_eq!(ncd, 1);
}

#[test]
fn truncated_entries_are_dropped_not_named() {
    // Each shape truncates the entry such that the algorithm-id field is
    // incomplete. None may surface an algorithm (empty lists), and none may
    // forge "unknown".
    let cases: [(&str, Vec<u8>); 4] = [
        // entry payload only 2 bytes, fully present
        ("entry len=2 present", lp(&[0x01, 0x01])),
        // entry length prefix declares 8, carries 2
        ("entry len=8 declared, 2 present", lp_overlong(8, &[0x01, 0x01])),
        // entry payload 3 bytes, fully present
        ("entry len=3 present", lp(&[0x01, 0x01, 0x01])),
        // sequence-level length prefix declares 64, carries 3
        ("seq len=64 declared, 3 present", lp_overlong(64, &[0xCC; 3])),
    ];
    for (label, s) in cases {
        let (digs, sigs, ncd) = parse(&s, &s);
        assert!(
            digs.is_empty() && sigs.is_empty() && ncd == 0,
            "{label}: truncated entry must be dropped, got digest={digs:?} sig={sigs:?} content_digests={ncd}"
        );
    }
}
