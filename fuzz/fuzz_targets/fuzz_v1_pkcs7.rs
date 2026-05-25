#![no_main]

// Invariant 1 (panic-freedom): parsing an arbitrary PKCS#7 envelope through
// the v1 path and running SignerInfo signature verification never panics.
// Covers DER decoding (x509-cert), the `extract_first_signerinfo` TLV
// walker, `verify_v1_pkcs7_signature`'s RSA / digest-algo dispatch,
// and the optional SF re-verify path.
//
// Important: adversarial inputs must produce typed `Err` or one of the
// `V1SignatureValidity` variants (`Verified`, `SignerInfoInvalid`,
// `AlgorithmUnsupported`, `NotVerified`) — never panic.
//
// Input format: split the libfuzzer corpus byte-stream across the PKCS#7
// envelope and the optional *.SF bytes via a 16-bit length prefix.
//   data[0..2] = pkcs7_len (u16, little-endian)
//   data[2..2+pkcs7_len] = PKCS#7 bytes
//   data[2+pkcs7_len..] = optional SF bytes (None if remaining is empty)
//
// Invariant 2 (determinism): calling `__fuzz_parse_v1_pkcs7` twice with
// the same inputs must produce the same discriminant. Any non-determinism
// (uninitialized memory, time-based logic, thread-local state) would cause
// a discriminant mismatch. Mapped to a small integer via `disc()` to avoid
// needing PartialEq on the non_exhaustive inner reason enums.

use libfuzzer_sys::fuzz_target;

fn disc(v: &Option<droidsaw_apk::signing::V1SignatureValidity>) -> u8 {
    match v {
        None => 0,
        Some(droidsaw_apk::signing::V1SignatureValidity::Verified(_)) => 1,
        Some(droidsaw_apk::signing::V1SignatureValidity::SignerInfoInvalid { .. }) => 2,
        Some(droidsaw_apk::signing::V1SignatureValidity::AlgorithmUnsupported { .. }) => 3,
        Some(droidsaw_apk::signing::V1SignatureValidity::NotVerified { .. }) => 4,
        // V1SignatureValidity is #[non_exhaustive] — catch future variants.
        Some(_) => 5,
    }
}

fuzz_target!(|data: &[u8]| {
    let (pkcs7, sf) = if let Some(prefix) = data.get(..2) {
        let pkcs7_len = u16::from_le_bytes([prefix[0], prefix[1]]) as usize;
        if let Some(p) = data.get(2..2 + pkcs7_len) {
            let s = data.get(2 + pkcs7_len..).filter(|s| !s.is_empty());
            (p, s)
        } else {
            return;
        }
    } else {
        (data, None)
    };

    let r1 = droidsaw_apk::signing::__fuzz_parse_v1_pkcs7(pkcs7, sf);
    let r2 = droidsaw_apk::signing::__fuzz_parse_v1_pkcs7(pkcs7, sf);

    // Invariant 2: determinism — same discriminant on two calls.
    assert_eq!(
        disc(&r1),
        disc(&r2),
        "__fuzz_parse_v1_pkcs7 is non-deterministic: disc(r1)={} disc(r2)={}",
        disc(&r1),
        disc(&r2),
    );
});
