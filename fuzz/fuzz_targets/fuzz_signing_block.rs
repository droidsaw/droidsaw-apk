#![no_main]

// Invariant 1 (panic-freedom): parsing an arbitrary v2/v3 signer-sequence
// pair value plus running per-signer cryptographic verification never panics.
// Covers DER decoding (x509-cert), X.509 chain parsing, PKCS#7 unwrap,
// RSA / ECDSA / DSA-SHA2-256 signature verification. Drives through the
// `#[doc(hidden)] pub fn __fuzz_parse_v2v3_signers` entry that wraps the
// private `parse_v2v3_signers(data, SigningScheme::V2)` plus
// `verify_signer_signatures` in src/signing.rs — the inner dispatch
// covers every supported algo_id, so the DSA branch is exercised by
// the existing chokepoint without a separate target.
//
// Important: adversarial inputs must produce `Valid` / `Invalid{reason}`
// / `Unsupported{scheme}` or typed Err — never panic.
//
// Invariant 2 (structural — parallel array lengths): for each SignerInfo
// returned, `signatures.len() == signature_results.len()`. These are
// produced in lock-step by `verify_signer_signatures`; divergence indicates
// a loop index / push asymmetry bug that would produce wrong verification
// outcomes.
//
// Invariant 3 (structural — cert_sha256 colon-hex length): when `cert_sha256`
// is Some, it is formatted as "XX:XX:...:XX" (32 bytes × "XX" + 31 colons =
// 95 characters). A length != 95 indicates a hex-encode or slice bug.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let signers = droidsaw_apk::signing::__fuzz_parse_v2v3_signers(data);

    for signer in &signers {
        // Invariant 2: parallel arrays.
        assert_eq!(
            signer.signatures.len(),
            signer.signature_results.len(),
            "SignerInfo: signatures.len() != signature_results.len()",
        );

        // Invariant 3: cert_sha256 colon-hex length (XX:XX:...:XX = 95 chars).
        // SHA-256 = 32 bytes × "XX" + 31 separator colons = 95 total.
        if let Some(ref hex) = signer.cert_sha256 {
            assert_eq!(
                hex.len(),
                95,
                "SignerInfo: cert_sha256 has length {} (expected 95 colon-hex chars)",
                hex.len(),
            );
        }
    }
});
