#![no_main]

// Invariant 1 (panic-freedom): `analyze_obfuscation` parses arbitrary bytes
// through the apk_layer_fingerprints + dex feature extraction (with
// byte-level fallback) + compose_bucket pipeline and never panics
// on adversarial input. Covers the obfuscation module.
//
// Wraps Apk::parse on the input bytes (writing to a tempfile since
// Apk::parse takes a Path); on parse failure, exercises the
// byte_level_fallback directly to ensure adversarial DEX bytes
// don't panic the fallback either.
//
// Invariant 2 (structural — MinifierLike confidence in [0.0, 1.0]): when the
// classification bucket is `ObfuscatorBucket::MinifierLike { confidence }`,
// the confidence value must lie in [0.0, 1.0]. The calibrated composer uses
// log-odds arithmetic; a value outside this range indicates an overflow or
// unclamped accumulator.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Path 1: full Apk::parse + analyze.
    if let Ok(tmp) = tempfile::Builder::new().suffix(".apk").tempfile() {
        let path = tmp.path().to_path_buf();
        if std::fs::write(&path, data).is_ok() {
            if let Ok(apk) = droidsaw_apk::Apk::parse(&path) {
                let metrics = droidsaw_apk::obfuscation::analyze_obfuscation(&apk);

                // Invariant 2: MinifierLike confidence in [0.0, 1.0].
                if let droidsaw_apk::obfuscation::ObfuscatorBucket::MinifierLike { confidence } =
                    metrics.bucket
                {
                    assert!(
                        (0.0..=1.0).contains(&confidence),
                        "ObfuscatorBucket::MinifierLike confidence {confidence} outside [0.0, 1.0]",
                    );
                }
            }
        }
    }
    // Path 2: byte_level_fallback directly (covers the path the
    // integrator takes when DexFile::parse returns Err on a primary
    // classes.dex extracted from the APK).
    let _ = droidsaw_apk::obfuscation::byte_level_fallback(data);
});
