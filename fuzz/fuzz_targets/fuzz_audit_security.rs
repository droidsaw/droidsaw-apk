#![no_main]

// Invariant (panic-freedom): arbitrary APK bytes driven through the full
// security-audit pipeline must never panic. `audit_security` now reaches
// `DexFile::parse` via `extract_primary_dex_features` (the standalone
// high-entropy string-pool step), so this target exercises that parse on
// adversarial input in addition to the rest of the audit.
//
// Wraps Apk::parse on the input bytes (writing to a tempfile since
// Apk::parse takes a Path); on a successful parse, runs the full
// security audit and discards the returned findings.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(tmp) = tempfile::Builder::new().suffix(".apk").tempfile() {
        let path = tmp.path().to_path_buf();
        if std::fs::write(&path, data).is_ok() {
            if let Ok(apk) = droidsaw_apk::Apk::parse(&path) {
                let _ = apk.audit_security();
            }
        }
    }
});
