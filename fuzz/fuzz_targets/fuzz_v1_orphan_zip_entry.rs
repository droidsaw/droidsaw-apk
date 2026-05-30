#![no_main]

// §C-6 (Master Key II class; Forristal/Bluebox 2013, AOSP bug 9695860) audit-side fuzz target.
// `Apk::audit_v1_manifest_mf` enumerates the ZIP entries and the
// MANIFEST.MF stanzas and emits `V1_UNSIGNED_ENTRY` Critical CWE-345
// when a non-META-INF/ non-directory ZIP entry has no MANIFEST.MF
// declaration. The audit reads its disk path via
// `std::fs::File::open(&self.path)`, so adversarial input is staged
// in a `NamedTempFile` per iteration (same shape as
// `fuzz_apk_parse`).
//
// Invariant 1 (panic-freedom): `audit_v1_manifest_mf` never panics on
// arbitrary input.
//
// Invariant 2 (finding shape): every emitted finding has a non-empty
// id and a non-empty detail string. Empty finding bodies would crash
// downstream serializers.
//
// Invariant 3 (mutual exclusion): `V1_MANIFEST_VERIFIED` (Info) and
// `V1_UNSIGNED_ENTRY` (Critical) cannot co-fire. The "verified" gate
// requires `orphan_zip_entries.is_empty()`; a regression that lets
// both emit would lie to analysts ("verified" + "unsigned entries").

use std::io::Write;

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(mut tmp) = tempfile::NamedTempFile::new() else {
        return;
    };
    if tmp.write_all(data).is_err() {
        return;
    }
    if tmp.flush().is_err() {
        return;
    }
    let Ok(apk) = droidsaw_apk::Apk::parse(tmp.path()) else {
        return;
    };

    // Invariant 1: never panics.
    let findings = apk.audit_v1_manifest_mf();

    // Invariant 2: finding-shape sanity.
    for f in &findings {
        assert!(!f.id.is_empty(), "audit_v1_manifest_mf: empty finding id");
        assert!(
            !f.detail.is_empty(),
            "audit_v1_manifest_mf: empty finding detail for id {}",
            f.id
        );
    }

    // Invariant 3: VERIFIED and UNSIGNED_ENTRY are mutually exclusive.
    let has_verified = findings.iter().any(|f| f.id == "V1_MANIFEST_VERIFIED");
    let has_orphan = findings.iter().any(|f| f.id == "V1_UNSIGNED_ENTRY");
    assert!(
        !(has_verified && has_orphan),
        "audit_v1_manifest_mf: V1_MANIFEST_VERIFIED and V1_UNSIGNED_ENTRY co-fired"
    );
});
