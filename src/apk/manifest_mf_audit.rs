//! Audit: v1 MANIFEST.MF per-entry digest verification.
//!
//! Janus-class (CVE-2017-13156) post-sign tampering detector. Re-opens
//! the APK file fresh and recomputes per-entry digests, comparing
//! against the digests recorded in MANIFEST.MF (the v1 signing
//! protocol's content-hash side-channel). Any mismatch is either
//! post-sign tampering, manual repackaging, or build-pipeline
//! corruption — Critical severity in all three cases.
//!
//! Detector-local rationale for the disk-reopen: the existing parse
//! loop does not retain a full `name → bytes` map (memory cost is
//! the cap; large APKs would balloon RAM). The extra disk pass is
//! ~0.5–1 s per 300 MB APK, acceptable for a one-shot audit path.
//!
//! Peeled from `apk/mod.rs` during the
//! the godfile-peel refactor stream.

use super::MAX_ENTRY_BYTES;

impl super::Apk {
    /// A.4 — Verify MANIFEST.MF per-entry digests against actual ZIP
    /// content bytes. Runs only for APKs with v1 signing. Re-opens
    /// `self.path` to hash each ZIP entry fresh — the existing parse
    /// loop doesn't keep a full `name → bytes` map because most
    /// entries aren't needed for static analysis, and storing them
    /// would balloon memory on large APKs. The extra disk pass is
    /// ~0.5–1 s per 300 MB APK; acceptable for a one-shot audit.
    ///
    /// A mismatch is either post-sign tampering (Janus CVE-2017-13156
    /// class of attacks), manual repackaging, or build-pipeline
    /// corruption — all three warrant an analyst's eyes, so the
    /// finding severity is Critical.
    pub fn audit_v1_manifest_mf(&self) -> Vec<crate::manifest::Finding> {
        // Production path: fresh per-walk budget at the production-default
        // ceiling (`MAX_ARCHIVE_BYTES` = 2 GiB). The budget is INDEPENDENT
        // of the parse-time `ArchiveByteBudget` (the parse-time budget is dropped before
        // `audit_security_at_inner` runs, the per-entry 512 MiB cap defends
        // the worst adversarial shape, and a shared budget would cause
        // action-at-a-distance failures between unrelated detector walks).
        let budget =
            crate::guard::ArchiveByteBudget::new(crate::guard::MAX_ARCHIVE_BYTES);
        self.audit_v1_manifest_mf_with_budget(budget)
    }

    /// Same as [`Self::audit_v1_manifest_mf`] but accepts a caller-supplied
    /// `ArchiveByteBudget` so tests can trip the cumulative-bytes guard
    /// with a small synthetic APK instead of committing 2 GiB of fixture.
    /// Production callers should use the public entry which constructs
    /// the default-sized budget.
    pub(crate) fn audit_v1_manifest_mf_with_budget(
        &self,
        mut budget: crate::guard::ArchiveByteBudget,
    ) -> Vec<crate::manifest::Finding> {
        let mut findings = Vec::new();
        let Some(mf_bytes) = self.manifest_mf_raw.as_ref() else {
            return findings;
        };

        let (declared, mf_had_lossy) = crate::manifest_mf::parse(mf_bytes);
        // Non-UTF-8 bytes in MANIFEST.MF are corruption or attacker-shaped:
        // the JAR spec requires plain ASCII. Lossy substitution can alter a
        // digest line so droidsaw sees different digest bytes than apksigner.
        // Emit before the early-return so the finding is always surfaced even
        // when no verifiable entries are present.
        if mf_had_lossy {
            findings.push(
                crate::manifest::Finding::new(
                    "APK_MANIFEST_MF_LOSSY_DECODE",
                    droidsaw_common::Layer::Apk,
                    crate::manifest::Severity::Medium,
                    "META-INF/MANIFEST.MF contains non-UTF-8 bytes; lossy substitution applied. \
                     Digest lines affected by the substitution may not match what apksigner/jarsigner see.",
                )
                .with_cwe(116),
            );
        }
        // No early-return on `declared.is_empty()`: a MANIFEST.MF
        // stripped to bare main-attributes paired with arbitrary
        // unsigned ZIP entries IS the Master Key II exploit shape —
        // the orphan walk below must run so every non-META-INF/ entry
        // surfaces as `V1_UNSIGNED_ENTRY`.

        let Ok(file) = std::fs::File::open(&self.path) else {
            return findings;
        };
        let Ok(mut archive) = zip::ZipArchive::new(file) else {
            return findings;
        };

        use sha1::Sha1;
        use sha2::{Digest, Sha256};
        use std::io::Read;

        let mut mismatched: Vec<String> = Vec::new();
        let mut missing_from_zip: Vec<String> = Vec::new();
        // Master Key II class (Forristal/Bluebox 2013; AOSP bug 9695860):
        // non-META-INF/ ZIP entries
        // that have no MANIFEST.MF stanza ship unsigned. AOSP-old loads
        // orphan DEX through multidex and reads orphan assets directly,
        // so the v1 signature does not cover what executes.
        let mut orphan_zip_entries: Vec<String> = Vec::new();
        let mut verified_count = 0usize;
        let mut saw_sha1_digest = false;
        // Tripped by `budget.consume` returning `QuotaExceeded`. When set,
        // the per-entry walk halts; previously-accumulated findings
        // (verified / mismatched / orphan) are still emitted so the audit
        // surface degrades gracefully rather than hiding partial diagnostics.
        let mut budget_exceeded = false;

        for i in 0..archive.len() {
            let Ok(mut entry) = archive.by_index(i) else {
                continue;
            };
            let name = entry.name().to_string();
            // MANIFEST.MF doesn't list META-INF/* entries (they ARE the
            // signing metadata). Skip them to avoid false-positive
            // "missing from manifest" noise.
            if name.starts_with("META-INF/") || name.ends_with('/') {
                continue;
            }
            let Some(decl) = declared.get(&name) else {
                // Non-META-INF/ entry with no MANIFEST.MF stanza —
                // orphan (Master Key II shape).
                orphan_zip_entries.push(name);
                continue;
            };

            let mut buf = Vec::new();
            let read_failed = entry
                .by_ref()
                .take(MAX_ENTRY_BYTES)
                .read_to_end(&mut buf)
                .is_err();
            // Charge the just-decompressed bytes against the archive-wide
            // budget. `QuotaExceeded` halts the walk; partial findings
            // accumulated above this entry survive into the emitted
            // `findings` Vec so the analyst still sees what was verified
            // / mismatched / orphan before the trip.
            //
            // The charge runs even on read Err: a corrupted/truncated
            // deflate stream yields bytes up to the failure point, so `buf`
            // holds however much was decompressed before the error. Bytes
            // decompressed are bytes decompressed regardless of clean
            // completion — charging them closes the malformed-entry budget
            // bypass (N entries each decompressing up to MAX_ENTRY_BYTES,
            // erroring, and skipping the charge). An IO error that never
            // decompressed leaves `buf` empty, so the charge is a no-op.
            if budget.consume(buf.len() as u64).is_err() {
                budget_exceeded = true;
                break;
            }
            if read_failed {
                continue;
            }

            let actual = match decl.digest_algo.as_str() {
                "SHA-256" => Sha256::digest(&buf).to_vec(),
                "SHA-1" => {
                    saw_sha1_digest = true;
                    Sha1::digest(&buf).to_vec()
                }
                _ => continue,
            };

            if actual == decl.digest_bytes {
                verified_count += 1;
            } else {
                mismatched.push(name);
            }
        }

        // Entries declared in MANIFEST.MF but missing from the ZIP —
        // also a tamper signal (Janus-class: the archive was reordered
        // or pruned after signing).
        {
            let actual_names: std::collections::BTreeSet<String> = (0..archive.len())
                .filter_map(|i| archive.by_index(i).ok().map(|e| e.name().to_string()))
                .collect();
            for name in declared.keys() {
                if !actual_names.contains(name) {
                    missing_from_zip.push(name.clone());
                }
            }
        }

        if !mismatched.is_empty() {
            findings.push(
                crate::manifest::Finding::new(
                    "V1_MANIFEST_MISMATCH",
                    droidsaw_common::Layer::Apk,
                    crate::manifest::Severity::Critical,
                    format!(
                        "{} entry digest(s) disagree with MANIFEST.MF (e.g. {}). Possible tamper or repackaging.",
                        mismatched.len(),
                        mismatched.iter().take(3).cloned().collect::<Vec<_>>().join(", ")
                    ),
                )
                .with_cwe(345),
            );
        }

        if !missing_from_zip.is_empty() {
            findings.push(
                crate::manifest::Finding::new(
                    "V1_MANIFEST_ENTRY_MISSING",
                    droidsaw_common::Layer::Apk,
                    crate::manifest::Severity::High,
                    format!(
                        "{} entries declared in MANIFEST.MF are absent from the ZIP (e.g. {}).",
                        missing_from_zip.len(),
                        missing_from_zip
                            .iter()
                            .take(3)
                            .cloned()
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                )
                .with_cwe(345),
            );
        }

        // §C-6: orphan ZIP entries outside META-INF/ that have no
        // MANIFEST.MF stanza. Critical (Master Key II class — Forristal/Bluebox
        // 2013; AOSP bug 9695860) because AOSP-old loads orphan DEX through multidex
        // and reads orphan assets directly — the v1 signature does
        // not cover bytes the runtime actually executes.
        if !orphan_zip_entries.is_empty() {
            findings.push(
                crate::manifest::Finding::new(
                    "V1_UNSIGNED_ENTRY",
                    droidsaw_common::Layer::Apk,
                    crate::manifest::Severity::Critical,
                    format!(
                        "{} ZIP entries outside META-INF/ have no MANIFEST.MF stanza \
                         and are therefore not covered by the v1 signature (e.g. {}). \
                         Master Key II class (Forristal/Bluebox 2013; AOSP bug \
                         9695860) — Android-old loads \
                         orphan DEX through multidex and reads orphan assets.",
                        orphan_zip_entries.len(),
                        orphan_zip_entries
                            .iter()
                            .take(3)
                            .cloned()
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                )
                .with_cwe(345),
            );
        }

        if verified_count > 0
            && mismatched.is_empty()
            && missing_from_zip.is_empty()
            && orphan_zip_entries.is_empty()
            && !budget_exceeded
        {
            findings.push(crate::manifest::Finding::new(
                "V1_MANIFEST_VERIFIED",
                droidsaw_common::Layer::Apk,
                crate::manifest::Severity::Info,
                format!(
                    "MANIFEST.MF per-entry digests verified ({} entries)",
                    verified_count
                ),
            ));
        }

        if saw_sha1_digest {
            findings.push(
                crate::manifest::Finding::new(
                    "V1_MANIFEST_SHA1_DIGEST",
                    droidsaw_common::Layer::Apk,
                    crate::manifest::Severity::Medium,
                    "MANIFEST.MF uses SHA-1 per-entry digests (weak; SHA-256 is standard on modern builds)",
                )
                .with_cwe(328),
            );
        }

        if budget_exceeded {
            // Fail loud rather than silently truncating the digest walk:
            // a many-entry adversarial archive whose cumulative
            // decompressed bytes exceed `MAX_ARCHIVE_BYTES` slips past
            // the per-entry 512 MiB cap, so without this finding the
            // remaining MANIFEST.MF stanzas would be silently un-verified
            // (an attacker could hide tamper in the tail). CWE-409
            // (improper handling of highly compressed data).
            findings.push(
                crate::manifest::Finding::new(
                    "APK_AUDIT_BUDGET_EXCEEDED",
                    droidsaw_common::Layer::Apk,
                    crate::manifest::Severity::Medium,
                    "Archive-wide decompressed-bytes budget exceeded during v1 MANIFEST.MF \
                     digest walk; remaining ZIP entries were not verified against their \
                     MANIFEST.MF stanzas. Possible zip-bomb / archive-inflation shape.",
                )
                .with_cwe(409),
            );
        }

        findings
    }
}

#[cfg(test)]
mod tests {
    use super::super::Apk;
    use std::io::Write as _;

    /// Build a synthetic APK with the supplied entries. `signed_entries`
    /// are listed in MANIFEST.MF with correct digests; `orphan_entries`
    /// are written to the ZIP but absent from MANIFEST.MF (the
    /// Master Key II shape — Forristal/Bluebox 2013; AOSP bug 9695860).
    fn make_apk(
        signed_entries: &[(&str, &[u8])],
        orphan_entries: &[(&str, &[u8])],
    ) -> (tempfile::TempDir, std::path::PathBuf, Vec<u8>) {
        use base64::Engine;
        use sha2::{Digest, Sha256};
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("synthetic.apk");
        let file = std::fs::File::create(&path).expect("create");
        let mut zip = zip::ZipWriter::new(file);
        let opts: zip::write::SimpleFileOptions = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);

        // Build MANIFEST.MF first so the digest for each signed entry
        // matches what the audit will recompute.
        let mut mf = String::from("Manifest-Version: 1.0\r\n\r\n");
        for (name, body) in signed_entries {
            let digest = Sha256::digest(body);
            let b64 = base64::engine::general_purpose::STANDARD.encode(digest);
            mf.push_str(&format!(
                "Name: {name}\r\nSHA-256-Digest: {b64}\r\n\r\n"
            ));
        }
        let mf_bytes = mf.into_bytes();

        // META-INF/MANIFEST.MF first (so the v1 walker has it on hand).
        zip.start_file("META-INF/MANIFEST.MF", opts).expect("start MF");
        zip.write_all(&mf_bytes).expect("write MF");

        for (name, body) in signed_entries {
            zip.start_file(*name, opts).expect("start signed");
            zip.write_all(body).expect("write signed");
        }
        for (name, body) in orphan_entries {
            zip.start_file(*name, opts).expect("start orphan");
            zip.write_all(body).expect("write orphan");
        }
        zip.finish().expect("finish zip");
        (dir, path, mf_bytes)
    }

    /// Build an `Apk` shell pointed at the synthetic file with
    /// `manifest_mf_raw` populated so the audit can run.
    fn shell_apk(path: &std::path::Path, mf_bytes: Vec<u8>) -> Apk {
        let mut apk = Apk::empty_for_testing();
        apk.path = path.to_string_lossy().into_owned();
        apk.manifest_mf_raw = Some(mf_bytes);
        apk
    }

    /// §C-6: a ZIP entry outside META-INF/ that has no MANIFEST.MF
    /// stanza emits `V1_UNSIGNED_ENTRY` Critical CWE-345.
    #[test]
    fn orphan_zip_entry_emits_v1_unsigned_entry_finding() {
        let (_dir, path, mf) = make_apk(
            &[("classes.dex", b"signed body")],
            &[("assets/orphan.bin", b"unsigned body")],
        );
        let apk = shell_apk(&path, mf);
        let findings = apk.audit_v1_manifest_mf();
        let f = findings
            .iter()
            .find(|f| f.id == "V1_UNSIGNED_ENTRY")
            .expect("V1_UNSIGNED_ENTRY must fire on orphan entry");
        assert_eq!(f.severity, crate::manifest::Severity::Critical);
        assert_eq!(f.cwe, Some(345));
        assert!(f.detail.contains("assets/orphan.bin"));
    }

    /// Multiple orphans: count is reported; first 3 names appear in the
    /// detail string (matches the existing `V1_MANIFEST_MISMATCH` pattern).
    #[test]
    fn multiple_orphans_reported_with_count() {
        let (_dir, path, mf) = make_apk(
            &[("classes.dex", b"a")],
            &[
                ("assets/o1", b"x"),
                ("assets/o2", b"y"),
                ("assets/o3", b"z"),
                ("assets/o4", b"w"),
            ],
        );
        let apk = shell_apk(&path, mf);
        let findings = apk.audit_v1_manifest_mf();
        let f = findings
            .iter()
            .find(|f| f.id == "V1_UNSIGNED_ENTRY")
            .expect("V1_UNSIGNED_ENTRY must fire");
        assert!(f.detail.contains("4"));
    }

    /// Negative: a clean APK (all non-META-INF/ entries declared) does
    /// NOT emit the orphan finding, and emits `V1_MANIFEST_VERIFIED`.
    #[test]
    fn clean_apk_no_orphan_finding() {
        let (_dir, path, mf) = make_apk(
            &[
                ("classes.dex", b"a"),
                ("AndroidManifest.xml", b"<manifest/>"),
            ],
            &[],
        );
        let apk = shell_apk(&path, mf);
        let findings = apk.audit_v1_manifest_mf();
        assert!(
            findings.iter().all(|f| f.id != "V1_UNSIGNED_ENTRY"),
            "no orphan finding on clean APK"
        );
        assert!(
            findings.iter().any(|f| f.id == "V1_MANIFEST_VERIFIED"),
            "verified finding fires on clean APK"
        );
    }

    /// Negative: META-INF/ entries (signing metadata) are NOT orphans
    /// even though they don't appear as Name: stanzas in MANIFEST.MF.
    /// The audit's existing `name.starts_with("META-INF/")` skip
    /// continues to apply.
    #[test]
    fn meta_inf_entries_not_orphans() {
        let (_dir, path, mf) = make_apk(
            &[("classes.dex", b"a")],
            &[("META-INF/CERT.RSA", b"\xfe\xfe\xfe"), ("META-INF/CERT.SF", b"")],
        );
        let apk = shell_apk(&path, mf);
        let findings = apk.audit_v1_manifest_mf();
        assert!(
            findings.iter().all(|f| f.id != "V1_UNSIGNED_ENTRY"),
            "META-INF/ entries must not trip the orphan detector"
        );
    }

    /// Master Key II BYPASS guard: an attacker who strips MANIFEST.MF
    /// down to bare main-attributes (zero `Name:` stanzas) AND adds
    /// arbitrary unsigned ZIP entries must still trip
    /// `V1_UNSIGNED_ENTRY`. The pre-fix code early-returned on
    /// `declared.is_empty()` and dead-lettered the orphan walk; this
    /// test ratchets against re-introducing that bypass.
    #[test]
    fn stripped_manifest_with_unsigned_entries_still_flagged() {
        // Build an APK whose MANIFEST.MF declares NOTHING (just
        // Manifest-Version main attrs) but ships an unsigned entry.
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("stripped.apk");
        let file = std::fs::File::create(&path).expect("create");
        let mut zip = zip::ZipWriter::new(file);
        let opts: zip::write::SimpleFileOptions = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        let mf_bytes: Vec<u8> = b"Manifest-Version: 1.0\r\n\r\n".to_vec();
        zip.start_file("META-INF/MANIFEST.MF", opts).expect("start MF");
        std::io::Write::write_all(&mut zip, &mf_bytes).expect("write MF");
        zip.start_file("classes2.dex", opts).expect("start dex");
        std::io::Write::write_all(&mut zip, b"attacker payload").expect("write dex");
        zip.finish().expect("finish zip");

        let apk = shell_apk(&path, mf_bytes);
        let findings = apk.audit_v1_manifest_mf();
        let f = findings
            .iter()
            .find(|f| f.id == "V1_UNSIGNED_ENTRY")
            .expect("V1_UNSIGNED_ENTRY must fire on stripped-MANIFEST + unsigned entry");
        assert_eq!(f.severity, crate::manifest::Severity::Critical);
        assert!(f.detail.contains("classes2.dex"));
    }

    /// Directory ZIP entries (names ending in `/`) are not orphans even
    /// when absent from MANIFEST.MF — ZIP directory markers don't carry
    /// executable content. The existing `name.ends_with('/')` filter
    /// at the top of the audit loop covers this; this test ratchets it.
    #[test]
    fn directory_entry_not_orphan() {
        let (_dir, path, mf) = make_apk(
            &[("classes.dex", b"a")],
            &[("assets/sub/", b"")],
        );
        let apk = shell_apk(&path, mf);
        let findings = apk.audit_v1_manifest_mf();
        assert!(
            findings.iter().all(|f| f.id != "V1_UNSIGNED_ENTRY"),
            "directory entry must not trip the orphan detector"
        );
    }

    /// Orphan + verified-clean = the orphan finding fires, and the
    /// V1_MANIFEST_VERIFIED Info does NOT fire (orphans break the clean
    /// floor — the v1 signature does not cover all bytes the runtime
    /// loads).
    #[test]
    fn orphan_suppresses_verified_finding() {
        let (_dir, path, mf) = make_apk(
            &[("classes.dex", b"a")],
            &[("assets/orphan.dex", b"unsigned")],
        );
        let apk = shell_apk(&path, mf);
        let findings = apk.audit_v1_manifest_mf();
        assert!(
            findings.iter().any(|f| f.id == "V1_UNSIGNED_ENTRY"),
            "orphan finding fires"
        );
        assert!(
            findings.iter().all(|f| f.id != "V1_MANIFEST_VERIFIED"),
            "verified Info suppressed when orphan present"
        );
    }

    /// Adversarial cumulative-over-budget: build a multi-entry APK whose
    /// cumulative decompressed bytes exceed a TEST-INJECTED tiny budget.
    /// The production-default `MAX_ARCHIVE_BYTES` = 2 GiB cannot be
    /// exercised in a unit test without committing 2 GiB of fixture, so
    /// the same shape is exercised via the `_with_budget` shim at small
    /// scale. Asserts (a) the new `APK_AUDIT_BUDGET_EXCEEDED` finding
    /// fires, (b) entries processed BEFORE the trip still contribute
    /// to the surrounding findings — partial-walk diagnostics preserved,
    /// and (c) `V1_MANIFEST_VERIFIED` is suppressed when the walk halted
    /// mid-stream (the verified Info would otherwise contradict the
    /// budget-exceeded Medium on the same audit).
    #[test]
    fn cumulative_over_budget_emits_audit_budget_exceeded_finding() {
        // Four 256-byte signed entries → 1024 cumulative decompressed
        // bytes. With a 512-byte budget, the third entry's `consume`
        // call trips the budget; entries 1 and 2 contribute verified
        // counts (the per-entry verified bookkeeping still runs, but
        // V1_MANIFEST_VERIFIED is suppressed at the emission gate
        // because budget_exceeded is true).
        let body_a = vec![0xAAu8; 256];
        let body_b = vec![0xBBu8; 256];
        let body_c = vec![0xCCu8; 256];
        let body_d = vec![0xDDu8; 256];
        let (_dir, path, mf) = make_apk(
            &[
                ("a.bin", body_a.as_slice()),
                ("b.bin", body_b.as_slice()),
                ("c.bin", body_c.as_slice()),
                ("d.bin", body_d.as_slice()),
            ],
            &[],
        );
        let apk = shell_apk(&path, mf);
        let budget = crate::guard::ArchiveByteBudget::new(512);
        let findings = apk.audit_v1_manifest_mf_with_budget(budget);
        let f = findings
            .iter()
            .find(|f| f.id == "APK_AUDIT_BUDGET_EXCEEDED")
            .expect("APK_AUDIT_BUDGET_EXCEEDED must fire on cumulative-over-budget walk");
        assert_eq!(f.severity, crate::manifest::Severity::Medium);
        assert_eq!(f.cwe, Some(409));
        // The walk halted mid-stream, so the trailing entries (c, d) were
        // not digest-checked. They are missing-from-zip only in the sense
        // that they were not read in this walk — but `missing_from_zip`
        // is computed against `archive.by_index(..)` names which DOES
        // see them, so we expect NO `V1_MANIFEST_ENTRY_MISSING`.
        assert!(
            findings.iter().all(|f| f.id != "V1_MANIFEST_ENTRY_MISSING"),
            "trailing entries are present in the ZIP — missing-from-zip must not fire"
        );
        // Verified Info must NOT fire on a budget-tripped walk — otherwise
        // the audit emits two contradictory findings: V1_MANIFEST_VERIFIED
        // (Info: per-entry digests verified) and APK_AUDIT_BUDGET_EXCEEDED
        // (Medium: remaining entries not verified) on the same archive.
        assert!(
            findings.iter().all(|f| f.id != "V1_MANIFEST_VERIFIED"),
            "V1_MANIFEST_VERIFIED must be suppressed when the walk halted on budget"
        );
    }

    /// Partial-walk preservation: an entry processed BEFORE the budget
    /// tripped emits its `V1_MANIFEST_MISMATCH` finding (Critical). The
    /// budget trip must not erase already-accumulated findings — failing
    /// loud beats silently dropping high-severity tamper signals.
    #[test]
    fn partial_walk_preserves_pre_trip_mismatch_finding() {
        // Entry 1 (`tampered.bin`, 100 bytes) has a MANIFEST.MF stanza
        // declaring SHA-256 of `"original"` (8 bytes), but the ZIP holds
        // `[0xEE; 100]` — digest mismatch on the first entry.
        // Entry 2 (`big.bin`, 600 bytes) plus entry 1's 100 bytes blows
        // a 512-byte budget on entry 2's `consume`. Entry 1's mismatch
        // finding must survive into the returned `findings`.
        use base64::Engine;
        use sha2::{Digest, Sha256};
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("partial.apk");
        let file = std::fs::File::create(&path).expect("create");
        let mut zip = zip::ZipWriter::new(file);
        let opts: zip::write::SimpleFileOptions = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);

        // MANIFEST.MF declares the digest of `b"original"` for tampered.bin
        // and the correct digest for big.bin (so only the first entry
        // mismatches).
        let big_body = vec![0x11u8; 600];
        let big_digest = Sha256::digest(&big_body);
        let original_digest = Sha256::digest(b"original");
        let mf = format!(
            "Manifest-Version: 1.0\r\n\r\nName: tampered.bin\r\nSHA-256-Digest: {}\r\n\r\nName: big.bin\r\nSHA-256-Digest: {}\r\n\r\n",
            base64::engine::general_purpose::STANDARD.encode(original_digest),
            base64::engine::general_purpose::STANDARD.encode(big_digest),
        );
        let mf_bytes = mf.into_bytes();
        zip.start_file("META-INF/MANIFEST.MF", opts).expect("start MF");
        std::io::Write::write_all(&mut zip, &mf_bytes).expect("write MF");
        zip.start_file("tampered.bin", opts).expect("start tampered");
        std::io::Write::write_all(&mut zip, &[0xEEu8; 100]).expect("write tampered");
        zip.start_file("big.bin", opts).expect("start big");
        std::io::Write::write_all(&mut zip, &big_body).expect("write big");
        zip.finish().expect("finish zip");

        let apk = shell_apk(&path, mf_bytes);
        // 512-byte budget: entry 1 (100 bytes) consumes fine, entry 2
        // (600 bytes) trips the budget on `consume` BEFORE the digest is
        // checked.
        let budget = crate::guard::ArchiveByteBudget::new(512);
        let findings = apk.audit_v1_manifest_mf_with_budget(budget);
        assert!(
            findings.iter().any(|f| f.id == "V1_MANIFEST_MISMATCH"),
            "pre-trip mismatch finding must survive the budget halt"
        );
        assert!(
            findings.iter().any(|f| f.id == "APK_AUDIT_BUDGET_EXCEEDED"),
            "budget-exceeded finding must also fire"
        );
    }

    /// Budget-exact-pass: a walk whose cumulative decompressed bytes
    /// exactly equal the budget passes without emitting
    /// `APK_AUDIT_BUDGET_EXCEEDED`. Mirrors the
    /// `archive_byte_budget_consume_at_limit_passes` invariant from
    /// `src/guard.rs`.
    #[test]
    fn exact_budget_pass_no_audit_budget_exceeded_finding() {
        let body_a = vec![0xAAu8; 256];
        let body_b = vec![0xBBu8; 256];
        let (_dir, path, mf) = make_apk(
            &[
                ("a.bin", body_a.as_slice()),
                ("b.bin", body_b.as_slice()),
            ],
            &[],
        );
        let apk = shell_apk(&path, mf);
        let budget = crate::guard::ArchiveByteBudget::new(512);
        let findings = apk.audit_v1_manifest_mf_with_budget(budget);
        assert!(
            findings.iter().all(|f| f.id != "APK_AUDIT_BUDGET_EXCEEDED"),
            "exact-budget walk must not emit APK_AUDIT_BUDGET_EXCEEDED"
        );
        assert!(
            findings.iter().any(|f| f.id == "V1_MANIFEST_VERIFIED"),
            "exact-budget walk completes — verified Info fires"
        );
    }

    /// Build a synthetic APK with `names` deflated data entries (each holding
    /// `body`), then corrupt a byte ~60% into each data entry's deflate
    /// stream so `read_to_end` yields a partial decompression buffer and then
    /// returns Err. MANIFEST.MF declares every entry so the audit reaches the
    /// per-entry read path (not the orphan path). Returns the APK path + the
    /// MANIFEST.MF bytes for `shell_apk`.
    ///
    /// The local file headers are walked sequentially (not by scanning for the
    /// `PK\x03\x04` signature) so a signature-shaped byte inside compressed
    /// data can't be mistaken for a header. `ZipWriter` over a seekable `File`
    /// fills the local-header compressed-size field (no trailing data
    /// descriptor), so the next header sits at `data_start + csize`.
    fn make_malformed_deflate_apk(
        dir: &std::path::Path,
        names: &[&str],
        body: &[u8],
    ) -> (std::path::PathBuf, Vec<u8>) {
        use base64::Engine;
        use sha2::{Digest, Sha256};
        let path = dir.join("malformed.apk");
        let file = std::fs::File::create(&path).expect("create");
        let mut zip = zip::ZipWriter::new(file);
        let opts: zip::write::SimpleFileOptions = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);

        // The declared digest is over the pristine body; it is never reached
        // because the corrupted-deflate read errors before the digest recompute.
        let b64 = base64::engine::general_purpose::STANDARD.encode(Sha256::digest(body));
        let mut mf = String::from("Manifest-Version: 1.0\r\n\r\n");
        for n in names {
            mf.push_str(&format!("Name: {n}\r\nSHA-256-Digest: {b64}\r\n\r\n"));
        }
        let mf_bytes = mf.into_bytes();
        zip.start_file("META-INF/MANIFEST.MF", opts).expect("start MF");
        std::io::Write::write_all(&mut zip, &mf_bytes).expect("write MF");
        for n in names {
            zip.start_file(*n, opts).expect("start entry");
            std::io::Write::write_all(&mut zip, body).expect("write entry");
        }
        zip.finish().expect("finish");

        let mut bytes = std::fs::read(&path).expect("read");
        let mut pos = 0usize;
        let mut corrupted = 0usize;
        while pos + 30 <= bytes.len() && &bytes[pos..pos + 4] == b"PK\x03\x04" {
            let namelen = u16::from_le_bytes([bytes[pos + 26], bytes[pos + 27]]) as usize;
            let extralen = u16::from_le_bytes([bytes[pos + 28], bytes[pos + 29]]) as usize;
            let csize = u32::from_le_bytes([
                bytes[pos + 18],
                bytes[pos + 19],
                bytes[pos + 20],
                bytes[pos + 21],
            ]) as usize;
            let name_start = pos + 30;
            let name =
                String::from_utf8_lossy(&bytes[name_start..name_start + namelen]).into_owned();
            let data_start = name_start + namelen + extralen;
            if name != "META-INF/MANIFEST.MF" && csize > 4 {
                bytes[data_start + csize * 6 / 10] ^= 0xFF;
                corrupted += 1;
            }
            pos = data_start + csize;
        }
        assert_eq!(corrupted, names.len(), "every data entry's deflate stream corrupted");
        std::fs::write(&path, &bytes).expect("write back");
        (path, mf_bytes)
    }

    /// Adversarial malformed-entry budget bypass. ZIP entries whose deflate
    /// streams are corrupted mid-decompression yield bytes up to the
    /// corruption point, then `read_to_end` returns Err. A walk that
    /// `continue`s on that Err WITHOUT charging `buf.len()` lets N such
    /// entries each decompress up to `MAX_ENTRY_BYTES` (512 MiB) of CPU +
    /// transient memory while the cumulative `ArchiveByteBudget` never trips
    /// — a zip-bomb-via-malformed-entries DoS that slips the budget defense
    /// covering WELL-FORMED cumulative entries.
    ///
    /// With the charge-on-Err guard, the partial decompression is charged on
    /// the Err path too, so a small injected budget trips and
    /// `APK_AUDIT_BUDGET_EXCEEDED` fires. This test fails closed against
    /// regression: revert the charge-on-Err and every entry errors-and-skips
    /// uncharged, the budget never trips, and the finding disappears.
    #[test]
    fn malformed_deflate_entries_charge_partial_decompression_against_budget() {
        let dir = tempfile::tempdir().expect("tempdir");
        // Mildly-compressible 200 KiB body → multi-KiB deflate stream; a
        // mid-stream corruption leaves a multi-KiB partial decompression
        // before the decoder errors (≫ the tiny injected budget below).
        let body: Vec<u8> = (0..200_000u32)
            .map(|i| (i.wrapping_mul(2654435761) >> 24) as u8)
            .collect();
        let names = ["a.bin", "b.bin", "c.bin", "d.bin", "e.bin", "f.bin"];
        let (path, mf_bytes) = make_malformed_deflate_apk(dir.path(), &names, &body);

        let apk = shell_apk(&path, mf_bytes);
        // 2048-byte budget: a single malformed entry's partial decompression
        // already exceeds it, so the charge-on-Err trips the guard. An
        // uncharged Err path would leave the budget untouched across all
        // six entries.
        let budget = crate::guard::ArchiveByteBudget::new(2048);
        let findings = apk.audit_v1_manifest_mf_with_budget(budget);
        let f = findings
            .iter()
            .find(|f| f.id == "APK_AUDIT_BUDGET_EXCEEDED")
            .expect(
                "APK_AUDIT_BUDGET_EXCEEDED must fire: malformed-deflate entries now charge \
                 their partial decompression against the archive-wide budget",
            );
        assert_eq!(f.severity, crate::manifest::Severity::Medium);
        assert_eq!(f.cwe, Some(409));
        // The walk halted on the budget trip mid-stream, so the verified Info
        // must not also fire (it would contradict the budget-exceeded Medium).
        assert!(
            findings.iter().all(|f| f.id != "V1_MANIFEST_VERIFIED"),
            "V1_MANIFEST_VERIFIED suppressed when the malformed-entry walk halts on budget"
        );
    }
}
