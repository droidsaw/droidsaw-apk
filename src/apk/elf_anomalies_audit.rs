//! Audit: ELF native library anomalies indicating packers/protectors.
//!
//! Per-library checks for shape anomalies — stripped section
//! headers, RWX-permitted segments, suspicious interpreter strings,
//! missing JNI conventions on otherwise-loaded shared objects, and
//! capped extraction counters from the ELF parse pass.
//!
//! Detector composes its findings from per-`ElfInfo` predicates;
//! all I/O happens during parse, so the audit walk is pure analysis
//! over already-decoded ELF metadata.
//!
//! Peeled from `apk/mod.rs` during the
//! the godfile-peel refactor stream.

use super::classify_debug_symbol_leak;

impl super::Apk {
    /// Audit ELF native libraries for anomalies indicating packers/protectors.
    pub fn audit_elf_anomalies(&self) -> Vec<crate::manifest::Finding> {
        let mut findings = Vec::new();

        for (lib_path, elf) in &self.elf_info {
            if elf.sections_stripped {
                findings.push(crate::manifest::Finding::new(
                    "ELF_SECTIONS_STRIPPED",
                    droidsaw_common::Layer::Apk,
                    crate::manifest::Severity::High,
                    format!(
                        "{lib_path}: section headers stripped (packer/protector indicator)"
                    ),
                ));
            }

            if elf.has_rwx_segment {
                findings.push(crate::manifest::Finding::new(
                    "ELF_RWX_SEGMENT",
                    droidsaw_common::Layer::Apk,
                    crate::manifest::Severity::High,
                    format!("{lib_path}: loadable segment with RWX permissions (runtime code generation; note: rejected by linker on SDK 29+)"),
                ));
            }

            if !elf.init_array_addrs.is_empty() {
                findings.push(crate::manifest::Finding::new(
                    "ELF_INIT_ARRAY",
                    droidsaw_common::Layer::Apk,
                    crate::manifest::Severity::Info,
                    format!(
                        "{lib_path}: {} .init_array constructor(s) (run before JNI_OnLoad)",
                        elf.init_array_addrs.len()
                    ),
                ));
            }

            // D.1 native library dependencies — inventory, not a finding
            // severity by itself, but DT_NEEDED on an unexpected library
            // (e.g. a .so depending on /system/lib/libsomething outside
            // the APK) can indicate loader tricks. We emit a low-severity
            // inventory entry so consumers can see the graph.
            if !elf.needed_libraries.is_empty() {
                findings.push(crate::manifest::Finding::new(
                    "ELF_NEEDED_LIBS",
                    droidsaw_common::Layer::Apk,
                    crate::manifest::Severity::Info,
                    format!("{lib_path}: depends on {}", elf.needed_libraries.join(", ")),
                ));
            }

            // D.1 hardcoded library search paths — DT_RUNPATH/DT_RPATH
            // should generally be absent in Android shared libraries;
            // their presence often indicates manually-compiled artifacts
            // (desktop build imported into APK).
            if !elf.runpath.is_empty() {
                findings.push(crate::manifest::Finding::new(
                    "ELF_RUNPATH",
                    droidsaw_common::Layer::Apk,
                    crate::manifest::Severity::Low,
                    format!(
                        "{lib_path}: hardcoded library search path(s): {}",
                        elf.runpath.join(", ")
                    ),
                ));
            }

            // D.5 hardening flags — on a shared library we expect:
            // - PIE (ET_DYN)               ✔ Android's linker loads ET_DYN only
            // - NX stack                   ✔ default
            // - RELRO + BIND_NOW           ✔ full RELRO protection
            // - stack canary               ✔ released with -fstack-protector
            // - FORTIFY_SOURCE             ✔ released with -D_FORTIFY_SOURCE
            // Collect the missing ones and emit a single finding per lib.
            let mut missing = Vec::new();
            if !elf.is_pie {
                missing.push("PIE");
            }
            if !elf.nx_stack {
                missing.push("NX stack");
            }
            if !elf.has_relro {
                missing.push("RELRO");
            }
            if !elf.has_bind_now {
                missing.push("BIND_NOW (Full RELRO)");
            }
            if !elf.has_stack_canary {
                missing.push("stack canary (__stack_chk_fail)");
            }
            if !elf.has_fortify_source {
                missing.push("FORTIFY_SOURCE");
            }
            if !missing.is_empty() {
                // Severity scales with how much is missing. If PIE or NX
                // stack is missing, that's high; canary/fortify alone is
                // low (common on vendor libs).
                let critical_missing = !elf.is_pie || !elf.nx_stack || !elf.has_relro;
                let severity = if critical_missing {
                    crate::manifest::Severity::Medium
                } else {
                    crate::manifest::Severity::Low
                };
                findings.push(
                    crate::manifest::Finding::new(
                        "ELF_MISSING_HARDENING",
                        droidsaw_common::Layer::Apk,
                        severity,
                        format!("{lib_path}: missing hardening: {}", missing.join(", ")),
                    )
                    .with_cwe(1327),
                );
            }

            // E.5 debug symbol leak — any .debug_* or .symtab section
            // ships names and line numbers. Release Android libraries
            // should strip these.
            //
            // Exception: known crash-reporter NDK trampolines (Crashlytics,
            // Bugsnag, Sentry) intentionally ship debug symbols so the
            // remote symbolication service can resolve native crashes back
            // to source. On those, downgrade to Info severity with a note;
            // analysts still see the inventory entry but it isn't flagged
            // as a release-build smell.
            if let Some(finding) = classify_debug_symbol_leak(lib_path, elf) {
                findings.push(finding);
            }

            // D.2 inventory: NDK version / target SDK from .note.android.ident
            if elf.android_ndk_version > 0 || elf.android_target_sdk > 0 {
                findings.push(crate::manifest::Finding::new(
                    "ELF_NDK_IDENT",
                    droidsaw_common::Layer::Apk,
                    crate::manifest::Severity::Info,
                    format!(
                        "{lib_path}: NDK version {} target SDK {}",
                        elf.android_ndk_version, elf.android_target_sdk
                    ),
                ));
            }

            // D.4 dynamic relocation inventory. One Info-severity
            // summary finding per ELF carrying any relocations so
            // analysts have numbers to eyeball; plus a High finding
            // for DT_TEXTREL, which implies writable text and is
            // refused by modern Android loaders (API 23+).
            let total_reloc = elf.rel_count + elf.rela_count + elf.relr_count;
            if total_reloc > 0 {
                findings.push(crate::manifest::Finding::new(
                    "ELF_RELOC_SUMMARY",
                    droidsaw_common::Layer::Apk,
                    crate::manifest::Severity::Info,
                    format!(
                        "{lib_path}: {} dynamic relocations (REL={}, RELA={}, RELR={})",
                        total_reloc, elf.rel_count, elf.rela_count, elf.relr_count
                    ),
                ));
            }
            if elf.has_text_relocations {
                findings.push(
                    crate::manifest::Finding::new(
                        "ELF_TEXT_RELOCATIONS",
                        droidsaw_common::Layer::Apk,
                        crate::manifest::Severity::High,
                        format!(
                            "{lib_path}: DT_TEXTREL / DF_TEXTREL set — library requires writable .text at load time (Android API 23+ rejects this; legitimate use case is gone, typical of old legacy libs or self-modifying packer stubs)"
                        ),
                    )
                    .with_cwe(119),
                );
            }

            // Parser-side resource-amplification cap hits. The walker
            // truncates to the cap and surfaces a Finding so analysts can
            // see when an input was structurally pathological (declared
            // counts far above any real library) without crashing the
            // parser or eating gigabytes of RAM.
            for anomaly in &elf.elf_anomalies {
                match anomaly {
                    crate::elf::ElfAnomalyKind::InitArrayOverflow { declared, parsed } => {
                        findings.push(
                            crate::manifest::Finding::new(
                                "ELF_INIT_ARRAY_OVERFLOW",
                                droidsaw_common::Layer::Apk,
                                crate::manifest::Severity::Medium,
                                format!(
                                    "{lib_path}: .init_array declared {declared} constructor slots; parser capped at {parsed} (resource-amplification guard)"
                                ),
                            )
                            .with_cwe(770),
                        );
                    }
                    crate::elf::ElfAnomalyKind::DynsymOverflow { declared, parsed } => {
                        findings.push(
                            crate::manifest::Finding::new(
                                "ELF_DYNSYM_OVERFLOW",
                                droidsaw_common::Layer::Apk,
                                crate::manifest::Severity::Medium,
                                format!(
                                    "{lib_path}: .dynsym declared {declared} entries; parser capped at {parsed} (resource-amplification guard)"
                                ),
                            )
                            .with_cwe(770),
                        );
                    }
                    crate::elf::ElfAnomalyKind::SectionStringsOverflow { section, parsed } => {
                        findings.push(
                            crate::manifest::Finding::new(
                                "ELF_SECTION_STRINGS_OVERFLOW",
                                droidsaw_common::Layer::Apk,
                                crate::manifest::Severity::Medium,
                                format!(
                                    "{lib_path}: {section} extraction stopped at {parsed} strings (resource-amplification guard; declared section content exceeded cap)"
                                ),
                            )
                            .with_cwe(770),
                        );
                    }
                    crate::elf::ElfAnomalyKind::LossySectionName { name_offset } => {
                        // A non-UTF-8 section name is attacker-shaped input: lossy
                        // substitution can make a crafted name appear to match or
                        // not-match ".debug_*" and other classification gates,
                        // silently corrupting droidsaw's security classification
                        // while apksigner/readelf see different bytes. The section
                        // is still processed with the substituted name; this finding
                        // flags that the result cannot be fully trusted.
                        findings.push(
                            crate::manifest::Finding::new(
                                "APK_ELF_LOSSY_SECTION_NAME",
                                droidsaw_common::Layer::Apk,
                                crate::manifest::Severity::Medium,
                                format!(
                                    "{lib_path}: ELF section name at string-table offset {name_offset} contains non-UTF-8 bytes; lossy substitution applied. Section classification (.debug_* detection, etc.) may be incorrect."
                                ),
                            )
                            .with_cwe(116),
                        );
                    }
                }
            }
        }

        findings
    }
}
