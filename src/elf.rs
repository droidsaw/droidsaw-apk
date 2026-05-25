//! Minimal ELF parser to extract JNI exports, .init_array entries, anomalies, and read-only
//! section strings (.rodata + .dynstr) from .so files.

use std::collections::HashSet;

/// Cap on `.init_array` constructor pointer slots walked. Real Android shared
/// libraries have well under 100 entries; cap is set generously to absorb
/// outliers while preventing the 1 GiB-per-512 MiB-input amplification an
/// attacker can drive by declaring `sh_size = 512 MiB` on `.init_array` with
/// `ptr_size = 4`. On cap-hit the loop stops and an
/// [`ElfAnomalyKind::InitArrayOverflow`] is pushed.
pub const MAX_ELF_INIT_ARRAY_ENTRIES: usize = 1024;

/// Cap on `.dynsym` entries walked. libc.so itself ships ~4,000 dynsyms; 64 K
/// is a 16× headroom over any realistic library. Without this cap, a malformed
/// ELF declaring `dynsym_size = 512 MiB` with `dynsym_entsize = 8` would walk
/// 64M iterations. On cap-hit the loop stops and an
/// [`ElfAnomalyKind::DynsymOverflow`] is pushed.
pub const MAX_ELF_DYNSYMS: usize = 65_536;

/// Cap on the number of strings emitted from a single ELF section (`.dynstr`
/// or `.rodata`) by `extract_section_strings`. Each [`ElfString`] carries a
/// `String` value plus offset metadata; without a count cap, a 512 MiB section
/// densely packed with short null-terminated runs amplifies to many GB of
/// `Vec<ElfString>`. On cap-hit emission stops and an
/// [`ElfAnomalyKind::SectionStringsOverflow`] is pushed naming the section.
pub const MAX_ELF_SECTION_STRINGS: usize = 65_536;

/// Anomalies surfaced during ELF parse. Each variant marks a parser-side cap
/// hit; severity classification + Finding emission happen in the apk audit
/// layer (`Apk::audit_elf_anomalies`).
#[derive(Debug, Clone, serde::Serialize)]
#[serde(tag = "kind")]
pub enum ElfAnomalyKind {
    /// `.init_array` declared more constructor slots than
    /// [`MAX_ELF_INIT_ARRAY_ENTRIES`].
    InitArrayOverflow {
        /// Slot count derived from `init_array_size / ptr_size`.
        declared: u64,
        /// Slots actually walked (saturated to the cap).
        parsed: u64,
    },
    /// `.dynsym` declared more entries than [`MAX_ELF_DYNSYMS`].
    DynsymOverflow {
        /// Entry count derived from `dynsym_size / dynsym_entsize`.
        declared: u64,
        /// Entries actually walked (saturated to the cap).
        parsed: u64,
    },
    /// Section-string extraction hit [`MAX_ELF_SECTION_STRINGS`] before the
    /// section bytes were exhausted.
    SectionStringsOverflow {
        /// Static section label (e.g. `".dynstr"`, `".rodata"`).
        section: &'static str,
        /// Number of strings emitted before the cap was reached (equals
        /// [`MAX_ELF_SECTION_STRINGS`]).
        parsed: u64,
    },
    /// An ELF section name contained non-UTF-8 bytes; the name was lossy-decoded
    /// (U+FFFD substitution). The `starts_with(".debug_")` and other section-name
    /// checks operate on the lossy form, which can be evasion-shaped by a
    /// crafted `.so`. This anomaly fires at the **first** non-UTF-8 section name
    /// encountered; subsequent lossy names in the same ELF are not individually
    /// reported.
    LossySectionName {
        /// Raw byte offset into the section-name string table where the
        /// non-UTF-8 byte was found.
        name_offset: usize,
    },
}

/// A string extracted from a named ELF read-only section.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ElfString {
    /// Section the string was found in: `".rodata"` or `".dynstr"`.
    pub section: &'static str,
    /// Byte offset within the section (not the file) where the string starts.
    pub offset: u32,
    /// UTF-8 value; non-UTF-8 bytes are replaced with U+FFFD (replacement character).
    pub value: String,
}

/// Parsed ELF metadata for security analysis.
#[derive(Debug, Default, serde::Serialize)]
pub struct ElfInfo {
    /// Exported JNI symbols (Java_* and JNI_OnLoad)
    pub jni_exports: HashSet<String>,
    /// Number of .init_array entries (constructors that run before JNI_OnLoad)
    pub init_array_count: usize,
    /// Virtual addresses of .init_array function pointers
    pub init_array_addrs: Vec<u64>,
    /// Whether section headers are missing or stripped
    pub sections_stripped: bool,
    /// Number of section headers
    pub section_count: usize,
    /// Whether any loadable segment has RWX permissions (runtime code gen indicator)
    pub has_rwx_segment: bool,
    /// Whether a .text section exists
    pub has_text_section: bool,

    // ── D.1: .dynamic section — library dependencies and runtime paths ──
    /// DT_NEEDED entries: other shared libraries this ELF depends on
    pub needed_libraries: Vec<String>,
    /// DT_SONAME — this library's own soname (if present)
    pub soname: Option<String>,
    /// DT_RUNPATH or DT_RPATH — hardcoded library search paths
    pub runpath: Vec<String>,

    // ── D.2: .note.android.ident — NDK ABI version info ──
    /// NDK version number from .note.android.ident (0 when absent)
    pub android_ndk_version: u32,
    /// Target SDK from .note.android.ident (0 when absent)
    pub android_target_sdk: u32,

    // ── D.5: hardening flags ──
    /// Position-independent executable: ET_DYN + PT_INTERP absent for libs,
    /// or DT_FLAGS_1 contains DF_1_PIE. For shared libraries, being ET_DYN
    /// is the required form; `pie` here tracks whether PIE hardening
    /// guidance holds (true for every well-formed `.so`).
    pub is_pie: bool,
    /// Has a non-executable stack segment (PT_GNU_STACK present with PF_X=0)
    pub nx_stack: bool,
    /// Has PT_GNU_RELRO segment
    pub has_relro: bool,
    /// Has DF_BIND_NOW in DT_FLAGS — required for Full RELRO
    pub has_bind_now: bool,
    /// Has __stack_chk_fail symbol in .dynsym (stack canary)
    pub has_stack_canary: bool,
    /// Has FORTIFY_SOURCE marker symbols (__*_chk variants)
    pub has_fortify_source: bool,

    // ── D.4: dynamic relocation inventory ──
    /// Number of entries in `SHT_REL` sections (non-addend relocations,
    /// typical on 32-bit ARM / x86). Sum across all `.rel.*` sections.
    pub rel_count: usize,
    /// Number of entries in `SHT_RELA` sections (addend relocations,
    /// typical on AArch64 / x86_64). Sum across all `.rela.*` sections.
    pub rela_count: usize,
    /// Number of entries in `SHT_RELR` sections (compressed relative
    /// relocations, Android P+). Sum across all `.relr.*` sections.
    pub relr_count: usize,
    /// `DT_TEXTREL` or `DF_TEXTREL` present — the library has
    /// relocations that target the executable `.text` segment,
    /// forcing `.text` to be writable at load time. Modern Android
    /// (API 23+) refuses to load libraries with text relocations
    /// in release builds; the legitimate use case is gone, so any
    /// library shipping `DT_TEXTREL` in 2026 is either very old or
    /// a packer stub with self-modifying code.
    pub has_text_relocations: bool,

    // ── E.5: debug symbol leak indicators ──
    /// .symtab section present (non-dynamic symbol table; usually stripped in release)
    pub has_symtab: bool,
    /// Any .debug_* section present (DWARF debug info — critical leak)
    pub has_debug_sections: bool,
    /// Names of debug sections found
    pub debug_section_names: Vec<String>,

    // ── D.3: imported symbol set ──
    /// Symbols imported from other shared libraries: .dynsym entries with
    /// SHN_UNDEF section index (st_shndx == 0) and non-LOCAL binding.
    /// Required for Promon SHIELD fingerprinting (memfd_create, mmap,
    /// mprotect, __open_2) and similar import-set signatures.
    pub imported_symbols: Vec<String>,

    // ── S.1: read-only section string content ──
    /// Null-terminated strings extracted from the `.rodata` section.
    /// Strings shorter than the extraction minimum length (default 4 bytes)
    /// are excluded. Non-UTF-8 bytes are replaced with U+FFFD. Populated
    /// by `extract_section_strings` during `parse_elf_inner`; empty when
    /// sections are stripped.
    pub rodata_strings: Vec<ElfString>,
    /// Null-terminated strings extracted from the `.dynstr` section.
    /// This is the ELF dynamic string table; every entry is already a
    /// null-terminated symbol/library name. Strings shorter than the
    /// extraction minimum (default 4 bytes) are excluded.
    pub dynstr_strings: Vec<ElfString>,

    /// Parser-side anomalies observed during ELF metadata extraction.
    /// Currently only used for resource-amplification cap hits
    /// (`.init_array`, `.dynsym`, `.dynstr`/`.rodata` string extraction).
    pub elf_anomalies: Vec<ElfAnomalyKind>,
}

/// Extract all exported JNI symbols from an ELF (.so) file.
pub fn extract_jni_exports(data: &[u8]) -> crate::error::Result<HashSet<String>> {
    Ok(parse_elf(data)?.jni_exports)
}

/// Full ELF parse for security analysis.
#[must_use = "parse result carries ELF security metadata; check for errors"]
pub fn parse_elf(data: &[u8]) -> crate::error::Result<ElfInfo> {
    parse_elf_inner(data).map_err(|source| crate::error::ApkError::ParseFailed {
        layer: crate::error::ParseLayer::Elf,
        source,
    })
}

fn parse_elf_inner(data: &[u8]) -> anyhow::Result<ElfInfo> {
    let Some(prefix) = data.get(..64) else {
        anyhow::bail!("ELF too short");
    };

    // ELF Magic
    if prefix.get(..4) != Some(b"\x7fELF") {
        anyhow::bail!("Invalid ELF magic");
    }

    let is_64 = prefix.get(4).copied() == Some(2);
    let is_le = prefix.get(5).copied() == Some(1);
    if !is_le {
        anyhow::bail!("Big-endian ELF not supported");
    }

    let mut info = ElfInfo::default();

    // ELF type at offset 0x10: 2 = ET_EXEC, 3 = ET_DYN. Shared libraries
    // are always ET_DYN; for libraries this is both a correctness check
    // and the PIE marker.
    let e_type = u16_le(data, 0x10)?;
    info.is_pie = e_type == 3; // ET_DYN

    // Program headers (for RWX segment, PT_GNU_STACK, PT_GNU_RELRO)
    #[allow(
        clippy::as_conversions,
        clippy::cast_possible_truncation,
        reason = "PROOF: ELF u64 file-offset cast to usize is bounded by slice_at downstream — a 32-bit-host truncation produces an out-of-range offset that slice_at rejects with InvalidOffset; no UB, fail-closed."
    )]
    let ph_off = if is_64 {
        u64_le(data, 32)? as usize
    } else {
        u32_le(data, 28)? as usize
    };
    let ph_num = usize::from(u16_le(data, if is_64 { 56 } else { 44 })?);
    let ph_size = usize::from(u16_le(data, if is_64 { 54 } else { 42 })?);

    // Guard: e_phentsize == 0 with e_phnum > 0 is malformed; no valid
    // program-header entry can be zero bytes. Skip the walk entirely rather
    // than propagating a confusing EncodingError from the inner u32_le reads.
    if ph_size == 0 && ph_num > 0 {
        anyhow::bail!("elf: e_phentsize is 0 with {} program headers — malformed ELF", ph_num);
    }

    // NX stack defaults to ON unless a PT_GNU_STACK segment with PF_X flag
    // explicitly asks for executable stack. If no PT_GNU_STACK is present,
    // Android's linker defaults to NX anyway, so treat absence as NX.
    info.nx_stack = true;

    for i in 0..ph_num {
        let Some(stride) = i.checked_mul(ph_size) else {
            anyhow::bail!("elf: arithmetic overflow at program-header stride (i * ph_size)");
        };
        let Some(off) = ph_off.checked_add(stride) else {
            anyhow::bail!("elf: arithmetic overflow at program-header offset (ph_off + stride)");
        };
        let Ok(chunk) = crate::guard::slice_at(
            data,
            off,
            ph_size,
            crate::error::ParseLayer::Elf,
            "elf program header",
        ) else {
            break;
        };

        let p_type = u32_le(chunk, 0)?;
        let p_flags = if is_64 {
            u32_le(chunk, 4)?
        } else {
            u32_le(chunk, 24)?
        };

        match p_type {
            // PT_LOAD — check RWX (PF_X=1, PF_W=2, PF_R=4 — RWX = 7).
            1 if p_flags & 7 == 7 => info.has_rwx_segment = true,
            1 => {}
            // PT_GNU_STACK — if PF_X is set, stack is executable (bad).
            0x6474_e551 if p_flags & 1 != 0 => info.nx_stack = false,
            0x6474_e551 => {}
            // PT_GNU_EH_FRAME — informational; no flag fold.
            0x6474_e550 => {}
            // PT_GNU_RELRO
            0x6474_e552 => info.has_relro = true,
            _ => {}
        }
    }

    // Section headers
    #[allow(
        clippy::as_conversions,
        clippy::cast_possible_truncation,
        reason = "PROOF: ELF u64 file-offset cast to usize is bounded by slice_at downstream — a 32-bit-host truncation produces an out-of-range offset that slice_at rejects with InvalidOffset; no UB, fail-closed."
    )]
    let sh_off = if is_64 {
        u64_le(data, 40)? as usize
    } else {
        u32_le(data, 32)? as usize
    };
    let sh_num = usize::from(u16_le(data, if is_64 { 60 } else { 48 })?);
    let sh_size = usize::from(u16_le(data, if is_64 { 58 } else { 46 })?);
    let sh_str_idx = usize::from(u16_le(data, if is_64 { 62 } else { 50 })?);

    info.section_count = sh_num;
    info.sections_stripped = sh_num == 0 || sh_off == 0;

    if info.sections_stripped {
        return Ok(info);
    }

    // Guard: e_shentsize == 0 with sh_num > 0 is malformed; no valid
    // section-header entry can be zero bytes. Skip the section walk rather
    // than propagating confusing inner errors on zero-length reads.
    if sh_size == 0 {
        anyhow::bail!("elf: e_shentsize is 0 with {} section headers — malformed ELF", sh_num);
    }

    // Section header string table
    let sh_str_off = if sh_str_idx < sh_num {
        let Some(str_stride) = sh_str_idx.checked_mul(sh_size) else {
            anyhow::bail!(
                "elf: arithmetic overflow at section-header-string stride (sh_str_idx * sh_size)"
            );
        };
        let Some(idx_off) = sh_off.checked_add(str_stride) else {
            anyhow::bail!(
                "elf: arithmetic overflow at section-header-string offset (sh_off + stride)"
            );
        };
        #[allow(
            clippy::as_conversions,
            clippy::cast_possible_truncation,
            reason = "PROOF: ELF u64 file-offset cast to usize is bounded by slice_at downstream — a 32-bit-host truncation produces an out-of-range offset that slice_at rejects with InvalidOffset; no UB, fail-closed."
        )]
        match crate::guard::slice_at(
            data,
            idx_off,
            sh_size,
            crate::error::ParseLayer::Elf,
            "elf section-header string-table entry",
        ) {
            Ok(idx_chunk) => {
                if is_64 {
                    u64_le(idx_chunk, 24)? as usize
                } else {
                    u32_le(idx_chunk, 16)? as usize
                }
            }
            Err(_) => 0,
        }
    } else {
        0
    };

    // Find relevant sections
    let mut dynsym_off = 0usize;
    let mut dynsym_size = 0usize;
    let mut dynsym_entsize = 0usize;
    let mut dynstr_off = 0usize;
    let mut dynstr_size = 0usize;
    // .rodata — read-only data section; scanned for null-terminated strings (S.1)
    let mut rodata_off = 0usize;
    let mut rodata_size = 0usize;
    let mut init_array_off = 0usize;
    let mut init_array_size = 0usize;
    // .dynamic section offset + size + entsize (for D.1)
    let mut dynamic_off = 0usize;
    let mut dynamic_size = 0usize;
    let mut dynamic_entsize = 0usize;
    // .note.android.ident section offset + size (for D.2)
    let mut android_note_off = 0usize;
    let mut android_note_size = 0usize;

    #[allow(
        clippy::as_conversions,
        clippy::cast_possible_truncation,
        reason = "PROOF: ELF u64 section-header fields (sh_offset/sh_size/sh_entsize) cast to usize are bounded by slice_at downstream — a 32-bit-host truncation produces an out-of-range offset that slice_at rejects with InvalidOffset; no UB, fail-closed."
    )]
    for i in 0..sh_num {
        let Some(stride) = i.checked_mul(sh_size) else {
            anyhow::bail!("elf: arithmetic overflow at section-header stride (i * sh_size)");
        };
        let Some(off) = sh_off.checked_add(stride) else {
            anyhow::bail!("elf: arithmetic overflow at section-header offset (sh_off + stride)");
        };
        let Ok(chunk) = crate::guard::slice_at(
            data,
            off,
            sh_size,
            crate::error::ParseLayer::Elf,
            "elf section header",
        ) else {
            break;
        };

        let name_idx = u32_le(chunk, 0)? as usize;
        let name = if sh_str_off > 0 {
            let Some(name_off) = sh_str_off.checked_add(name_idx) else {
                anyhow::bail!(
                    "elf: arithmetic overflow at section-name offset (sh_str_off + name_idx)"
                );
            };
            let (decoded, lossy) = get_elf_string(data, name_off);
            // A non-UTF-8 section name is attacker-shaped input: the lossy
            // substitution can make a crafted name appear to start with
            // ".debug_" or any other prefix we gate on. Emit one anomaly
            // per ELF (first hit) so the audit layer can surface a finding.
            if lossy && !info.elf_anomalies.iter().any(|a| matches!(a, ElfAnomalyKind::LossySectionName { .. })) {
                info.elf_anomalies.push(ElfAnomalyKind::LossySectionName {
                    name_offset: name_off,
                });
            }
            decoded
        } else {
            String::new()
        };
        let sh_type = u32_le(chunk, 4)?;

        if name == ".text" {
            info.has_text_section = true;
        }

        // E.5: any debug section or non-dynamic symbol table present?
        // Debug sections come in DWARF (.debug_info, .debug_line, ...) and
        // stabs (.stab, .stabstr) varieties; catch both.
        if name.starts_with(".debug_")
            || name == ".stab"
            || name == ".stabstr"
            || name == ".zdebug_info"
        {
            info.has_debug_sections = true;
            info.debug_section_names.push(name.clone());
        }
        if sh_type == 2 {
            // SHT_SYMTAB (non-dynamic symbol table)
            info.has_symtab = true;
        }

        // D.2: Android NDK ident note lives in its own section
        if name == ".note.android.ident" {
            android_note_off = if is_64 {
                u64_le(chunk, 24)? as usize
            } else {
                u32_le(chunk, 16)? as usize
            };
            android_note_size = if is_64 {
                u64_le(chunk, 32)? as usize
            } else {
                u32_le(chunk, 20)? as usize
            };
        }

        // D.1: .dynamic section for DT_NEEDED / DT_SONAME / DT_RUNPATH
        if sh_type == 6 {
            // SHT_DYNAMIC
            dynamic_off = if is_64 {
                u64_le(chunk, 24)? as usize
            } else {
                u32_le(chunk, 16)? as usize
            };
            dynamic_size = if is_64 {
                u64_le(chunk, 32)? as usize
            } else {
                u32_le(chunk, 20)? as usize
            };
            dynamic_entsize = if is_64 {
                u64_le(chunk, 56)? as usize
            } else {
                u32_le(chunk, 36)? as usize
            };
        }

        // D.4: dynamic relocation inventory. Section-header-based
        // counting is cheaper than walking each REL entry and
        // produces the same totals. Entry sizes come from sh_entsize
        // (offset 56 on 64-bit, 36 on 32-bit).
        if sh_type == 9 || sh_type == 4 || sh_type == 19 {
            let sec_size = if is_64 {
                u64_le(chunk, 32)? as usize
            } else {
                u32_le(chunk, 20)? as usize
            };
            let ent = if is_64 {
                u64_le(chunk, 56)? as usize
            } else {
                u32_le(chunk, 36)? as usize
            };
            // checked_div returns None on ent == 0; relocation count is 0 in that case.
            // DISPLAY-ONLY: relocation inventory counters; saturating sums cap at
            // usize::MAX rather than panicking on a pathologically large rel/rela/relr section.
            if let Some(n) = sec_size.checked_div(ent) {
                match sh_type {
                    9 => info.rel_count = info.rel_count.saturating_add(n), // SHT_REL
                    4 => info.rela_count = info.rela_count.saturating_add(n), // SHT_RELA
                    19 => info.relr_count = info.relr_count.saturating_add(n), // SHT_RELR (Android P+)
                    _ => {}
                }
            }
        }

        if sh_type == 11 {
            // SHT_DYNSYM
            dynsym_off = if is_64 {
                u64_le(chunk, 24)? as usize
            } else {
                u32_le(chunk, 16)? as usize
            };
            dynsym_size = if is_64 {
                u64_le(chunk, 32)? as usize
            } else {
                u32_le(chunk, 20)? as usize
            };
            dynsym_entsize = if is_64 {
                u64_le(chunk, 56)? as usize
            } else {
                u32_le(chunk, 36)? as usize
            };
        } else if name == ".dynstr" {
            dynstr_off = if is_64 {
                u64_le(chunk, 24)? as usize
            } else {
                u32_le(chunk, 16)? as usize
            };
            dynstr_size = if is_64 {
                u64_le(chunk, 32)? as usize
            } else {
                u32_le(chunk, 20)? as usize
            };
        } else if name == ".rodata" {
            // S.1: read-only data section — scan for null-terminated strings
            rodata_off = if is_64 {
                u64_le(chunk, 24)? as usize
            } else {
                u32_le(chunk, 16)? as usize
            };
            rodata_size = if is_64 {
                u64_le(chunk, 32)? as usize
            } else {
                u32_le(chunk, 20)? as usize
            };
        } else if name == ".init_array" {
            init_array_off = if is_64 {
                u64_le(chunk, 24)? as usize
            } else {
                u32_le(chunk, 16)? as usize
            };
            init_array_size = if is_64 {
                u64_le(chunk, 32)? as usize
            } else {
                u32_le(chunk, 20)? as usize
            };
        }
    }

    // Parse .init_array
    if init_array_off > 0 && init_array_size > 0 {
        let ptr_size = if is_64 { 8 } else { 4 };
        // Total slots in the section (header-derived; may include null/sentinel
        // entries). Used as the loop bound; `init_array_count` is set below to
        // the number of non-null constructors actually pushed.
        #[allow(clippy::arithmetic_side_effects, reason = "`ptr_size` is the constant 8 or 4 in scope; div is total.")]
        let declared_slots = init_array_size / ptr_size;
        // Cap loop iterations at MAX_ELF_INIT_ARRAY_ENTRIES to prevent
        // attacker-controlled amplification: a 512 MiB `.init_array`
        // declaration with `ptr_size = 4` yields 128M slots × 8-byte
        // Vec<u64> = ~1 GiB without this cap.
        let total_slots = declared_slots.min(MAX_ELF_INIT_ARRAY_ENTRIES);
        if declared_slots > MAX_ELF_INIT_ARRAY_ENTRIES {
            info.elf_anomalies.push(ElfAnomalyKind::InitArrayOverflow {
                #[allow(clippy::as_conversions, reason = "PROOF: usize→u64 widen, lossless on all platforms (u64 ≥ usize on every Rust target).")]
                declared: declared_slots as u64,
                #[allow(clippy::as_conversions, reason = "PROOF: usize→u64 widen, lossless on all platforms (u64 ≥ usize on every Rust target).")]
                parsed: total_slots as u64,
            });
        }
        let mut pos = init_array_off;
        for _ in 0..total_slots {
            let Ok(chunk) = crate::guard::slice_at(
                data,
                pos,
                ptr_size,
                crate::error::ParseLayer::Elf,
                "elf .init_array entry",
            ) else {
                break;
            };
            let addr = if is_64 {
                u64_le(chunk, 0)?
            } else {
                u64::from(u32_le(chunk, 0)?)
            };
            // Skip null entries and sentinel values; they are not constructors.
            if addr != 0 && addr != u64::MAX && addr != u64::from(u32::MAX) {
                info.init_array_addrs.push(addr);
            }
            // PROOF: `slice_at(data, pos, ptr_size, ..)` above succeeded,
            #[allow(clippy::arithmetic_side_effects, reason = "`slice_at(data, pos, ptr_size, ..)` above succeeded, so `pos + ptr_size ≤ data.len() ≤ isize::MAX`. The next iteration's slice_at will short-circuit the loop on OOB.")]
            {
                pos += ptr_size;
            }
        }
        // `init_array_count` is the number of non-null constructor pointers
        // actually found — consistent with `init_array_addrs.len()` and
        // satisfying the fuzz harness Invariant 2.
        info.init_array_count = info.init_array_addrs.len();
    }

    // Parse dynamic symbol table
    if dynsym_off > 0 && dynstr_off > 0 && dynsym_entsize > 0 {
        // ELF symbol entry layout:
        //   ELF64 Elf64_Sym (24 bytes):
        //     st_name(u32,4) + st_info(u8,1) + st_other(u8,1) + st_shndx(u16,2) + ...
        //   ELF32 Elf32_Sym (16 bytes):
        //     st_name(u32,4) + st_value(u32,4) + st_size(u32,4) + st_info(u8,1) + st_other(u8,1) + st_shndx(u16,2)
        // Offsets of fields within the entry:
        //   st_info:  byte 4  (ELF64) / byte 12 (ELF32)
        //   st_shndx: byte 6  (ELF64) / byte 14 (ELF32) — u16
        // For st_shndx to be valid the entsize must be at least 8 (ELF64) or 16 (ELF32).
        let st_info_off = if is_64 { 4usize } else { 12usize };
        let st_shndx_off = if is_64 { 6usize } else { 14usize };
        // Minimum entry size that includes st_shndx. Malformed ELFs with a
        // smaller entsize fall back to name-only mode: we still collect JNI
        // exports + D.5 markers, but skip the import-set classification.
        let min_for_shndx = if is_64 { 8usize } else { 16usize };

        // PROOF: `dynsym_entsize > 0` is the immediately preceding guard.
        #[allow(clippy::arithmetic_side_effects, reason = "`dynsym_entsize > 0` is the immediately preceding guard.")]
        let declared_syms = dynsym_size / dynsym_entsize;
        // Cap walked dynsyms at MAX_ELF_DYNSYMS to prevent attacker-controlled
        // amplification: a 512 MiB `.dynsym` with `dynsym_entsize = 8` yields
        // 64M iterations without this cap, each potentially pushing to
        // `imported_symbols` / `jni_exports`.
        let num_syms = declared_syms.min(MAX_ELF_DYNSYMS);
        if declared_syms > MAX_ELF_DYNSYMS {
            info.elf_anomalies.push(ElfAnomalyKind::DynsymOverflow {
                #[allow(clippy::as_conversions, reason = "PROOF: usize→u64 widen, lossless on all platforms (u64 ≥ usize on every Rust target).")]
                declared: declared_syms as u64,
                #[allow(clippy::as_conversions, reason = "PROOF: usize→u64 widen, lossless on all platforms (u64 ≥ usize on every Rust target).")]
                parsed: num_syms as u64,
            });
        }
        for i in 0..num_syms {
            // Stride math: `i * dynsym_entsize` overflows when num_syms is
            // attacker-derived from a malformed ELF. Break on overflow.
            let Some(stride) = i.checked_mul(dynsym_entsize) else {
                break;
            };
            let Some(sym_off) = dynsym_off.checked_add(stride) else {
                break;
            };
            let Ok(sym_chunk) = crate::guard::slice_at(
                data,
                sym_off,
                dynsym_entsize,
                crate::error::ParseLayer::Elf,
                "elf .dynsym entry",
            ) else {
                break;
            };
            #[allow(clippy::as_conversions, reason = "PROOF: u32→usize widen, lossless on all supported 32-bit+ platforms; name_idx is a .dynstr table offset fed into dynstr_off.checked_add which bounds-checks the result before any slice access.")]
            let name_idx = u32_le(sym_chunk, 0)? as usize;
            if name_idx == 0 {
                continue;
            }

            // dynstr_off + name_idx adds two attacker-controlled offsets;
            // bail on overflow so get_elf_string never sees a wrapped index.
            let Some(name_off) = dynstr_off.checked_add(name_idx) else {
                continue;
            };
            let (sym_name, _) = get_elf_string(data, name_off);

            // D.3: st_shndx == SHN_UNDEF (0) marks an imported (undefined)
            // symbol. Only collect non-LOCAL bindings (st_info >> 4 != 0);
            // LOCAL undefined symbols are not externally visible.
            // Guard: only attempt classification when entsize covers st_shndx.
            if dynsym_entsize >= min_for_shndx {
                let st_info = sym_chunk.get(st_info_off).copied().unwrap_or(0);
                let binding = st_info >> 4; // STB_LOCAL=0, STB_GLOBAL=1, STB_WEAK=2
                // u16_le reads two bytes at st_shndx_off within sym_chunk.
                // sym_chunk.len() == dynsym_entsize >= min_for_shndx, so
                // st_shndx_off + 2 <= min_for_shndx <= sym_chunk.len() holds.
                let st_shndx = u16_le(sym_chunk, st_shndx_off).unwrap_or(u16::MAX);
                if st_shndx == 0 && binding != 0 && !sym_name.is_empty() {
                    info.imported_symbols.push(sym_name.clone());
                }
            }

            if sym_name.starts_with("Java_") || sym_name == "JNI_OnLoad" {
                info.jni_exports.insert(sym_name.clone());
            }

            // D.5 stack canary detection: presence of __stack_chk_fail in
            // .dynsym means the library was built with -fstack-protector.
            if sym_name == "__stack_chk_fail" {
                info.has_stack_canary = true;
            }
            // D.5 FORTIFY_SOURCE: any __*_chk variant (__memcpy_chk,
            // __strcpy_chk, __read_chk, __snprintf_chk, …). We look for
            // any dynamic symbol ending in "_chk" to avoid chasing the
            // full list of fortified stdlib functions.
            if sym_name.ends_with("_chk") && sym_name.starts_with("__") {
                info.has_fortify_source = true;
            }
        }
    }

    // D.1 / D.4: parse .dynamic section for DT_NEEDED / DT_SONAME /
    // DT_RUNPATH / DT_FLAGS / DT_TEXTREL. Intentionally runs even
    // when `dynstr_off == 0` so D.4's DT_TEXTREL detection still
    // fires on hand-rolled / stripped libraries with no string
    // table; the string-resolving branches below guard themselves.
    if dynamic_off > 0 && dynamic_entsize > 0 {
        parse_dynamic_section(
            data,
            dynamic_off,
            dynamic_size,
            dynamic_entsize,
            dynstr_off,
            is_64,
            &mut info,
        );
    }

    // D.2: parse .note.android.ident for NDK version + target SDK
    if android_note_off > 0 && android_note_size >= 24 {
        parse_android_ident_note(data, android_note_off, android_note_size, &mut info);
    }

    // S.1: extract null-terminated strings from .rodata and .dynstr.
    // Default minimum length is 4 bytes (matches Unix `strings` convention).
    const DEFAULT_MIN_STRING_LEN: usize = 4;
    if rodata_off > 0 && rodata_size > 0 {
        let (strings, truncated) = extract_section_strings(
            data,
            rodata_off,
            rodata_size,
            ".rodata",
            DEFAULT_MIN_STRING_LEN,
            MAX_ELF_SECTION_STRINGS,
        );
        if truncated {
            info.elf_anomalies
                .push(ElfAnomalyKind::SectionStringsOverflow {
                    section: ".rodata",
                    #[allow(clippy::as_conversions, reason = "PROOF: usize→u64 widen, lossless on all platforms (u64 ≥ usize on every Rust target); strings.len() is bounded by MAX_ELF_SECTION_STRINGS.")]
                    parsed: strings.len() as u64,
                });
        }
        info.rodata_strings = strings;
    }
    if dynstr_off > 0 && dynstr_size > 0 {
        let (strings, truncated) = extract_section_strings(
            data,
            dynstr_off,
            dynstr_size,
            ".dynstr",
            DEFAULT_MIN_STRING_LEN,
            MAX_ELF_SECTION_STRINGS,
        );
        if truncated {
            info.elf_anomalies
                .push(ElfAnomalyKind::SectionStringsOverflow {
                    section: ".dynstr",
                    #[allow(clippy::as_conversions, reason = "PROOF: usize→u64 widen, lossless on all platforms (u64 ≥ usize on every Rust target); strings.len() is bounded by MAX_ELF_SECTION_STRINGS.")]
                    parsed: strings.len() as u64,
                });
        }
        info.dynstr_strings = strings;
    }

    droidsaw_common::diag::stage_dump("elf", &info);
    Ok(info)
}

/// Scan a section's raw bytes for null-terminated strings of at least `min_len` bytes.
///
/// This is a straight linear scan that walks each byte position looking for
/// runs of non-null bytes terminated by a null byte. When a run's length
/// meets `min_len`, it is decoded as UTF-8 (replacement character for invalid
/// sequences) and emitted as an [`ElfString`].
///
/// All offset arithmetic is bounds-checked via `checked_add`; the function
/// returns early on any malformed section reference and never panics.
///
/// Returns `(strings, truncated)`. `truncated` is `true` iff `max_strings`
/// was reached before the section was exhausted — the caller should attribute
/// an [`ElfAnomalyKind::SectionStringsOverflow`] in that case.
///
/// # Arguments
/// - `data` — full ELF file bytes
/// - `sec_off` — byte offset in `data` where the section starts
/// - `sec_size` — size of the section in bytes
/// - `section` — static section name (e.g. `".rodata"`, `".dynstr"`)
/// - `min_len` — minimum number of bytes a string must span (exclusive of
///   the null terminator) to be included in the output
/// - `max_strings` — cap on the number of [`ElfString`] entries emitted;
///   bounds the resource-amplification surface where a 512 MiB section
///   densely packed with short runs would otherwise materialize many GB of
///   `String` allocations
fn extract_section_strings(
    data: &[u8],
    sec_off: usize,
    sec_size: usize,
    section: &'static str,
    min_len: usize,
    max_strings: usize,
) -> (Vec<ElfString>, bool) {
    // Clamp section bounds to actual data length; malformed section headers
    // that extend beyond the file are silently truncated rather than errored.
    let Some(sec_end) = sec_off.checked_add(sec_size) else {
        return (Vec::new(), false);
    };
    let sec_end = sec_end.min(data.len());
    let Some(sec_bytes) = data.get(sec_off..sec_end) else {
        return (Vec::new(), false);
    };

    // Cap at max_strings (caller-supplied bound) and sec_bytes.len() (each
    // emitted ElfString needs at least one byte). Either side is enough on
    // its own; the .min() keeps the initial allocation defensible against
    // adversarial sec_bytes that defeats one bound but not the other.
    let mut result: Vec<ElfString> = Vec::with_capacity(max_strings.min(sec_bytes.len()));
    let mut truncated = false;
    // `run_start`: byte offset within the section where the current
    // non-null run began. `None` means we're in a null gap.
    let mut run_start: Option<usize> = None;

    for (i, &byte) in sec_bytes.iter().enumerate() {
        if byte == 0 {
            // Null terminator: close any open run.
            if let Some(start) = run_start.take() {
                // `i - start` is safe: `start < i` is invariant (run_start is set
                // only on non-null bytes, and we only reach here when byte == 0).
                // PROOF: `start` was set at some `j < i` in a previous iteration;
                // `i > start` holds since the null byte is at position `i > j`.
                #[allow(clippy::arithmetic_side_effects, reason = "`start` was set at some `j < i` in a previous iteration; `i > start` holds since the null byte is at position `i > j`.")]
                let len = i - start;
                if len >= min_len {
                    if result.len() >= max_strings {
                        // Cap hit: stop emitting and signal truncation.
                        // Walking the remaining bytes is wasted work and
                        // keeps the section-end loop alive against
                        // attacker-controlled sec_size; bail immediately.
                        truncated = true;
                        break;
                    }
                    // `sec_bytes[start..i]` is within bounds: both indices were
                    // derived from the same iterator over `sec_bytes`.
                    let value = String::from_utf8_lossy(
                        sec_bytes.get(start..i).unwrap_or(&[]),
                    )
                    .into_owned();
                    // PROOF: `start` is a byte-offset within `sec_bytes`, which is
                    // `data.get(sec_off..sec_end)` (line 803). `sec_bytes.len()` is
                    // bounded by `data.len()`, which is itself bounded by host
                    // `usize::MAX`. The < 4 GiB case (the common case for ELF32 and
                    // for all currently-observed ELF64 sections) round-trips losslessly
                    // through `try_from`. The > 4 GiB case is reachable only on ELF64
                    // (where `sh_size` is `Elf64_Xword`/u64); saturating to `u32::MAX`
                    // surfaces an honest, bounded display-precision loss on the
                    // `ElfString.offset` field rather than wrap-truncating silently.
                    // No panic path: `unwrap_or` provides the fallback.
                    let offset = u32::try_from(start).unwrap_or(u32::MAX);
                    result.push(ElfString {
                        section,
                        offset,
                        value,
                    });
                }
            }
        } else if run_start.is_none() {
            // First non-null byte: start a new run.
            run_start = Some(i);
        }
    }
    // If the section ends without a null terminator, discard the trailing
    // partial run (it may be a struct field or binary padding, not a string).

    (result, truncated)
}

/// Parse the `.dynamic` section to extract DT_NEEDED (library dependencies),
/// DT_SONAME (own name), DT_RUNPATH / DT_RPATH (library search paths), and
/// DT_FLAGS / DT_FLAGS_1 (PIE + BIND_NOW flags).
///
/// Layout per entry: `Elf{32,64}_Dyn { d_tag, d_un }`. 32-bit entries are
/// 8 bytes (2 × u32), 64-bit entries are 16 bytes (2 × u64). Tags we care
/// about:
/// - DT_NEEDED    = 1
/// - DT_SONAME    = 14
/// - DT_RPATH     = 15 (deprecated)
/// - DT_RUNPATH   = 29
/// - DT_FLAGS     = 30  (has DF_BIND_NOW = 8)
/// - DT_FLAGS_1   = 0x6ffffffb  (has DF_1_PIE = 0x08000000, DF_1_NOW = 1)
/// - DT_NULL      = 0 (end marker)
fn parse_dynamic_section(
    data: &[u8],
    dynamic_off: usize,
    dynamic_size: usize,
    dynamic_entsize: usize,
    dynstr_off: usize,
    is_64: bool,
    info: &mut ElfInfo,
) {
    if dynamic_entsize == 0 {
        return;
    }
    // PROOF: `dynamic_entsize == 0` early-return above; div is total.
    #[allow(clippy::arithmetic_side_effects, reason = "`dynamic_entsize == 0` early-return above; div is total.")]
    let count = dynamic_size / dynamic_entsize;
    #[allow(
        clippy::as_conversions,
        clippy::cast_possible_truncation,
        reason = "PROOF: DT_NEEDED/DT_SONAME/DT_RPATH/DT_RUNPATH d_un values are .dynstr offsets bounded by the string-table size; the `val as usize` cast feeds checked_add + get_elf_string which bounds-checks via slice access. On 32-bit, a u64 > usize::MAX truncates to an out-of-range offset that get_elf_string rejects with an empty string; fail-closed."
    )]
    for i in 0..count {
        // Stride math: `i * dynamic_entsize` overflows when count is
        // attacker-derived. Break on overflow.
        let Some(stride) = i.checked_mul(dynamic_entsize) else {
            break;
        };
        let Some(off) = dynamic_off.checked_add(stride) else {
            break;
        };
        let Ok(chunk) = crate::guard::slice_at(
            data,
            off,
            dynamic_entsize,
            crate::error::ParseLayer::Elf,
            "elf .dynamic entry",
        ) else {
            break;
        };

        let tag_val = if is_64 {
            u64_le(chunk, 0).and_then(|t| u64_le(chunk, 8).map(|v| (t, v)))
        } else {
            u32_le(chunk, 0).and_then(|t| u32_le(chunk, 4).map(|v| (u64::from(t), u64::from(v))))
        };
        let Ok((tag, val)) = tag_val else {
            break;
        };

        if tag == 0 {
            break;
        } // DT_NULL — end of dynamic table

        match tag {
            1 if dynstr_off > 0 => {
                // DT_NEEDED — val is offset into .dynstr. Skip on overflow.
                if let Some(name_off) = dynstr_off.checked_add(val as usize) {
                    let (name, _) = get_elf_string(data, name_off);
                    if !name.is_empty() {
                        info.needed_libraries.push(name);
                    }
                }
            }
            14 if dynstr_off > 0 => {
                // DT_SONAME
                if let Some(name_off) = dynstr_off.checked_add(val as usize) {
                    let (name, _) = get_elf_string(data, name_off);
                    if !name.is_empty() {
                        info.soname = Some(name);
                    }
                }
            }
            15 | 29 if dynstr_off > 0 => {
                // DT_RPATH (15) or DT_RUNPATH (29). Both are colon-
                // separated path strings in .dynstr.
                if let Some(name_off) = dynstr_off.checked_add(val as usize) {
                    let (paths, _) = get_elf_string(data, name_off);
                    for p in paths.split(':').filter(|p| !p.is_empty()) {
                        info.runpath.push(p.to_string());
                    }
                }
            }
            22 => {
                // DT_TEXTREL — mere presence means the library has
                // text relocations, regardless of d_un value.
                info.has_text_relocations = true;
            }
            30 => {
                // DT_FLAGS — bit 3 (DF_BIND_NOW = 8) means eager binding,
                // bit 2 (DF_TEXTREL = 4) is the text-rel flag form.
                if val & 8 != 0 {
                    info.has_bind_now = true;
                }
                if val & 4 != 0 {
                    info.has_text_relocations = true;
                }
            }
            // DT_FLAGS_1 — bit 0 (DF_1_NOW = 1) means eager binding.
            // Bit 0x08000000 (DF_1_PIE) is the PIE marker; we already
            // set is_pie from e_type, don't unset it here.
            0x6ffffffb if val & 1 != 0 => info.has_bind_now = true,
            0x6ffffffb => {}
            _ => {}
        }
    }
}

/// Parse a `.note.android.ident` section to extract the NDK version and
/// target SDK.
///
/// Format (per Android NDK):
///   Elf_Note {
///     n_namesz = 8            // u32 (len of "Android\0")
///     n_descsz = 4 or larger  // u32
///     n_type   = 1            // u32 NT_VERSION
///     name     = "Android\0"  // 8 bytes, padded to 4-byte boundary
///     desc     = u32 ndk_version_number  // (plus u32 NDK version code
///                                        //  and string on newer entries)
///   }
///
/// The descriptor layout varies by NDK version. Older notes ship just one
/// u32 for target SDK. Newer ones ship { target_sdk, ndk_version, ... }.
fn parse_android_ident_note(data: &[u8], off: usize, size: usize, info: &mut ElfInfo) {
    if size < 20 {
        return;
    }
    let Ok(hdr) = crate::guard::slice_at(
        data,
        off,
        20,
        crate::error::ParseLayer::Elf,
        "elf .note.android.ident header",
    ) else {
        return;
    };

    #[allow(clippy::as_conversions, reason = "PROOF: u32→usize widen, lossless on all supported 32-bit+ platforms; n_namesz and n_descsz are ELF note header fields at fixed offsets; both are validated against data.len() before any slice access.")]
    let Ok(n_namesz) = u32_le(hdr, 0).map(|v| v as usize) else {
        return;
    };
    #[allow(clippy::as_conversions, reason = "PROOF: u32→usize widen, lossless on all supported 32-bit+ platforms; n_descsz is an ELF note header field at fixed offset; validated against data.len() before slice access via slice_at.")]
    let Ok(n_descsz) = u32_le(hdr, 4).map(|v| v as usize) else {
        return;
    };
    let Ok(_n_type) = u32_le(hdr, 8) else {
        return;
    };
    // Name starts at off + 12. n_namesz is attacker-controlled u32 cast
    // to usize; checked_add catches overflow on 32-bit before any data
    // indexing or further offset math.
    if n_namesz == 0 {
        return;
    }
    let Some(name_start) = off.checked_add(12) else {
        return;
    };
    let Some(name_end) = name_start.checked_add(n_namesz) else {
        return;
    };
    if name_end > data.len() {
        return;
    }
    // n_namesz ≥ 1 was checked above, so saturating_sub is just `n_namesz - 1`.
    let Some(name_slice_end) = name_start.checked_add(n_namesz.saturating_sub(1)) else {
        return;
    };
    let Some(name) = data.get(name_start..name_slice_end) else {
        return;
    };
    if name != b"Android" {
        return;
    }
    // Desc starts after name, padded to 4-byte boundary.
    // `(n_namesz + 3) & !3` is the standard 4-byte round-up; +3 can
    // overflow if n_namesz ≥ usize::MAX - 2 (but n_namesz < data.len()
    // here, so this never fires on real data).
    let Some(name_padded) = n_namesz.checked_add(3).map(|x| x & !3usize) else {
        return;
    };
    let Some(desc_off) = name_start.checked_add(name_padded) else {
        return;
    };
    let Ok(desc) = crate::guard::slice_at(
        data,
        desc_off,
        n_descsz,
        crate::error::ParseLayer::Elf,
        "elf .note.android.ident desc",
    ) else {
        return;
    };
    if n_descsz >= 4 {
        let Ok(v) = u32_le(desc, 0) else {
            return;
        };
        info.android_target_sdk = v;
    }
    if n_descsz >= 8 {
        let Ok(v) = u32_le(desc, 4) else {
            return;
        };
        info.android_ndk_version = v;
    }
}

/// Extract a NUL-terminated C-string from `data` starting at `start`.
///
/// Returns `(decoded, lossy)` where `lossy` is `true` when the raw bytes
/// are not valid UTF-8 and `from_utf8_lossy` substitution was required.
/// When `lossy` is true the caller should record an
/// [`ElfAnomalyKind::LossySectionName`] so that audit code can emit a
/// finding rather than silently operating on a substituted name.
fn get_elf_string(data: &[u8], start: usize) -> (String, bool) {
    let mut pos = start;
    while data.get(pos).is_some_and(|&b| b != 0) {
        // PROOF: get(pos).is_some implies pos < data.len(); plus Rust slice
        // invariant `data.len() ≤ isize::MAX` give `pos + 1 ≤ isize::MAX <
        // usize::MAX` on every target.
        #[allow(clippy::arithmetic_side_effects, reason = "get(pos).is_some implies pos < data.len(); plus Rust slice invariant `data.len() ≤ isize::MAX` give `pos + 1 ≤ isize::MAX < usize::MAX` on every target.")]
        {
            pos += 1;
        }
    }
    let raw = data.get(start..pos).unwrap_or(&[]);
    match std::str::from_utf8(raw) {
        Ok(s) => (s.to_string(), false),
        Err(_) => (String::from_utf8_lossy(raw).into_owned(), true),
    }
}

use droidsaw_common::{u16_le, u32_le, u64_le};

#[cfg(test)]
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    clippy::cast_possible_wrap,
    reason = "Test fixture synthesis: byte-encoding hand-rolled ELF structures from small literal sizes; truncation/sign are deliberately bounded by the test author's chosen constants."
)]
mod tests {
    use super::*;

    /// `get_elf_string` on clean ASCII returns `(s, false)`.
    #[test]
    fn get_elf_string_clean_utf8() {
        let data = b".debug_info\0extra";
        let (name, lossy) = get_elf_string(data, 0);
        assert_eq!(name, ".debug_info");
        assert!(!lossy);
    }

    /// `get_elf_string` on bytes containing 0xFF returns `(lossy_form, true)`.
    #[test]
    fn get_elf_string_non_utf8_returns_lossy_flag() {
        // Craft a string that starts with ".debug" then has a non-UTF-8 byte
        // then "_info\0". The lossy form replaces 0xFF with U+FFFD.
        let mut data: Vec<u8> = b".debug".to_vec();
        data.push(0xFF); // non-UTF-8 byte
        data.extend_from_slice(b"_info\0");
        let (name, lossy) = get_elf_string(&data, 0);
        assert!(lossy, "0xFF byte must set lossy flag");
        // The name contains the replacement character, so it does NOT start
        // with ".debug_" as a clean byte comparison would expect.
        assert!(
            !name.starts_with(".debug_"),
            "lossy-substituted name must not pass .debug_ prefix check with original ASCII"
        );
        // The lossy string does contain U+FFFD.
        assert!(name.contains('\u{FFFD}'), "lossy form must contain U+FFFD");
    }

    /// A crafted minimal ELF64 with a non-UTF-8 section name that would
    /// match ".debug_" after lossy substitution must:
    /// 1. Parse without error.
    /// 2. NOT set `has_debug_sections` (the raw name fails the prefix check).
    /// 3. Surface an `ElfAnomalyKind::LossySectionName` anomaly.
    #[test]
    fn parse_elf_non_utf8_section_name_emits_lossy_anomaly_and_blocks_debug_classify() {
        // Build a minimal ELF64 LE with:
        //   - 1 section header (plus the null SH at index 0)
        //   - shstrtab containing a section name that has 0xFF where '_' would
        //     be in ".debug_info" — so the raw bytes differ from ".debug_info"
        //     but the lossy substitution gives a string containing U+FFFD.
        //
        // Layout (all offsets in hex):
        //   [0x000..0x040)  ELF header (64 bytes)
        //   [0x040..0x100)  Section headers: 3 × 64 bytes
        //                     [0]: SHT_NULL
        //                     [1]: SHT_STRTAB (shstrtab, contains section names)
        //                     [2]: SHT_PROGBITS (the "debug" section)
        //   [0x100..?)      shstrtab data

        const ELF_HDR: usize = 64;
        const SH_ENT: usize = 64;
        const SH_COUNT: usize = 3; // null + shstrtab + our section

        // shstrtab: \0 .shstrtab\0 .<bad>debug_info\0
        // where <bad> is 0xFF instead of a valid byte to create a non-UTF-8 name.
        // We want the raw bytes to be: b"\0.shstrtab\0" + b"." + 0xFF + b"debug_info\0"
        let shstr_shstrtab_off: usize = 1; // ".shstrtab" at offset 1
        // Name for our crafted section starts after ".shstrtab\0" (10 bytes + 1 null + 1 for leading dot = 11)
        let shstr_crafted_off: usize = 11; // crafted name at offset 11
        let mut shstrtab: Vec<u8> = Vec::new();
        shstrtab.push(0); // null at index 0
        shstrtab.extend_from_slice(b".shstrtab\0"); // 10 bytes
        shstrtab.push(b'.'); // start of crafted name
        shstrtab.push(0xFF); // non-UTF-8 byte where _ would be
        shstrtab.extend_from_slice(b"debug_info\0"); // rest of name + NUL

        let shstrtab_off = ELF_HDR + SH_COUNT * SH_ENT;
        let shstrtab_size = shstrtab.len();
        let total_size = shstrtab_off + shstrtab_size;

        let mut elf = vec![0u8; total_size];

        // ELF magic + class + endian
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // ELFCLASS64
        elf[5] = 1; // ELFDATA2LSB
        // e_type = ET_DYN (3) at offset 0x10
        elf[0x10..0x12].copy_from_slice(&3u16.to_le_bytes());
        // e_shoff — section header offset (right after ELF header)
        elf[40..48].copy_from_slice(&(ELF_HDR as u64).to_le_bytes());
        // e_shentsize
        elf[58..60].copy_from_slice(&(SH_ENT as u16).to_le_bytes());
        // e_shnum
        elf[60..62].copy_from_slice(&(SH_COUNT as u16).to_le_bytes());
        // e_shstrndx = 1 (shstrtab is section header 1)
        elf[62..64].copy_from_slice(&1u16.to_le_bytes());

        // Section header 0: SHT_NULL (all zeros, already set)

        // Section header 1: shstrtab (SHT_STRTAB = 3)
        let sh1_off = ELF_HDR + SH_ENT;
        // sh_name = index into itself for ".shstrtab"
        elf[sh1_off..sh1_off + 4]
            .copy_from_slice(&(shstr_shstrtab_off as u32).to_le_bytes()); // sh_name
        elf[sh1_off + 4..sh1_off + 8].copy_from_slice(&3u32.to_le_bytes()); // sh_type = SHT_STRTAB
        // sh_offset (64-bit at offset 24 in SH entry for ELF64)
        elf[sh1_off + 24..sh1_off + 32]
            .copy_from_slice(&(shstrtab_off as u64).to_le_bytes());
        // sh_size (at offset 32 in ELF64 SH entry)
        elf[sh1_off + 32..sh1_off + 40]
            .copy_from_slice(&(shstrtab_size as u64).to_le_bytes());

        // Section header 2: our crafted section with non-UTF-8 name
        let sh2_off = ELF_HDR + 2 * SH_ENT;
        // sh_name = offset of crafted name in shstrtab
        elf[sh2_off..sh2_off + 4]
            .copy_from_slice(&(shstr_crafted_off as u32).to_le_bytes());
        elf[sh2_off + 4..sh2_off + 8].copy_from_slice(&1u32.to_le_bytes()); // sh_type = SHT_PROGBITS

        // Write shstrtab content
        elf[shstrtab_off..shstrtab_off + shstrtab_size].copy_from_slice(&shstrtab);

        let info = parse_elf(&elf).expect("synthetic ELF with non-UTF-8 section name must parse Ok");

        // The name contains 0xFF, not a valid ".debug_*" prefix after strict
        // UTF-8 decode — has_debug_sections must remain false.
        assert!(
            !info.has_debug_sections,
            "non-UTF-8 section name must NOT be classified as a debug section"
        );

        // The lossy anomaly must be present.
        let has_lossy_anomaly = info
            .elf_anomalies
            .iter()
            .any(|a| matches!(a, ElfAnomalyKind::LossySectionName { .. }));
        assert!(has_lossy_anomaly, "LossySectionName anomaly must be emitted");
    }
}
