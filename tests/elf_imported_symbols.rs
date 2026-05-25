//! Unit tests for `ElfInfo::imported_symbols` — the D.3 import-set field.
//!
//! Synthesises a minimal ELF64 with a `.dynstr` + `.dynsym` + `.dynamic`
//! section and asserts:
//!   - UND GLOBAL symbols appear in `imported_symbols`
//!   - Exported (non-UND) symbols do NOT appear in `imported_symbols`
//!   - `needed_libraries` is populated from DT_NEEDED
//!   - `soname` is populated from DT_SONAME
//!
//! This pins the Promon SHIELD gap fix: import-set classification requires
//! knowing whether each `.dynsym` entry is UND (st_shndx == 0, STB_GLOBAL).

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    clippy::cast_possible_wrap,
    reason = "Test fixture synthesis: byte-encoding hand-rolled wire structures from small literal sizes; truncation/sign are deliberately bounded by the test author's chosen constants."
)]

use droidsaw_apk::elf;

// ── ELF64 layout constants ────────────────────────────────────────────────

// ELF header: 64 bytes
const ELF_HDR_SIZE: usize = 64;
// ELF64 section header: 64 bytes
const SH_ENT: usize = 64;
// ELF64 symbol entry: 24 bytes
const SYM_ENT: usize = 24;
// ELF64 dynamic entry: 16 bytes
const DYN_ENT: usize = 16;

// Section indices (0-based in section header table)
const SH_SHSTRTAB_IDX: usize = 1; // shstrtab (section name strings)
const SH_DYNSTR_IDX: usize = 2; // .dynstr
const SH_DYNSYM_IDX: usize = 3; // .dynsym
const SH_DYNAMIC_IDX: usize = 4; // .dynamic
const SH_COUNT: usize = 5;

// Symbol indices in .dynsym
const SYM_IMPORT_MPROTECT: usize = 1; // mprotect — UND GLOBAL (import)
const SYM_IMPORT_MEMFD: usize = 2; // memfd_create — UND GLOBAL (import)
const SYM_EXPORT_JNI: usize = 3; // Java_Test_foo — GLOBAL, defined (export)
const SYM_LOCAL_UNDEF: usize = 4; // unnamed LOCAL UND — must NOT appear in imports
const SYM_COUNT: usize = 5;

// Dynamic entries
const DYN_NEEDED: usize = 0; // DT_NEEDED = 1
const DYN_SONAME: usize = 1; // DT_SONAME = 14
const DYN_NULL: usize = 2; // DT_NULL = 0
const DYN_COUNT: usize = 3;

/// Synthesise a minimal ELF64 LE shared library with:
/// - `.dynstr`:  `\0mprotect\0memfd_create\0Java_Test_foo\0libc.so\0libself.so\0`
/// - `.dynsym`:  null | mprotect(UND,GLOBAL) | memfd_create(UND,GLOBAL)
///   | Java_Test_foo(SHN=1,GLOBAL) | unnamed(UND,LOCAL)
/// - `.dynamic`: DT_NEEDED("libc.so") | DT_SONAME("libself.so") | DT_NULL
fn synth_elf64() -> Vec<u8> {
    // ── 1. String table content for .dynstr ──────────────────────────────
    // Layout: \0 mprotect\0 memfd_create\0 Java_Test_foo\0 libc.so\0 libself.so\0
    // Byte offsets:
    //   0: ""            (null index — unused)
    //   1: "mprotect"    (8 chars)
    //   10: "memfd_create" (12 chars)
    //   23: "Java_Test_foo" (13 chars)
    //   37: "libc.so"    (7 chars)
    //   45: "libself.so" (10 chars)
    let dynstr: &[u8] = b"\0mprotect\0memfd_create\0Java_Test_foo\0libc.so\0libself.so\0";
    let dynstr_name_mprotect: usize = 1;
    let dynstr_name_memfd: usize = 10;
    let dynstr_name_jni: usize = 23;
    let dynstr_name_libc: usize = 37;
    let dynstr_name_libself: usize = 45;

    // ── 2. shstrtab (section name strings) ───────────────────────────────
    // Layout: \0 .shstrtab\0 .dynstr\0 .dynsym\0 .dynamic\0
    let shstrtab: &[u8] = b"\0.shstrtab\0.dynstr\0.dynsym\0.dynamic\0";
    let shstr_shstrtab: usize = 1; // ".shstrtab" at 1
    let shstr_dynstr: usize = 11; // ".dynstr" at 11
    let shstr_dynsym: usize = 19; // ".dynsym" at 19
    let shstr_dynamic: usize = 27; // ".dynamic" at 27

    // ── 3. Compute section layout ─────────────────────────────────────────
    // Physical layout in the blob:
    //   [0x000, 0x040)  ELF header
    //   [0x040, 0x040 + SH_COUNT*SH_ENT)  section headers (5 × 64 = 320 bytes)
    //   after section headers: shstrtab, dynstr, dynsym, dynamic (in order)

    let sh_off: usize = ELF_HDR_SIZE;
    let sh_end: usize = sh_off + SH_COUNT * SH_ENT;

    let shstrtab_off: usize = sh_end;
    let shstrtab_size: usize = shstrtab.len();

    let dynstr_off: usize = shstrtab_off + shstrtab_size;
    let dynstr_size: usize = dynstr.len();

    let dynsym_off: usize = dynstr_off + dynstr_size;
    let dynsym_size: usize = SYM_COUNT * SYM_ENT;

    let dynamic_off: usize = dynsym_off + dynsym_size;
    let dynamic_size: usize = DYN_COUNT * DYN_ENT;

    let total: usize = dynamic_off + dynamic_size;

    let mut v = vec![0u8; total];

    // ── 4. ELF header ────────────────────────────────────────────────────
    v[0..4].copy_from_slice(b"\x7fELF");
    v[4] = 2; // EI_CLASS = ELFCLASS64
    v[5] = 1; // EI_DATA = ELFDATA2LSB
    v[6] = 1; // EI_VERSION
    // e_type at 0x10 = 3 (ET_DYN)
    v[0x10..0x12].copy_from_slice(&3_u16.to_le_bytes());
    // e_machine at 0x12 = 0xB7 (EM_AARCH64)
    v[0x12..0x14].copy_from_slice(&0xB7_u16.to_le_bytes());
    // e_version at 0x14 = 1
    v[0x14..0x18].copy_from_slice(&1_u32.to_le_bytes());
    // e_shoff at 0x28 (offset 40)
    v[0x28..0x30].copy_from_slice(&(sh_off as u64).to_le_bytes());
    // e_ehsize at 0x34 = 64
    v[0x34..0x36].copy_from_slice(&64_u16.to_le_bytes());
    // e_phentsize at 0x36 = 0, e_phnum at 0x38 = 0 (no program headers)
    // e_shentsize at 0x3A = 64
    v[0x3A..0x3C].copy_from_slice(&(SH_ENT as u16).to_le_bytes());
    // e_shnum at 0x3C = SH_COUNT
    v[0x3C..0x3E].copy_from_slice(&(SH_COUNT as u16).to_le_bytes());
    // e_shstrndx at 0x3E = SH_SHSTRTAB_IDX
    v[0x3E..0x40].copy_from_slice(&(SH_SHSTRTAB_IDX as u16).to_le_bytes());

    // ── 5. Section headers ───────────────────────────────────────────────
    // Helper: write a section header at sh_off + idx*SH_ENT
    // Fields: name_off(4) type(4) flags(8) addr(8) off(8) size(8) link(4) info(4) align(8) entsize(8)
    let write_sh = |buf: &mut Vec<u8>,
                    idx: usize,
                    name: u32,
                    sh_type: u32,
                    offset: u64,
                    size: u64,
                    link: u32,
                    info: u32,
                    entsize: u64| {
        let base = sh_off + idx * SH_ENT;
        buf[base..base + 4].copy_from_slice(&name.to_le_bytes()); // sh_name
        buf[base + 4..base + 8].copy_from_slice(&sh_type.to_le_bytes()); // sh_type
        // sh_flags at base+8 (8 bytes) — 0
        // sh_addr at base+16 (8 bytes) — 0
        buf[base + 24..base + 32].copy_from_slice(&offset.to_le_bytes()); // sh_offset
        buf[base + 32..base + 40].copy_from_slice(&size.to_le_bytes()); // sh_size
        buf[base + 40..base + 44].copy_from_slice(&link.to_le_bytes()); // sh_link
        buf[base + 44..base + 48].copy_from_slice(&info.to_le_bytes()); // sh_info
        // sh_addralign at base+48 (8 bytes) — 0
        buf[base + 56..base + 64].copy_from_slice(&entsize.to_le_bytes()); // sh_entsize
    };

    // [0] SHT_NULL (all zeros — already initialised)

    // [1] shstrtab
    write_sh(
        &mut v,
        SH_SHSTRTAB_IDX,
        shstr_shstrtab as u32,
        3, // SHT_STRTAB
        shstrtab_off as u64,
        shstrtab_size as u64,
        0,
        0,
        0,
    );

    // [2] .dynstr
    write_sh(
        &mut v,
        SH_DYNSTR_IDX,
        shstr_dynstr as u32,
        3, // SHT_STRTAB
        dynstr_off as u64,
        dynstr_size as u64,
        0,
        0,
        0,
    );

    // [3] .dynsym — link = .dynstr section index
    write_sh(
        &mut v,
        SH_DYNSYM_IDX,
        shstr_dynsym as u32,
        11,                  // SHT_DYNSYM
        dynsym_off as u64,
        dynsym_size as u64,
        SH_DYNSTR_IDX as u32, // sh_link = .dynstr
        1,                   // sh_info = number of LOCAL symbols
        SYM_ENT as u64,
    );

    // [4] .dynamic
    write_sh(
        &mut v,
        SH_DYNAMIC_IDX,
        shstr_dynamic as u32,
        6, // SHT_DYNAMIC
        dynamic_off as u64,
        dynamic_size as u64,
        SH_DYNSTR_IDX as u32,
        0,
        DYN_ENT as u64,
    );

    // ── 6. String table data ─────────────────────────────────────────────
    v[shstrtab_off..shstrtab_off + shstrtab.len()].copy_from_slice(shstrtab);
    v[dynstr_off..dynstr_off + dynstr.len()].copy_from_slice(dynstr);

    // ── 7. .dynsym entries ───────────────────────────────────────────────
    // ELF64_Sym layout (24 bytes):
    //   st_name(u32,4) + st_info(u8,1) + st_other(u8,1) + st_shndx(u16,2) +
    //   st_value(u64,8) + st_size(u64,8)
    // st_info = (binding << 4) | type; binding: LOCAL=0, GLOBAL=1, WEAK=2
    let write_sym = |buf: &mut Vec<u8>,
                     idx: usize,
                     name: u32,
                     binding: u8,
                     shndx: u16,
                     value: u64| {
        let base = dynsym_off + idx * SYM_ENT;
        buf[base..base + 4].copy_from_slice(&name.to_le_bytes()); // st_name
        buf[base + 4] = binding << 4; // st_info: (binding << 4) | type; type=STT_NOTYPE=0
        buf[base + 5] = 0; // st_other
        buf[base + 6..base + 8].copy_from_slice(&shndx.to_le_bytes()); // st_shndx
        buf[base + 8..base + 16].copy_from_slice(&value.to_le_bytes()); // st_value
        // st_size left at 0
    };

    // [0] null symbol — name=0, all zeroes (already initialised)

    // [1] mprotect — UND GLOBAL (import)
    write_sym(
        &mut v,
        SYM_IMPORT_MPROTECT,
        dynstr_name_mprotect as u32,
        1,   // STB_GLOBAL
        0,   // SHN_UNDEF
        0,
    );

    // [2] memfd_create — UND GLOBAL (import)
    write_sym(
        &mut v,
        SYM_IMPORT_MEMFD,
        dynstr_name_memfd as u32,
        1,   // STB_GLOBAL
        0,   // SHN_UNDEF
        0,
    );

    // [3] Java_Test_foo — GLOBAL, section 1 (export, NOT undefined)
    write_sym(
        &mut v,
        SYM_EXPORT_JNI,
        dynstr_name_jni as u32,
        1,   // STB_GLOBAL
        1,   // shndx != 0 → defined → export
        0x1000,
    );

    // [4] LOCAL UND — must NOT appear in imported_symbols
    // name_idx = 0 (null string) so it will be skipped by name_idx == 0 check
    // (binding = LOCAL (0), shndx = 0 — doubly excluded)
    write_sym(
        &mut v,
        SYM_LOCAL_UNDEF,
        0,   // name_idx = 0, skipped by guard
        0,   // STB_LOCAL
        0,   // SHN_UNDEF
        0,
    );

    // ── 8. .dynamic entries ──────────────────────────────────────────────
    // ELF64 Dyn: d_tag(i64,8) + d_un(u64,8)
    let write_dyn = |buf: &mut Vec<u8>, idx: usize, tag: u64, val: u64| {
        let base = dynamic_off + idx * DYN_ENT;
        buf[base..base + 8].copy_from_slice(&tag.to_le_bytes()); // d_tag
        buf[base + 8..base + 16].copy_from_slice(&val.to_le_bytes()); // d_un
    };

    // DT_NEEDED = 1, val = offset of "libc.so" in .dynstr
    write_dyn(&mut v, DYN_NEEDED, 1, dynstr_name_libc as u64);
    // DT_SONAME = 14, val = offset of "libself.so" in .dynstr
    write_dyn(&mut v, DYN_SONAME, 14, dynstr_name_libself as u64);
    // DT_NULL = 0
    write_dyn(&mut v, DYN_NULL, 0, 0);

    v
}

// ── Tests ─────────────────────────────────────────────────────────────────

#[test]
fn imported_symbols_collects_und_global_entries() {
    let elf_bytes = synth_elf64();
    let info = elf::parse_elf(&elf_bytes).expect("synth ELF must parse");

    // Both UND GLOBAL symbols must appear in imported_symbols
    assert!(
        info.imported_symbols.contains(&"mprotect".to_string()),
        "mprotect (UND GLOBAL) must appear in imported_symbols; got: {:?}",
        info.imported_symbols
    );
    assert!(
        info.imported_symbols.contains(&"memfd_create".to_string()),
        "memfd_create (UND GLOBAL) must appear in imported_symbols; got: {:?}",
        info.imported_symbols
    );
}

#[test]
fn exported_symbols_not_in_imported_symbols() {
    let elf_bytes = synth_elf64();
    let info = elf::parse_elf(&elf_bytes).expect("synth ELF must parse");

    // Java_Test_foo is an export (shndx=1, not SHN_UNDEF), must NOT appear
    assert!(
        !info.imported_symbols.contains(&"Java_Test_foo".to_string()),
        "Java_Test_foo (defined GLOBAL) must NOT be in imported_symbols; got: {:?}",
        info.imported_symbols
    );
    // It must appear in jni_exports
    assert!(
        info.jni_exports.contains("Java_Test_foo"),
        "Java_Test_foo must be in jni_exports; got: {:?}",
        info.jni_exports
    );
}

#[test]
fn needed_libraries_populated_from_dt_needed() {
    let elf_bytes = synth_elf64();
    let info = elf::parse_elf(&elf_bytes).expect("synth ELF must parse");

    assert!(
        info.needed_libraries.contains(&"libc.so".to_string()),
        "libc.so (DT_NEEDED) must appear in needed_libraries; got: {:?}",
        info.needed_libraries
    );
}

#[test]
fn soname_populated_from_dt_soname() {
    let elf_bytes = synth_elf64();
    let info = elf::parse_elf(&elf_bytes).expect("synth ELF must parse");

    assert_eq!(
        info.soname.as_deref(),
        Some("libself.so"),
        "DT_SONAME must set soname field; got: {:?}",
        info.soname
    );
}

#[test]
fn import_count_matches_und_global_syms() {
    let elf_bytes = synth_elf64();
    let info = elf::parse_elf(&elf_bytes).expect("synth ELF must parse");

    // We have exactly 2 UND GLOBAL symbols (mprotect + memfd_create).
    // The LOCAL UND (name_idx=0) is filtered by the name_idx==0 guard.
    assert_eq!(
        info.imported_symbols.len(),
        2,
        "exactly 2 UND GLOBAL symbols expected; got: {:?}",
        info.imported_symbols
    );
}
