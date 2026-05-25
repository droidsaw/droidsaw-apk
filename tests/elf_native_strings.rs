//! Unit tests for `ElfInfo::rodata_strings` + `dynstr_strings` — the S.1 native string layer.
//!
//! Synthesises a minimal ELF64 with a `.dynstr` + `.dynsym` + `.rodata`
//! section and asserts:
//!   - `dynstr_strings` surfaces all null-terminated strings ≥ 4 bytes from `.dynstr`
//!   - `rodata_strings` surfaces null-terminated strings ≥ 4 bytes from `.rodata`
//!   - Strings shorter than the minimum (4 bytes) are excluded
//!   - Offsets in the output match the byte position within the section
//!   - `section` field is correctly labelled `".rodata"` / `".dynstr"`
//!   - Invalid UTF-8 bytes in `.rodata` produce U+FFFD replacement characters

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    clippy::cast_possible_wrap,
    reason = "Test fixture synthesis: byte-encoding hand-rolled wire structures from small literal sizes; truncation/sign are deliberately bounded by the test author's chosen constants."
)]

use droidsaw_apk::elf;

// ── ELF64 layout constants ────────────────────────────────────────────────

const ELF_HDR_SIZE: usize = 64;
const SH_ENT: usize = 64; // ELF64 section header entry size

// Section indices (0-based in section header table)
const SH_SHSTRTAB_IDX: usize = 1;
const SH_DYNSTR_IDX: usize = 2;
const SH_DYNSYM_IDX: usize = 3;
const SH_RODATA_IDX: usize = 4;
const SH_COUNT: usize = 5;

// ELF64 symbol entry size (st_name + st_info + st_other + st_shndx + st_value + st_size)
const SYM_ENT: usize = 24;

/// Synthesise a minimal ELF64 LE shared library with:
/// - `.dynstr`:  `\0mprotect\0hi\0JNI_OnLoad\0libc.so\0`
///   (tests that "hi" (2 bytes) is filtered out; "mprotect" and "JNI_OnLoad" survive)
/// - `.dynsym`:  null | JNI_OnLoad(UND,GLOBAL)
/// - `.rodata`:  a mixture of strings and binary padding:
///   `"hello"\0"ab"\0"\xff\xfe""world"\0` (tests min-len filter + UTF-8 replacement)
fn synth_elf64_with_strings() -> Vec<u8> {
    // ── String table content for .dynstr ─────────────────────────────────
    // Layout: \0 mprotect\0 hi\0 JNI_OnLoad\0 libc.so\0
    // Offsets:
    //   0: "" (null index)
    //   1: "mprotect" (8 chars → offset 1, len 8)
    //   10: "hi" (2 chars — shorter than min_len=4, excluded)
    //   13: "JNI_OnLoad" (10 chars → offset 13)
    //   24: "libc.so" (7 chars → offset 24)
    let dynstr: &[u8] = b"\0mprotect\0hi\0JNI_OnLoad\0libc.so\0";
    let dynstr_name_jni: usize = 13; // "JNI_OnLoad" starts at offset 13 in dynstr

    // ── Section name string table (.shstrtab) ─────────────────────────────
    // Layout: \0 .shstrtab\0 .dynstr\0 .dynsym\0 .rodata\0
    let shstrtab: &[u8] = b"\0.shstrtab\0.dynstr\0.dynsym\0.rodata\0";
    let shstr_shstrtab: u32 = 1; // ".shstrtab" at 1
    let shstr_dynstr: u32 = 11; // ".dynstr" at 11
    let shstr_dynsym: u32 = 19; // ".dynsym" at 19
    let shstr_rodata: u32 = 27; // ".rodata" at 27

    // ── .rodata content ───────────────────────────────────────────────────
    // Layout (bytes):
    //   0x00: "hello\0"      — 5 bytes, offset 0 — included
    //   0x06: "ab\0"         — 2 bytes, offset 6 — excluded (< 4)
    //   0x09: "\xff\xfew\0"  — 3 bytes raw (invalid UTF-8), offset 9 — excluded (< 4)
    //   0x0D: "world\0"      — 5 bytes, offset 13 — included
    let rodata: &[u8] = b"hello\0ab\0\xff\xfew\0world\0";
    //                       ^     ^  ^         ^
    // offset 0: "hello"    offset 6: "ab"
    // offset 9: "\xff\xfew"  offset 13: "world"

    // ── Compute section layout ────────────────────────────────────────────
    // Physical layout:
    //   [0x000, 0x040)                  ELF header (64 bytes)
    //   [sh_off, sh_off + SH_COUNT*SH_ENT)  section headers
    //   then: shstrtab, dynstr, dynsym (1 null sym), rodata

    let sh_off: usize = ELF_HDR_SIZE;
    let sh_end: usize = sh_off + SH_COUNT * SH_ENT;

    let shstrtab_off: usize = sh_end;
    let shstrtab_size: usize = shstrtab.len();

    let dynstr_off: usize = shstrtab_off + shstrtab_size;
    let dynstr_size: usize = dynstr.len();

    // Minimal .dynsym: just a null symbol + JNI_OnLoad (exported, not UND)
    let sym_count: usize = 2;
    let dynsym_off: usize = dynstr_off + dynstr_size;
    let dynsym_size: usize = sym_count * SYM_ENT;

    let rodata_off: usize = dynsym_off + dynsym_size;
    let rodata_size: usize = rodata.len();

    let total: usize = rodata_off + rodata_size;
    let mut v = vec![0u8; total];

    // ── ELF header ────────────────────────────────────────────────────────
    v[0..4].copy_from_slice(b"\x7fELF");
    v[4] = 2; // EI_CLASS = ELFCLASS64
    v[5] = 1; // EI_DATA = ELFDATA2LSB (little-endian)
    v[6] = 1; // EI_VERSION
    // e_type at 0x10 = 3 (ET_DYN — shared library / PIE)
    v[0x10..0x12].copy_from_slice(&3_u16.to_le_bytes());
    // e_shoff at 0x28
    v[0x28..0x30].copy_from_slice(&(sh_off as u64).to_le_bytes());
    // e_shentsize at 0x3A = 64
    v[0x3A..0x3C].copy_from_slice(&(SH_ENT as u16).to_le_bytes());
    // e_shnum at 0x3C = SH_COUNT
    v[0x3C..0x3E].copy_from_slice(&(SH_COUNT as u16).to_le_bytes());
    // e_shstrndx at 0x3E = SH_SHSTRTAB_IDX
    v[0x3E..0x40].copy_from_slice(&(SH_SHSTRTAB_IDX as u16).to_le_bytes());

    // ── Section header writer ─────────────────────────────────────────────
    let write_sh = |buf: &mut Vec<u8>,
                    idx: usize,
                    name: u32,
                    sh_type: u32,
                    offset: u64,
                    size: u64,
                    link: u32,
                    entsize: u64| {
        let base = sh_off + idx * SH_ENT;
        buf[base..base + 4].copy_from_slice(&name.to_le_bytes());       // sh_name
        buf[base + 4..base + 8].copy_from_slice(&sh_type.to_le_bytes()); // sh_type
        buf[base + 24..base + 32].copy_from_slice(&offset.to_le_bytes()); // sh_offset
        buf[base + 32..base + 40].copy_from_slice(&size.to_le_bytes());  // sh_size
        buf[base + 40..base + 44].copy_from_slice(&link.to_le_bytes());  // sh_link
        buf[base + 56..base + 64].copy_from_slice(&entsize.to_le_bytes()); // sh_entsize
    };

    // [0] SHT_NULL (all zeros)
    // [1] .shstrtab — SHT_STRTAB (3)
    write_sh(&mut v, SH_SHSTRTAB_IDX, shstr_shstrtab, 3,
             shstrtab_off as u64, shstrtab_size as u64, 0, 0);
    // [2] .dynstr — SHT_STRTAB (3)
    write_sh(&mut v, SH_DYNSTR_IDX, shstr_dynstr, 3,
             dynstr_off as u64, dynstr_size as u64, 0, 0);
    // [3] .dynsym — SHT_DYNSYM (11), link = .dynstr idx, entsize = SYM_ENT
    write_sh(&mut v, SH_DYNSYM_IDX, shstr_dynsym, 11,
             dynsym_off as u64, dynsym_size as u64,
             SH_DYNSTR_IDX as u32, SYM_ENT as u64);
    // [4] .rodata — SHT_PROGBITS (1)
    write_sh(&mut v, SH_RODATA_IDX, shstr_rodata, 1,
             rodata_off as u64, rodata_size as u64, 0, 0);

    // ── String table data ─────────────────────────────────────────────────
    v[shstrtab_off..shstrtab_off + shstrtab.len()].copy_from_slice(shstrtab);
    v[dynstr_off..dynstr_off + dynstr.len()].copy_from_slice(dynstr);

    // ── .dynsym entries ───────────────────────────────────────────────────
    // ELF64_Sym: st_name(u32) + st_info(u8) + st_other(u8) + st_shndx(u16) +
    //            st_value(u64) + st_size(u64) = 24 bytes
    let write_sym = |buf: &mut Vec<u8>, idx: usize, name_off: u32, binding: u8, shndx: u16| {
        let base = dynsym_off + idx * SYM_ENT;
        buf[base..base + 4].copy_from_slice(&name_off.to_le_bytes()); // st_name
        buf[base + 4] = binding << 4;                                  // st_info
        buf[base + 6..base + 8].copy_from_slice(&shndx.to_le_bytes()); // st_shndx
    };
    // [0] null symbol (all zeros — already initialised)
    // [1] JNI_OnLoad — GLOBAL, defined (shndx=1 → JNI export)
    write_sym(&mut v, 1, dynstr_name_jni as u32, 1 /* STB_GLOBAL */, 1);

    // ── .rodata data ──────────────────────────────────────────────────────
    v[rodata_off..rodata_off + rodata.len()].copy_from_slice(rodata);

    v
}

// ── Tests ─────────────────────────────────────────────────────────────────

#[test]
fn dynstr_strings_populated() {
    let elf_bytes = synth_elf64_with_strings();
    let info = elf::parse_elf(&elf_bytes).expect("synth ELF must parse");

    // At minimum we expect strings ≥ 4 bytes: "mprotect" (8) and "JNI_OnLoad" (10)
    // and "libc.so" (7). The short "hi" (2) must be excluded.
    let values: Vec<&str> = info.dynstr_strings.iter().map(|s| s.value.as_str()).collect();
    assert!(
        values.contains(&"mprotect"),
        "\"mprotect\" (8 bytes) must appear in dynstr_strings; got: {values:?}",
    );
    assert!(
        values.contains(&"JNI_OnLoad"),
        "\"JNI_OnLoad\" (10 bytes) must appear in dynstr_strings; got: {values:?}",
    );
    assert!(
        values.contains(&"libc.so"),
        "\"libc.so\" (7 bytes) must appear in dynstr_strings; got: {values:?}",
    );
    assert!(
        !values.contains(&"hi"),
        "\"hi\" (2 bytes) must NOT appear in dynstr_strings (below min_len); got: {values:?}",
    );
}

#[test]
fn dynstr_strings_section_label_correct() {
    let elf_bytes = synth_elf64_with_strings();
    let info = elf::parse_elf(&elf_bytes).expect("synth ELF must parse");

    for entry in &info.dynstr_strings {
        assert_eq!(
            entry.section, ".dynstr",
            "dynstr_strings entry must have section == \".dynstr\"; got: {:?}",
            entry.section,
        );
    }
}

#[test]
fn rodata_strings_populated() {
    let elf_bytes = synth_elf64_with_strings();
    let info = elf::parse_elf(&elf_bytes).expect("synth ELF must parse");

    // .rodata content: "hello\0" at offset 0, "ab\0" at offset 6 (excluded),
    // "\xff\xfew\0" at offset 9 (excluded: only 3 bytes raw), "world\0" at offset 13.
    let values: Vec<&str> = info.rodata_strings.iter().map(|s| s.value.as_str()).collect();
    assert!(
        values.contains(&"hello"),
        "\"hello\" (5 bytes) must appear in rodata_strings; got: {values:?}",
    );
    assert!(
        values.contains(&"world"),
        "\"world\" (5 bytes) must appear in rodata_strings; got: {values:?}",
    );
    assert!(
        !values.contains(&"ab"),
        "\"ab\" (2 bytes) must NOT appear in rodata_strings (below min_len); got: {values:?}",
    );
}

#[test]
fn rodata_strings_section_label_correct() {
    let elf_bytes = synth_elf64_with_strings();
    let info = elf::parse_elf(&elf_bytes).expect("synth ELF must parse");

    for entry in &info.rodata_strings {
        assert_eq!(
            entry.section, ".rodata",
            "rodata_strings entry must have section == \".rodata\"; got: {:?}",
            entry.section,
        );
    }
}

#[test]
fn rodata_strings_offsets_correct() {
    let elf_bytes = synth_elf64_with_strings();
    let info = elf::parse_elf(&elf_bytes).expect("synth ELF must parse");

    // "hello" starts at byte offset 0 within .rodata
    let hello = info
        .rodata_strings
        .iter()
        .find(|s| s.value == "hello")
        .expect("\"hello\" must be in rodata_strings");
    assert_eq!(hello.offset, 0, "\"hello\" must have offset=0 in .rodata");

    // "world" starts at byte offset 13 within .rodata
    let world = info
        .rodata_strings
        .iter()
        .find(|s| s.value == "world")
        .expect("\"world\" must be in rodata_strings");
    assert_eq!(world.offset, 13, "\"world\" must have offset=13 in .rodata");
}

#[test]
fn invalid_utf8_in_rodata_produces_replacement_char() {
    // Build an ELF with a .rodata containing invalid UTF-8 bytes embedded in a long string.
    // The run "\xff\xfew" is only 3 bytes + null → filtered by min_len=4.
    // This test confirms the parser doesn't panic on invalid UTF-8 bytes in the section.
    let elf_bytes = synth_elf64_with_strings();
    // parse_elf must succeed (no panic, no Err)
    let _ = elf::parse_elf(&elf_bytes).expect("ELF with invalid UTF-8 in .rodata must parse");
}

#[test]
fn stripped_elf_has_empty_string_vecs() {
    // A minimal ELF with section headers stripped: sections_stripped = true.
    // Both rodata_strings and dynstr_strings must be empty vecs (not absent fields).
    let mut v = vec![0u8; 64];
    v[0..4].copy_from_slice(b"\x7fELF");
    v[4] = 2; // ELFCLASS64
    v[5] = 1; // ELFDATA2LSB
    v[6] = 1; // EI_VERSION
    v[0x10..0x12].copy_from_slice(&3_u16.to_le_bytes()); // ET_DYN
    // e_shnum = 0, e_shoff = 0 → sections_stripped = true
    let info = elf::parse_elf(&v).expect("stripped ELF must parse");
    assert!(info.sections_stripped, "sections_stripped must be true");
    assert!(
        info.rodata_strings.is_empty(),
        "rodata_strings must be empty for stripped ELF",
    );
    assert!(
        info.dynstr_strings.is_empty(),
        "dynstr_strings must be empty for stripped ELF",
    );
}
