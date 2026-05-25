//! Adversarial tests for the ELF metadata count caps (P1 CRITICAL).
//!
//! Each test synthesises a minimal ELF64 where one of `.init_array`,
//! `.dynsym`, or `.dynstr` declares far more entries than the parser's
//! cap. The cap-guard must:
//!   - keep `parse_elf` panic-free,
//!   - bound the resulting allocations to the cap,
//!   - surface an [`ElfAnomalyKind`] so the audit layer can emit a Finding,
//!   - return within 200 ms (time budget for ELF parsing).
//!
//! These tests are the parser-side counterpart to the corpus path: a real
//! attacker can declare `init_array_size = 512 MiB` on a 512 MiB APK entry
//! and amplify into a multi-GB `Vec` without these caps.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    clippy::cast_possible_wrap,
    reason = "Test fixture synthesis: byte-encoding hand-rolled wire structures from small literal sizes; truncation/sign are deliberately bounded by the test author's chosen constants."
)]

use std::time::{Duration, Instant};

use droidsaw_apk::elf::{self, ElfAnomalyKind, MAX_ELF_DYNSYMS, MAX_ELF_INIT_ARRAY_ENTRIES};

const ELF_HDR_SIZE: usize = 64;
const SH_ENT: usize = 64;
const SYM_ENT: usize = 24;

const SH_NULL_IDX: usize = 0;
const SH_SHSTRTAB_IDX: usize = 1;
const SH_DYNSTR_IDX: usize = 2;
const SH_DYNSYM_IDX: usize = 3;
const SH_INIT_ARRAY_IDX: usize = 4;
const SH_RODATA_IDX: usize = 5;
const SH_COUNT: usize = 6;

const TIME_BUDGET: Duration = Duration::from_millis(200);

fn assert_within_budget(elapsed: Duration, label: &str) {
    assert!(
        elapsed < TIME_BUDGET,
        "{label}: parse_elf took {elapsed:?}, budget {TIME_BUDGET:?}"
    );
}

/// Section-header writer. `entsize` is honoured for `.dynsym`; other section
/// kinds pass 0 since they don't use it.
#[allow(clippy::too_many_arguments)]
fn write_sh(
    buf: &mut [u8],
    sh_off: usize,
    idx: usize,
    name: u32,
    sh_type: u32,
    offset: u64,
    size: u64,
    link: u32,
    entsize: u64,
) {
    let base = sh_off + idx * SH_ENT;
    buf[base..base + 4].copy_from_slice(&name.to_le_bytes());
    buf[base + 4..base + 8].copy_from_slice(&sh_type.to_le_bytes());
    buf[base + 24..base + 32].copy_from_slice(&offset.to_le_bytes());
    buf[base + 32..base + 40].copy_from_slice(&size.to_le_bytes());
    buf[base + 40..base + 44].copy_from_slice(&link.to_le_bytes());
    buf[base + 56..base + 64].copy_from_slice(&entsize.to_le_bytes());
}

fn write_elf_header(buf: &mut [u8], sh_off: usize) {
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // ELFDATA2LSB
    buf[6] = 1;
    buf[0x10..0x12].copy_from_slice(&3_u16.to_le_bytes()); // ET_DYN
    buf[0x28..0x30].copy_from_slice(&(sh_off as u64).to_le_bytes()); // e_shoff
    buf[0x3A..0x3C].copy_from_slice(&(SH_ENT as u16).to_le_bytes()); // e_shentsize
    buf[0x3C..0x3E].copy_from_slice(&(SH_COUNT as u16).to_le_bytes()); // e_shnum
    buf[0x3E..0x40].copy_from_slice(&(SH_SHSTRTAB_IDX as u16).to_le_bytes()); // e_shstrndx
}

/// Build a minimal ELF64 declaring the chosen section sizes; the section
/// payloads are zero-filled. `declared_*` go into the section headers;
/// `actual_*` are the byte budgets allocated in the file. Setting `declared`
/// far above `actual` is how the adversary forces the parser's loop bound
/// to look enormous while the file itself stays small.
fn synth_elf_with_caps(
    declared_init_array_bytes: u64,
    actual_init_array_bytes: usize,
    declared_dynsym_bytes: u64,
    actual_dynsym_bytes: usize,
    dynstr_bytes: &[u8],
) -> Vec<u8> {
    let shstrtab: &[u8] = b"\0.shstrtab\0.dynstr\0.dynsym\0.init_array\0.rodata\0";
    let shstr_shstrtab: u32 = 1;
    let shstr_dynstr: u32 = 11;
    let shstr_dynsym: u32 = 19;
    let shstr_init_array: u32 = 27;
    let shstr_rodata: u32 = 39;

    let sh_off = ELF_HDR_SIZE;
    let sh_end = sh_off + SH_COUNT * SH_ENT;
    let shstrtab_off = sh_end;
    let dynstr_off = shstrtab_off + shstrtab.len();
    let dynsym_off = dynstr_off + dynstr_bytes.len();
    let init_array_off = dynsym_off + actual_dynsym_bytes;
    let total = init_array_off + actual_init_array_bytes;

    let mut v = vec![0u8; total];

    write_elf_header(&mut v, sh_off);

    write_sh(&mut v, sh_off, SH_NULL_IDX, 0, 0, 0, 0, 0, 0);
    write_sh(&mut v, sh_off, SH_SHSTRTAB_IDX, shstr_shstrtab, 3,
             shstrtab_off as u64, shstrtab.len() as u64, 0, 0);
    write_sh(&mut v, sh_off, SH_DYNSTR_IDX, shstr_dynstr, 3,
             dynstr_off as u64, dynstr_bytes.len() as u64, 0, 0);
    write_sh(&mut v, sh_off, SH_DYNSYM_IDX, shstr_dynsym, 11,
             dynsym_off as u64, declared_dynsym_bytes,
             SH_DYNSTR_IDX as u32, SYM_ENT as u64);
    write_sh(&mut v, sh_off, SH_INIT_ARRAY_IDX, shstr_init_array, 14, /* SHT_INIT_ARRAY */
             init_array_off as u64, declared_init_array_bytes, 0, 0);
    write_sh(&mut v, sh_off, SH_RODATA_IDX, shstr_rodata, 1, 0, 0, 0, 0);

    v[shstrtab_off..shstrtab_off + shstrtab.len()].copy_from_slice(shstrtab);
    v[dynstr_off..dynstr_off + dynstr_bytes.len()].copy_from_slice(dynstr_bytes);

    v
}

#[test]
fn init_array_oversize_truncates_and_attributes() {
    // Declare `.init_array` size of 10M slots × 8 bytes = 80 MiB but provide
    // only enough actual bytes for the cap (8 KiB at ELF64). The parser
    // must cap the walk at MAX_ELF_INIT_ARRAY_ENTRIES, push the anomaly,
    // and complete in under the time budget.
    let declared_slots: u64 = 10_000_000;
    let declared_bytes = declared_slots * 8;
    let actual_bytes = MAX_ELF_INIT_ARRAY_ENTRIES * 8;
    let elf_bytes = synth_elf_with_caps(declared_bytes, actual_bytes, 0, 0, &[0]);

    let start = Instant::now();
    let info = elf::parse_elf(&elf_bytes).expect("oversize ELF must still parse");
    let elapsed = start.elapsed();
    assert_within_budget(elapsed, "init_array_oversize");

    assert!(
        info.init_array_addrs.len() <= MAX_ELF_INIT_ARRAY_ENTRIES,
        "init_array_addrs.len() = {} exceeds cap {}",
        info.init_array_addrs.len(),
        MAX_ELF_INIT_ARRAY_ENTRIES,
    );

    let overflow = info
        .elf_anomalies
        .iter()
        .find_map(|a| match a {
            ElfAnomalyKind::InitArrayOverflow { declared, parsed } => Some((*declared, *parsed)),
            _ => None,
        })
        .expect("InitArrayOverflow anomaly must be present");
    assert_eq!(overflow.0, declared_slots);
    assert_eq!(overflow.1, MAX_ELF_INIT_ARRAY_ENTRIES as u64);
}

#[test]
fn init_array_within_cap_no_anomaly() {
    // Declare 16 slots — well under the cap. No anomaly should fire.
    let declared_slots: u64 = 16;
    let declared_bytes = declared_slots * 8;
    let actual_bytes = (declared_slots as usize) * 8;
    let elf_bytes = synth_elf_with_caps(declared_bytes, actual_bytes, 0, 0, &[0]);

    let info = elf::parse_elf(&elf_bytes).expect("normal ELF must parse");
    let has_init_overflow = info
        .elf_anomalies
        .iter()
        .any(|a| matches!(a, ElfAnomalyKind::InitArrayOverflow { .. }));
    assert!(
        !has_init_overflow,
        "InitArrayOverflow must not fire below the cap; got anomalies: {:?}",
        info.elf_anomalies
    );
}

#[test]
fn dynsym_oversize_truncates_and_attributes() {
    // Declare a .dynsym with 1M entries (24 MiB at ELF64 entsize=24); provide
    // actual bytes for the cap so the loop can walk up to it but no further.
    let declared_entries: u64 = 1_000_000;
    let declared_bytes = declared_entries * (SYM_ENT as u64);
    let actual_bytes = MAX_ELF_DYNSYMS * SYM_ENT;
    let elf_bytes = synth_elf_with_caps(0, 0, declared_bytes, actual_bytes, &[0, b'a', 0]);

    let start = Instant::now();
    let info = elf::parse_elf(&elf_bytes).expect("oversize ELF must still parse");
    let elapsed = start.elapsed();
    assert_within_budget(elapsed, "dynsym_oversize");

    let overflow = info
        .elf_anomalies
        .iter()
        .find_map(|a| match a {
            ElfAnomalyKind::DynsymOverflow { declared, parsed } => Some((*declared, *parsed)),
            _ => None,
        })
        .expect("DynsymOverflow anomaly must be present");
    assert_eq!(overflow.0, declared_entries);
    assert_eq!(overflow.1, MAX_ELF_DYNSYMS as u64);
}

#[test]
fn dynstr_strings_overflow_truncates_and_attributes() {
    // Pack a .dynstr densely with min-length runs so we hit the per-section
    // string cap. Each run is 4 bytes + null terminator; producing
    // MAX_ELF_SECTION_STRINGS + 100 runs forces the cap to trip.
    let runs_needed = elf::MAX_ELF_SECTION_STRINGS + 100;
    let mut dynstr = Vec::with_capacity(runs_needed * 5 + 1);
    dynstr.push(0u8); // leading null (matches real .dynstr convention)
    for i in 0..runs_needed {
        // 4-byte ASCII run + null; the value is "a{xyz}\0" where xyz are
        // three bytes derived from `i` so each run is min_len=4 worth.
        dynstr.push(b'a');
        dynstr.push(b'a' + ((i % 26) as u8));
        dynstr.push(b'a' + (((i / 26) % 26) as u8));
        dynstr.push(b'a' + (((i / 676) % 26) as u8));
        dynstr.push(0);
    }

    let elf_bytes = synth_elf_with_caps(0, 0, 0, 0, &dynstr);

    let start = Instant::now();
    let info = elf::parse_elf(&elf_bytes).expect("dynstr-heavy ELF must parse");
    let elapsed = start.elapsed();
    assert_within_budget(elapsed, "dynstr_overflow");

    assert_eq!(
        info.dynstr_strings.len(),
        elf::MAX_ELF_SECTION_STRINGS,
        "dynstr_strings length must equal the cap when overflowed"
    );

    let overflow = info
        .elf_anomalies
        .iter()
        .find_map(|a| match a {
            ElfAnomalyKind::SectionStringsOverflow { section, parsed } => Some((*section, *parsed)),
            _ => None,
        })
        .expect("SectionStringsOverflow anomaly must be present");
    assert_eq!(overflow.0, ".dynstr");
    assert_eq!(overflow.1, elf::MAX_ELF_SECTION_STRINGS as u64);
}

#[test]
fn parse_does_not_panic_on_attacker_oversize() {
    // Gate: panic-freedom. Declaring 1 EiB on each section simultaneously
    // must still come back as Ok (or typed Err — but never panic).
    let one_eib: u64 = 1u64 << 60;
    let elf_bytes = synth_elf_with_caps(one_eib, 8, one_eib, 24, &[0]);
    let _ = elf::parse_elf(&elf_bytes); // result irrelevant; panic-freedom only
}
