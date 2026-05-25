#![no_main]

// Invariant 1 (panic-freedom): `elf::parse_elf` parses arbitrary bytes through
// the hot-path arithmetic surface (PH-walk stride `i.checked_mul(ph_size)`,
// SH-walk stride, .init_array pointer table, .dynsym walk,
// .dynamic-section entry walk, .note.android.ident header + desc
// reads). Never panics on adversarial input; returns either
// Ok(ElfInfo) with whatever fields could be safely extracted or typed
// Err.
//
// Invariant 2 (structural — init_array length consistency): the length of
// `init_array_addrs` must equal `init_array_count`. These are populated in
// the same pass; a mismatch indicates a push/count skew bug that would cause
// wrong reporting of constructor counts.
//
// Invariant 3 (structural — JNI export names non-empty): every name in
// `jni_exports` must be non-empty. The ELF .dynsym walk produces names from
// the string table; an empty name indicates a zero-offset or zero-length
// string-table read that the parser incorrectly admitted as a JNI export.
//
// Invariant 4 (structural — imported symbol names non-empty): every name in
// `imported_symbols` must be non-empty. The D.3 import-set classification
// guards `!sym_name.is_empty()` before pushing; an empty name here indicates
// a classifier bug admitting a zero-length string-table entry as an import.
//
// Invariant 5 (structural — extracted string values non-empty): every entry in
// `rodata_strings` and `dynstr_strings` must have a non-empty `value`. The
// `extract_section_strings` scan only emits entries when `run_len >= min_len`
// where `min_len >= 1`; an empty value here indicates a scanner bug that
// emitted a zero-length run.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(elf) = droidsaw_apk::elf::parse_elf(data) else {
        return;
    };

    // Invariant 2: init_array length consistency.
    assert_eq!(
        elf.init_array_addrs.len(),
        elf.init_array_count,
        "ElfInfo: init_array_addrs.len() ({}) != init_array_count ({})",
        elf.init_array_addrs.len(),
        elf.init_array_count,
    );

    // Invariant 3: JNI export names are non-empty.
    for name in &elf.jni_exports {
        assert!(!name.is_empty(), "ElfInfo: jni_exports contains an empty name");
    }

    // Invariant 4: imported symbol names are non-empty.
    for name in &elf.imported_symbols {
        assert!(
            !name.is_empty(),
            "ElfInfo: imported_symbols contains an empty name"
        );
    }

    // Invariant 5: extracted string values are non-empty.
    for entry in &elf.rodata_strings {
        assert!(
            !entry.value.is_empty(),
            "ElfInfo: rodata_strings contains an entry with empty value at offset {}",
            entry.offset,
        );
    }
    for entry in &elf.dynstr_strings {
        assert!(
            !entry.value.is_empty(),
            "ElfInfo: dynstr_strings contains an entry with empty value at offset {}",
            entry.offset,
        );
    }
});
