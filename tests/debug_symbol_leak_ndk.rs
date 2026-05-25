//! Behavioural fixture for the `DEBUG_SYMBOL_LEAK` NDK trampoline allowlist.
//!
//! `DEBUG_SYMBOL_LEAK` heuristic FP on Crashlytics / Bugsnag / Sentry NDK
//! trampolines — `libcrashlytics-trampoline.so` flags Medium for shipping
//! debug symbols, but those symbols are intentionally present so
//! Crashlytics can symbolicate native crashes back to Firebase.
//!
//! Each test:
//!  1. Synthesises a one-`.so`-entry APK in `$CARGO_TARGET_TMPDIR`.
//!  2. The `.so` is a minimal 64-bit ELF carrying a single section header
//!     with `sh_type = SHT_SYMTAB (2)` so that `parse_elf` flips
//!     `has_symtab = true`.
//!  3. Runs `Apk::parse` + `audit_elf_anomalies` and asserts the resulting
//!     `DEBUG_SYMBOL_LEAK` finding's severity.
//!
//! Pins both positive (app-vendor → Medium, retained) and negative
//! (allowlisted vendor → Info, downgraded) cases. See `tests/fixtures/
//! debug-symbol-leak-ndk/README.md`.

use std::io::Write;
use std::path::PathBuf;

use droidsaw_apk::Apk;
use droidsaw_apk::manifest::Severity;
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

// ----- ELF synthesis ----------------------------------------------------

/// Build a minimal valid 64-bit ET_DYN ELF that carries a `.symtab`
/// section header (sh_type=2), enough for `parse_elf` to flip
/// `has_symtab = true`. No real symbols / strings — the heuristic only
/// keys on the section-header `sh_type` value.
fn elf_with_symtab() -> Vec<u8> {
    // Layout:
    //   0x000–0x040  ELF64 header (64 bytes)
    //   0x040–0x0C0  Two section headers (each 64 bytes):
    //                  [0] SHT_NULL    (required first entry)
    //                  [1] SHT_SYMTAB  (the leak indicator)
    //   0x0C0–       (no data; both sections have size=0)
    let mut v = vec![0u8; 0x0C0];

    // ELF magic + identification
    v[0..4].copy_from_slice(b"\x7fELF");
    v[4] = 2; // EI_CLASS = ELFCLASS64
    v[5] = 1; // EI_DATA  = ELFDATA2LSB (little-endian)
    v[6] = 1; // EI_VERSION = 1

    // e_type at 0x10 = 3 (ET_DYN)
    v[0x10..0x12].copy_from_slice(&3_u16.to_le_bytes());
    // e_machine at 0x12 = 0xB7 (EM_AARCH64) — informational
    v[0x12..0x14].copy_from_slice(&0xB7_u16.to_le_bytes());
    // e_version at 0x14 = 1
    v[0x14..0x18].copy_from_slice(&1_u32.to_le_bytes());

    // No program headers (e_phoff = 0, e_phnum = 0, e_phentsize = 0).
    // Section header table starts at 0x40.
    v[0x28..0x30].copy_from_slice(&0x40_u64.to_le_bytes()); // e_shoff
    // e_ehsize at 0x34 = 64
    v[0x34..0x36].copy_from_slice(&64_u16.to_le_bytes());
    // e_phentsize at 0x36 = 0 (no program headers)
    // e_phnum at 0x38 = 0
    // e_shentsize at 0x3A = 64
    v[0x3A..0x3C].copy_from_slice(&64_u16.to_le_bytes());
    // e_shnum at 0x3C = 2
    v[0x3C..0x3E].copy_from_slice(&2_u16.to_le_bytes());
    // e_shstrndx at 0x3E = 0 (no shstrtab — `parse_elf` tolerates this:
    // section-name lookup returns the empty string, but sh_type==2
    // detection runs unconditionally on the section header, which is
    // exactly what flips has_symtab).
    v[0x3E..0x40].copy_from_slice(&0_u16.to_le_bytes());

    // Section header [0] — SHT_NULL. All-zeroes is fine; v is already zeroed
    // through 0xC0, so [0x40, 0x80) is implicit.

    // Section header [1] — SHT_SYMTAB. Only sh_type matters for the
    // has_symtab check; size=0 / offset=0 are tolerated.
    let sh1 = 0x40 + 64;
    // sh_name at +0 (4 bytes) — leave zero (no string table available)
    // sh_type at +4 (4 bytes) = 2 (SHT_SYMTAB)
    v[sh1 + 4..sh1 + 8].copy_from_slice(&2_u32.to_le_bytes());
    // sh_flags, sh_addr, sh_offset, sh_size — all zero; size=0 is fine.

    v
}

// ----- APK synthesis -----------------------------------------------------

/// Synthesise a one-entry APK at `tmpdir/<lib_path>` and return the path.
fn synth_apk_with_native_lib(tmpdir: &std::path::Path, name: &str, lib_path: &str) -> PathBuf {
    let dir = tmpdir.join("debug-symbol-leak-ndk").join(name);
    std::fs::create_dir_all(&dir).unwrap();
    let apk_path = dir.join("input.apk");
    let f = std::fs::File::create(&apk_path).unwrap();
    let mut zw = ZipWriter::new(f);
    let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    zw.start_file(lib_path, opts).unwrap();
    zw.write_all(&elf_with_symtab()).unwrap();
    zw.finish().unwrap();
    apk_path
}

// ----- Audit helper ------------------------------------------------------

/// Pull the (singular) `DEBUG_SYMBOL_LEAK` finding out of an audit run.
fn debug_symbol_leak_for(lib_path: &str, name: &str) -> droidsaw_apk::manifest::Finding {
    let tmpdir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    let apk_path = synth_apk_with_native_lib(&tmpdir, name, lib_path);
    let apk = Apk::parse(&apk_path).expect("parse synth APK");
    // Sanity: the ELF parser populated has_symtab on the entry we wrote.
    let key = apk
        .elf_info
        .keys()
        .find(|k| k.ends_with(lib_path))
        .unwrap_or_else(|| {
            panic!(
                "apk.elf_info missing entry for {lib_path}; keys: {:?}",
                apk.elf_info.keys().collect::<Vec<_>>()
            )
        });
    assert!(
        apk.elf_info[key].has_symtab,
        "synth ELF must flip has_symtab; got ElfInfo: {:?}",
        apk.elf_info[key]
    );
    apk.audit_elf_anomalies()
        .into_iter()
        .find(|f| f.id == "DEBUG_SYMBOL_LEAK")
        .expect("audit must emit DEBUG_SYMBOL_LEAK on synth ELF with .symtab")
}

// ----- Tests -------------------------------------------------------------

#[test]
fn app_vendor_so_keeps_medium_severity() {
    let f = debug_symbol_leak_for("lib/arm64-v8a/libnative-app.so", "app_vendor");
    assert_eq!(
        f.severity,
        Severity::Medium,
        "app-vendor `.so` must continue to flag at Medium severity"
    );
    assert!(
        f.detail.contains("should be stripped in release"),
        "detail must keep the strip-in-release advisory: {}",
        f.detail
    );
}

#[test]
fn crashlytics_trampoline_downgrades_to_info() {
    let f = debug_symbol_leak_for(
        "lib/arm64-v8a/libcrashlytics-trampoline.so",
        "crashlytics_trampoline",
    );
    assert_eq!(
        f.severity,
        Severity::Info,
        "Crashlytics trampoline must downgrade DEBUG_SYMBOL_LEAK to Info"
    );
    assert!(
        f.detail.contains("expected for crash symbolication"),
        "detail must carry the symbolication note: {}",
        f.detail
    );
}

#[test]
fn bugsnag_ndk_downgrades_to_info() {
    let f = debug_symbol_leak_for("lib/arm64-v8a/libbugsnag-ndk.so", "bugsnag_ndk");
    assert_eq!(
        f.severity,
        Severity::Info,
        "Bugsnag NDK plugin must downgrade DEBUG_SYMBOL_LEAK to Info"
    );
}

#[test]
fn sentry_so_downgrades_to_info() {
    let f = debug_symbol_leak_for("lib/arm64-v8a/libsentry.so", "sentry_bare");
    assert_eq!(
        f.severity,
        Severity::Info,
        "Sentry NDK trampoline must downgrade DEBUG_SYMBOL_LEAK to Info"
    );
}
