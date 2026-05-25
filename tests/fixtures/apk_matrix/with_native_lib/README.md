# with_native_lib

ZIP with `lib/arm64-v8a/libhello.so` (minimal 64-bit ELF header) + 
`resources.arsc`. `Apk::parse` populates `native_libs` from the `lib/<abi>/*.so`
path whether or not the ELF parse succeeds; `parse_elf` is best-effort here.

Locks: `native_lib_count = 1`, `entry_count = 2`.

Synth: `synth_fixture("with_native_lib", ...)` → `elf_minimal_header()`.
