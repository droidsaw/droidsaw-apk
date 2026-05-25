# multi_native_libs

ZIP with three `lib/<abi>/libhello.so` entries (arm64-v8a, x86_64,
armeabi-v7a), each bearing a minimal 64-bit ELF header, + `resources.arsc`.

Locks: `native_lib_count = 3`, `entry_count = 4`.

Synth: `synth_fixture("multi_native_libs", ...)`.
