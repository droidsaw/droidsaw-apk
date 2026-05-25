# with_dex

ZIP with `classes.dex` (valid 4-byte `dex\n` magic + zero-padded header)
and `resources.arsc`. `Apk::parse` checks the 4-byte prefix only; downstream
stats are best-effort (`stats = None` is fine).

Locks: `dex_count = 1`, `entry_count = 2`.

Synth: `synth_fixture("with_dex", ...)` → `dex_minimal_header()`.
