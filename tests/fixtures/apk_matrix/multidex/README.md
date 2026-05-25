# multidex

ZIP with `classes.dex`, `classes2.dex`, `classes3.dex`, each with a
valid 4-byte `dex\n` magic + zero-padded 112-byte header, +
`resources.arsc`. Exercises multi-DEX iteration in `parse_multiple`.

Locks: `dex_count = 3`, `entry_count = 4`.

Synth: `synth_fixture("multidex", ...)`.
