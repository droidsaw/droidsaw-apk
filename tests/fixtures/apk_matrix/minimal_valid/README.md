# minimal_valid

Baseline: a ZIP with just one entry, `resources.arsc`, containing a valid
12-byte `RES_TABLE_TYPE` header with `package_count = 0`.

Synth: `tests/fixture_ratchet.rs::synth_fixture("minimal_valid", ...)` →
`arsc_valid_empty()`.

Locks: `entry_count = 1`, `arsc_count = 1`, `split_count = 1`, all other
counts zero, `manifest_present = false`, `signing_validity = "no_signers"`.
