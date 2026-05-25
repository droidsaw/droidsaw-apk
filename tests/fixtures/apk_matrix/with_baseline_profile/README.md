# with_baseline_profile

ZIP with `assets/dexopt/baseline.prof` (minimal `pro\0 010\0` header,
zero dex files) + `resources.arsc`. `Apk::parse` stashes the raw bytes
under `baseline_profile_raw` and records the path in
`baseline_profile_paths` — full parsing is deferred to audit_security.

Locks: `entry_count = 2`. (Summary doesn't surface baseline_profile fields
directly; fixture primarily exercises the stash path without crashing.)

Synth: `synth_fixture("with_baseline_profile", ...)` → `baseline_prof_minimal()`.
