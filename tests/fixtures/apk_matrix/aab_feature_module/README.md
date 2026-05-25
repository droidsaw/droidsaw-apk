# aab_feature_module

AAB with base module + feature module (`feature1/manifest/...` +
`feature1/dex/classes.dex`). `Apk::parse_aab`'s current MVP scope only
ingests `base/dex/` — feature modules are not extracted. Golden
reflects this: `dex_count = 1` (base only), `entry_count = 5` (all
zip entries counted).

Candidate follow-up: extend `parse_aab` to also ingest
`<feature>/dex/` and `<feature>/manifest/`, merging into `apk.dex` +
surfacing feature names in a new summary field.

Locks: `package = "com.example.aab.feature"` (base's manifest wins
since it's parsed first), `dex_count = 1`, `entry_count = 5`.

Synth: `synth_fixture("aab_feature_module", ...)`.
