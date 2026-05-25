# packer_aab_slash_bomb

Adversarial AAB: legitimate base module + one ZIP entry whose name
contains 65 000 consecutive `/` characters followed by `classes.dex`.

The without the guard `aab_dex_module` in `src/apk.rs` called
`name.split('/').collect::<Vec<&str>>()` before rejecting over-nested
paths. Against this fixture's 65 000-slash entry it allocated a
~65 k-element `Vec<&str>` per call. A malicious AAB shipping many such
entries forces proportional heap pressure — GB-scale on realistic
entry counts.

**With the guard**: `aab_dex_module` rewritten
with two `split_once` calls. The slash-bomb entry short-circuits on
the empty-module guard (`module.is_empty()`) after at most two
pointer-sized slice operations — no allocation.

**Parser-behavior assertions**:
- `dex_count = 1` (base/dex/classes.dex accepted; slash-bomb entry
  rejected before DEX push).
- `aab_feature_modules` absent from serialization (empty; single
  distinct entry under the `MAX_FEATURE_MODULES = 256` cap).
- `zip_anomaly_count = 0` (single-entry walk does not exceed the
  overflow cap; clean reject, no anomaly raised).
- `package = "com.example.aab.slashbomb"`, `manifest_present = true`.

**Golden semantic**: this fixture locks the allocation-bound behavior,
not a detection path. If a future stream starts raising anomalies on
adversarial entry-name shapes, the golden flips to
`zip_anomaly_count > 0` deliberately.

Synth: `synth_fixture("packer_aab_slash_bomb", ...)` writes the fourth
entry via `format!("{}classes.dex", "/".repeat(65000))`.
