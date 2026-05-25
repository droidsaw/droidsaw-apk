# apk_matrix — tier-1 fixture corpus for `droidsaw-apk`

Eight synthesized APK fixtures exercising the parse-surface signals the
`ApkFixtureSummary` struct locks. The corpus is a ratchet — future PRs
that change `Apk::parse` / `signing_info` / `decode_manifest` semantics
will fail `tests/fixture_ratchet.rs` unless the new goldens are
regenerated deliberately.

## Layout

```
tests/fixtures/apk_matrix/
├── manifest.toml                   # droidsaw_fixture_harness::Manifest (v1)
├── README.md                       # this file
└── <fixture-name>/
    ├── expected.json               # the committed golden summary
    └── README.md                   # what the fixture exercises
```

## Fixture authoring strategy

APK bytes are **synthesized at test-time** via `zip::ZipWriter` inside
`tests/fixture_ratchet.rs::synth_fixture`, not committed as `.apk`
blobs. Rationale: reviewable (synth code describes structure),
diff-friendly, stable across `zip` crate bumps. Precedent:
`tests/adversarial.rs` already uses the `ZipWriter` pattern.
Synthesized `.apk` files land under `$CARGO_TARGET_TMPDIR/apk_matrix/<name>/input.apk`.

## Golden format

JSON via `serde_json` (dev-dep). One flat object per fixture with 16-20
fields depending on which `Option<T>` identity fields are populated;
`Option::is_none` fields are skipped so the diff stays line-oriented.

## Adding a new fixture

1. Write a synth arm in `synth_fixture`: produce `input.apk` bytes into
   `$CARGO_TARGET_TMPDIR/apk_matrix/<new-name>/input.apk`.
2. Add a `[[fixture]]` entry to `manifest.toml` with `name`, `source`,
   `status`, `notes`.
3. Create `tests/fixtures/apk_matrix/<new-name>/README.md` describing
   the fixture.
4. Run `cargo test --test fixture_ratchet -- --ignored regen_fixtures`
   to auto-generate `expected.json`. Review the diff before committing.
5. Run `cargo test --test fixture_ratchet` to confirm the ratchet is clean.

## Promoting the baseline after an intentional parse-semantics change

```
cargo test --test fixture_ratchet -- --ignored regen_fixtures
```

Review every `expected.json` diff. Commit the regen + the parse-side
change in one atomic PR.

## What the ratchet fails on

- `SemanticFail`: summary JSON differs from committed `expected.json`.
- Unexpected `CompileFail` → `CompilePass` drift (or vice versa) per
  `droidsaw_fixture_harness::check_ratchet`.
- `NewSemanticFail` when a fixture goes from passing → failing.

## Sanity mutation test

`tests/fixture_ratchet.rs::sanity_mutation_fires_semantic_fail` copies
the corpus into a tempdir, mutates one fixture's `expected.json`, and
re-runs the ratchet — asserts that `NewSemanticFail` fires. Proves the
gate is load-bearing.
