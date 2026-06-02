# droidsaw-apk fuzz harness

libFuzzer targets for `droidsaw-apk`. Each target exercises a P0
no-panic invariant on the parser surface.

## Targets

| Target               | Invariant                                                          |
|----------------------|--------------------------------------------------------------------|
| `fuzz_apk_parse`     | `Apk::parse(path)` never panics on arbitrary bytes (top-level).    |
| `fuzz_binary_xml`    | `BinaryXml::decode(bytes)` never panics (AXML parser).             |
| `fuzz_arsc`          | `ResourceTable::parse(bytes)` never panics (resources.arsc).       |
| `fuzz_signing_block` | `__fuzz_parse_v2v3_signers(bytes)` never panics (DER/PKCS#7/crypto).|

`fuzz_apk_parse` is the amplification-heavy entry — it covers the full ZIP
walk and dispatches into every sub-parser the other three don't hit
directly (ELF, NSC, baseline-profile, v4 sidecar, AAB, XAPK wrappers).

`fuzz_signing_block` drives through a `#[doc(hidden)] pub` helper in
`src/signing.rs` that wraps the private `parse_v2v3_signers` + per-signer
`verify_signer_signatures` — gives the fuzzer end-to-end cover on DER /
X.509 / PKCS#7 / RSA / ECDSA verification paths with arbitrary bytes,
and locks the `SignatureValidity` discriminant against adversarial
inputs.

## Prerequisites

- `cargo-fuzz` (`cargo install cargo-fuzz`).
- Rust nightly toolchain (nightly is required by libFuzzer's sanitizer flags).
  Pin: `RUSTUP_TOOLCHAIN=nightly-2026-04-21` (rustc 1.97.0-nightly). Above the workspace MSRV (1.95).

## Run

From `droidsaw-apk/`:

```sh
export PATH="$HOME/.cargo/bin:$PATH"
export RUSTUP_TOOLCHAIN=nightly-2026-04-21

cargo fuzz run fuzz_apk_parse      # until you ctrl-c
cargo fuzz run fuzz_binary_xml    -- -max_total_time=60   # bounded 60s smoke
cargo fuzz run fuzz_arsc          -- -max_total_time=60
cargo fuzz run fuzz_signing_block -- -max_total_time=60
```

### Note on `--sanitizer=address` on macOS

On `aarch64-apple-darwin`, `cargo fuzz run --sanitizer=address` for
this crate currently fails — yara-x's `inventory`-feature
`__DATA,__mod_init_func` initializer entries (registering YARA
modules) cannot be resolved through ASan-instrumented codegen by
Apple ld. The `linkme` alternative yara-x exposes panics at runtime
with `duplicate #[distributed_slice] with name "WASM_EXPORTS"`. Both
are host-specific gaps — Linux x86_64 ASan replay still works.
`make san-asan-ubsan` skips this crate on macOS via the
darwin-host condition in `Makefile` (see the `SAN_ASAN_*` block
comments); use `--sanitizer=none` for local smoke runs on macOS.

Corpus-only sanity check (build + load seeds, no mutation):

```sh
cargo fuzz run <target> -- -runs=0
```

## Dictionaries

libFuzzer dictionaries under `fuzz/dictionaries/` anchor mutation to
known magic bytes, ZIP signatures, AXML/ARSC chunk types, and APK
signing-block scheme IDs. Provenance cited in each file's header.

| Target                       | Dictionary                          |
|------------------------------|-------------------------------------|
| `fuzz_apk_parse`             | `dictionaries/apk_zip.dict`         |
| `fuzz_xapk_parse`            | `dictionaries/apk_zip.dict`         |
| `fuzz_apk_dex_extractor`     | `dictionaries/apk_zip.dict`         |
| `scan_tail`                  | `dictionaries/apk_zip.dict`         |
| `fuzz_binary_xml`            | `dictionaries/apk_xml.dict`         |
| `fuzz_aab_decode_xml_node`   | `dictionaries/apk_xml.dict`         |
| `fuzz_arsc`                  | `dictionaries/arsc.dict`            |
| `fuzz_signing_block`         | `dictionaries/signing_block.dict`   |
| `fuzz_detect_signing_block`  | `dictionaries/signing_block.dict`   |
| `fuzz_v1_pkcs7`              | `dictionaries/signing_block.dict`   |
| `fuzz_v4_sidecar`            | `dictionaries/signing_block.dict`   |
| `fuzz_subject_dn`            | `dictionaries/signing_block.dict`   |
| `fuzz_signing_sf`           | `dictionaries/signing_sf.dict`      |

Append `-- -dict=fuzz/dictionaries/<name>.dict` to any `cargo fuzz run`:

```sh
cargo fuzz run fuzz_arsc -- -dict=fuzz/dictionaries/arsc.dict
cargo fuzz run fuzz_binary_xml -- -dict=fuzz/dictionaries/apk_xml.dict -max_total_time=60
```

## Layout

```
fuzz/
├── Cargo.toml
├── fuzz_targets/
│   └── fuzz_*.rs
├── seeds/
│   └── <target>/    — tracked, hand-curated seeds (this is the canonical set)
├── corpus/
│   └── <target>/    — libFuzzer's runtime working corpus (gitignored; machine-local)
└── crashes/
    └── <target>/    — tracked reproducers (short input-hash filenames) + .note files
```

Before a run, seed the working corpus from `seeds/`:

```sh
for t in fuzz_apk_parse fuzz_binary_xml fuzz_arsc fuzz_signing_block; do
    cp -n fuzz/seeds/$t/* fuzz/corpus/$t/ 2>/dev/null || true
done
```

`corpus/*/*` is gitignored except `.gitkeep`. Mutation artefacts stay local.

## Crash triage

If a run produces a crash:

1. `cargo fuzz tmin <target> <input>` to minimize.
2. Move the minimized input to `fuzz/crashes/<target>/<hash>` (8-char input SHA-1
   prefix is fine).
3. Write a companion `fuzz/crashes/<target>/<hash>.note` with:
   - stage that panicked (apk_parse / binary_xml / arsc / signing_block)
   - panic message (one line, trimmed)
   - repro: `cargo fuzz run <target> fuzz/crashes/<target>/<hash>`

Fixing the underlying panic belongs to a hardening pass; the harness
itself only catches and records.
