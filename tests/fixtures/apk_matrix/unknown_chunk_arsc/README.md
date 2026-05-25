# unknown_chunk_arsc

`resources.arsc` with a valid ResTable header followed by an unknown
chunk type (0xBEEF). Strict-mode `ResourceTable::append_parse_with_config`
Errs; `parse_multiple` records a `ResourceParseError` against the split
and continues.

Locks: `resource_parse_errors = 1`. Exercises the
`ParseConfig::strict()` unknown-chunk contract in the positive-corpus
channel.

Synth: `synth_fixture("unknown_chunk_arsc", ...)` → `arsc_unknown_chunk()`.
