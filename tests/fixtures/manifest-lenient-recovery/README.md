# manifest-lenient-recovery

Synthetic AndroidManifest.xml (binary AXML) carrying a single mid-stream
chunk of type `0x0104` — the empirical commercial-obfuscator marker
observed in the field on:

| App | Package | Chunk offset | Notes |
|-----|---------|-------------:|-------|
| American Airlines | `com.aa.android` | 70900 | also carries `UNKNOWN_SIGNING_BLOCK 0xfa1cfabe` |
| Chipotle | `com.chipotle.ordering` | 35832 | v2-only signing scheme |

The chunk is not in the AOSP catalogue — only DexGuard / Bouncer /
similar commercial-obfuscator runtimes know how to read it. Strict
parsing collapses with `unknown AXML chunk type: 0x0104 at offset N`
and loses ~70% of manifest-side findings (permissions, exported
components, deeplink intent filters).

## What this fixture locks

The bytes are constructed inline in
`tests/adversarial.rs::build_axml_manifest_with_0x0104` (review-locality:
matches the `build_axml_unknown_chunk` pattern at `tests/adversarial.rs:327`)
and exercised by three tests:

1. `manifest_lenient_recovery_strict_fails_on_chunk_0x0104` — regression
   sentinel: `BinaryXml::decode` (strict) must Err with `0x0104` named
   in the message. If this ever passes silently, either the chunk
   catalogue absorbed `0x0104` (then the audit-side
   `COMMERCIAL_OBFUSCATOR_DETECTED` detector needs the same change) or
   the strict policy regressed.

2. `manifest_lenient_recovery_succeeds_and_reports_skipped_chunk` —
   lenient parse must recover the manifest **and** populate
   `BinaryXml::unknown_chunks` with a single
   `UnknownChunk { chunk_type: 0x0104, offset: <mid-stream> }`. Locks
   the surface that:
   - the MCP `manifest` tool's `_meta.warnings` reads
   - the audit-side `COMMERCIAL_OBFUSCATOR_DETECTED` finding consumes
   - at least one consumer has the field as load-bearing
     (closed-feedback-loop requirement).

3. `manifest_strict_default_path_returns_err_through_public_api` —
   `Manifest::from_binary_xml` default stays strict. Callers must opt
   in via `Manifest::from_binary_xml_with_config(data, &ParseConfig::lenient())`.

## Synthetic-shape rationale

Real APK bytes from American Airlines / Chipotle are not committed —
both are commercial Play Store apps under their respective copyrights.
The synthetic fixture is functionally equivalent: it carries the
`0x0104` chunk at a mid-stream offset between the string pool and the
`<manifest>` element, with the same 8-byte header shape that triggers
the strict-mode error path. Recovered package name is
`com.example.lenient`.

## Cross-stream

- The top binary's MCP wire-up consumes `BinaryXml::unknown_chunks` to
  populate `_meta.warnings` and emit `COMMERCIAL_OBFUSCATOR_DETECTED` on
  chunk `0x0104` (with optional companion
  `UNKNOWN_SIGNING_BLOCK 0xfa1cfabe` for high-confidence detection).
