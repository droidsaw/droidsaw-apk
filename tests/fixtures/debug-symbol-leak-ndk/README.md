# debug-symbol-leak-ndk

Behavioural fixture for the `DEBUG_SYMBOL_LEAK` NDK trampoline allowlist.

Driver: `tests/debug_symbol_leak_ndk.rs`. APKs are synthesised at
test-time (no committed binaries) — each test builds a single ZIP with
a hand-rolled 64-bit ELF carrying a `.symtab` section header, named to
either match or miss the crash-reporter trampoline allowlist, then
runs `Apk::parse` + `audit_elf_anomalies` and asserts the resulting
`DEBUG_SYMBOL_LEAK` finding's severity.

Cases pinned:

- **Positive (app-vendor)** — `lib/arm64-v8a/libnative-app.so` carries
  `.symtab`. The audit MUST emit `DEBUG_SYMBOL_LEAK` at
  `Severity::Medium` with the strip-in-release advisory.
- **Negative (Crashlytics trampoline)** —
  `lib/arm64-v8a/libcrashlytics-trampoline.so` carries the same
  `.symtab` section, but the audit MUST downgrade to `Severity::Info`
  with the symbolication note ("expected for crash symbolication").
- **Negative (Bugsnag NDK)** — `lib/arm64-v8a/libbugsnag-ndk.so`,
  same downgrade.
- **Negative (Sentry)** — `lib/arm64-v8a/libsentry.so`, same
  downgrade.

The four together pin the heuristic ratchet: any future regression that
either (a) lifts Medium back over a recognised vendor's `.so`, or (b)
demotes an app-vendor `.so` to Info, breaks one of these tests.
