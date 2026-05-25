#![no_main]

// Invariant: `string_contains_credential_prefix(s)` never panics on any
// `&str` input. The function consumes arbitrary bytes via the
// Aho-Corasick automaton's `is_match` walk; the automaton is built at
// process startup over a fixed needle table, so the per-call hot path is
// a single forward state-machine traversal over `s.as_bytes()`.
//
// Why this exists. The prefilter is the gate in front of yara-x's
// pikevm on the top-binary's `scan_hbc_per_string` loop — the hottest
// per-byte path on `droidsaw audit <rn-app>` after the F1 lift. A panic
// in the prefilter would surface as a process abort on any audit
// invocation that reaches it. libFuzzer coverage holds the floor.
//
// The fuzz wire format is just the raw bytes: any sequence parses as
// `&str` via `from_utf8_lossy`, and the function consumes a `&str`. The
// `is_empty()` short-circuit in `scan_hbc_per_string` already filters
// zero-length inputs upstream; here we feed everything to exercise the
// hot path on every shape.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let s = String::from_utf8_lossy(data);
    // Drive the public hot-path entry. Result is intentionally
    // discarded — the assertion is panic-freedom, not output shape.
    let _ = droidsaw_apk::yara_scan::string_contains_credential_prefix(&s);
});
