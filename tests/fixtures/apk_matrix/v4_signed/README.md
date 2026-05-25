# v4_signed

Minimal ZIP (`resources.arsc` only) plus a `<apk_path>.idsig` sidecar
written next to the APK. `signing_info()` probes for the sidecar,
passes the bytes through `V4Signature::parse`, and sets `v4_present`.
The sidecar is a stub (empty length-prefixed inner fields) — the
parser only validates the outer length-prefixed envelope.

Locks: `v4_present = true`, all other scheme flags false.

Synth: `synth_fixture("v4_signed", ...)` → `v4_sidecar_stub()`.
