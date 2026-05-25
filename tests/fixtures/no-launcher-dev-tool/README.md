# no-launcher-dev-tool

Fixture set pinning the H.5 `NO_LAUNCHER` signer-allowlist gate. Three cases:

| case | shape | signer subject | expected finding |
|---|---|---|---|
| `gnirehtet_genymobile` | no launcher activity + background service | `O=Genymobile` | `BACKGROUND_ONLY_DEV_TOOL` (Info) |
| `synthetic_stalkerware` | no launcher activity + background service | `O=Sketchy Inc.` (unknown) | `NO_LAUNCHER` (Medium) |
| `fdroid_signed` | no launcher activity + background service | `O=The F-Droid project` | `BACKGROUND_ONLY_DEV_TOOL` (Info) |

The APKs are synthesized at test time via
`tests/no_launcher_signer_allowlist.rs` (matches the `fixture_ratchet.rs`
synthesis discipline of keeping the git tree free of opaque .apk blobs).

Why these cases pin the ratchet:

1. **`gnirehtet_genymobile`** is the load-bearing positive: Gnirehtet's
   audit must emit Info, not Medium.
2. **`synthetic_stalkerware`** pins the negative case: if calibration drifts
   such that the allowlist becomes a substring/prefix match, this
   fixture fails the ratchet by silently downgrading.
3. **`fdroid_signed`** confirms the second allowlist entry behaves
   identically — guards against the allowlist being silently truncated
   to one entry.

Synthetic stalkerware uses a self-signed cert with `O=Sketchy Inc.`
because the heuristic only inspects the signer DN's `O=` value; we
don't need an actual stalkerware DEX to exercise the gate.
