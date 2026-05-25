# v1_signed

**Classification**: `compile_pass` — ZIP parse + PKCS#7 cert extraction both succeed.

**Shape**: ZIP with `META-INF/MANIFEST.MF`, `META-INF/CERT.SF`, `META-INF/CERT.RSA` (PKCS#7 SignedData with a self-signed X.509 cert), plus user entries `classes.dex` and `resources.arsc`. 5 entries total.

Synth: `synth_fixture("v1_signed", ...)` → `v1_signed_apk_bytes(&[("classes.dex", &dex), ("resources.arsc", &arsc)])`.

**What it locks**:
- `v1_present = true` — the PKCS#7 cert extractor captures the self-signed cert
- `signing_validity = "no_signers"` — `SigningInfo::signers` is a v2+ concept; the v1-only path leaves it empty, which the ratchet driver normalizes to `"no_signers"`
- `entry_count = 5` — META-INF triple + user pair
- Other scheme presence flags (`v2_present`, `v3_present`, `v4_present`, `source_stamp_present`) all false
- `dex_count = 1`, `arsc_count = 1`

**Non-determinism**: bytes are generated per test run from ephemeral RSA-2048 + current-time serial+signing. The summary captures only presence/validity/counts, none of which depend on the raw crypto material, so the golden is stable across regen despite byte-level non-determinism. Bytes are not committed (existing fixture convention — `fixture_ratchet.rs` docstring line 17).

**Follow-up candidates**: expired-cert fixture (notAfter < now), revoked-cert fixture (cert lineage marker), v2-sign fixture (APK Signature Scheme v2 — different wire format, lives in the APK signing block).
