# v1_signing_garbage

ZIP with `META-INF/CERT.RSA` containing non-PKCS#7 bytes +
`resources.arsc`. Apk parse pipeline:

1. **Pre-stickiness validation** (`apk/mod.rs:1697-1724`) runs
   `SigningInfo::from_pkcs7(buf)` on the CERT.RSA bytes BEFORE
   pinning them to `v1_signing_cert`. Garbage bytes fail the
   parse; the path:
   - Emits a `ZipAnomalyKind::MalformedCertEnvelope` to
     `zip_anomalies` (→ `zip_anomaly_count = 1`).
   - Leaves `v1_signing_cert = None` (prevents garbage from
     dropping a later valid cert via the stickiness gate).

2. **`signing_info()` channel-mismatch closure**
   (`apk/mod.rs:signing_info_inner`) — when `v1_signing_cert` is
   `None` AND `zip_anomalies` contains a `MalformedCertEnvelope`,
   `signing_info()` returns `Err`. The ratchet's `From<&Apk>`
   catches the Err and flattens it to
   `signing_validity = "signing_error"`. Without this closure,
   the API would silently emit `"no_signers"` — the same
   silent-drop / channel-mismatch class as the multi-root case
   closed by `AXML_MULTIPLE_ROOTS` (primary API claims clean
   parse while real signal hides in a secondary field).

**Locks**: `signing_validity = "signing_error"` AND
`zip_anomaly_count = 1`. Separates three states:
- "no signing material" — minimal_valid → `"no_signers"` + 0 anomalies
- "malformed v1 cert" — THIS fixture → `"signing_error"` + 1 anomaly
- "valid signing" — per-signer comma-joined string from
  `fixture_ratchet.rs:135-152` (e.g. `"valid"`, `"valid,invalid:…"`,
  `"unsupported:…"`); never `"no_signers"` or `"signing_error"`.
  Note: the v1-only path (`v1_signed` fixture) emits `"no_signers"`
  because `SigningInfo::signers` is a v2+ concept and stays empty
  for v1.

Synth: `synth_fixture("v1_signing_garbage", ...)`.
