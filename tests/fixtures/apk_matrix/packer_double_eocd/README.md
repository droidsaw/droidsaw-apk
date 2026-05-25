# packer_double_eocd

ZIP with two EOCD records appended back-to-back. Packers exploit the
asymmetry: forward-scanning ZIP readers see the first EOCD (early
layout), backward-scanning ones (spec-compliant) see the trailing
duplicate. `Apk::parse` uses `zip::ZipArchive::new` which backward-
scans — it reads the trailing EOCD.

**Current parser behavior**: `Apk::parse` accepts the input; the
duplicate EOCD does NOT flip `zip_anomaly_count`. Golden records
`zip_anomaly_count = 0`.

**Finding**: parser doesn't flag double-EOCD. Candidate follow-up:
teach the anomaly detector to scan for more than one EOCD signature
in the final 64 KiB + flag `ZipAnomalyKind::DoubleEocd`.

Synth: `synth_fixture("packer_double_eocd", ...)` →
`append_second_eocd(&mut bytes)`.
