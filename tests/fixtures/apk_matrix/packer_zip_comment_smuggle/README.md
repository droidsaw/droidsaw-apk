# packer_zip_comment_smuggle

ZIP with a non-empty EOCD comment field carrying smuggled bytes
("SMUGGLED PACKER STRING"). Packers use this shape to stash unindexed
metadata past naive ZIP readers. Spec-compliant readers (including
`zip::ZipArchive`) honour the `comment_length` field and don't fail.

**Current parser behavior**: `Apk::parse` accepts the input; the EOCD
comment does NOT flip `zip_anomaly_count`. Golden records
`zip_anomaly_count = 0`.

**Finding**: the parser doesn't surface this packer pattern. Candidate
follow-up: teach `parse_multiple`'s anomaly detector to flag non-empty
EOCD comments as `ZipAnomalyKind::SuspiciousEocdComment` (or similar).

Synth: `synth_fixture("packer_zip_comment_smuggle", ...)` →
`splice_eocd_comment(&mut bytes, b"SMUGGLED PACKER STRING")`.
