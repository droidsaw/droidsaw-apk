# manifest_not_first

ZIP with `resources.arsc` first, `AndroidManifest.xml` second —
AndroidManifest is not the first entry, which `Apk::parse` records as
`ZipAnomalyKind::ManifestNotFirst`.

Locks: `zip_anomaly_count = 1`. Covers the ZIP-structure-anomaly path
independently of the ARSC / signing / manifest-decode paths.

Synth: `synth_fixture("manifest_not_first", ...)`.
