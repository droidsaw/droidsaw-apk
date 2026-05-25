# with_raw_manifest

ZIP with `AndroidManifest.xml` (empty bytes) + `resources.arsc`. The
manifest is unparseable, so `decode_manifest` returns `None` and the
identity fields (`package`, `version_*`, `target_sdk_int`) stay absent
(omitted via `skip_serializing_if`).

Locks: `manifest_present = true` without populating identity fields.

Synth: `synth_fixture("with_raw_manifest", ...)`.
