# debuggable_true

Synthesized AXML (`<manifest package="com.example.debuggable">
<application android:debuggable="true"/></manifest>`) via the in-test
`encode_axml` minimal encoder + `resources.arsc`. `decode_manifest`
walks the AXML tree and sets `manifest.debuggable = true`.

Locks: `debuggable = true`, `package = "com.example.debuggable"`,
`manifest_present = true`.

Synth: `synth_fixture("debuggable_true", ...)` → `axml_debuggable_true()`.
