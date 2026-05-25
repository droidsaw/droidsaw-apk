# exported_component_heavy

Synthesized AXML with 10 `<activity android:name="..."
android:exported="true">` entries under `<application>`. Exercises
the attack-surface counter (`exported_component_count` in summary),
which is driven by `Component.exported == Some(true)` after
`manifest::Manifest::from_xml_element` parses the tree.

Locks: `exported_component_count = 10`, `package = "com.example.exports"`.

Synth: `synth_fixture("exported_component_heavy", ...)` →
`axml_exported_components(10)`.
