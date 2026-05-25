# many_permissions

Synthesized AXML with 30 `<uses-permission
android:name="android.permission.DROIDSAW_PERM_NNN"/>` entries under
`<manifest>`. Stress-tests the permission-list walker in
`manifest::Manifest::from_xml_element`.

Locks: `permission_count = 30`, `package = "com.example.perms"`.

Synth: `synth_fixture("many_permissions", ...)` → `axml_many_permissions(30)`.
