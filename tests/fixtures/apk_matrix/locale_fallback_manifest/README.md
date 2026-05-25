# locale_fallback_manifest

Synthesized AXML with `<application android:localeConfig="@0x7f040000">
<meta-data android:name="android.app.locale_config"
android:resource="@0x7f040000"/></application>`. Exercises the
manifest walker's handling of nested `<meta-data>` + resource-ref
attributes. Doesn't flip any specific summary field (no
locale-related axis in the current summary) — locks that parser
tolerates the shape without regressing other fields.

Locks: `package = "com.example.locale"`, `manifest_present = true`,
other identity fields default-populated.

Synth: `synth_fixture("locale_fallback_manifest", ...)` →
`axml_locale_fallback()`.
