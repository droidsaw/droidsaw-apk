# aab_base_module

Android App Bundle (AAB) with `BundleConfig.pb` + `base/manifest/
AndroidManifest.xml` (protobuf `XmlNode`) + `base/dex/classes.dex`.
`Apk::parse` auto-detects AAB via `is_aab(path)` (presence of
BundleConfig.pb) and routes through `Apk::parse_aab`, which decodes
the protobuf manifest via `aab::decode_xml_node` and sets
`manifest_tree = Some(XmlElement)` rather than `manifest_raw`.

Locks: `package = "com.example.aab"`, `dex_count = 1`,
`arsc_count = 0` (AAB doesn't carry `resources.arsc` at the container
level), `split_count = 0`.

Synth: `synth_fixture("aab_base_module", ...)` + `aab_manifest_xmlnode`
(protobuf XmlElement with tag 3 = name, tag 5 = child per AOSP
`Resources.proto`) + `aab_bundle_config_stub`.
