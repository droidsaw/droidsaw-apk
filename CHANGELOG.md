# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.0.0] - 2026-06-11

### Added

- New detectors: `DEEP_LINK_NO_AUTO_VERIFY` (http/https deep links without
  `autoVerify`, CWE-601); unknown ARSC chunk types skipped by the framework
  and `APK_DEX_COMPACT_FORMAT` CDEX-magic in `classes*.dex` (both CWE-436);
  LFH-vs-central-directory ZIP interpretation conflicts; duplicate
  signing-block IDs + ambiguous cert attribution; `V1_MF_STANZA_MISSING_FROM_SF`
  (MANIFEST.MF stanzas unbound in the `.SF`); standalone
  `DEX_HIGH_ENTROPY_STRING_POOL`; manifest application/component classes
  matched against vendor fingerprints.
- Bundled YARA crypto rules cover DES / Triple-DES (`des_weak_cipher`, High)
  and Blowfish (`blowfish_weak_cipher`, Medium); JCA `DES…` idioms surface as
  `YARA_CRYPTO`, re-tagged `LIBRARY_CRYPTO` (Info) under a third-party-library
  namespace marker.
- AXML structural findings (non-canonical header size, attribute stride) now
  reach audit output via `from_binary_xml_with_config`.

### Changed

- Crypto findings re-keyed on per-class attribution: library/framework-loaded,
  JCA-registration/denylist, and native-lib YARA matches downgrade to Info;
  the per-buffer marker scan is dropped. Bare flat-repackaged classes classify
  as obfuscated.
- `EXPORTED_NO_PERMISSION` tiered by component kind + intent-filter
  reachability; `WEAK_PERMISSION_GUARD` scoped to exported components; DUMP +
  three signature platform perms classified unreachable.

### Fixed

- Charge decompressed/partial bytes on read errors (zip-bomb-via-malformed-
  entries budget bypass) in `parse_multiple_inner` and the v1 MANIFEST.MF
  audit; abort the signing-block pair walk on a sub-4-byte pair; guard the v4
  sidecar block-size shift against overflow.
- Oracle fixes: entry-gate `type_id_count`; AXML oracle clears strings on an
  undersized pool chunk; ARSC oracle reserved-flag skip + `key_idx` range
  guard. Truncated signing entries lock as dropped, not "unknown".
- Correct Master Key II CVE attribution in `manifest_mf_audit` (Forristal /
  Bluebox 2013 + AOSP bug 9695860, not the reserved CVE-2014-1709 placeholder).
- Exclude the trailing separator from the extracted SDK version.

## [1.0.0] - 2026-05-25

### Added

- `Apk::parse` / `parse_xapk` / `parse_aab` / `parse_multiple`: APK, XAPK, AAB, and split-APK set entry points
- Binary XML decoder: string pool with lossy-flag preservation; element tree with depth + breadth caps
- `AndroidManifest.xml` model: permissions, components, intent filters, deep links, exported-component risk profile
- `resources.arsc` parser: resource table, `ResTable_config`, resource shadowing detection, type-id zero rejection
- AAB protobuf decoder: base + feature modules, lossy-attribute preservation, XML node recursion-depth cap
- Baseline profile parser: `.prof` / `.profm` with zlib-bomb cap
- v4 sidecar parser: `.apk.idsig` Merkle-tree root
- ELF native library parser: hardening flags, JNI exports, `.init_array`, RWX segments, imported symbols, section-header bounds
- `META-INF/MANIFEST.MF` parser: base64 attribute decoding with positional-`=` validation
- Network security config parser: cleartext, pinning, trust anchors
- Asset entropy audit: per-asset Shannon entropy + format classification, encrypted-asset fingerprints
- Obfuscation metrics: R8/ProGuard/commercial-shielding signal
- SBOM/SDK inventory: bundled-SDK + backend-vendor detection via `sdk_inventory.rs` and `firebase.rs`
- Signing v1 (JAR/PKCS#7): full CMS `SignedData` validation; SHA-1/256/384/512 digests; SignedAttributes canonical sort per RFC 5652 §5.4
- Signing v2/v3: block ID `0x7109871a` / `0xf05368c0`; digest verification per AOSP; signer cert chain; v3 rotation lineage
- Signing v4: Merkle-tree root + signer cert validation from `.apk.idsig` sidecar
- Source stamp: pubkey binding cross-checked against `META-INF/com.android.stamp.{type,source}`
- Algorithm dispatcher: RSA (PKCS#1 v1.5 + PSS) over SHA-2 family, ECDSA on P-256/P-384, DSA-SHA2-256; RustCrypto only
- Subject DN parser per RFC 4514 with full `\X` escape handling for all reserved characters
- Cryptographic factoring: ROCA fingerprint (CVE-2017-15361, Infineon RSALib, prime table capped at 271); Fermat close-prime detection with configurable iteration bound; Wiener small-`d` private exponent recovery; batch-GCD pairwise (`batch_gcd`) + product-and-remainder tree (`batch_gcd_quasilinear`)
- ZIP-structural anomaly detectors: `DoubleEocd`, `SuspiciousEocdComment`, `NonZeroDiskNumber`; 5 fixtures pin detector behavior
- YARA-X integration: `scan_bytes_with_scanner_budgeted` with `YaraMatchBudget` overflow cap; 4 bundled rule packs (`antianalysis.yar`, `credential.yar`, `crypto.yar`, `packer.yar`); provenance-aware false-positive suppression via Aho-Corasick single pass over APK buffer
- Test-only feature flags: `test-construct-verified` gates `Verified<T>` constructor; `test-support` gates `Apk::empty_for_testing()`
- 25 libFuzzer targets covering container, signing, ELF, YARA, manifest, anomaly detection, and differential parser surfaces
- 28 named fixtures in `tests/fixtures/apk_matrix/`; ratchet in `tests/fixture_ratchet.rs`
- 7 Kani proof files, 21 harnesses: AAB XML recursion depth, DER SET member comparison, MANIFEST.MF base64 positional invariant, resources type-id zero rejection, `ResTable_config` parse bytes-consumed bound, RFC 4514 subject DN escape totality, v4 signing block layout and data bounds

[1.0.0]: https://github.com/droidsaw/droidsaw-apk/releases/tag/v1.0.0
