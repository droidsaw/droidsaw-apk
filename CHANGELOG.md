# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Bundled YARA crypto rules now cover DES / Triple-DES (`des_weak_cipher`, High)
  and Blowfish (`blowfish_weak_cipher`, Medium). The `DES/ECB`, `DES/CBC`,
  `DESede`, and `Cipher.getInstance("DES…")` JCA idioms surface as `YARA_CRYPTO`,
  and re-tag to `LIBRARY_CRYPTO` (Info) when the match lands in a DEX that also
  carries a known third-party-library namespace marker.

### Fixed

- Correct Master Key II CVE attribution in `manifest_mf_audit`. CVE-2014-1709
  was a RESERVED placeholder with no NVD record; the attack is now attributed
  to Forristal / Bluebox 2013 + AOSP bug 9695860 in both doc-comments and the
  runtime `Finding.detail` string.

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
