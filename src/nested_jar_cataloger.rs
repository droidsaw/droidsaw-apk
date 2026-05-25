//! SBOM Stream C — JVM nested-JAR cataloger.
//!
//! Walks `libs/*.jar` and `assets/**/*.jar` entries inside an APK. For
//! each nested JAR, reopens its bytes as a `zip::ZipArchive`, and
//! mines two well-known files for upstream attribution:
//!
//! 1. **`META-INF/maven/<groupId>/<artifactId>/pom.properties`** —
//!    Maven plugin-emitted key=value file containing exactly the
//!    upstream coord. Highest-confidence source.
//! 2. **`META-INF/MANIFEST.MF`** main-attributes stanza —
//!    `Implementation-Title` + `Implementation-Version` (or
//!    `Bundle-Name` + `Bundle-Version` for OSGi-shaped JARs).
//!    Fallback when pom.properties is absent.
//!
//! Output: per-JAR [`NestedJarMetadata`] with optional maven coord +
//! version + manifest-derived name. Honest absence when neither
//! source yields data — never fabricated.
//!
//! Bounds: recursion depth 1 (no JARs-in-JARs); the outer ZIP walk
//! already caps decompressed bytes at MAX_ENTRY_BYTES = 64 MiB, so
//! we inherit that gate without a new cap.

use std::collections::BTreeMap;
use std::io::Cursor;

use sha2::{Digest as _, Sha256};

/// Per-nested-JAR upstream-attribution metadata. Populated at parse
/// time from inner-ZIP walks; consumed by the SBOM emit code to
/// produce `pkg:maven/<group>/<artifact>@<version>` components when
/// the full coord is recovered, or `pkg:generic/<basename>@<version>`
/// when only the manifest yielded a version.
#[derive(Debug, Clone)]
pub struct NestedJarMetadata {
    /// Path to the JAR inside the APK (e.g. `libs/example.jar`).
    pub path: String,
    /// SHA-256 of the JAR bytes (lower-case hex, 64 chars). Computed
    /// once at parse time so downstream consumers reading
    /// `apk.nested_jars` can attribute the JAR by content without
    /// re-opening the outer archive. Mirrors the per-component
    /// `hashes[].SHA-256` field that the SBOM emit produces.
    pub sha256: String,
    /// Optional maven coordinate `(groupId, artifactId, version)`
    /// recovered from `META-INF/maven/*/*/pom.properties`. When `Some`,
    /// emit as `pkg:maven/<group>/<artifact>@<version>`.
    pub maven_coord: Option<MavenCoord>,
    /// Optional manifest-derived name + version recovered from
    /// `META-INF/MANIFEST.MF` main attributes (`Implementation-Title` +
    /// `Implementation-Version`, or `Bundle-Name` + `Bundle-Version`).
    /// Surfaces when pom.properties is absent.
    pub manifest_meta: Option<ManifestMeta>,
}

/// Maven coordinate triple, recovered verbatim from pom.properties.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MavenCoord {
    /// Maven `groupId` (e.g. `com.squareup.okhttp3`).
    pub group_id: String,
    /// Maven `artifactId` (e.g. `okhttp`).
    pub artifact_id: String,
    /// Maven `version` string, verbatim (e.g. `4.12.0`).
    pub version: String,
}

/// Manifest-derived attribution. The `Implementation-*` and `Bundle-*`
/// header families both surface in real JARs; we capture whichever is
/// present. Both keys absent yields `None` in the parent struct.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestMeta {
    /// `Implementation-Title` or `Bundle-Name` value.
    pub title: Option<String>,
    /// `Implementation-Version` or `Bundle-Version` value.
    pub version: Option<String>,
}

/// Mine a single nested JAR's bytes for upstream attribution.
///
/// Returns `Ok(NestedJarMetadata)` even when the JAR yields no
/// pom.properties or MANIFEST.MF metadata — the empty result signals
/// "JAR is present but unattributable" and the caller decides whether
/// to emit a `pkg:generic/<basename>` component or skip.
///
/// Returns `Err(_)` only when the JAR bytes themselves don't parse as
/// a valid ZIP (corrupt entry, truncated, etc.).
pub fn extract_metadata(jar_path: &str, jar_bytes: &[u8]) -> Result<NestedJarMetadata, String> {
    let cursor = Cursor::new(jar_bytes);
    let mut archive = zip::ZipArchive::new(cursor)
        .map_err(|e| format!("nested JAR parse: {e}"))?;

    let sha256 = sha256_hex(jar_bytes);

    let mut maven_coord: Option<MavenCoord> = None;
    let mut manifest_main_attrs: Option<BTreeMap<String, String>> = None;

    let entry_count = archive.len();
    for i in 0..entry_count {
        let Ok(entry) = archive.by_index(i) else {
            continue;
        };
        let name = entry.name().to_string();
        // pom.properties: keep the first one encountered. Real JARs
        // ship at most one per (group, artifact); multi-module JARs
        // are rare in Android-shipped libs.
        if name.starts_with("META-INF/maven/")
            && name.ends_with("/pom.properties")
            && maven_coord.is_none()
        {
            drop(entry);
            if let Some(coord) = read_pom_properties(&mut archive, &name) {
                maven_coord = Some(coord);
            }
            continue;
        }
        // MANIFEST.MF: read once; pom.properties is preferred but we
        // always capture manifest for the fallback.
        if name == "META-INF/MANIFEST.MF" && manifest_main_attrs.is_none() {
            drop(entry);
            if let Some(attrs) = read_manifest_main_attrs(&mut archive) {
                manifest_main_attrs = Some(attrs);
            }
            continue;
        }
    }

    let manifest_meta = manifest_main_attrs.as_ref().and_then(|attrs| {
        let title = attrs
            .get("Implementation-Title")
            .or_else(|| attrs.get("Bundle-Name"))
            .cloned();
        let version = attrs
            .get("Implementation-Version")
            .or_else(|| attrs.get("Bundle-Version"))
            .cloned();
        if title.is_some() || version.is_some() {
            Some(ManifestMeta { title, version })
        } else {
            None
        }
    });

    Ok(NestedJarMetadata {
        path: jar_path.to_owned(),
        sha256,
        maven_coord,
        manifest_meta,
    })
}

/// Lower-case-hex SHA-256 of the given bytes. Mirrors the
/// `sha256_hex` helper in `droidsaw/src/commands/sbom.rs` so the
/// per-JAR digest landing on `NestedJarMetadata` matches the
/// emit-time `hashes[]` content byte-for-byte.
#[must_use]
fn sha256_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut h = Sha256::new();
    h.update(bytes);
    let digest = h.finalize();
    let mut out = String::with_capacity(64);
    for byte in digest {
        // Infallible write into String; the unit Result is discarded.
        // `_ = expr` (no `let`) is the only discard form that satisfies
        // both clippy::let_underscore_must_use and clippy::unused_result_ok.
        _ = write!(out, "{byte:02x}");
    }
    out
}

/// Read + parse a `pom.properties` entry by name. Returns `None` on
/// I/O error, oversize entry, or missing required keys.
fn read_pom_properties<R: std::io::Read + std::io::Seek>(
    archive: &mut zip::ZipArchive<R>,
    name: &str,
) -> Option<MavenCoord> {
    /// pom.properties is a small key=value text file; 64 KiB is far
    /// above any sane shape.
    const MAX_POM_PROPERTIES_BYTES: u64 = 64 * 1024;
    let mut entry = archive.by_name(name).ok()?;
    if entry.size() > MAX_POM_PROPERTIES_BYTES {
        return None;
    }
    let cap = usize::try_from(entry.size()).unwrap_or(0).min(4096);
    let mut buf = Vec::with_capacity(cap);
    use std::io::Read as _;
    entry.read_to_end(&mut buf).ok()?;
    parse_pom_properties(&buf)
}

/// Parse a `pom.properties` byte buffer into a [`MavenCoord`]. The
/// format is line-based `key=value`; `#`-prefixed lines are comments.
/// Returns `None` if any of `groupId`, `artifactId`, or `version` is
/// missing.
fn parse_pom_properties(bytes: &[u8]) -> Option<MavenCoord> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut group_id: Option<String> = None;
    let mut artifact_id: Option<String> = None;
    let mut version: Option<String> = None;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let v = v.trim().to_owned();
        if v.is_empty() {
            continue;
        }
        match k.trim() {
            "groupId" => group_id = Some(v),
            "artifactId" => artifact_id = Some(v),
            "version" => version = Some(v),
            _ => {}
        }
    }
    Some(MavenCoord {
        group_id: group_id?,
        artifact_id: artifact_id?,
        version: version?,
    })
}

/// Read `META-INF/MANIFEST.MF` from a nested-JAR archive and parse
/// the main-attributes stanza via the existing [`crate::manifest_mf`]
/// helper. Returns `None` on I/O error or oversize entry.
fn read_manifest_main_attrs<R: std::io::Read + std::io::Seek>(
    archive: &mut zip::ZipArchive<R>,
) -> Option<BTreeMap<String, String>> {
    /// MANIFEST.MF for production JARs rarely exceeds 32 KiB; the JAR
    /// signing manifests can be larger but we only care about the
    /// first (main-attributes) stanza. 1 MiB cap is generous.
    const MAX_MANIFEST_MF_BYTES: u64 = 1024 * 1024;
    let mut entry = archive.by_name("META-INF/MANIFEST.MF").ok()?;
    if entry.size() > MAX_MANIFEST_MF_BYTES {
        return None;
    }
    let cap = usize::try_from(entry.size()).unwrap_or(0).min(64 * 1024);
    let mut buf = Vec::with_capacity(cap);
    use std::io::Read as _;
    entry.read_to_end(&mut buf).ok()?;
    let attrs = crate::manifest_mf::parse_main_attributes(&buf);
    if attrs.is_empty() {
        None
    } else {
        Some(attrs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a tiny in-memory ZIP archive with the given entries and
    /// return its bytes. Helper for synthetic-JAR tests.
    #[allow(clippy::unwrap_used, reason = "test-only helper")]
    fn synth_jar(entries: &[(&str, &[u8])]) -> Vec<u8> {
        use std::io::Write as _;
        let mut buf = Vec::new();
        let mut zw = zip::ZipWriter::new(Cursor::new(&mut buf));
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        for (name, content) in entries {
            zw.start_file(*name, opts).unwrap();
            zw.write_all(content).unwrap();
        }
        zw.finish().unwrap();
        buf
    }

    // ── pom.properties parser ─────────────────────────────────────────

    #[test]
    fn parse_pom_properties_canonical_shape() {
        let pom = b"#Generated by Maven\n#Wed Feb 14 12:34:56 UTC 2024\ngroupId=com.example\nartifactId=foo\nversion=1.2.3\n";
        let coord = parse_pom_properties(pom).expect("parsed");
        assert_eq!(coord.group_id, "com.example");
        assert_eq!(coord.artifact_id, "foo");
        assert_eq!(coord.version, "1.2.3");
    }

    #[test]
    fn parse_pom_properties_requires_all_three_keys() {
        // Missing version.
        let pom = b"groupId=com.example\nartifactId=foo\n";
        assert!(parse_pom_properties(pom).is_none());
        // Missing artifactId.
        let pom = b"groupId=com.example\nversion=1.0\n";
        assert!(parse_pom_properties(pom).is_none());
        // Missing groupId.
        let pom = b"artifactId=foo\nversion=1.0\n";
        assert!(parse_pom_properties(pom).is_none());
    }

    #[test]
    fn parse_pom_properties_ignores_unknown_keys() {
        let pom = b"groupId=com.x\nartifactId=y\nversion=1\ndescription=irrelevant\nextra=ignored\n";
        let coord = parse_pom_properties(pom).expect("parsed");
        assert_eq!(coord.group_id, "com.x");
        assert_eq!(coord.artifact_id, "y");
        assert_eq!(coord.version, "1");
    }

    #[test]
    fn parse_pom_properties_rejects_empty_values() {
        let pom = b"groupId=com.example\nartifactId=\nversion=1.0\n";
        // Empty artifactId is treated as missing.
        assert!(parse_pom_properties(pom).is_none());
    }

    // ── Nested-JAR extraction ─────────────────────────────────────────

    #[test]
    fn extract_metadata_populates_sha256_of_jar_bytes() {
        let jar = synth_jar(&[("classes.dex", &[0u8; 32])]);
        let md = extract_metadata("libs/x.jar", &jar).expect("extracted");
        // SHA-256 hex is exactly 64 lower-case hex chars.
        assert_eq!(md.sha256.len(), 64, "sha256 must be 64-char hex");
        assert!(
            md.sha256.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
            "sha256 must be lower-case hex; got {}", md.sha256,
        );
        // Determinism: same bytes → same digest.
        let md2 = extract_metadata("libs/x.jar", &jar).expect("extracted");
        assert_eq!(md.sha256, md2.sha256);
        // Sensitivity: changing one byte changes the digest.
        let mut altered = jar.clone();
        // Toggle the trailing byte (EOCD comment-length=0, safe to flip).
        if let Some(last) = altered.last_mut() {
            *last = last.wrapping_add(1);
        }
        // The altered ZIP may still parse; if it does, the digest must differ.
        if let Ok(md_alt) = extract_metadata("libs/x.jar", &altered) {
            assert_ne!(md.sha256, md_alt.sha256, "one-byte flip must change digest");
        }
    }

    #[test]
    fn extract_metadata_with_pom_properties_yields_maven_coord() {
        let pom = b"groupId=com.example\nartifactId=foo\nversion=1.2.3\n";
        let jar = synth_jar(&[
            ("META-INF/maven/com.example/foo/pom.properties", pom),
            ("com/example/foo/Foo.class", b"\xCA\xFE\xBA\xBEclass-stub"),
        ]);
        let md = extract_metadata("libs/foo.jar", &jar).expect("extracted");
        assert_eq!(md.path, "libs/foo.jar");
        let coord = md.maven_coord.expect("coord present");
        assert_eq!(coord.group_id, "com.example");
        assert_eq!(coord.artifact_id, "foo");
        assert_eq!(coord.version, "1.2.3");
    }

    #[test]
    fn extract_metadata_with_manifest_only_yields_manifest_meta() {
        let manifest = b"Manifest-Version: 1.0\r\nImplementation-Title: Example\r\nImplementation-Version: 4.5.6\r\n\r\n";
        let jar = synth_jar(&[
            ("META-INF/MANIFEST.MF", manifest),
            ("com/example/Foo.class", b"\xCA\xFE\xBA\xBEclass-stub"),
        ]);
        let md = extract_metadata("libs/example.jar", &jar).expect("extracted");
        assert!(md.maven_coord.is_none());
        let mm = md.manifest_meta.expect("manifest meta present");
        assert_eq!(mm.title.as_deref(), Some("Example"));
        assert_eq!(mm.version.as_deref(), Some("4.5.6"));
    }

    #[test]
    fn extract_metadata_with_osgi_bundle_attrs() {
        let manifest = b"Manifest-Version: 1.0\r\nBundle-Name: OsgiBundle\r\nBundle-Version: 2.0.0\r\n\r\n";
        let jar = synth_jar(&[("META-INF/MANIFEST.MF", manifest)]);
        let md = extract_metadata("libs/osgi.jar", &jar).expect("extracted");
        let mm = md.manifest_meta.expect("manifest meta present");
        assert_eq!(mm.title.as_deref(), Some("OsgiBundle"));
        assert_eq!(mm.version.as_deref(), Some("2.0.0"));
    }

    #[test]
    fn extract_metadata_pom_preferred_when_both_present() {
        let pom = b"groupId=com.example\nartifactId=foo\nversion=1.0\n";
        let manifest = b"Manifest-Version: 1.0\r\nImplementation-Title: ManifestName\r\nImplementation-Version: 9.9.9\r\n\r\n";
        let jar = synth_jar(&[
            ("META-INF/maven/com.example/foo/pom.properties", pom),
            ("META-INF/MANIFEST.MF", manifest),
        ]);
        let md = extract_metadata("libs/dual.jar", &jar).expect("extracted");
        // Both surfaces populated; consumer prefers maven_coord (it is
        // the higher-confidence source).
        let coord = md.maven_coord.expect("coord present");
        assert_eq!(coord.version, "1.0");
        let mm = md.manifest_meta.expect("manifest meta present");
        assert_eq!(mm.version.as_deref(), Some("9.9.9"));
    }

    #[test]
    fn extract_metadata_empty_jar_yields_no_metadata() {
        // Magisk-shape: JAR contains only classes.dex, no META-INF.
        let jar = synth_jar(&[("classes.dex", &[0u8; 64])]);
        let md = extract_metadata("assets/main.jar", &jar).expect("extracted");
        assert!(md.maven_coord.is_none());
        assert!(md.manifest_meta.is_none());
    }

    #[test]
    fn extract_metadata_rejects_corrupt_jar_bytes() {
        let bad = b"not a zip archive";
        assert!(extract_metadata("libs/bad.jar", bad).is_err());
    }

    #[test]
    fn extract_metadata_skips_oversize_pom_properties() {
        // 128 KiB pom.properties exceeds the 64 KiB cap → coord None.
        let big_pom = vec![b'a'; 128 * 1024];
        let jar = synth_jar(&[(
            "META-INF/maven/com.example/foo/pom.properties",
            &big_pom,
        )]);
        let md = extract_metadata("libs/big.jar", &jar).expect("extracted");
        assert!(md.maven_coord.is_none(), "oversize pom must be skipped");
    }

    #[test]
    fn extract_metadata_handles_manifest_without_main_attributes() {
        // A MANIFEST.MF with only an entry stanza (no main-attributes
        // first stanza) should produce no manifest_meta.
        let manifest = b"Name: foo.class\r\nSHA-256-Digest: ABCD\r\n";
        let jar = synth_jar(&[("META-INF/MANIFEST.MF", manifest)]);
        let md = extract_metadata("libs/x.jar", &jar).expect("extracted");
        assert!(md.manifest_meta.is_none());
    }
}
