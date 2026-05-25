//! H.5 NO_LAUNCHER signer-allowlist gate end-to-end fixtures
//! (Brief gates #1, #2, #3 for the no-launcher dev-tools allowlist).
//!
//! Three synthesized v1-signed APKs exercise the full
//! `Apk::audit_security` path with a no-launcher manifest:
//!
//! 1. `gnirehtet_genymobile`  — `O=Genymobile`           → `BACKGROUND_ONLY_DEV_TOOL` Info.
//! 2. `synthetic_stalkerware` — `O=Sketchy Inc.`         → `NO_LAUNCHER` Medium (heuristic stays functional).
//! 3. `fdroid_signed`         — `O=The F-Droid project`  → `BACKGROUND_ONLY_DEV_TOOL` Info.
//!
//! The synthesis helpers mirror `tests/fixture_ratchet.rs` (v1 signing
//! pipeline + minimal AXML encoder), parameterized on the cert
//! subject DN. Kept self-contained so this file can be deleted in
//! isolation if the gate is ever moved upstream into the umbrella
//! `provenance-aware-suppression-layer`.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    clippy::cast_possible_wrap,
    reason = "Test fixture synthesis: byte-encoding hand-rolled wire structures from small literal sizes; truncation/sign are deliberately bounded by the test author's chosen constants."
)]

use std::io::Write as _;
use std::path::PathBuf;
use std::str::FromStr as _;

use droidsaw_apk::Apk;
use sha2::{Digest, Sha256};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

// ── Test driver ──────────────────────────────────────────────────────

#[test]
fn gnirehtet_genymobile_signed_no_launcher_emits_background_only_dev_tool_info() {
    let scratch = tempfile::tempdir().expect("tempdir");
    let path = synth_no_launcher_apk(
        scratch.path(),
        "gnirehtet_genymobile",
        // x509-cert's RdnSequence::from_str splits on `,` (no whitespace
        // tolerance after the comma); using `CN=...,O=...` form produces
        // a DN whose Display impl renders as `CN=Romain Vimont,O=Genymobile`.
        "CN=Romain Vimont,O=Genymobile",
    );
    let apk = Apk::parse(&path).expect("parse");
    let findings = apk.audit_security();
    assert_no_launcher_finding_absent(&findings);
    let bg = findings
        .iter()
        .find(|f| f.id == "BACKGROUND_ONLY_DEV_TOOL")
        .expect("BACKGROUND_ONLY_DEV_TOOL present");
    assert_eq!(bg.severity, droidsaw_apk::Severity::Info);
    assert!(
        bg.detail.contains("Genymobile"),
        "detail mentions signer org, got: {}",
        bg.detail
    );
}

#[test]
fn synthetic_stalkerware_unknown_signer_still_flags_no_launcher_medium() {
    let scratch = tempfile::tempdir().expect("tempdir");
    let path = synth_no_launcher_apk(
        scratch.path(),
        "synthetic_stalkerware",
        "CN=Imposter,O=Sketchy Inc.",
    );
    let apk = Apk::parse(&path).expect("parse");
    let findings = apk.audit_security();
    let nl = findings
        .iter()
        .find(|f| f.id == "NO_LAUNCHER")
        .expect("NO_LAUNCHER present");
    assert_eq!(nl.severity, droidsaw_apk::Severity::Medium);
    assert!(
        !findings.iter().any(|f| f.id == "BACKGROUND_ONLY_DEV_TOOL"),
        "no BACKGROUND_ONLY_DEV_TOOL on unknown signer"
    );
}

#[test]
fn fdroid_signed_no_launcher_emits_background_only_dev_tool_info() {
    let scratch = tempfile::tempdir().expect("tempdir");
    let path = synth_no_launcher_apk(
        scratch.path(),
        "fdroid_signed",
        "CN=fdroid,O=The F-Droid project,C=DE",
    );
    let apk = Apk::parse(&path).expect("parse");
    let findings = apk.audit_security();
    assert_no_launcher_finding_absent(&findings);
    let bg = findings
        .iter()
        .find(|f| f.id == "BACKGROUND_ONLY_DEV_TOOL")
        .expect("BACKGROUND_ONLY_DEV_TOOL present");
    assert_eq!(bg.severity, droidsaw_apk::Severity::Info);
    assert!(
        bg.detail.contains("F-Droid"),
        "detail mentions signer org, got: {}",
        bg.detail
    );
}

#[test]
fn unsigned_no_launcher_apk_keeps_no_launcher_medium() {
    // Brief-implied: when there is no v1 signing cert, the gate is
    // a no-op (we can't prove the signer is on the allowlist).
    let scratch = tempfile::tempdir().expect("tempdir");
    let path = synth_no_launcher_apk_unsigned(scratch.path(), "unsigned_stalkerware");
    let apk = Apk::parse(&path).expect("parse");
    let findings = apk.audit_security();
    let nl = findings
        .iter()
        .find(|f| f.id == "NO_LAUNCHER")
        .expect("NO_LAUNCHER present");
    assert_eq!(nl.severity, droidsaw_apk::Severity::Medium);
}

fn assert_no_launcher_finding_absent(findings: &[droidsaw_apk::Finding]) {
    assert!(
        !findings.iter().any(|f| f.id == "NO_LAUNCHER"),
        "NO_LAUNCHER should be re-classified, but it's still present: {:?}",
        findings
            .iter()
            .filter(|f| f.id == "NO_LAUNCHER")
            .collect::<Vec<_>>()
    );
}

// ── Synth: no-launcher AXML manifest with one background service ──────

/// Synthesize a no-launcher APK signed by a v1 cert with the given
/// subject DN. The manifest declares one background service (no
/// activities at all) so the H.5 NO_LAUNCHER heuristic fires.
fn synth_no_launcher_apk(scratch: &std::path::Path, name: &str, subject_dn: &str) -> PathBuf {
    let axml = encode_no_launcher_manifest();
    let entries: Vec<(&str, &[u8])> = vec![("AndroidManifest.xml", &axml)];
    let bytes = v1_signed_apk_bytes(&entries, subject_dn).expect("v1-signed apk");
    let dir = scratch.join(name);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let path = dir.join("input.apk");
    std::fs::write(&path, bytes).expect("write");
    path
}

fn synth_no_launcher_apk_unsigned(scratch: &std::path::Path, name: &str) -> PathBuf {
    let axml = encode_no_launcher_manifest();
    let dir = scratch.join(name);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let path = dir.join("input.apk");
    let mut buf = Vec::new();
    {
        let mut zw = ZipWriter::new(std::io::Cursor::new(&mut buf));
        let opts: SimpleFileOptions =
            SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        zw.start_file("AndroidManifest.xml", opts).expect("entry");
        zw.write_all(&axml).expect("write");
        zw.finish().expect("finish");
    }
    std::fs::write(&path, buf).expect("write");
    path
}

// ── Minimal AXML encoder (subset of tests/fixture_ratchet.rs) ─────────

const AXML_MAGIC: u32 = 0x0008_0003;
const CHUNK_STRING_POOL: u16 = 0x0001;
const CHUNK_RESOURCE_IDS: u16 = 0x0180;
const CHUNK_START_NAMESPACE: u16 = 0x0100;
const CHUNK_END_NAMESPACE: u16 = 0x0101;
const CHUNK_START_ELEMENT: u16 = 0x0102;
const CHUNK_END_ELEMENT: u16 = 0x0103;

const NS_ANDROID_URI: &str = "http://schemas.android.com/apk/res/android";
const NS_ANDROID_PREFIX: &str = "android";

const RESID_STUB: u32 = 0x0101_0000;

enum AttrVal<'a> {
    Str(&'a str),
}

struct Attr<'a> {
    ns: Option<&'static str>,
    name: &'a str,
    value: AttrVal<'a>,
}

struct Elem<'a> {
    name: &'a str,
    attrs: Vec<Attr<'a>>,
    children: Vec<Elem<'a>>,
}

/// Manifest shape:
///
/// ```xml
/// <manifest package="com.example.nolauncher">
///   <application>
///     <service android:name="com.example.nolauncher.BgService" />
///   </application>
/// </manifest>
/// ```
///
/// Zero activities = `launcher_count == 0`; one service =
/// `has_non_activity_component == true`. H.5 NO_LAUNCHER fires.
fn encode_no_launcher_manifest() -> Vec<u8> {
    let root = Elem {
        name: "manifest",
        attrs: vec![Attr {
            ns: None,
            name: "package",
            value: AttrVal::Str("com.example.nolauncher"),
        }],
        children: vec![Elem {
            name: "application",
            attrs: vec![],
            children: vec![Elem {
                name: "service",
                attrs: vec![Attr {
                    ns: Some(NS_ANDROID_URI),
                    name: "name",
                    value: AttrVal::Str("com.example.nolauncher.BgService"),
                }],
                children: vec![],
            }],
        }],
    };
    encode_axml(&root)
}

fn encode_axml(root: &Elem<'_>) -> Vec<u8> {
    let mut pool: Vec<String> = Vec::new();
    let mut intern = |pool: &mut Vec<String>, s: &str| -> u32 {
        if let Some(i) = pool.iter().position(|x| x == s) {
            i as u32
        } else {
            pool.push(s.to_string());
            (pool.len() - 1) as u32
        }
    };
    let ns_prefix_idx = intern(&mut pool, NS_ANDROID_PREFIX);
    let ns_uri_idx = intern(&mut pool, NS_ANDROID_URI);

    fn walk<'a>(
        e: &Elem<'a>,
        pool: &mut Vec<String>,
        intern_fn: &mut impl FnMut(&mut Vec<String>, &str) -> u32,
    ) {
        intern_fn(pool, e.name);
        for a in &e.attrs {
            intern_fn(pool, a.name);
            let AttrVal::Str(s) = a.value;
            intern_fn(pool, s);
        }
        for c in &e.children {
            walk(c, pool, intern_fn);
        }
    }
    walk(root, &mut pool, &mut intern);

    let mut attr_name_indexes: Vec<u32> = Vec::new();
    fn collect_attr_names<'a>(e: &Elem<'a>, pool: &[String], out: &mut Vec<u32>) {
        for a in &e.attrs {
            if a.ns == Some(NS_ANDROID_URI)
                && let Some(i) = pool.iter().position(|x| x == a.name)
            {
                let i = i as u32;
                if !out.contains(&i) {
                    out.push(i);
                }
            }
        }
        for c in &e.children {
            collect_attr_names(c, pool, out);
        }
    }
    collect_attr_names(root, &pool, &mut attr_name_indexes);

    // String pool chunk
    let pool_bytes = encode_string_pool(&pool);

    // Resource IDs chunk: one stubbed ID per android-namespaced attr.
    let mut resids = Vec::new();
    for _ in &attr_name_indexes {
        resids.extend_from_slice(&RESID_STUB.to_le_bytes());
    }
    let resids_chunk = encode_chunk_with_header(CHUNK_RESOURCE_IDS, 8, &resids);

    // Start namespace
    let start_ns = encode_node_chunk(
        CHUNK_START_NAMESPACE,
        ns_prefix_idx as i32,
        ns_uri_idx as i32,
        &[],
    );

    // Body: recursive element encoding
    let mut body = Vec::new();
    body.extend_from_slice(&start_ns);
    encode_element(root, &pool, &mut body);
    let end_ns = encode_node_chunk(
        CHUNK_END_NAMESPACE,
        ns_prefix_idx as i32,
        ns_uri_idx as i32,
        &[],
    );
    body.extend_from_slice(&end_ns);

    // Header
    let mut all = Vec::new();
    all.extend_from_slice(&pool_bytes);
    all.extend_from_slice(&resids_chunk);
    all.extend_from_slice(&body);

    let total_size: u32 = (8 + all.len()) as u32;
    let mut out = Vec::new();
    out.extend_from_slice(&AXML_MAGIC.to_le_bytes());
    out.extend_from_slice(&total_size.to_le_bytes());
    out.extend_from_slice(&all);
    out
}

fn encode_chunk_with_header(chunk_type: u16, header_size: u16, body: &[u8]) -> Vec<u8> {
    let total = u32::from(header_size) + body.len() as u32;
    let mut v = Vec::new();
    v.extend_from_slice(&chunk_type.to_le_bytes());
    v.extend_from_slice(&header_size.to_le_bytes());
    v.extend_from_slice(&total.to_le_bytes());
    v.extend_from_slice(body);
    v
}

fn encode_node_chunk(chunk_type: u16, line: i32, comment: i32, body: &[u8]) -> Vec<u8> {
    // Common AXML node header: type/headerSize/size/lineNumber/comment
    // total_size = 16 + body.len()
    let total: u32 = 16u32 + body.len() as u32;
    let mut v = Vec::new();
    v.extend_from_slice(&chunk_type.to_le_bytes());
    v.extend_from_slice(&16u16.to_le_bytes()); // header_size
    v.extend_from_slice(&total.to_le_bytes());
    v.extend_from_slice(&line.to_le_bytes());
    v.extend_from_slice(&comment.to_le_bytes());
    v.extend_from_slice(body);
    v
}

fn encode_element(e: &Elem<'_>, pool: &[String], out: &mut Vec<u8>) {
    let name_idx = pool
        .iter()
        .position(|x| x == e.name)
        .expect("name interned") as u32;
    // StartElement body:
    //   ns_uri_idx (i32; -1 for none)
    //   name_idx (u32)
    //   attribute_start (u16) = 0x0014
    //   attribute_size (u16) = 20
    //   attribute_count (u16)
    //   id_index (u16) = 0
    //   class_index (u16) = 0
    //   style_index (u16) = 0
    //   followed by attribute_count attribute records (each 20 bytes):
    //     ns_idx (i32; -1 for none)
    //     name_idx (u32)
    //     raw_value_idx (i32; -1 if typed)
    //     typed_value_size (u16) = 8
    //     typed_value_res0 (u8) = 0
    //     typed_value_type (u8) = 3 (string)
    //     typed_value_data (u32) = string idx
    let mut body = Vec::new();
    body.extend_from_slice(&(-1i32).to_le_bytes()); // element ns
    body.extend_from_slice(&name_idx.to_le_bytes());
    body.extend_from_slice(&0x0014u16.to_le_bytes());
    body.extend_from_slice(&0x0014u16.to_le_bytes());
    body.extend_from_slice(&(e.attrs.len() as u16).to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    for a in &e.attrs {
        let ns_idx: i32 = match a.ns {
            Some(uri) => pool.iter().position(|x| x == uri).expect("ns interned") as i32,
            None => -1,
        };
        let an_idx = pool
            .iter()
            .position(|x| x == a.name)
            .expect("attr name interned") as u32;
        let AttrVal::Str(s) = a.value;
        let val_idx = pool.iter().position(|x| x == s).expect("attr val interned") as u32;
        body.extend_from_slice(&ns_idx.to_le_bytes());
        body.extend_from_slice(&an_idx.to_le_bytes());
        body.extend_from_slice(&(val_idx as i32).to_le_bytes()); // raw value idx
        body.extend_from_slice(&8u16.to_le_bytes()); // typed_value_size
        body.push(0); // res0
        body.push(0x03); // type=string
        body.extend_from_slice(&val_idx.to_le_bytes());
    }
    let start = encode_node_chunk(CHUNK_START_ELEMENT, 0, -1, &body);
    out.extend_from_slice(&start);

    for c in &e.children {
        encode_element(c, pool, out);
    }

    // EndElement body:
    //   ns_uri_idx (i32; -1)
    //   name_idx (u32)
    let mut end_body = Vec::new();
    end_body.extend_from_slice(&(-1i32).to_le_bytes());
    end_body.extend_from_slice(&name_idx.to_le_bytes());
    let end = encode_node_chunk(CHUNK_END_ELEMENT, 0, -1, &end_body);
    out.extend_from_slice(&end);
}

fn encode_string_pool(strings: &[String]) -> Vec<u8> {
    // UTF-8 string pool (flag 0x100).
    // Header: type/header_size/total_size/string_count/style_count/flags/strings_start/styles_start
    // Header is 28 bytes.
    let count = strings.len() as u32;
    // Offsets table (4 bytes per entry)
    let offsets_size = 4 * count as usize;
    let mut data = Vec::new();
    let mut offsets = Vec::with_capacity(strings.len());
    for s in strings {
        offsets.push(data.len() as u32);
        // UTF-8 encoding: u8 utf16_len + u8 utf8_len + bytes + 0x00 terminator.
        // For short strings (< 128), both lengths are single-byte. For
        // longer strings, encoded with high-bit continuation. We restrict
        // fixture strings to <128 bytes which all our test fixtures honor.
        let bytes = s.as_bytes();
        let len = bytes.len();
        assert!(len < 128, "fixture string too long: {s}");
        // utf16_len (chars) — for ASCII strings, equal to byte count
        data.push(len as u8);
        // utf8_len (bytes)
        data.push(len as u8);
        data.extend_from_slice(bytes);
        data.push(0);
    }
    // 4-byte align
    while data.len() % 4 != 0 {
        data.push(0);
    }
    let strings_start: u32 = 28 + offsets_size as u32;
    let total_size: u32 = strings_start + data.len() as u32;
    let mut out = Vec::new();
    out.extend_from_slice(&CHUNK_STRING_POOL.to_le_bytes());
    out.extend_from_slice(&28u16.to_le_bytes()); // header_size
    out.extend_from_slice(&total_size.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // style count
    out.extend_from_slice(&0x0000_0100u32.to_le_bytes()); // UTF-8 flag
    out.extend_from_slice(&strings_start.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // styles_start
    for off in offsets {
        out.extend_from_slice(&off.to_le_bytes());
    }
    out.extend_from_slice(&data);
    out
}

// ── v1 signing pipeline (parameterized cert subject) ──────────────────

fn v1_signed_apk_bytes(entries: &[(&str, &[u8])], subject_dn: &str) -> anyhow::Result<Vec<u8>> {
    use rsa::RsaPrivateKey;
    use rsa::pkcs1v15::Pkcs1v15Sign;

    let mut rng = rand::rng();
    let sk = RsaPrivateKey::new(&mut rng, 2048)?;
    let cert_der = build_self_signed_cert_der(&sk, subject_dn)?;
    let (manifest_mf, cert_sf) = build_manifest_and_cert_sf(entries);
    let cert_sf_digest = Sha256::digest(cert_sf.as_bytes());
    let signature = sk.sign(Pkcs1v15Sign::new::<Sha256>(), &cert_sf_digest)?;
    let cert_rsa = build_pkcs7_signeddata(&cert_der, &signature)?;

    let mut out = Vec::new();
    {
        let mut zw = ZipWriter::new(std::io::Cursor::new(&mut out));
        let opts: SimpleFileOptions =
            SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        let meta: [(&str, &[u8]); 3] = [
            ("META-INF/MANIFEST.MF", manifest_mf.as_bytes()),
            ("META-INF/CERT.SF", cert_sf.as_bytes()),
            ("META-INF/CERT.RSA", cert_rsa.as_slice()),
        ];
        for (name, bytes) in meta {
            zw.start_file(name, opts)
                .map_err(|e| anyhow::anyhow!(e.to_string()))?;
            zw.write_all(bytes)?;
        }
        for (name, bytes) in entries {
            zw.start_file(*name, opts)
                .map_err(|e| anyhow::anyhow!(e.to_string()))?;
            zw.write_all(bytes)?;
        }
        zw.finish().map_err(|e| anyhow::anyhow!(e.to_string()))?;
    }
    Ok(out)
}

fn build_manifest_and_cert_sf(entries: &[(&str, &[u8])]) -> (String, String) {
    use base64::Engine as _;
    let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);

    let mut mf = String::from("Manifest-Version: 1.0\r\nCreated-By: droidsaw-fixture\r\n\r\n");
    let mut sections: Vec<String> = Vec::with_capacity(entries.len());
    for (name, bytes) in entries {
        let section = format!(
            "Name: {name}\r\nSHA-256-Digest: {}\r\n\r\n",
            b64(&Sha256::digest(bytes))
        );
        mf.push_str(&section);
        sections.push(section);
    }
    let mf_digest = b64(&Sha256::digest(mf.as_bytes()));
    let mut sf = format!(
        "Signature-Version: 1.0\r\nCreated-By: droidsaw-fixture\r\nSHA-256-Digest-Manifest: {mf_digest}\r\n\r\n"
    );
    for ((name, _), section) in entries.iter().zip(sections.iter()) {
        sf.push_str(&format!(
            "Name: {name}\r\nSHA-256-Digest: {}\r\n\r\n",
            b64(&Sha256::digest(section.as_bytes()))
        ));
    }
    (mf, sf)
}

struct FixtureSelfSignedProfile {
    name: x509_cert::name::Name,
}

impl x509_cert::builder::profile::BuilderProfile for FixtureSelfSignedProfile {
    fn get_issuer(&self, _subject: &x509_cert::name::Name) -> x509_cert::name::Name {
        self.name.clone()
    }
    fn get_subject(&self) -> x509_cert::name::Name {
        self.name.clone()
    }
    fn build_extensions(
        &self,
        _spk: x509_cert::spki::SubjectPublicKeyInfoRef<'_>,
        _issuer_spk: x509_cert::spki::SubjectPublicKeyInfoRef<'_>,
        _tbs: &x509_cert::TbsCertificate,
    ) -> x509_cert::builder::Result<Vec<x509_cert::ext::Extension>> {
        Ok(Vec::new())
    }
}

fn build_self_signed_cert_der(
    sk: &rsa::RsaPrivateKey,
    subject_dn: &str,
) -> anyhow::Result<Vec<u8>> {
    use der::Encode;
    use rsa::pkcs1v15::SigningKey;
    use rsa::signature::Keypair;
    use std::time::Duration;
    use x509_cert::Certificate;
    use x509_cert::builder::{Builder, CertificateBuilder};
    use x509_cert::name::Name;
    use x509_cert::serial_number::SerialNumber;
    use x509_cert::spki::SubjectPublicKeyInfo;
    use x509_cert::time::Validity;

    let signing_key: SigningKey<Sha256> = SigningKey::new(sk.clone());
    let spki = SubjectPublicKeyInfo::from_key(&signing_key.verifying_key())?;

    let name = Name::from_str(subject_dn)?;
    let profile = FixtureSelfSignedProfile { name };
    let serial = SerialNumber::from(1u32);
    let validity = Validity::from_now(Duration::from_secs(7 * 365 * 24 * 3600))?;

    let builder = CertificateBuilder::new(profile, serial, validity, spki)?;
    let cert: Certificate = builder.build::<_, rsa::pkcs1v15::Signature>(&signing_key)?;

    Ok(cert.to_der()?)
}

fn build_pkcs7_signeddata(cert_der: &[u8], cert_sf_signature: &[u8]) -> anyhow::Result<Vec<u8>> {
    fn enc_len(n: usize, out: &mut Vec<u8>) {
        if n < 0x80 {
            out.push(n as u8);
        } else {
            let mut buf = Vec::new();
            let mut v = n;
            while v > 0 {
                buf.push(v as u8);
                v >>= 8;
            }
            buf.reverse();
            out.push(0x80 | buf.len() as u8);
            out.extend_from_slice(&buf);
        }
    }
    fn wrap(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut v = vec![tag];
        enc_len(body.len(), &mut v);
        v.extend_from_slice(body);
        v
    }
    const OID_SIGNED_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02];
    const OID_ID_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01];
    const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
    const OID_RSA_ENC: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];

    let oid_wrap = |oid: &[u8]| wrap(0x06, oid);
    let null = vec![0x05, 0x00];

    let sha256_alg = {
        let mut body = oid_wrap(OID_SHA256);
        body.extend_from_slice(&null);
        wrap(0x30, &body)
    };
    let digest_algorithms = wrap(0x31, &sha256_alg);

    let encap_content = wrap(0x30, &oid_wrap(OID_ID_DATA));

    let certs = wrap(0xA0, cert_der);

    let version_1 = vec![0x02, 0x01, 0x01];
    let empty_rdn_seq = wrap(0x30, &[]);
    let serial_1 = vec![0x02, 0x01, 0x01];
    let issuer_serial = {
        let mut body = empty_rdn_seq;
        body.extend_from_slice(&serial_1);
        wrap(0x30, &body)
    };
    let sig_alg_rsa = {
        let mut body = oid_wrap(OID_RSA_ENC);
        body.extend_from_slice(&null);
        wrap(0x30, &body)
    };
    let signer_info = {
        let mut body = version_1;
        body.extend_from_slice(&issuer_serial);
        body.extend_from_slice(&sha256_alg);
        body.extend_from_slice(&sig_alg_rsa);
        body.extend_from_slice(&wrap(0x04, cert_sf_signature));
        wrap(0x30, &body)
    };
    let signer_infos = wrap(0x31, &signer_info);

    let signed_data = {
        let mut body = vec![0x02, 0x01, 0x01];
        body.extend_from_slice(&digest_algorithms);
        body.extend_from_slice(&encap_content);
        body.extend_from_slice(&certs);
        body.extend_from_slice(&signer_infos);
        wrap(0x30, &body)
    };

    let signed_data_tagged = wrap(0xA0, &signed_data);

    let mut content_info_body = oid_wrap(OID_SIGNED_DATA);
    content_info_body.extend_from_slice(&signed_data_tagged);
    Ok(wrap(0x30, &content_info_body))
}
