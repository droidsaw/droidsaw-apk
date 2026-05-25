//! Shared fixture helpers for resolver-tier integration tests.
//!
//! Provides byte-level synthesis primitives that exercise the full
//! `parse_multiple_inner → resolver` pipeline without invoking aapt2:
//!
//! - `raw_zip_with_duplicate_entries` — STORED-method ZIP builder with
//!   support for repeated entry names (mirrors the equivalent helper in
//!   `src/apk/mod.rs::tests` so cross-split overlap tests don't depend
//!   on `ZipWriter`'s last-wins reorder behaviour).
//! - `encode_axml` — AXML manifest encoder with REFERENCE-typed attr
//!   support (extends the string-only encoder in
//!   `tests/no_launcher_signer_allowlist.rs`).
//! - `encode_arsc_single_string_entry` — minimal ARSC that resolves
//!   one res_id to a file-path string.
//! - `encode_axml_root_only` — single-element binary XML for
//!   `<appwidget-provider>` and `<accessibility-service>` resource
//!   XMLs the resolvers re-parse downstream.
//!
//! The helpers are kept in `tests/common/` (Rust integration-test idiom)
//! rather than `droidsaw-fixture-harness/` because they synthesise
//! wire-level bytes for the parser path under test, not runtime
//! fixtures consumed by binaries.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap,
    clippy::missing_panics_doc,
    dead_code,
    reason = "Test fixture synthesis: hand-rolled wire-format byte encoding from small literal sizes; `dead_code` because the `common` module is shared and some helpers may not be exercised by every test file consumer."
)]

use std::io::Write as _;

// ── ZIP builder (STORED, supports duplicate entry names) ─────────────

/// Build a minimal STORED-method ZIP with the given entries, allowing
/// duplicate names. Mirrors `src/apk/mod.rs::tests::raw_zip_with_duplicate_entries`.
pub fn raw_zip_with_duplicate_entries(entries: &[(&str, &[u8])]) -> Vec<u8> {
    const LFH_SIG: u32 = 0x0403_4b50;
    const CDH_SIG: u32 = 0x0201_4b50;
    const EOCD_SIG: u32 = 0x0605_4b50;
    let mut out: Vec<u8> = Vec::new();
    let mut cd: Vec<(String, u32, u32, u32)> = Vec::new();
    for (name, data) in entries {
        let lfh_offset = u32::try_from(out.len()).expect("lfh_offset fits u32");
        let name_bytes = name.as_bytes();
        let name_len = u16::try_from(name_bytes.len()).expect("name fits u16");
        let crc = crc32_ieee(data);
        let size = u32::try_from(data.len()).expect("data fits u32");
        out.write_all(&LFH_SIG.to_le_bytes()).unwrap();
        out.write_all(&20_u16.to_le_bytes()).unwrap();
        out.write_all(&0_u16.to_le_bytes()).unwrap();
        out.write_all(&0_u16.to_le_bytes()).unwrap();
        out.write_all(&0_u16.to_le_bytes()).unwrap();
        out.write_all(&0x21_u16.to_le_bytes()).unwrap();
        out.write_all(&crc.to_le_bytes()).unwrap();
        out.write_all(&size.to_le_bytes()).unwrap();
        out.write_all(&size.to_le_bytes()).unwrap();
        out.write_all(&name_len.to_le_bytes()).unwrap();
        out.write_all(&0_u16.to_le_bytes()).unwrap();
        out.write_all(name_bytes).unwrap();
        out.write_all(data).unwrap();
        cd.push(((*name).to_string(), crc, size, lfh_offset));
    }
    let cd_offset = u32::try_from(out.len()).expect("cd_offset fits u32");
    for (name, crc, size, lfh_offset) in &cd {
        let name_bytes = name.as_bytes();
        let name_len = u16::try_from(name_bytes.len()).unwrap();
        out.write_all(&CDH_SIG.to_le_bytes()).unwrap();
        out.write_all(&20_u16.to_le_bytes()).unwrap();
        out.write_all(&20_u16.to_le_bytes()).unwrap();
        out.write_all(&0_u16.to_le_bytes()).unwrap();
        out.write_all(&0_u16.to_le_bytes()).unwrap();
        out.write_all(&0_u16.to_le_bytes()).unwrap();
        out.write_all(&0x21_u16.to_le_bytes()).unwrap();
        out.write_all(&crc.to_le_bytes()).unwrap();
        out.write_all(&size.to_le_bytes()).unwrap();
        out.write_all(&size.to_le_bytes()).unwrap();
        out.write_all(&name_len.to_le_bytes()).unwrap();
        out.write_all(&0_u16.to_le_bytes()).unwrap(); // extra len
        out.write_all(&0_u16.to_le_bytes()).unwrap(); // comment len
        out.write_all(&0_u16.to_le_bytes()).unwrap(); // disk number start
        out.write_all(&0_u16.to_le_bytes()).unwrap(); // internal attrs
        out.write_all(&0_u32.to_le_bytes()).unwrap(); // external attrs
        out.write_all(&lfh_offset.to_le_bytes()).unwrap();
        out.write_all(name_bytes).unwrap();
    }
    let cd_size = u32::try_from(out.len()).unwrap() - cd_offset;
    let entry_count = u16::try_from(cd.len()).expect("entry count fits u16");
    out.write_all(&EOCD_SIG.to_le_bytes()).unwrap();
    out.write_all(&0_u16.to_le_bytes()).unwrap();
    out.write_all(&0_u16.to_le_bytes()).unwrap();
    out.write_all(&entry_count.to_le_bytes()).unwrap();
    out.write_all(&entry_count.to_le_bytes()).unwrap();
    out.write_all(&cd_size.to_le_bytes()).unwrap();
    out.write_all(&cd_offset.to_le_bytes()).unwrap();
    out.write_all(&0_u16.to_le_bytes()).unwrap();
    out
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
        }
    }
    !crc
}

// ── AXML encoder (supports STRING and REFERENCE typed attrs) ─────────

pub const NS_ANDROID_URI: &str = "http://schemas.android.com/apk/res/android";
const NS_ANDROID_PREFIX: &str = "android";

const AXML_MAGIC: u32 = 0x0008_0003;
const CHUNK_STRING_POOL: u16 = 0x0001;
const CHUNK_RESOURCE_IDS: u16 = 0x0180;
const CHUNK_START_NAMESPACE: u16 = 0x0100;
const CHUNK_END_NAMESPACE: u16 = 0x0101;
const CHUNK_START_ELEMENT: u16 = 0x0102;
const CHUNK_END_ELEMENT: u16 = 0x0103;

const RESID_STUB: u32 = 0x0101_0000;

const TYPED_STRING: u8 = 0x03;
const TYPED_REFERENCE: u8 = 0x01;

pub enum AttrVal<'a> {
    Str(&'a str),
    /// `@0x{data:08x}` reference (e.g., `android:networkSecurityConfig`,
    /// `android:resource` pointing at a resource ID resolved via ARSC).
    Ref(u32),
}

pub struct Attr<'a> {
    pub ns: Option<&'static str>,
    pub name: &'a str,
    pub value: AttrVal<'a>,
}

pub struct Elem<'a> {
    pub name: &'a str,
    pub attrs: Vec<Attr<'a>>,
    pub children: Vec<Elem<'a>>,
}

pub fn encode_axml(root: &Elem<'_>) -> Vec<u8> {
    let mut pool: Vec<String> = Vec::new();
    let ns_prefix_idx = intern(&mut pool, NS_ANDROID_PREFIX);
    let ns_uri_idx = intern(&mut pool, NS_ANDROID_URI);

    walk_intern(root, &mut pool);

    let mut attr_name_indexes: Vec<u32> = Vec::new();
    collect_attr_names(root, &pool, &mut attr_name_indexes);

    let pool_bytes = encode_string_pool(&pool);

    let mut resids = Vec::new();
    for _ in &attr_name_indexes {
        resids.extend_from_slice(&RESID_STUB.to_le_bytes());
    }
    let resids_chunk = encode_chunk_with_header(CHUNK_RESOURCE_IDS, 8, &resids);

    let start_ns = encode_node_chunk(
        CHUNK_START_NAMESPACE,
        ns_prefix_idx as i32,
        ns_uri_idx as i32,
        &[],
    );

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

/// Encode a single-element binary XML (no children, no
/// android-namespaced REFERENCE attrs needed). Used for the
/// `<appwidget-provider android:configure="...">` and
/// `<accessibility-service android:canRetrieveWindowContent="true">`
/// resource XMLs that the resolvers re-parse downstream via
/// `AppWidgetProvider::from_binary_xml` / `AccessibilityServiceConfig::from_binary_xml`.
pub fn encode_axml_root_only(name: &'static str, attrs: &[(&'static str, &str)]) -> Vec<u8> {
    let root = Elem {
        name,
        attrs: attrs
            .iter()
            .map(|(n, v)| Attr {
                ns: Some(NS_ANDROID_URI),
                name: n,
                value: AttrVal::Str(v),
            })
            .collect(),
        children: vec![],
    };
    encode_axml(&root)
}

fn intern(pool: &mut Vec<String>, s: &str) -> u32 {
    if let Some(i) = pool.iter().position(|x| x == s) {
        i as u32
    } else {
        pool.push(s.to_string());
        (pool.len() - 1) as u32
    }
}

fn walk_intern(e: &Elem<'_>, pool: &mut Vec<String>) {
    intern(pool, e.name);
    for a in &e.attrs {
        intern(pool, a.name);
        if let AttrVal::Str(s) = a.value {
            intern(pool, s);
        }
    }
    for c in &e.children {
        walk_intern(c, pool);
    }
}

fn collect_attr_names(e: &Elem<'_>, pool: &[String], out: &mut Vec<u32>) {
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
    let total: u32 = 16u32 + body.len() as u32;
    let mut v = Vec::new();
    v.extend_from_slice(&chunk_type.to_le_bytes());
    v.extend_from_slice(&16u16.to_le_bytes());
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

    let mut body = Vec::new();
    body.extend_from_slice(&(-1i32).to_le_bytes());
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
        match a.value {
            AttrVal::Str(s) => {
                let val_idx = pool.iter().position(|x| x == s).expect("attr val interned") as u32;
                body.extend_from_slice(&ns_idx.to_le_bytes());
                body.extend_from_slice(&an_idx.to_le_bytes());
                body.extend_from_slice(&(val_idx as i32).to_le_bytes());
                body.extend_from_slice(&8u16.to_le_bytes());
                body.push(0);
                body.push(TYPED_STRING);
                body.extend_from_slice(&val_idx.to_le_bytes());
            }
            AttrVal::Ref(id) => {
                body.extend_from_slice(&ns_idx.to_le_bytes());
                body.extend_from_slice(&an_idx.to_le_bytes());
                body.extend_from_slice(&(-1i32).to_le_bytes());
                body.extend_from_slice(&8u16.to_le_bytes());
                body.push(0);
                body.push(TYPED_REFERENCE);
                body.extend_from_slice(&id.to_le_bytes());
            }
        }
    }
    let start = encode_node_chunk(CHUNK_START_ELEMENT, 0, -1, &body);
    out.extend_from_slice(&start);

    for c in &e.children {
        encode_element(c, pool, out);
    }

    let mut end_body = Vec::new();
    end_body.extend_from_slice(&(-1i32).to_le_bytes());
    end_body.extend_from_slice(&name_idx.to_le_bytes());
    let end = encode_node_chunk(CHUNK_END_ELEMENT, 0, -1, &end_body);
    out.extend_from_slice(&end);
}

fn encode_string_pool(strings: &[String]) -> Vec<u8> {
    let count = strings.len() as u32;
    let offsets_size = 4 * count as usize;
    let mut data = Vec::new();
    let mut offsets = Vec::with_capacity(strings.len());
    for s in strings {
        offsets.push(data.len() as u32);
        let bytes = s.as_bytes();
        let len = bytes.len();
        assert!(len < 128, "fixture string too long: {s}");
        data.push(len as u8);
        data.push(len as u8);
        data.extend_from_slice(bytes);
        data.push(0);
    }
    while data.len() % 4 != 0 {
        data.push(0);
    }
    let strings_start: u32 = 28 + offsets_size as u32;
    let total_size: u32 = strings_start + data.len() as u32;
    let mut out = Vec::new();
    out.extend_from_slice(&CHUNK_STRING_POOL.to_le_bytes());
    out.extend_from_slice(&28u16.to_le_bytes());
    out.extend_from_slice(&total_size.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0x0000_0100u32.to_le_bytes());
    out.extend_from_slice(&strings_start.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    for off in offsets {
        out.extend_from_slice(&off.to_le_bytes());
    }
    out.extend_from_slice(&data);
    out
}

// ── ARSC builder ─────────────────────────────────────────────────────

/// Build a minimal `resources.arsc` containing a single resource entry
/// at `res_id` whose typed value is `TYPE_STRING` pointing at index 0
/// of the global string pool — i.e., `path`. After
/// `ResourceTable::parse` succeeds, `table.resolve_value(res_id)` ==
/// `Some(path)`.
///
/// Layout:
/// - RES_TABLE header (12 B)
/// - Global string pool (1 string: `path`)
/// - Package chunk (`package_id = res_id >> 24`):
///   - 288-B header (type_strings_offset = 0 → skipped; key_strings_offset = 288)
///   - Key strings pool (1 UTF-8 string `"x"` — the entry's key, cosmetic)
///   - One TYPE chunk (`type_id = (res_id >> 16) & 0xff`) with one
///     entry at index `(res_id & 0xffff)` whose Res_value is
///     `TYPE_STRING` data = 0.
///
/// `res_id` is split into `(package_id, type_id, entry_idx)` exactly
/// the way the parser reassembles it: `(pkg << 24) | (type << 16) | entry`.
pub fn encode_arsc_single_string_entry(res_id: u32, path: &str) -> Vec<u8> {
    let package_id = (res_id >> 24) & 0xff;
    let type_id = ((res_id >> 16) & 0xff) as u8;
    let entry_idx = res_id & 0xffff;
    assert!(type_id != 0, "type_id must be nonzero per ARSC spec");

    let global_pool = encode_string_pool(&[path.to_string()]);
    let key_pool = encode_string_pool(&["x".to_string()]);

    // Type chunk:
    //   header_size = 48 (20 type-chunk header + 28 ResTableConfig).
    //   entries_start = header_size + entry_count*4 offset_table = 48 + (entry_idx+1)*4.
    //   Body: offset_table[0..=entry_idx]. For entries < entry_idx,
    //   offset = 0xFFFFFFFF (NO_ENTRY); for entry_idx, offset = 0 (first
    //   entry slot after the offset table).
    //   Entry header (8 B): size=8, flags=0, key_idx=0.
    //   Res_value (8 B): size=8, res0=0, data_type=0x03 (STRING), data=0.
    let entry_count: u32 = entry_idx + 1;
    let header_size: u16 = 48;
    let offset_table_size = entry_count * 4;
    let entries_start: u32 = u32::from(header_size) + offset_table_size;
    let entry_total_on_disk: u32 = 16; // 8 header + 8 Res_value
    let chunk_size: u32 = entries_start + entry_total_on_disk;

    let mut type_chunk = Vec::new();
    type_chunk.extend_from_slice(&0x0201_u16.to_le_bytes());
    type_chunk.extend_from_slice(&header_size.to_le_bytes());
    type_chunk.extend_from_slice(&chunk_size.to_le_bytes());
    type_chunk.push(type_id);
    type_chunk.push(0);
    type_chunk.extend_from_slice(&[0, 0]);
    type_chunk.extend_from_slice(&entry_count.to_le_bytes());
    type_chunk.extend_from_slice(&entries_start.to_le_bytes());
    type_chunk.extend_from_slice(&[0u8; 28]);
    for i in 0..entry_count {
        if i == entry_idx {
            type_chunk.extend_from_slice(&0u32.to_le_bytes());
        } else {
            type_chunk.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes());
        }
    }
    type_chunk.extend_from_slice(&8u16.to_le_bytes());
    type_chunk.extend_from_slice(&0u16.to_le_bytes());
    type_chunk.extend_from_slice(&0u32.to_le_bytes());
    type_chunk.extend_from_slice(&8u16.to_le_bytes());
    type_chunk.push(0);
    type_chunk.push(TYPED_STRING);
    type_chunk.extend_from_slice(&0u32.to_le_bytes());
    assert_eq!(type_chunk.len() as u32, chunk_size);

    let pkg_chunk_size = 288 + key_pool.len() + type_chunk.len();
    let mut pkg = Vec::with_capacity(pkg_chunk_size);
    pkg.extend_from_slice(&0x0200_u16.to_le_bytes());
    pkg.extend_from_slice(&288_u16.to_le_bytes());
    pkg.extend_from_slice(&(pkg_chunk_size as u32).to_le_bytes());
    pkg.extend_from_slice(&package_id.to_le_bytes());
    pkg.resize(268, 0);
    pkg.extend_from_slice(&0_u32.to_le_bytes());
    pkg.extend_from_slice(&0_u32.to_le_bytes());
    pkg.extend_from_slice(&288_u32.to_le_bytes());
    pkg.extend_from_slice(&0_u32.to_le_bytes());
    pkg.resize(288, 0);
    pkg.extend_from_slice(&key_pool);
    pkg.extend_from_slice(&type_chunk);
    assert_eq!(pkg.len(), pkg_chunk_size);

    let total_size = 12 + global_pool.len() + pkg.len();
    let mut out = Vec::with_capacity(total_size);
    out.extend_from_slice(&0x0002_u16.to_le_bytes());
    out.extend_from_slice(&12_u16.to_le_bytes());
    out.extend_from_slice(&(total_size as u32).to_le_bytes());
    out.extend_from_slice(&1_u32.to_le_bytes());
    out.extend_from_slice(&global_pool);
    out.extend_from_slice(&pkg);
    out
}
