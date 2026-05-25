#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    clippy::cast_possible_wrap,
    reason = "Test fixture synthesis: byte-encoding hand-rolled AXML wire structures \
              from small literal sizes. Truncation/sign deliberately bounded by the test \
              author's chosen constants. Same discipline as tests/regenerate_fuzz_seeds.rs."
)]

//! One-shot regenerator for `fuzz/seeds/fuzz_manifest_heuristics/*.bin`.
//!
//! Emits 8 hand-built binary AXML manifests covering critical state-machine
//! shapes for manifest heuristic detection, including edge cases from known
//! amplification techniques and malformed manifest structures.
//!
//! Run with:
//!   cargo test --test regenerate_fuzz_manifest_heuristics_seeds -- --ignored regenerate
//!
//! Drift detector (default test) asserts on-disk seeds match in-memory
//! regeneration. Edit a `build_*` helper here and re-run --ignored to
//! refresh.

use droidsaw_apk::manifest::Manifest;
use std::path::PathBuf;

// ─── AXML byte-vector builders ────────────────────────────────────────────

/// Build a minimal AXML <manifest> with optional children + attributes.
/// Strings table is the catalog passed in (index 0 must be "manifest";
/// index 1 must be "package" if any element carries a package attr; etc.).
/// `elements` is a list of (depth, name_idx, attrs) where each attribute
/// is (ns_idx_opt, name_idx, value_idx). The element tree is flattened
/// to START_ELEMENT / END_ELEMENT chunk sequences in DFS order, with
/// the caller-provided depth used to insert correct nesting (we trust the
/// caller to keep depth consistent — this regen is for our seeds, not a
/// generic AXML library).
fn build_axml(strings: &[&str], elements: Vec<ElementSpec>) -> Vec<u8> {
    let mut body: Vec<u8> = Vec::new();
    let mut offsets: Vec<u32> = Vec::new();
    for s in strings {
        offsets.push(body.len() as u32);
        let bytes = s.as_bytes();
        // UTF-8 entry: u8 utf16_len, u8 utf8_len, body, NUL. For
        // simplicity assume both lengths < 128 (single-byte form).
        let n = bytes.len();
        assert!(n < 128, "string too long for single-byte length prefix: {}", n);
        body.push(n as u8);
        body.push(n as u8);
        body.extend_from_slice(bytes);
        body.push(0);
    }
    while !body.len().is_multiple_of(4) {
        body.push(0);
    }

    let strpool_header_size: u16 = 28;
    let offset_table_bytes: u32 = (offsets.len() as u32) * 4;
    let strings_start: u32 = u32::from(strpool_header_size) + offset_table_bytes;
    let chunk_size_strpool: u32 = strings_start + body.len() as u32;

    let mut out = Vec::new();
    // Container header
    out.extend_from_slice(&0x0008_0003_u32.to_le_bytes());
    let total_size_offset = out.len();
    out.extend_from_slice(&0_u32.to_le_bytes()); // placeholder

    // String pool
    out.extend_from_slice(&0x0001_u16.to_le_bytes());
    out.extend_from_slice(&strpool_header_size.to_le_bytes());
    out.extend_from_slice(&chunk_size_strpool.to_le_bytes());
    out.extend_from_slice(&(strings.len() as u32).to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes()); // style_count
    out.extend_from_slice(&(1_u32 << 8).to_le_bytes()); // flags = UTF-8
    out.extend_from_slice(&strings_start.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes()); // styles_start
    for o in &offsets {
        out.extend_from_slice(&o.to_le_bytes());
    }
    out.extend_from_slice(&body);

    // Element tree (DFS order; caller-provided depth tracking).
    // We emit START for every element, and an END for every element after
    // emitting all of its (deeper) children. Simple stack-based emit.
    let mut stack: Vec<u32> = Vec::new(); // name_idx per open element
    let mut prev_depth: i32 = -1;
    for elt in &elements {
        // Close any open elements deeper than (or equal to) elt's depth.
        while prev_depth >= elt.depth as i32 {
            if let Some(name_idx) = stack.pop() {
                emit_end_element(&mut out, name_idx);
            }
            prev_depth -= 1;
        }
        emit_start_element(&mut out, elt.name_idx, &elt.attrs);
        stack.push(elt.name_idx);
        prev_depth = elt.depth as i32;
    }
    while let Some(name_idx) = stack.pop() {
        emit_end_element(&mut out, name_idx);
    }

    // Backpatch total file size
    let total_size = out.len() as u32;
    out[total_size_offset..total_size_offset + 4].copy_from_slice(&total_size.to_le_bytes());

    out
}

struct ElementSpec {
    depth: usize,
    name_idx: u32,
    /// (ns_idx, name_idx, value_idx).
    attrs: Vec<(u32, u32, u32)>,
}

fn emit_start_element(out: &mut Vec<u8>, name_idx: u32, attrs: &[(u32, u32, u32)]) {
    let attr_count: u16 = attrs.len() as u16;
    let chunk_size: u32 = 36 + 20 * u32::from(attr_count);
    out.extend_from_slice(&0x0102_u16.to_le_bytes()); // START_ELEMENT
    out.extend_from_slice(&16_u16.to_le_bytes()); // header_size
    out.extend_from_slice(&chunk_size.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes()); // line_number
    out.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes()); // comment
    out.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes()); // ns = -1
    out.extend_from_slice(&name_idx.to_le_bytes());
    out.extend_from_slice(&0x0014_0014_u32.to_le_bytes()); // attr_start|attr_size
    out.extend_from_slice(&attr_count.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes()); // id_idx
    out.extend_from_slice(&0_u16.to_le_bytes()); // class_idx
    out.extend_from_slice(&0_u16.to_le_bytes()); // style_idx
    for &(ns, name, value) in attrs {
        out.extend_from_slice(&ns.to_le_bytes());
        out.extend_from_slice(&name.to_le_bytes());
        out.extend_from_slice(&value.to_le_bytes());
        // Typed value: size=8, res0=0, type=0x03 STRING, data=value_idx
        out.extend_from_slice(&8_u16.to_le_bytes());
        out.push(0);
        out.push(0x03);
        out.extend_from_slice(&value.to_le_bytes());
    }
}

fn emit_end_element(out: &mut Vec<u8>, name_idx: u32) {
    out.extend_from_slice(&0x0103_u16.to_le_bytes());
    out.extend_from_slice(&16_u16.to_le_bytes());
    out.extend_from_slice(&24_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes()); // line
    out.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes()); // comment
    out.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes()); // ns
    out.extend_from_slice(&name_idx.to_le_bytes());
}

// ─── 8 seed builders ──────────────────────────────────────────────────────

fn build_minimal_manifest() -> Vec<u8> {
    // <manifest package="com.example.app"/>
    let strings = vec!["manifest", "package", "com.example.app"];
    let elements = vec![ElementSpec {
        depth: 0,
        name_idx: 0,
        attrs: vec![(0xFFFF_FFFF, 1, 2)],
    }];
    build_axml(&strings, elements)
}

fn build_manifest_exported_activity() -> Vec<u8> {
    // <manifest package="com.example.app">
    //   <application>
    //     <activity exported="true" name="com.example.app.Main"/>
    let strings = vec![
        "manifest",
        "package",
        "com.example.app",
        "application",
        "activity",
        "exported",
        "true",
        "name",
        "com.example.app.Main",
    ];
    let elements = vec![
        ElementSpec { depth: 0, name_idx: 0, attrs: vec![(0xFFFF_FFFF, 1, 2)] },
        ElementSpec { depth: 1, name_idx: 3, attrs: vec![] },
        ElementSpec {
            depth: 2,
            name_idx: 4,
            attrs: vec![(0xFFFF_FFFF, 5, 6), (0xFFFF_FFFF, 7, 8)],
        },
    ];
    build_axml(&strings, elements)
}

fn build_manifest_intent_filter_deeplink() -> Vec<u8> {
    // <manifest package="com.example.app">
    //   <application>
    //     <activity>
    //       <intent-filter>
    //         <data scheme="https"/>
    let strings = vec![
        "manifest",
        "package",
        "com.example.app",
        "application",
        "activity",
        "intent-filter",
        "data",
        "scheme",
        "https",
    ];
    let elements = vec![
        ElementSpec { depth: 0, name_idx: 0, attrs: vec![(0xFFFF_FFFF, 1, 2)] },
        ElementSpec { depth: 1, name_idx: 3, attrs: vec![] },
        ElementSpec { depth: 2, name_idx: 4, attrs: vec![] },
        ElementSpec { depth: 3, name_idx: 5, attrs: vec![] },
        ElementSpec {
            depth: 4,
            name_idx: 6,
            attrs: vec![(0xFFFF_FFFF, 7, 8)],
        },
    ];
    build_axml(&strings, elements)
}

fn build_manifest_fileprovider() -> Vec<u8> {
    // <manifest package="com.example.app">
    //   <application>
    //     <provider name="androidx.core.content.FileProvider"
    //               authorities="com.example.app.fileprovider"/>
    let strings = vec![
        "manifest",
        "package",
        "com.example.app",
        "application",
        "provider",
        "name",
        "androidx.core.content.FileProvider",
        "authorities",
        "com.example.app.fileprovider",
    ];
    let elements = vec![
        ElementSpec { depth: 0, name_idx: 0, attrs: vec![(0xFFFF_FFFF, 1, 2)] },
        ElementSpec { depth: 1, name_idx: 3, attrs: vec![] },
        ElementSpec {
            depth: 2,
            name_idx: 4,
            attrs: vec![(0xFFFF_FFFF, 5, 6), (0xFFFF_FFFF, 7, 8)],
        },
    ];
    build_axml(&strings, elements)
}

fn build_manifest_unicode_package_name() -> Vec<u8> {
    // package="com.\u{0430}\u{0440}\u{043F}.app" — cyrillic 'а', 'р', 'п' look like 'a', 'p', 'n'
    let strings = vec![
        "manifest",
        "package",
        "com.\u{0430}\u{0440}\u{043F}.app",
    ];
    let elements = vec![ElementSpec {
        depth: 0,
        name_idx: 0,
        attrs: vec![(0xFFFF_FFFF, 1, 2)],
    }];
    build_axml(&strings, elements)
}

fn build_manifest_nested_application() -> Vec<u8> {
    // <manifest><application><application/></application></manifest>
    // Structurally adversarial: production's manifest walker may or may
    // not handle nested <application>. Exercises MFH-B1 (heuristic panic
    // on adversarial valid-parse shape).
    let strings = vec!["manifest", "application"];
    let elements = vec![
        ElementSpec { depth: 0, name_idx: 0, attrs: vec![] },
        ElementSpec { depth: 1, name_idx: 1, attrs: vec![] },
        ElementSpec { depth: 2, name_idx: 1, attrs: vec![] },
    ];
    build_axml(&strings, elements)
}

fn build_manifest_amplification_intent_filters() -> Vec<u8> {
    // Amplification test: 256 <intent-filter> entries under a single <activity>.
    // This tests near-capacity stress without hitting the parser cap
    // `MAX_AXML_ELEMENTS = 4096`, which would reject much larger structures.
    // trees before they ever reach the heuristic layer — the
    // bounded-enumeration invariant can only fire at corpus-reachable
    // scale (≤ 4096 elements; ≤ 16400 findings). 256 is the smallest
    // shape that exercises the per-element multiplier in the bound
    // formula without padding the seed file unnecessarily; the
    // fuzzer's mutator grows it toward the cap if reachable shapes
    // benefit. Use 4000 here if a future change raises the
    // MAX_AXML_ELEMENTS cap.
    let strings = vec![
        "manifest", "package", "com.example.app",
        "application", "activity", "intent-filter",
    ];
    let mut elements = vec![
        ElementSpec { depth: 0, name_idx: 0, attrs: vec![(0xFFFF_FFFF, 1, 2)] },
        ElementSpec { depth: 1, name_idx: 3, attrs: vec![] },
        ElementSpec { depth: 2, name_idx: 4, attrs: vec![] },
    ];
    for _ in 0..256 {
        elements.push(ElementSpec { depth: 3, name_idx: 5, attrs: vec![] });
    }
    build_axml(&strings, elements)
}

fn build_manifest_unicode_attr_amplification() -> Vec<u8> {
    // MFH-B2 amplification PoC (small-scale): activity with a long
    // unicode-heavy android:name attribute. Production single-byte
    // length-prefix caps at 127 chars; we use a 127-char ASCII-padded
    // string to exercise long-attr handling without breaking the
    // string-pool prefix encoding.
    let long_name = "A".repeat(120);
    let strings = vec![
        "manifest", "package", "com.example.app",
        "application", "activity", "name", long_name.as_str(),
    ];
    let elements = vec![
        ElementSpec { depth: 0, name_idx: 0, attrs: vec![(0xFFFF_FFFF, 1, 2)] },
        ElementSpec { depth: 1, name_idx: 3, attrs: vec![] },
        ElementSpec {
            depth: 2,
            name_idx: 4,
            attrs: vec![(0xFFFF_FFFF, 5, 6)],
        },
    ];
    build_axml(&strings, elements)
}

// ─── Catalog + write-out ──────────────────────────────────────────────────

fn seed_catalog() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("01_minimal_manifest.bin", build_minimal_manifest()),
        ("02_exported_activity.bin", build_manifest_exported_activity()),
        ("03_intent_filter_deeplink.bin", build_manifest_intent_filter_deeplink()),
        ("04_fileprovider.bin", build_manifest_fileprovider()),
        ("05_unicode_package_name.bin", build_manifest_unicode_package_name()),
        ("06_nested_application.bin", build_manifest_nested_application()),
        ("07_amplification_intent_filters.bin", build_manifest_amplification_intent_filters()),
        ("08_unicode_attr_amplification.bin", build_manifest_unicode_attr_amplification()),
    ]
}

fn seeds_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fuzz/seeds/fuzz_manifest_heuristics")
}

#[test]
#[ignore]
fn regenerate() {
    let dir = seeds_dir();
    std::fs::create_dir_all(&dir).expect("create seeds dir");
    for (name, bytes) in seed_catalog() {
        let p = dir.join(name);
        std::fs::write(&p, &bytes).expect("write seed");
        // Sanity: produced bytes must parse via the same entry point the
        // fuzz target uses, so a seed never feeds an immediate
        // parse-Err no-op iteration.
        Manifest::from_binary_xml(&bytes)
            .unwrap_or_else(|e| panic!("seed {name} fails to parse: {e:?}"));
    }
}

#[test]
fn drift_detector() {
    // Default-run check: on-disk seeds must match in-memory regeneration.
    // If you edit a builder, run --ignored regenerate then commit the
    // updated .bin files alongside.
    let dir = seeds_dir();
    for (name, bytes) in seed_catalog() {
        let p = dir.join(name);
        let actual = match std::fs::read(&p) {
            Ok(b) => b,
            Err(e) => panic!(
                "seed {name} missing or unreadable: {e:?}; run \
                 `cargo test --test regenerate_fuzz_manifest_heuristics_seeds \
                 -- --ignored regenerate` to create it"
            ),
        };
        assert_eq!(
            actual, bytes,
            "seed {name} on-disk drift from in-memory regeneration; \
             rerun --ignored regenerate after editing builders"
        );
    }
}
