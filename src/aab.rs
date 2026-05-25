//! Android App Bundle (AAB) support — minimal P2 entry.
//!
//! AABs encode `base/manifest/AndroidManifest.xml` as a protobuf
//! `aapt.pb.XmlNode` message rather than the binary-XML format APKs use.
//! This module implements a hand-rolled protobuf reader (no `prost`
//! dependency — the schema we care about is fifteen fields wide and the
//! varint loop is twenty lines) that walks `XmlNode` / `XmlElement` /
//! `XmlAttribute` / `Primitive` and materializes the AOSP AXML
//! [`XmlElement`] type used by the existing manifest-tree walker. That
//! lets `Manifest::from_xml_element` handle both input shapes through a
//! single code path.
//!
//! Field numbers come from AOSP `frameworks/base/tools/aapt2/Resources.proto`:
//!
//! ```text
//! XmlNode      { oneof node { XmlElement element = 1; string text = 2; } }
//! XmlElement   { repeated XmlNamespace namespace_declaration = 1;
//!                string namespace_uri = 2; string name = 3;
//!                repeated XmlAttribute attribute = 4;
//!                repeated XmlNode child = 5; }
//! XmlAttribute { string namespace_uri = 1; string name = 2; string value = 3;
//!                uint32 resource_id = 5; Item compiled_item = 6; }
//! Item         { oneof { Reference ref = 1; String str = 2; ...;
//!                        Primitive prim = 7; } }
//! Primitive    { oneof { ...; int32 int_decimal_value = 4;
//!                        uint32 int_hexadecimal_value = 5;
//!                        bool boolean_value = 6; ... } }
//! ```

#![allow(
    clippy::cast_possible_truncation,
    clippy::as_conversions,
    reason = "PROOF: APK wire-format parsing. Offsets/counts/lengths are read via bounds-checked `.get()` slices; cast back to usize/u32 is widening on 64-bit and bounded by the slice cap on 32-bit (which `.get()` re-checks). u64→u8/u32 narrowing on AAB feature-flag protobuf fields is bounded by the .proto schema (varint length-prefix capped at u32). as_conversions (6 sites) joins this bulk allow because the cast taxonomy is fully described above; bulk-cluster allow."
)]

use crate::binary_xml::{XmlAttribute, XmlElement};
use droidsaw_common::{Finding, Layer, Severity};

/// Finding ID emitted when a protobuf string field in an AAB manifest
/// contains non-UTF-8 bytes that `std::str::from_utf8` rejects. The
/// bytes are lossy-substituted (U+FFFD) by droidsaw while `aapt2 dump
/// xmltree` and the AOSP runtime reject the same input — parser-oracle
/// desync.
///
/// Severity: Low. The attacker can inject names that differ between
/// droidsaw's view and the actual app's view.
pub const AAB_LOSSY_ATTRIBUTE_NAME: &str = "AAB_LOSSY_ATTRIBUTE_NAME";

/// Maximum nesting depth for the AAB protobuf `XmlNode`/`XmlElement`
/// walker. Mirrors `MAX_AXML_DEPTH = 64` in `binary_xml.rs` — the AAB
/// path is recursive (each `XmlElement.child = 5` field invokes
/// `decode_xml_node` again) so without a depth cap a crafted protobuf
/// with N=10000 nested `XmlNode{element{child{XmlNode{...}}}}` chains
/// overflows the stack. Real-world manifests bottom out under 10 levels;
/// 64 is the same floor the AXML side enforces.
pub const MAX_AAB_XML_NODE_DEPTH: usize = 64;

/// Decode `slice` as UTF-8. On success return the `String`; on failure
/// record a [`AAB_LOSSY_ATTRIBUTE_NAME`] finding and return the
/// lossy-substituted string.
///
/// `site` is a short human-readable label for the field being decoded
/// (e.g. `"element.name"`, `"attribute.namespace_uri"`). It is embedded
/// in the finding detail so the analyst can locate the problematic field
/// without re-parsing.
fn lossy_decode_str(slice: &[u8], site: &str, findings: &mut Vec<Finding>) -> String {
    match std::str::from_utf8(slice) {
        Ok(s) => s.to_owned(),
        Err(e) => {
            findings.push(
                Finding::new(
                    AAB_LOSSY_ATTRIBUTE_NAME,
                    Layer::Apk,
                    Severity::Low,
                    format!(
                        "non-UTF-8 bytes in AAB manifest protobuf field {site} \
                         at byte offset {} (U+FFFD substituted; aapt2/runtime would reject)",
                        e.valid_up_to()
                    ),
                )
                .with_cwe(116),
            );
            String::from_utf8_lossy(slice).into_owned()
        }
    }
}

/// Wire-type tags from the protobuf spec.
const WIRE_VARINT: u8 = 0;
const WIRE_I64: u8 = 1;
const WIRE_LEN: u8 = 2;
const WIRE_I32: u8 = 5;

/// Heap-free error kind for `read_varint_inner`. Each variant maps 1:1 to
/// an existing anyhow message produced by the outer `read_varint`
/// wrapper, so the public error surface is preserved byte-for-byte.
///
/// The enum exists so the inner decoder can be Kani-verified without
/// CBMC having to symbolically enumerate `anyhow::Error` construction
/// paths (which carry a `String` + `Backtrace` and trigger heap-modeling
/// explosion on Mac aarch64 — same root cause as the `decode_mutf8`
/// intractability on the same platform).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VarintErr {
    /// `buf.get(*pos)` failed — input ended before the varint terminated.
    TruncatedEof,
    /// `*pos + 1` overflowed `usize`.
    PosOverflow,
    /// `shift + 7` overflowed `u32`.
    ShiftAccumOverflow,
    /// Shift reached `>= 64` — varint encodes more than 64 bits of payload.
    VarintRangeOverflow,
}

/// Read a protobuf varint from `buf` starting at `pos`, advancing `pos`.
///
/// Heap-free decode primitive: returns `VarintErr` (plain enum, no heap)
/// instead of `anyhow::Error`. The thin outer wrapper `read_varint` adds
/// the anyhow context that production callers depend on; this inner fn
/// is what Kani proofs target.
fn read_varint_inner(buf: &[u8], pos: &mut usize) -> Result<u64, VarintErr> {
    let mut result: u64 = 0;
    let mut shift: u32 = 0;
    loop {
        let b = *buf.get(*pos).ok_or(VarintErr::TruncatedEof)?;
        *pos = pos.checked_add(1).ok_or(VarintErr::PosOverflow)?;
        result |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Ok(result);
        }
        shift = shift.checked_add(7).ok_or(VarintErr::ShiftAccumOverflow)?;
        if shift >= 64 {
            return Err(VarintErr::VarintRangeOverflow);
        }
    }
}

/// Read a protobuf varint from `buf` starting at `pos`, advancing `pos`.
///
/// Thin anyhow wrapper around [`read_varint_inner`]. The four error
/// messages preserve the pre-refactor surface byte-for-byte — anything
/// that pattern-matched on these strings (e.g., `tests/adversarial.rs`'s
/// `aab_varint_runaway_continuation_bytes_typed_err`) continues to work.
fn read_varint(buf: &[u8], pos: &mut usize) -> anyhow::Result<u64> {
    read_varint_inner(buf, pos).map_err(|e| match e {
        VarintErr::TruncatedEof => anyhow::anyhow!("truncated varint"),
        VarintErr::PosOverflow => {
            anyhow::anyhow!("aab: arithmetic overflow at varint byte advance (*pos + 1)")
        }
        VarintErr::ShiftAccumOverflow => {
            anyhow::anyhow!("aab: arithmetic overflow at varint shift accumulator (shift + 7)")
        }
        VarintErr::VarintRangeOverflow => anyhow::anyhow!("varint overflow"),
    })
}

/// Read a length-delimited byte slice: `len:varint` followed by `len` bytes.
fn read_len<'a>(buf: &'a [u8], pos: &mut usize) -> anyhow::Result<&'a [u8]> {
    let len = read_varint(buf, pos)? as usize;
    let Some(end) = pos.checked_add(len) else {
        anyhow::bail!("aab: arithmetic overflow at length-delimited end (*pos + len)");
    };
    let slice = buf
        .get(*pos..end)
        .ok_or_else(|| anyhow::anyhow!("truncated length-delimited field"))?;
    *pos = end;
    Ok(slice)
}

/// Skip a field whose tag was already consumed, given its wire type.
fn skip_field(buf: &[u8], pos: &mut usize, wire: u8) -> anyhow::Result<()> {
    match wire {
        WIRE_VARINT => {
            read_varint(buf, pos)?;
        }
        WIRE_I64 => {
            *pos = pos.checked_add(8).ok_or_else(|| {
                anyhow::anyhow!("aab: arithmetic overflow at WIRE_I64 skip (*pos + 8)")
            })?;
        }
        WIRE_LEN => {
            let _ = read_len(buf, pos)?;
        }
        WIRE_I32 => {
            *pos = pos.checked_add(4).ok_or_else(|| {
                anyhow::anyhow!("aab: arithmetic overflow at WIRE_I32 skip (*pos + 4)")
            })?;
        }
        _ => anyhow::bail!("unknown wire type {wire}"),
    }
    if *pos > buf.len() {
        anyhow::bail!("skip_field overran buffer");
    }
    Ok(())
}

/// Parse the top-level `XmlNode` and return its `XmlElement` payload
/// together with any lossy-decode findings accumulated during the walk.
///
/// The second element of the pair is a (possibly empty) `Vec<Finding>`
/// containing one [`AAB_LOSSY_ATTRIBUTE_NAME`] entry per protobuf string
/// field that contained non-UTF-8 bytes. Callers that only care about
/// the element can ignore the findings vec; callers that need the
/// security signal should surface it via their finding pipeline.
pub fn decode_xml_node(buf: &[u8]) -> crate::error::Result<(XmlElement, Vec<Finding>)> {
    decode_xml_node_inner(buf, 0)
}

/// Depth-aware inner walker. The depth parameter counts how many
/// `XmlNode → XmlElement → XmlNode` recursion levels we have already
/// entered. The cap is checked at the natural recursion-entry point so
/// the typed `ApkError::AabXmlNodeRecursionDepth` variant survives all
/// the way out (calls from `decode_xml_element` invoke this helper
/// directly, with `depth + 1`; a duplicate cap-check in
/// `decode_xml_element` would have its variant collapsed into
/// `ApkError::Structural` by the `.structural(ParseLayer::Aab)?` lift
/// at the call site, defeating the point of a dedicated variant).
pub(crate) fn decode_xml_node_inner(
    buf: &[u8],
    depth: usize,
) -> crate::error::Result<(XmlElement, Vec<Finding>)> {
    use crate::error::{ApkError, IntoApk, ParseLayer};
    if depth >= MAX_AAB_XML_NODE_DEPTH {
        return Err(ApkError::AabXmlNodeRecursionDepth {
            depth,
            cap: MAX_AAB_XML_NODE_DEPTH,
        });
    }
    let mut findings: Vec<Finding> = Vec::new();
    let mut pos = 0;
    while pos < buf.len() {
        let (field, wire) = read_tag(buf, &mut pos).structural(ParseLayer::Aab)?;
        match (field, wire) {
            // XmlNode.element = 1
            (1, WIRE_LEN) => {
                let slice = read_len(buf, &mut pos).structural(ParseLayer::Aab)?;
                // Custom lift: if `decode_xml_element` is propagating an
                // already-typed `ApkError` (i.e. a depth-cap trip from a
                // deeper child), pass the variant through unwrapped so
                // the dedicated `AabXmlNodeRecursionDepth` shape survives
                // to the public caller. Otherwise lift to `Structural`,
                // matching the prior call-site behavior.
                let el = match decode_xml_element(slice, &mut findings, depth) {
                    Ok(el) => el,
                    Err(e) => match e.downcast::<ApkError>() {
                        Ok(apk_err) => return Err(apk_err),
                        Err(other) => {
                            return Err(ApkError::Structural {
                                layer: ParseLayer::Aab,
                                detail: std::borrow::Cow::Owned(other.to_string()),
                            });
                        }
                    },
                };
                return Ok((el, findings));
            }
            // XmlNode.text = 2 — a text-only root has no usable element.
            _ => skip_field(buf, &mut pos, wire).structural(ParseLayer::Aab)?,
        }
    }
    Err(ApkError::Structural {
        layer: ParseLayer::Aab,
        detail: "XmlNode carried no element".into(),
    })
}

/// Read a protobuf tag (field number + wire type) from `buf` at `pos`.
fn read_tag(buf: &[u8], pos: &mut usize) -> anyhow::Result<(u32, u8)> {
    let tag = read_varint(buf, pos)?;
    let wire = (tag & 0x07) as u8;
    let field = (tag >> 3) as u32;
    Ok((field, wire))
}

fn decode_xml_element(
    buf: &[u8],
    findings: &mut Vec<Finding>,
    depth: usize,
) -> anyhow::Result<XmlElement> {
    let mut namespace = String::new();
    let mut name = String::new();
    let mut attributes: Vec<XmlAttribute> = Vec::new();
    let mut children: Vec<XmlElement> = Vec::new();

    let mut pos = 0;
    while pos < buf.len() {
        let (field, wire) = read_tag(buf, &mut pos)?;
        match (field, wire) {
            // namespace_declaration = 1 — ignored; attribute ns uris are
            // already denormalized into XmlAttribute.namespace_uri.
            (1, WIRE_LEN) => {
                let _ = read_len(buf, &mut pos)?;
            }
            // namespace_uri = 2
            (2, WIRE_LEN) => {
                let slice = read_len(buf, &mut pos)?;
                namespace = lossy_decode_str(slice, "element.namespace_uri", findings);
            }
            // name = 3
            (3, WIRE_LEN) => {
                let slice = read_len(buf, &mut pos)?;
                name = lossy_decode_str(slice, "element.name", findings);
            }
            // attribute = 4 (repeated)
            (4, WIRE_LEN) => {
                let slice = read_len(buf, &mut pos)?;
                attributes.push(decode_xml_attribute(slice, findings)?);
            }
            // child = 5 (repeated XmlNode)
            (5, WIRE_LEN) => {
                let slice = read_len(buf, &mut pos)?;
                // A child may be an element or a text node — text nodes
                // are skipped (they never carry security signal in the
                // manifest). Lossy findings from the child walk are
                // merged into the parent's findings vec so the caller
                // gets the full picture. The child node deepens the
                // recursion by one — `decode_xml_node_inner` enforces
                // `MAX_AAB_XML_NODE_DEPTH` at its entry.
                //
                // Depth-cap Errs must propagate so the typed variant
                // `ApkError::AabXmlNodeRecursionDepth` surfaces to the
                // public caller. Other Err shapes
                // preserve the prior silent-skip behavior for malformed
                // text children.
                // `depth.saturating_add(1)` is safe by construction —
                // the caller (`decode_xml_node_inner`) has already
                // checked `depth < MAX_AAB_XML_NODE_DEPTH` (= 64), so
                // `depth + 1 ≤ 64` can never overflow. Use the
                // saturating form to satisfy `clippy::arithmetic_side_effects`
                // without an explicit `#[allow]`.
                match decode_xml_node_inner(slice, depth.saturating_add(1)) {
                    Ok((el, child_findings)) => {
                        findings.extend(child_findings);
                        children.push(el);
                    }
                    Err(e @ crate::error::ApkError::AabXmlNodeRecursionDepth { .. }) => {
                        return Err(anyhow::Error::new(e));
                    }
                    Err(_) => {
                        // Preserve existing silent-skip semantics for
                        // malformed children.
                    }
                }
            }
            _ => skip_field(buf, &mut pos, wire)?,
        }
    }

    Ok(XmlElement {
        namespace,
        name,
        attributes,
        children,
    })
}

fn decode_xml_attribute(
    buf: &[u8],
    findings: &mut Vec<Finding>,
) -> anyhow::Result<XmlAttribute> {
    let mut namespace = String::new();
    let mut name = String::new();
    let mut value: Option<String> = None;
    let mut compiled: Option<String> = None;

    let mut pos = 0;
    while pos < buf.len() {
        let (field, wire) = read_tag(buf, &mut pos)?;
        match (field, wire) {
            // namespace_uri = 1
            (1, WIRE_LEN) => {
                let slice = read_len(buf, &mut pos)?;
                namespace = lossy_decode_str(slice, "attribute.namespace_uri", findings);
            }
            // name = 2
            (2, WIRE_LEN) => {
                let slice = read_len(buf, &mut pos)?;
                name = lossy_decode_str(slice, "attribute.name", findings);
            }
            // value = 3 — the plain-text form. aapt2 leaves this empty
            // for typed attributes (booleans, ints, resource refs) and
            // puts the payload in `compiled_item` instead.
            (3, WIRE_LEN) => {
                let slice = read_len(buf, &mut pos)?;
                value = Some(lossy_decode_str(slice, "attribute.value", findings));
            }
            // compiled_item = 6 — Item message with a Primitive or
            // Reference inside; we only decode the primitive / string
            // arms because that's what every manifest attribute we care
            // about ends up as.
            (6, WIRE_LEN) => {
                let slice = read_len(buf, &mut pos)?;
                compiled = decode_item(slice, findings)?;
            }
            _ => skip_field(buf, &mut pos, wire)?,
        }
    }

    let final_value = match (value, compiled) {
        (Some(v), _) if !v.is_empty() => v,
        (_, Some(c)) => c,
        (Some(v), _) => v,
        (None, None) => String::new(),
    };

    Ok(XmlAttribute {
        namespace,
        name,
        value: final_value,
    })
}

/// Decode an `aapt.pb.Item`. Only the Primitive, String, and Reference
/// arms are handled — everything else in the Item oneof returns `None`.
fn decode_item(buf: &[u8], findings: &mut Vec<Finding>) -> anyhow::Result<Option<String>> {
    let mut pos = 0;
    while pos < buf.len() {
        let (field, wire) = read_tag(buf, &mut pos)?;
        match (field, wire) {
            // ref = 1 — Reference { uint32 id = 1; string name = 2; ... }
            (1, WIRE_LEN) => {
                let slice = read_len(buf, &mut pos)?;
                return Ok(Some(decode_reference(slice, findings)?));
            }
            // str = 2 — String { string value = 1; }
            (2, WIRE_LEN) => {
                let slice = read_len(buf, &mut pos)?;
                return Ok(Some(decode_string_wrapper(slice, findings)?));
            }
            // prim = 7 — Primitive
            (7, WIRE_LEN) => {
                let slice = read_len(buf, &mut pos)?;
                return Ok(Some(decode_primitive(slice, findings)?));
            }
            _ => skip_field(buf, &mut pos, wire)?,
        }
    }
    Ok(None)
}

fn decode_reference(buf: &[u8], findings: &mut Vec<Finding>) -> anyhow::Result<String> {
    let mut id: u32 = 0;
    let mut name = String::new();
    let mut pos = 0;
    while pos < buf.len() {
        let (field, wire) = read_tag(buf, &mut pos)?;
        match (field, wire) {
            (1, WIRE_VARINT) => {
                id = read_varint(buf, &mut pos)? as u32;
            }
            (2, WIRE_LEN) => {
                let slice = read_len(buf, &mut pos)?;
                name = lossy_decode_str(slice, "reference.name", findings);
            }
            _ => skip_field(buf, &mut pos, wire)?,
        }
    }
    if !name.is_empty() {
        Ok(format!("@{name}"))
    } else {
        Ok(format!("@0x{id:08x}"))
    }
}

fn decode_string_wrapper(buf: &[u8], findings: &mut Vec<Finding>) -> anyhow::Result<String> {
    let mut pos = 0;
    while pos < buf.len() {
        let (field, wire) = read_tag(buf, &mut pos)?;
        match (field, wire) {
            (1, WIRE_LEN) => {
                let slice = read_len(buf, &mut pos)?;
                return Ok(lossy_decode_str(slice, "item.string_value", findings));
            }
            _ => skip_field(buf, &mut pos, wire)?,
        }
    }
    Ok(String::new())
}

/// Decode `aapt.pb.Primitive`. Only the fields that actually appear on
/// manifest attributes are handled; anything else is rendered as its
/// raw numeric form.
fn decode_primitive(buf: &[u8], findings: &mut Vec<Finding>) -> anyhow::Result<String> {
    let mut pos = 0;
    while pos < buf.len() {
        let (field, wire) = read_tag(buf, &mut pos)?;
        match (field, wire) {
            // int_decimal_value = 4 (int32 — zigzag? No, proto uses raw int32)
            (4, WIRE_VARINT) => {
                let v = read_varint(buf, &mut pos)? as i32;
                return Ok(v.to_string());
            }
            // int_hexadecimal_value = 5 (uint32)
            (5, WIRE_VARINT) => {
                let v = read_varint(buf, &mut pos)? as u32;
                return Ok(format!("0x{v:x}"));
            }
            // boolean_value = 6
            (6, WIRE_VARINT) => {
                let v = read_varint(buf, &mut pos)?;
                return Ok(if v != 0 {
                    "true".into()
                } else {
                    "false".into()
                });
            }
            // string_value = 8 (some Android versions) — handle defensively.
            (8, WIRE_LEN) => {
                let slice = read_len(buf, &mut pos)?;
                return Ok(lossy_decode_str(slice, "primitive.string_value", findings));
            }
            _ => skip_field(buf, &mut pos, wire)?,
        }
    }
    Ok(String::new())
}

// ── Kani formal verification harnesses ────────────────────────────────────────
//
// The proofs target `read_varint_inner` — the heap-free decode primitive.
// Targeting the inner function avoids CBMC's heap-allocation explosion on
// the outer `read_varint`'s `anyhow::Error` Err-path construction (same
// root cause as the `decode_mutf8` intractability on Mac aarch64).
//
// What Rust does *not* prove is the bytes-consumed contract: u64 ULEB128
// emits at most `ceil(64/7) = 10` bytes, so a well-behaved decoder must
// consume ≤ 10 bytes on Ok. The `shift >= 64` overflow guard at
// `read_varint_inner` enforces this; a regression that weakens the guard
// (off-by-one in `shift += 7`, wrong constant, etc.) would silently start
// accepting overlong sequences. The proof below formalizes the contract.
//
// Adding a harness here? No-panic proofs on `.get()` + `checked_*` disciplined
// functions, tautologies from bit-width assumes, re-derivations of the production
// codec, and unit-tests-in-proof-clothing are out of scope.
//
// Run with: cargo kani --package droidsaw-apk --harness decode_varint_inner_bytes_consumed_bounded
#[cfg(kani)]
mod kani_proofs {
    use super::*;

    // BOUNDS: unwind-depth = 11; reason = ULEB128(u64) emits at most 10
    // bytes (ceil(64/7) = 10); one extra for the loop-exit assertion. Same
    // pattern as `leb128_roundtrip_u32` in
    // `droidsaw-common/proofs/leb128_roundtrip.rs`.
    #[kani::proof]
    #[kani::unwind(11)]
    fn decode_varint_inner_bytes_consumed_bounded() {
        let data: [u8; 10] = kani::any();
        let mut pos = 0usize;
        if read_varint_inner(&data, &mut pos).is_ok() {
            kani::assert(pos <= 10, "u64 ULEB128 consumes at most 10 bytes on Ok");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Encode a protobuf tag (field number + wire type) to a byte vec.
    fn tag(field: u32, wire: u8) -> Vec<u8> {
        let t = (u64::from(field) << 3) | u64::from(wire);
        encode_varint(t)
    }

    fn encode_varint(mut v: u64) -> Vec<u8> {
        let mut out = Vec::new();
        while v >= 0x80 {
            out.push((v as u8) | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
        out
    }

    fn encode_len(bytes: &[u8]) -> Vec<u8> {
        let mut out = encode_varint(bytes.len() as u64);
        out.extend_from_slice(bytes);
        out
    }

    #[test]
    fn decode_minimal_manifest_xmlnode() {
        // Build a minimal XmlNode { element = XmlElement { name = "manifest",
        //                                                  attribute = [ns="", name="package", value="com.x"] } }
        let mut attr = Vec::new();
        // XmlAttribute.namespace_uri = 1 (empty string — encoded with len=0)
        attr.extend(tag(1, WIRE_LEN));
        attr.extend(encode_len(b""));
        // XmlAttribute.name = 2
        attr.extend(tag(2, WIRE_LEN));
        attr.extend(encode_len(b"package"));
        // XmlAttribute.value = 3
        attr.extend(tag(3, WIRE_LEN));
        attr.extend(encode_len(b"com.example"));

        let mut element = Vec::new();
        // XmlElement.name = 3
        element.extend(tag(3, WIRE_LEN));
        element.extend(encode_len(b"manifest"));
        // XmlElement.attribute = 4
        element.extend(tag(4, WIRE_LEN));
        element.extend(encode_len(&attr));

        let mut node = Vec::new();
        // XmlNode.element = 1
        node.extend(tag(1, WIRE_LEN));
        node.extend(encode_len(&element));

        let (root, findings) = decode_xml_node(&node).expect("decode");
        assert_eq!(root.name, "manifest");
        assert_eq!(root.attributes.len(), 1);
        assert_eq!(root.attributes[0].name, "package");
        assert_eq!(root.attributes[0].value, "com.example");
        assert!(findings.is_empty(), "clean UTF-8 input must produce no lossy findings");
    }

    #[test]
    fn decode_primitive_compiled_item_boolean() {
        // Build an XmlAttribute with an empty `value` field and a
        // compiled_item carrying a boolean primitive — this is how
        // aapt2 emits `android:debuggable="true"` into an AAB.
        let mut prim = Vec::new();
        // Primitive.boolean_value = 6, wire = varint
        prim.extend(tag(6, WIRE_VARINT));
        prim.extend(encode_varint(1));

        let mut item = Vec::new();
        // Item.prim = 7
        item.extend(tag(7, WIRE_LEN));
        item.extend(encode_len(&prim));

        let mut attr = Vec::new();
        // name = 2
        attr.extend(tag(2, WIRE_LEN));
        attr.extend(encode_len(b"debuggable"));
        // compiled_item = 6
        attr.extend(tag(6, WIRE_LEN));
        attr.extend(encode_len(&item));

        let mut findings = Vec::new();
        let decoded = decode_xml_attribute(&attr, &mut findings).expect("attr");
        assert_eq!(decoded.name, "debuggable");
        assert_eq!(decoded.value, "true");
        assert!(findings.is_empty());
    }

    #[test]
    fn truncated_varint_errors_cleanly() {
        // Continuation bit set with no follow-up byte — must not panic.
        let bad = vec![0x80];
        assert!(decode_xml_node(&bad).is_err());
    }

    /// Adversarial fixture: XmlAttribute with `\xff` in the attribute name.
    ///
    /// Adversarial fixture: an attacker crafts an AAB whose protobuf
    /// attribute-name field contains a non-UTF-8 byte. The parser must
    /// still complete successfully (lenient) but MUST emit exactly one
    /// AAB_LOSSY_ATTRIBUTE_NAME finding so the caller can surface the
    /// desync signal.
    #[test]
    fn lossy_attribute_name_emits_finding() {
        // Build XmlAttribute { namespace_uri="", name=b"android\xff:pkg", value="com.example" }
        let bad_name: &[u8] = b"android\xff:pkg";
        let mut attr = Vec::new();
        // namespace_uri = 1 (empty)
        attr.extend(tag(1, WIRE_LEN));
        attr.extend(encode_len(b""));
        // name = 2 — contains \xff
        attr.extend(tag(2, WIRE_LEN));
        attr.extend(encode_len(bad_name));
        // value = 3
        attr.extend(tag(3, WIRE_LEN));
        attr.extend(encode_len(b"com.example"));

        let mut element = Vec::new();
        // XmlElement.name = 3
        element.extend(tag(3, WIRE_LEN));
        element.extend(encode_len(b"manifest"));
        // attribute = 4
        element.extend(tag(4, WIRE_LEN));
        element.extend(encode_len(&attr));

        let mut node = Vec::new();
        // XmlNode.element = 1
        node.extend(tag(1, WIRE_LEN));
        node.extend(encode_len(&element));

        // Parse must succeed (lenient).
        let (root, findings) = decode_xml_node(&node).expect("lossy decode must succeed");
        assert_eq!(root.name, "manifest");
        assert_eq!(root.attributes.len(), 1);
        // The decoded name contains U+FFFD in place of \xff.
        assert!(
            root.attributes[0].name.contains('\u{FFFD}'),
            "expected U+FFFD substitution in attribute name, got: {:?}",
            root.attributes[0].name,
        );
        // Exactly one finding must fire.
        assert_eq!(
            findings.len(),
            1,
            "expected exactly 1 AAB_LOSSY_ATTRIBUTE_NAME finding, got: {findings:?}"
        );
        assert_eq!(findings[0].id, AAB_LOSSY_ATTRIBUTE_NAME);
        assert_eq!(findings[0].severity, droidsaw_common::Severity::Low);
        assert!(
            findings[0].detail.contains("attribute.name"),
            "finding detail must identify the field site, got: {}",
            findings[0].detail,
        );
    }

    /// Adversarial fixture: `\xff` in an element name (not an attribute).
    #[test]
    fn lossy_element_name_emits_finding() {
        let bad_name: &[u8] = b"man\xffifest";
        let mut element = Vec::new();
        // XmlElement.name = 3 — contains \xff
        element.extend(tag(3, WIRE_LEN));
        element.extend(encode_len(bad_name));

        let mut node = Vec::new();
        node.extend(tag(1, WIRE_LEN));
        node.extend(encode_len(&element));

        let (root, findings) = decode_xml_node(&node).expect("element lossy decode must succeed");
        assert!(
            root.name.contains('\u{FFFD}'),
            "expected U+FFFD substitution in element name"
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, AAB_LOSSY_ATTRIBUTE_NAME);
        assert!(findings[0].detail.contains("element.name"));
    }

    /// Clean UTF-8 input must produce zero findings regardless of attribute count.
    #[test]
    fn clean_utf8_produces_no_findings() {
        let mut attr = Vec::new();
        attr.extend(tag(2, WIRE_LEN));
        attr.extend(encode_len(b"android:versionCode"));
        attr.extend(tag(3, WIRE_LEN));
        attr.extend(encode_len(b"42"));

        let mut element = Vec::new();
        element.extend(tag(3, WIRE_LEN));
        element.extend(encode_len(b"manifest"));
        element.extend(tag(4, WIRE_LEN));
        element.extend(encode_len(&attr));

        let mut node = Vec::new();
        node.extend(tag(1, WIRE_LEN));
        node.extend(encode_len(&element));

        let (_, findings) = decode_xml_node(&node).expect("clean decode");
        assert!(
            findings.is_empty(),
            "clean UTF-8 must produce no findings: {findings:?}"
        );
    }

    /// Build an `n`-deep chain of `XmlNode { element { child { ... } } }`.
    /// Each level wraps the next via `XmlNode.element = 1` and
    /// `XmlElement.child = 5`.
    fn build_nested_xml_node(n: usize) -> Vec<u8> {
        // Innermost element: empty body. Walk outward, wrapping in
        // XmlElement.child = 5 (WIRE_LEN) then XmlNode.element = 1 (WIRE_LEN).
        let mut element: Vec<u8> = Vec::new();
        for _ in 0..n {
            // Wrap current `element` as an XmlNode.
            let mut node = Vec::new();
            node.extend(tag(1, WIRE_LEN));
            node.extend(encode_len(&element));
            // Wrap that node as the only child of a new XmlElement.
            let mut next_element = Vec::new();
            next_element.extend(tag(5, WIRE_LEN));
            next_element.extend(encode_len(&node));
            element = next_element;
        }
        // Final outer XmlNode wrapping the outermost element.
        let mut out = Vec::new();
        out.extend(tag(1, WIRE_LEN));
        out.extend(encode_len(&element));
        out
    }

    /// Just-under-cap chain (innermost frame at depth = MAX - 1) must
    /// decode cleanly — the cap is inclusive on the rejection side
    /// (`>= MAX` returns Err), so a chain that bottoms out exactly at
    /// MAX - 1 child-deepening steps is the last valid input.
    #[test]
    fn nested_xml_node_just_under_cap_decodes() {
        // MAX_AAB_XML_NODE_DEPTH - 1 child-wrap rounds means
        // decode_xml_node_inner is entered MAX times (depth=0..MAX-1) —
        // all below the cap.
        let depth = MAX_AAB_XML_NODE_DEPTH - 1;
        let raw = build_nested_xml_node(depth);
        let _ = decode_xml_node(&raw).expect("just-under-cap depth must decode");
    }

    /// At-cap chain returns the dedicated typed Err variant — proves the
    /// stack-overflow path is replaced by a bounded, typed rejection.
    /// The variant survives the unwind through every intermediate
    /// `decode_xml_element → decode_xml_node_inner` boundary because the
    /// node-side lift downcasts `anyhow::Error` to `ApkError` before
    /// falling back to `ApkError::Structural`.
    #[test]
    fn nested_xml_node_at_cap_returns_typed_err() {
        use crate::error::ApkError;
        let raw = build_nested_xml_node(MAX_AAB_XML_NODE_DEPTH);
        let err = decode_xml_node(&raw).expect_err("at-cap depth must Err");
        match err {
            ApkError::AabXmlNodeRecursionDepth { depth, cap } => {
                assert_eq!(cap, MAX_AAB_XML_NODE_DEPTH);
                assert!(
                    depth >= MAX_AAB_XML_NODE_DEPTH,
                    "depth ({depth}) must be ≥ cap ({MAX_AAB_XML_NODE_DEPTH})"
                );
            }
            other => panic!("expected AabXmlNodeRecursionDepth variant, got {other:?}"),
        }
    }

    /// Deep-but-attacker-shaped chain (10000-deep, well past MAX) must
    /// not panic — the cap converts the attacker's stack-overflow path
    /// into a bounded typed Err. This is the gauge for the recursion-cap
    /// non-negotiable §1 (no panics on adversarial input).
    #[test]
    fn nested_xml_node_attacker_depth_does_not_panic() {
        let raw = build_nested_xml_node(10_000);
        let _ = decode_xml_node(&raw); // either Err or Ok; must not panic
    }
}
