#![no_main]

// Invariant 1 (panic-freedom): `aab::decode_xml_node` parses arbitrary bytes
// through the Protobuf-varint walks + length-delimited field decoding (varint
// shift accumulator + length advance + per-field nested decode). Never
// panics on adversarial input; returns either Ok((XmlElement, Vec<Finding>))
// or typed Err on malformed Protobuf.
//
// Invariant 2 (structural — element count bounded by input): the total number
// of XmlElement nodes reachable from the root (including children, recursively)
// is bounded by `data.len()`. Every element requires at least one byte to
// encode, so a count exceeding the input size is impossible from a well-behaved
// parser and indicates an infinite loop or an unchecked allocation.
//
// Note: the `name` field is optional in the AAB Protobuf schema; an empty name
// on the root is a valid decode outcome and is not asserted against.

use libfuzzer_sys::fuzz_target;

fn count_elements(el: &droidsaw_apk::binary_xml::XmlElement) -> usize {
    1 + el.children.iter().map(count_elements).sum::<usize>()
}

fuzz_target!(|data: &[u8]| {
    // decode_xml_node now returns (XmlElement, Vec<Finding>) on Ok.
    let Ok((root, _findings)) = droidsaw_apk::aab::decode_xml_node(data) else {
        return;
    };

    // Invariant 2: total element count ≤ input length.
    let total = count_elements(&root);
    assert!(
        total <= data.len().max(1),
        "aab::decode_xml_node: element count ({total}) exceeds input length ({})",
        data.len(),
    );
});
