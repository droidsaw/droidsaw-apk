#![no_main]

// Differential oracle fuzz target for AXML (Android Binary XML) parser.
//
// Property: for every raw byte slice where production succeeds,
// `naive_parse_axml(data)` must equal `BinaryXml::decode(data).to_shape()`.
//
// Any shape divergence is a silent-wrong-parse bug at layer 1 of the
// layered-oracle architecture. The oracle catches bugs that panic-fuzz
// and ASAN cannot: wrong-answer-that-doesn't-crash.
//
// Sibling pattern: droidsaw-dex/fuzz/fuzz_targets/parser_differential.rs.
// Known bug-shapes that the oracle is designed to catch:
// - Integer truncation in chunk_size → wrong string pool size.
// - Off-by-one in element_count / attribute_count.
// - Namespace-URI string-index drift on sparse string pools.
// - UTF-16-vs-UTF-8 flag misinterpretation → wrong string content.
//
// Harness design (mirrors the dex sibling):
// - If both fail:              skip (agreement by rejection).
// - If both succeed:           assert AxmlParseShape equality.
// - If prod accepts, oracle rejects: panic (oracle is too strict; oracle
//   bug — fix in src/binary_xml_oracle.rs, not production).
// - If oracle accepts, prod rejects: skip (oracle is more permissive;
//   production has additional checks the oracle intentionally skips —
//   END_ELEMENT pairing, string-pool-index OOB validation in attributes,
//   chunk-sequence protocol checks, etc.).
// - Stateless: no internal mutation across fuzz iterations.

use droidsaw_apk::binary_xml::BinaryXml;
use droidsaw_apk::binary_xml_oracle::naive_parse_axml;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let prod = BinaryXml::decode(data);
    let oracle = naive_parse_axml(data);

    match (&prod, &oracle) {
        // Both fail — no shape to compare. OK.
        (Err(_), Err(_)) => {}

        // Both succeed — assert AxmlParseShape equality. This is where
        // AXML-B1..B4 surface.
        (Ok(prod_xml), Ok(oracle_shape)) => {
            let prod_shape = prod_xml.to_shape();
            assert_eq!(
                prod_shape,
                *oracle_shape,
                "AXML ParseShape DIVERGED on production-accepted input\n\
                 production: {prod_shape:#?}\n\
                 oracle:     {oracle_shape:#?}"
            );
        }

        // Production accepted but oracle rejected — oracle is too strict.
        // Hard assertion: the oracle must agree with production on any
        // input production accepts. The fix is in the oracle, not production.
        (Ok(prod_xml), Err(oracle_err)) => {
            let prod_shape = prod_xml.to_shape();
            panic!(
                "ORACLE-REJECTED what production accepted\n\
                 oracle_err: {oracle_err:?}\n\
                 prod_shape: {prod_shape:#?}"
            );
        }

        // Oracle accepted but production rejected — oracle is more permissive.
        // Not a hard assertion: production performs unclosed-element checking,
        // string-pool-index OOB validation in attributes, chunk-sequence
        // protocol checks, and other semantic gates the structural oracle
        // intentionally skips. Skip.
        (Err(_prod_err), Ok(_oracle_shape)) => {
            // Expected for inputs rejected by production's semantic gates.
        }
    }
});
