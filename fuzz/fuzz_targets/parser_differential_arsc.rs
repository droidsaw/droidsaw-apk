#![no_main]

// Differential oracle fuzz target for ARSC (Android resources.arsc) parser.
//
// Property: for every raw byte slice where production succeeds,
// `naive_parse_arsc(data)` must equal `ResourceTable::parse(data).to_shape()`.
//
// Any shape divergence is a silent-wrong-parse bug at layer 1 of the
// layered-oracle architecture.
//
// Sibling pattern: src/binary_xml_oracle.rs / parser_differential_axml.rs.
// Known bug-shapes that the oracle is designed to catch:
// - Package ID shift drift → wrong package_count / first_package_id.
// - Sparse type-chunk offset handling → wrong entry_count / type_id_count.
// - Overlay package handling → wrong package_count (separate vs merged treatment).
// - Staged-alias misresolution → wrong entry_count (exposure, hiding, duplication).
//
// Harness design (4-arm, same as the AXML sibling):
// - Both fail              -> skip.
// - Both succeed           -> assert ArscParseShape equality.
// - Prod-Ok, oracle-Err    -> panic (oracle bug to fix in resources_oracle.rs).
// - Oracle-Ok, prod-Err    -> skip (production has stricter validation).

use droidsaw_apk::resources::ResourceTable;
use droidsaw_apk::resources_oracle::naive_parse_arsc;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let prod = ResourceTable::parse(data);
    let oracle = naive_parse_arsc(data);

    match (&prod, &oracle) {
        (Err(_), Err(_)) => {}

        (Ok(prod_table), Ok(oracle_shape)) => {
            let prod_shape = prod_table.to_shape();
            assert_eq!(
                prod_shape,
                *oracle_shape,
                "ARSC ParseShape DIVERGED on production-accepted input\n\
                 production: {prod_shape:#?}\n\
                 oracle:     {oracle_shape:#?}"
            );
        }

        (Ok(prod_table), Err(oracle_err)) => {
            let prod_shape = prod_table.to_shape();
            panic!(
                "ORACLE-REJECTED what production accepted\n\
                 oracle_err: {oracle_err:?}\n\
                 prod_shape: {prod_shape:#?}"
            );
        }

        (Err(_prod_err), Ok(_oracle_shape)) => {
            // Production has stricter validation; skip.
        }
    }
});
