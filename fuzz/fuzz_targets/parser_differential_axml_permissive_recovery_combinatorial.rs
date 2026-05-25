#![no_main]

// Cross-axis integration fuzz target for `ParseConfig.dangerous.*` opt-ins.
//
// Validates that combining multiple recovery opt-ins does not produce
// parse divergences that single-opt fuzz targets miss. The sibling
// `parser_differential_axml.rs` covers per-option behavior against a
// reference oracle; this target enumerates every enablement subset of
// `PermissiveRecoveryOpts` for each fuzz input to catch composition effects.
//
// Properties asserted:
//
// 1. **Subsumption — extra opt-ins never restrict.** If a config
//    `A` accepts an input, every config `B ⊇ A` (B enables at least
//    every opt A enables) must also accept it. Enabling more
//    recovery shouldn't cause new rejections.
//
// 2. **Shape stability under no-op opt-in.** If a config `A`
//    accepts an input AND a config `B ⊇ A` accepts it, the
//    `AxmlParseShape` (string_count, element_count,
//    attribute_count_total, root_element_name) MUST match between
//    A and B. Opt-ins are only allowed to add `findings` entries —
//    they MUST NOT silently change the shape. A shape mismatch
//    means an opt-in's recovery path triggered on an input that
//    the lesser config parsed cleanly — exactly the
//    selectively-blinded class.
//
// Findings divergence is acceptable: the AXML_MULTIPLE_ROOTS
// finding is supposed to appear when `accept_multi_root` is on
// and the input has multi-root structure.
//
// Today's `PermissiveRecoveryOpts` has N=1 fields (`accept_multi_root`), so
// the combinatorial space is 2 enablement subsets per input. As
// more opts land, the bit-masked subset enumeration extends
// naturally up to N=8 (256 subsets per input — past that, sample).
//
// Pattern parallel: `fuzz_targets/parser_differential_axml.rs`
// (per-opt, oracle-comparison). This target's job is the cross-opt
// composition; it does NOT compare against the naive oracle, only
// against itself across enablement subsets.

use droidsaw_apk::binary_xml::BinaryXml;
use droidsaw_apk::config::ParseConfig;
use libfuzzer_sys::fuzz_target;

/// Number of `PermissiveRecoveryOpts` fields. Update when adding new opts.
/// At N=3: 8 enablement subsets per input.
const N_PERMISSIVE_RECOVERY_OPTS: u32 = 3;

fn cfg_for_subset(subset: u32) -> ParseConfig {
    let mut cfg = ParseConfig::strict();
    if subset & 0b0001 != 0 {
        cfg.permissive_recovery.accept_multi_root = true;
    }
    if subset & 0b0010 != 0 {
        cfg.permissive_recovery.accept_unclosed_elements = true;
    }
    if subset & 0b0100 != 0 {
        cfg.permissive_recovery.accept_orphan_end_element = true;
    }
    cfg
}

fuzz_target!(|data: &[u8]| {
    // Cap subsets at 2^N to avoid unbounded iteration as N grows;
    // also cap the absolute max at 256 (N=8) for per-iteration cost.
    let subsets_count = 1u32 << N_PERMISSIVE_RECOVERY_OPTS.min(8);

    let mut results: Vec<(u32, Result<BinaryXml, _>)> = Vec::with_capacity(subsets_count as usize);
    for subset in 0..subsets_count {
        let cfg = cfg_for_subset(subset);
        results.push((subset, BinaryXml::decode_with_config(data, &cfg)));
    }

    // Pair every (a, b) where b ⊇ a (every bit of a is set in b)
    // and assert the two properties on the pair.
    for i in 0..results.len() {
        for j in 0..results.len() {
            let (subset_a, result_a) = &results[i];
            let (subset_b, result_b) = &results[j];
            if subset_a == subset_b {
                continue;
            }
            // b must be a superset of a's enabled bits.
            if (subset_a & subset_b) != *subset_a {
                continue;
            }

            match (result_a, result_b) {
                // Property 1: A accepts ⇒ B accepts.
                (Ok(xml_a), Err(err_b)) => {
                    panic!(
                        "SUBSUMPTION VIOLATION: subset 0b{subset_a:04b} accepted but \
                         superset 0b{subset_b:04b} rejected\n\
                         a_shape: {:#?}\n\
                         b_err: {err_b:?}",
                        xml_a.to_shape(),
                    );
                }

                // Property 2: A accepts AND B accepts ⇒ shape matches.
                (Ok(xml_a), Ok(xml_b)) => {
                    let shape_a = xml_a.to_shape();
                    let shape_b = xml_b.to_shape();
                    if shape_a != shape_b {
                        panic!(
                            "SHAPE DIVERGENCE under no-op opt-in: subset 0b{subset_a:04b} \
                             produced different shape than superset 0b{subset_b:04b}\n\
                             a_shape: {shape_a:#?}\n\
                             b_shape: {shape_b:#?}\n\
                             Selectively-blinded parse: an opt-in changed the parse \
                             tree on an input that did not require recovery."
                        );
                    }
                }

                // A rejects (Err) — B may accept or reject; both fine.
                (Err(_), _) => {}
            }
        }
    }
});
