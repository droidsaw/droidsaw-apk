// SPDX-License-Identifier: BSD-3-Clause

//! # droidsaw-apk
//!
//! Static analysis library for Android APK files. Parses the APK container and
//! every layer inside it — `AndroidManifest.xml` (binary XML), DEX bytecode
//! headers, ELF shared libraries, APK signing blocks (v1/v2/v3/v4), network
//! security config, and resource tables — then emits structured security
//! findings.
//!
//! ## Quick start
//!
//! ```no_run
//! use droidsaw_apk::Apk;
//! use std::path::Path;
//!
//! let apk = Apk::parse(Path::new("app.apk"))?;
//! println!("{}", apk.summary());
//!
//! // Run the full audit
//! for f in apk.audit_security() {
//!     println!("[{}] {}", f.severity, f);
//! }
//!
//! // Signing analysis (v1 + v2/v3/v4 with digest verification)
//! let signing = apk.signing_info()?;
//! for f in signing.security_findings() {
//!     println!("[{}] {}", f.severity, f);
//! }
//! # Ok::<(), anyhow::Error>(())
//! ```
//!
//! ## Split APKs
//!
//! ```no_run
//! use droidsaw_apk::Apk;
//! let apk = Apk::parse_multiple(&[
//!     "base.apk",
//!     "config.arm64_v8a.apk",
//!     "config.en.apk",
//! ])?;
//! # Ok::<(), anyhow::Error>(())
//! ```
//!
//! ## Batch-GCD across a key corpus
//!
//! ```no_run
//! use droidsaw_apk::{Apk, signing};
//!
//! let keys: Vec<_> = ["a.apk", "b.apk", "c.apk"].iter()
//!     .filter_map(|p| Apk::parse(std::path::Path::new(p)).ok())
//!     .filter_map(|apk| signing::extract_key_material(&apk))
//!     .collect();
//!
//! for sf in signing::batch_gcd(&keys) {
//!     println!("{} ↔ {} share {}-bit factor", sf.package_a, sf.package_b, sf.gcd_bits);
//! }
//! ```
//!
//! ## Modules
//!
//! - [`apk`] — top-level APK container parser, orchestrates sub-audits
//! - [`manifest`] — `AndroidManifest.xml` (permissions, components, intent filters, deep links)
//! - [`signing`] — PKCS#7 v1 cert, v2/v3/v4 signing blocks, AOSP-compliant digest verification, batch-GCD
//! - [`network_security`] — `network_security_config.xml` (cleartext, pinning, trust anchors)
//! - [`resources`] — `resources.arsc` (resource shadowing detection)
//! - [`dex`] — DEX header stats, native methods, string scanning, obfuscation metrics
//! - [`elf`] — ELF parser for `.so` files (JNI exports, `.init_array`, RWX segments)
//! - [`permissions`] — Android permission knowledge base + lattice operations
//! - [`binary_xml`] — AXML decoder (string pool, element tree)

#![forbid(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::disallowed_types)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::unreachable,
        clippy::todo,
        clippy::arithmetic_side_effects,
        clippy::indexing_slicing,
        clippy::string_slice,
        clippy::let_underscore_future,
        clippy::await_holding_lock,
        clippy::await_holding_refcell_ref,
        clippy::if_let_mutex,
        clippy::large_futures,
        clippy::as_underscore,
        clippy::cast_lossless,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss,
        clippy::cast_possible_wrap,
        clippy::unused_result_ok,
        clippy::let_underscore_must_use,
        clippy::map_err_ignore,
        clippy::allow_attributes_without_reason,
        // as_conversions promoted to deny at crate root (matches hermes
        // discipline). Phase 0 surfaced ~340 non-test sites across ~25
        // src/ files. Landing pattern (bulk-cluster allow + per-site
        // PROOF taxonomy):
        //   - <=5-site files: per-site `#[allow(clippy::as_conversions,
        //     reason = "PROOF: ...")]`.
        //   - 5-30-site files: file-level `#![cfg_attr(not(test),
        //     allow(clippy::as_conversions, reason = "PROOF (bulk, N sites):
        //     <cluster signal>"))]`.
        //   - >30-site files (elf.rs, dex.rs, binary_xml.rs): same bulk
        //     allow with PROOF text identifying the cast taxonomy.
        // Per-site refinement of bulk allows deferred.
        clippy::as_conversions,
    )
)]
#![warn(missing_docs)]
#![warn(unreachable_pub)]

pub mod aab;
pub mod accessibility;
pub mod apk;
pub mod split;
pub mod asset_format;
pub mod backend_vendor;
pub mod baseline_profile;
pub mod binary_xml;
pub mod binary_xml_oracle;
pub mod config;
pub mod dex;
pub mod dex_sdk_versions;
pub mod elf;
pub mod error;
pub mod firebase;
pub mod guard;
pub mod manifest;
pub mod manifest_mf;
pub mod network_security;
pub mod obfuscation;
pub mod permissions;
pub mod shielding_signatures;
pub mod resources;
pub mod ml_models;
pub mod native_lib_versions;
pub mod nested_jar_cataloger;
pub mod resources_oracle;
pub mod sdk_inventory;
pub mod sdk_inventory_metadata;
pub mod signer_allowlist;
pub mod signing;
pub mod signing_sf;
pub mod v4_merkle;
pub mod v4_sidecar;
pub mod widget_provider;
pub mod yara_scan;
pub mod yara_verify;

// Re-export shared types from droidsaw-common
pub use droidsaw_common::{
    EntropyPattern, EntropyProfile, Finding, Layer, Severity, entropy_profile, shannon_entropy,
};

pub use apk::{AabStringKind, AabStringRecord, Apk, DexEntry, DexStats};
pub use split::{MAX_SPLITS, discover_splits, split_name};
pub use aab::AAB_LOSSY_ATTRIBUTE_NAME;
pub use binary_xml::{
    AXML_FINDINGS_TRUNCATED, AXML_MULTIPLE_ROOTS, AXML_NON_CANONICAL_HEADER_SIZE,
    AXML_STRING_POOL_INDEX_OOB, AXML_STRING_POOL_LOSSY, AXML_TREE_DEPTH_EXCEEDED,
    AXML_ORPHAN_END_ELEMENT, AXML_TREE_ELEMENT_COUNT_EXCEEDED, AXML_UNCLOSED_ELEMENTS,
};
pub use config::{PermissiveRecoveryOpts, ParseConfig, UnknownChunk};
pub use error::{ApkError, ParseLayer};
pub use manifest::{EntryPoint, Manifest, RiskProfile};
pub use network_security::NetworkSecurityConfig;
pub use resources::{
    ARSC_CHUNK_HEADER_SIZE_UNDERSIZED, ARSC_PACKAGE_COUNT_MISMATCH, ARSC_PARSE_FAILED,
    ARSC_TOTAL_SIZE_MISMATCH,
    ResourceTable, ResourceValue,
};
pub use signing::SigningInfo;

/// Re-export of entropy utilities from `droidsaw-common`.
// Compatibility alias — `droidsaw_apk::entropy::*` resolves here
pub mod entropy {
    pub use droidsaw_common::{EntropyPattern, EntropyProfile, entropy_profile, shannon_entropy};
}

// Kani Tier-1 proof bodies live in `proofs/` (sibling to `src/`); module is
// `#[cfg(kani)]`-gated and invisible to normal builds / tests / clippy.
#[cfg(kani)]
#[path = "../proofs/subject_dn_escape.rs"]
mod proof_subject_dn_escape;

#[cfg(kani)]
#[path = "../proofs/manifest_mf_base64_positional.rs"]
mod proof_manifest_mf_base64_positional;

#[cfg(kani)]
#[path = "../proofs/aab_xml_depth.rs"]
mod proof_aab_xml_depth;

#[cfg(kani)]
#[path = "../proofs/restableconfig_parse_bound.rs"]
mod proof_restableconfig_parse_bound;

#[cfg(kani)]
#[path = "../proofs/resources_type_id_nonzero.rs"]
mod proof_resources_type_id_nonzero;

#[cfg(kani)]
#[path = "../proofs/der_set_member_cmp.rs"]
mod proof_der_set_member_cmp;

#[cfg(kani)]
#[path = "../proofs/v4_signed_data_layout.rs"]
mod proof_v4_signed_data_layout;
