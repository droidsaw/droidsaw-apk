//! APK signing certificate analysis.
//!
//! Parses PKCS#7 (CMS) SignedData from META-INF/*.RSA to extract the X.509
//! signing certificate. Detects APK Signature Scheme v2/v3 signing blocks.
#![allow(
    clippy::cast_possible_truncation,
    reason = "PROOF: APK signing-block parsing + DER buffer math. `BigUint::bits() as u32` and DER-payload byte-length → bit-count widens are bounded by the DER buffer length (capped by the APK signing-block per-entry size limit `ArchiveByteBudget`). PKCS#7 SignedData offsets are read via `.get()`-checked slices."
)]

#![allow(missing_docs, reason = "internal")]

mod factoring;
pub use factoring::{
    batch_gcd, batch_gcd_quasilinear, fermat_factor, is_roca_key, small_prime_factor,
    wiener_candidate, SharedFactor,
};
// Test-internal helpers — kept `pub(super)` for the signing/mod.rs
// test mod to call directly. Not part of the public API.
#[cfg(test)]
use factoring::{batch_gcd_product_remainder_tree, roca_allowed_residues};

pub(crate) mod subject;
pub use subject::{extract_subject_cn, extract_subject_organization, signer_org_matches_any};

mod oids;
pub(crate) mod der_walker;
mod keyinfo;
mod verify;
use der::oid::ObjectIdentifier;
use der_walker::*;
use keyinfo::*;
use oids::*;
use verify::*;

mod types;
pub use types::{
    CertChainClaims, CertChainVerification, InvalidReason, ResignArtifactConfidence,
    RotationLineageClaims, RotationLineageVerification, SignatureValidity, SigningFindingsContext,
    V1InvalidReason, V1NotVerifiedReason, V1Pkcs7VerifiedClaims, V1SelfSignedClaim,
    V1SelfSignedClaims, V1SignatureValidity, Verified, MAX_CERT_CHAIN_LEN,
};
#[cfg(feature = "test-construct-verified")]
pub use types::construct_verified_for_test;

/// Module-local helper: convert the FIRST 8 bytes of a slice to little-endian u64.
/// Returns 0 if the slice is shorter than 8 bytes (defense-in-depth — callers
/// already obtain the slice via `crate::guard::slice_at(.., 8, ..)` so 0 is
/// unreachable on the well-formed-input path).
#[inline]
fn read_u64_le_head(slice: &[u8]) -> u64 {
    u64::from_le_bytes(<[u8; 8]>::try_from(slice.get(..8).unwrap_or(&[])).unwrap_or([0; 8]))
}

/// Module-local helper: read 4 bytes at `offset` into a slice as little-endian u32.
/// Returns 0 if `offset + 4 > slice.len()`.
#[inline]
fn read_u32_le_at(slice: &[u8], offset: usize) -> u32 {
    let end = match offset.checked_add(4) {
        Some(e) => e,
        None => return 0,
    };
    u32::from_le_bytes(<[u8; 4]>::try_from(slice.get(offset..end).unwrap_or(&[])).unwrap_or([0; 4]))
}

use crate::manifest::{Finding, Severity};


/// Lightweight snapshot of a [`SigningInfo`] for `droidsaw_common::diag`
/// bundle dumps. Full serialization is inadvisable — `SignerInfo`
/// carries raw RSA moduli / EC points / signed-data blobs as `Vec<u8>`
/// (serde renders as JSON-of-ints), and a v3 chain ships megabytes.
/// Summary keeps scheme presence + per-signer rows as strings.
#[derive(serde::Serialize)]
pub(crate) struct SigningSummary<'a> {
    pub v1_present: bool,
    pub v2_present: bool,
    pub v2_digest_verified: Option<bool>,
    pub v3_present: bool,
    pub v3_digest_verified: Option<bool>,
    pub v4_present: bool,
    pub source_stamp_present: bool,
    pub signing_block_ids: &'a [u32],
    pub signers: Vec<String>,
}

impl<'a> From<&'a SigningInfo> for SigningSummary<'a> {
    fn from(info: &'a SigningInfo) -> Self {
        Self {
            v1_present: info.v1_cert.is_some(),
            v2_present: info.v2_present,
            v2_digest_verified: info.v2_digest_verified,
            v3_present: info.v3_present,
            v3_digest_verified: info.v3_digest_verified,
            v4_present: info.v4_present,
            source_stamp_present: info.source_stamp_present,
            signing_block_ids: &info.signing_block_ids,
            signers: info
                .signers
                .iter()
                .map(|s| {
                    let scheme = match s.scheme {
                        SigningScheme::V2 => "V2",
                        SigningScheme::V3 => "V3",
                    };
                    format!(
                        "{scheme} {algo}:{bits} {sha:?} {verified:?}",
                        algo = s.public_key_algorithm,
                        bits = s.public_key_size_bits,
                        sha = s.cert_sha256,
                        verified = s.signature_verified,
                    )
                })
                .collect(),
        }
    }
}

/// Signing information extracted from an APK.
#[derive(Debug, Default)]
pub struct SigningInfo {
    /// X.509 certificate from v1 signing (META-INF/*.RSA)
    pub v1_cert: Option<CertInfo>,
    /// PKCS#7 digest algorithm used to sign the APK (e.g., "SHA-256", "SHA-1", "MD5")
    pub pkcs7_digest_algorithm: Option<String>,
    /// APK Signature Scheme v2 block present
    pub v2_present: bool,
    /// APK Signature Scheme v3 block present
    pub v3_present: bool,
    /// APK Signature Scheme v4 (fs-verity) present
    pub v4_present: bool,
    /// Google Play source stamp present
    pub source_stamp_present: bool,
    /// All signing block pair IDs found (for unknown ID detection)
    pub signing_block_ids: Vec<u32>,
    /// SHA-256 fingerprint of the Google Play source stamp signer cert, if present.
    /// Computed from the stamp cert DER after stripping the outer length prefix.
    pub source_stamp_fingerprint: Option<String>,
    /// Full parsed source stamp block with signatures and verification state.
    pub source_stamp: Option<SourceStamp>,
    /// Parsed v2/v3 signer details
    pub signers: Vec<SignerInfo>,
    /// Whether the v2 digest was verified against APK contents
    pub v2_digest_verified: Option<bool>,
    /// Whether the v3 digest was verified against APK contents
    pub v3_digest_verified: Option<bool>,
    /// Number of certificates in the v1 PKCS#7 chain (0 if no v1 signing)
    pub v1_chain_length: u32,
    /// Whether the v1 signing certificate is **cryptographically** self-signed:
    /// the certificate's signature verifies under its own embedded SPKI AND
    /// the subject DN equals the issuer DN. This field reflects the
    /// conjunction of DN equality and cryptographic verification.
    /// See [`SigningInfo::v1_self_signed_claim`] for the richer four-way
    /// state (CA-impersonation primitive, unverified DN-claim, algorithm
    /// unsupported).
    pub v1_self_signed: bool,
    /// RFC 5280 §4.1.1.3 self-sign verification outcome for the v1 signing
    /// certificate. `None` when no v1 PKCS#7 envelope is present.
    /// See [`V1SelfSignedClaim`].
    pub v1_self_signed_claim: Option<V1SelfSignedClaim>,
    /// Outcome of v1 (JAR / PKCS#7) SignerInfo signature verification per
    /// RFC 5652 §5.4. `None` when no v1 signing is present. This field
    /// carries the load-bearing attestation. See [`V1SignatureValidity`]
    /// for the four-way distinction between `Verified` /
    /// `SignerInfoInvalid` / `AlgorithmUnsupported` / `NotVerified`.
    pub v1_signature_validity: Option<V1SignatureValidity>,
    /// Human-readable algorithm description from the SignerInfo
    /// `signatureAlgorithm` OID (e.g. "SHA-256 with RSA",
    /// "rsaEncryption"). `None` when no v1 signing or SignerInfo absent.
    pub v1_signature_algorithm: Option<String>,
    /// Captured SignerInfo `digestAlgorithm` OID and `signatureAlgorithm` OID
    /// — module-private helpers used by [`SigningInfo::verify_v1_with_sf`]
    /// to defer signature verification until the matching `*.SF` bytes
    /// are available on the call site. Not exposed publicly.
    pub(crate) v1_signer_digest_oid: Option<ObjectIdentifier>,
    pub(crate) v1_signer_signature_algo_oid: Option<ObjectIdentifier>,
    pub(crate) v1_signer_encrypted_digest: Vec<u8>,
    pub(crate) v1_signer_signed_attrs_set: Option<Vec<u8>>,
    /// A.5 / TD-11 — AOSP "verity padding" block (`0x42726577`, ASCII
    /// "wreB") content sanity. This is the *real* padding block that
    /// exists purely to round the signing block out to a 4 KB multiple;
    /// it must be all zeros per AOSP convention. Any nonzero byte is
    /// either post-sign tampering or a stashed-data channel. `None`
    /// when no padding block is present; `Some(count)` holds the
    /// nonzero byte count.
    pub verity_padding_nonzero_bytes: Option<usize>,
    /// TD-11 — Google Play Frosting block (`0x2146444e`). Previously
    /// misclassified as the AOSP padding block, but the corpus
    /// evidence is unambiguous: its content is a high-entropy
    /// protobuf-wrapped signed attestation (version / algo / key-id /
    /// timestamp, then a length-delimited signature + cert chain)
    /// that Google Play injects at distribution time. Presence is a
    /// reliable "distributed via Play" provenance signal, not a
    /// tamper indicator.
    pub play_frosting_present: bool,
    /// A.3 — parsed v4 `.idsig` fs-verity sidecar, when one was found
    /// next to the APK on disk. When this is `Some`, `v4_present` is
    /// also set. The embedded `apk_digest` field is cross-checked
    /// against the v3 signer's content digest (sidecar-substitution
    /// detector); the fs-verity Merkle root and the sidecar's own
    /// signature over `signed_data` are verified separately — see
    /// [`SigningInfo::v4_computed_merkle_root`] and
    /// [`SigningInfo::v4_signed_data`].
    pub v4_signature: Option<crate::v4_sidecar::V4Signature>,
    /// Merkle root computed via fs-verity tree walk over the APK content
    /// at sidecar-attach time. Compared against `v4_signature.hashing.raw_root_hash`
    /// in the findings pass; `None` when no v4 sidecar is present or when
    /// the Merkle walk was skipped (unsupported hash algorithm / block
    /// size).
    pub v4_computed_merkle_root: Option<[u8; 32]>,
    /// Canonical AOSP `V4DataForSigning` byte blob, reconstructed at
    /// sidecar-attach time per `V4Signature.getSignedData()`. The v4
    /// `signature` field is a signature over this blob; the findings
    /// pass feeds it to [`crate::signing::verify`] to verify under the
    /// SPKI-decoded sidecar pubkey. `None` when no v4 sidecar is present.
    pub v4_signed_data: Option<Vec<u8>>,
    /// APK content length at sidecar-attach time (the `file_size` field
    /// in `V4DataForSigning`). Stored for diagnostic visibility.
    pub v4_apk_file_size: Option<u64>,
    /// APK file begins with the DEX magic prefix `dex\n` rather than the
    /// ZIP local-file-header magic `PK\x03\x04`. Set by
    /// [`detect_signing_block`] when `apk_data.get(..4) == Some(b"dex\n")`.
    ///
    /// Android `PackageManager` parses the trailing ZIP regardless of any
    /// leading bytes; `DexClassLoader` reads the same file as a DEX from
    /// offset 0. The file is therefore simultaneously a valid DEX and a
    /// valid APK — Janus (CVE-2017-13156). On vulnerable Android versions
    /// (pre-patch, accepting v1 signing only) this is a remote code
    /// execution primitive: the v1 signature covers the ZIP entries but
    /// not the file head, so the prepended DEX bytes ship unsigned and
    /// execute when the loader treats the file as DEX.
    ///
    /// Independent of signing-block presence — set even when no APK Sig
    /// Block exists, so the audit fires on the v1-only APKs where the
    /// primitive is exploitable. Translated to a Critical
    /// `JANUS_DEX_PREFIX` finding by `security_findings_at_with_context`.
    pub dex_prefix_detected: bool,
    /// Head copy of the signing block's `size_of_block` field (8 bytes
    /// read at `block_start`). `None` when no signing block was located
    /// or the head 8 bytes could not be read. AOSP
    /// `ApkSigningBlockUtilsLite.findApkSigningBlock` reads both the
    /// head and tail copies and rejects the APK on disagreement.
    pub signing_block_size_head: Option<u64>,
    /// Tail copy of the signing block's `size_of_block` field (8 bytes
    /// read before the 16-byte "APK Sig Block 42" magic). The audit
    /// translation site emits `SIGNING_BLOCK_SIZE_MISMATCH` Critical
    /// (CWE-345) when [`signing_block_size_head`] and this field
    /// disagree.
    pub signing_block_size_tail: Option<u64>,
    /// Raw value of the `X-Android-APK-Signed:` header from the v1 `.SF`
    /// main attributes, if present (e.g. `"2"`, `"2,3"`). Captured by
    /// [`verify_v1_with_sf`] via the shared [`crate::signing_sf`] parser.
    ///
    /// The header advertises which APK Signature Scheme version(s) were
    /// applied at sign time. AOSP v1 verifiers cross-check the header
    /// against the observed signing blocks; an attacker who strips the
    /// v2/v3 block but leaves the header intact gets a downgrade
    /// primitive — Android-new rejects (header advertises v2 but no v2
    /// block present), Android-old falls back to v1 stripping and
    /// installs anyway. The audit translation site emits
    /// `V1_ROLLBACK_HEADER_MISMATCH` Critical CWE-757 when this is
    /// `Some(_)` but none of `v2_present` / `v3_present` /
    /// `v4_present` hold.
    pub x_android_apk_signed: Option<String>,
}

/// A signer from an APK v2/v3 signing block.
#[derive(Debug)]
pub struct SignerInfo {
    /// Which scheme this signer belongs to
    pub scheme: SigningScheme,
    /// Digest algorithms used (human-readable names)
    pub digest_algorithms: Vec<String>,
    /// Signature algorithms used (human-readable names)
    pub signature_algorithms: Vec<String>,
    /// SHA-256 fingerprint of the signing certificate
    pub cert_sha256: Option<String>,
    /// Raw digest bytes from the signing block (for chunked-digest verification).
    /// This is the first SHA-256 digest from `content_digests`, captured separately
    /// for backward compatibility with the v2/v3 chunked-digest verifier.
    pub digest_value: Vec<u8>,
    /// Digest algorithm ID for `digest_value`.
    pub digest_algorithm_id: u32,
    /// All (content_digest_algo_id, digest) pairs from the signer's digests sequence.
    /// Needed for source-stamp verification (the stamp signs an encoding of this list).
    pub content_digests: Vec<(u32, Vec<u8>)>,
    /// Public key algorithm (e.g. "RSA", "EC") parsed from the public-key field
    pub public_key_algorithm: String,
    /// Public key size in bits
    pub public_key_size_bits: u32,
    /// Raw RSA modulus (empty for non-RSA)
    pub public_key_rsa_modulus: Vec<u8>,
    /// Raw RSA public exponent (empty for non-RSA)
    pub public_key_rsa_exponent: Vec<u8>,
    /// EC curve name (empty for non-EC)
    pub public_key_ec_curve: String,
    /// Raw EC public key point (uncompressed: 0x04 || x || y), empty for non-EC
    pub public_key_ec_point: Vec<u8>,
    /// Raw SubjectPublicKeyInfo DER bytes for DSA keys (empty for non-DSA).
    /// DSA signature verification reconstructs `dsa::VerifyingKey` via
    /// `TryFrom<SubjectPublicKeyInfoRef>`; the alternative — pulling the
    /// (p, q, g, y) BigUints out into separate fields — would re-implement
    /// the DSA SPKI parameter ASN.1 walk that the dsa crate already does
    /// correctly. We capture the raw SPKI bytes verbatim from the v2/v3
    /// signer's public-key field instead.
    pub public_key_dsa_spki: Vec<u8>,
    /// Raw signed-data bytes (the thing covered by the signature) — for cryptographic verification
    pub signed_data_bytes: Vec<u8>,
    /// All signatures in this signer: (algorithm_id, signature_bytes).
    /// v2/v3 signers can carry multiple signatures using different algorithms;
    /// per AOSP, all of them that the verifier understands must verify.
    pub signatures: Vec<(u32, Vec<u8>)>,
    /// Per-signature verification result, parallel to `signatures`.
    /// See [`SignatureValidity`] for the three-way distinction between valid,
    /// invalid (with reason), and unsupported.
    pub signature_results: Vec<SignatureValidity>,
    /// Aggregate of `signature_results`: any `Invalid` wins and the first
    /// reason is carried; else `Valid` if any supported signature verified;
    /// else `Unsupported`. Replaces the older `Option<bool>` aggregate.
    pub signature_verified: SignatureValidity,
    /// A.2 — v3 proof-of-rotation lineage. Each entry is the SHA-256
    /// fingerprint of a certificate in the key-rotation chain, oldest
    /// first. Empty for v2 signers and for v3 signers that don't carry
    /// a proof-of-rotation attribute (i.e. apps that haven't rotated).
    /// V3 exists primarily to support rotation, so this lineage is the
    /// whole reason the scheme was added.
    pub rotation_lineage: Vec<String>,
    /// RFC 5280 §4.1.1.3 certificate-chain verification result for the
    /// v2/v3 APK Signature Block `certificates` sequence. `None` for
    /// legacy / synthetic `SignerInfo` instances that pre-date the gate
    /// (`droidsaw-fixture-harness` builders, etc.); production parse
    /// always populates `Some(...)`. See [`CertChainVerification`].
    pub cert_chain_verification: Option<CertChainVerification>,
    /// v3 proof-of-rotation lineage signature-verification result.
    /// Parallel to `rotation_lineage` (which holds the fingerprint walk
    /// for display); this field carries the cryptographic verdict per
    /// AOSP `SigningCertificateLineage.readFromV3AttributeValue`. `None`
    /// for legacy / synthetic `SignerInfo` instances; production parse
    /// always populates `Some(...)`. See [`RotationLineageVerification`].
    pub rotation_lineage_verification: Option<RotationLineageVerification>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningScheme {
    V2,
    V3,
}

/// One entry in [`SourceStamp::per_scheme_signatures`]: the APK
/// signing scheme ID (1 / 2 / 3) paired with the list of
/// (signature_algorithm_id, signature_bytes) tuples the stamp
/// signer emitted for that scheme. Aliased to keep the public
/// `SourceStamp` field signature readable and quiet clippy's
/// `type_complexity` lint.
pub type PerSchemeSignatures = (u32, Vec<(u32, Vec<u8>)>);

/// Parsed Google Play source stamp block (v1 = 0x2b09189e, v2 = 0x6dff800d).
///
/// A source stamp is an additional signature, made by a stamp-signing key,
/// over (a) the APK content digests and (optionally, v2) stamp attributes.
/// It provides tamper-evident provenance for the distribution channel.
#[derive(Debug, Clone)]
pub struct SourceStamp {
    /// Stamp block ID: 0x2b09189e (v1) or 0x6dff800d (v2)
    pub block_id: u32,
    /// SHA-256 fingerprint of the stamp signing certificate (human-readable)
    pub cert_fingerprint: String,
    /// Stamp signer public key algorithm ("RSA", "EC", "unknown")
    pub key_algorithm: String,
    /// Stamp signer public key size in bits
    pub key_size_bits: u32,
    /// Per-signature-scheme stamp signatures (v2 only).
    /// Each entry: (scheme_id=1/2/3, Vec<(sig_algo_id, signature_bytes)>).
    pub per_scheme_signatures: Vec<PerSchemeSignatures>,
    /// Raw stamp_attributes bytes (v2 only), the signed payload for signed_stamp_attrs.
    pub stamp_attributes: Vec<u8>,
    /// Stamp signatures over the stamp_attributes blob (v2 only).
    pub stamp_attr_signatures: Vec<(u32, Vec<u8>)>,
    /// v1 stamp: signatures over the content-digests blob.
    pub v1_signatures: Vec<(u32, Vec<u8>)>,
    /// Aggregate verification result across all per-scheme and stamp-attr
    /// signatures. See [`SignatureValidity`] — `Invalid` wins, then `Valid`,
    /// else `Unsupported`.
    pub verified: SignatureValidity,
    /// Public-key material extracted from the stamp signer's certificate at
    /// parse time. Bound to the stamp value, not to thread-local context,
    /// so a caller that parses multiple stamps cannot accidentally verify
    /// one stamp's signature against another stamp's pubkey. See
    /// `StampSignerPubkey`.
    pub signer_pubkey: StampSignerPubkey,
}

/// Parsed X.509 certificate information.
#[derive(Debug)]
pub struct CertInfo {
    /// Subject distinguished name
    pub subject: String,
    /// Issuer distinguished name
    pub issuer: String,
    /// Serial number (hex)
    pub serial: String,
    /// Validity: not before (UTC)
    pub not_before: String,
    /// Validity: not after (UTC)
    pub not_after: String,
    /// Public key algorithm (e.g., "RSA", "EC")
    pub key_algorithm: String,
    /// Public key size in bits
    pub key_size_bits: u32,
    /// Signature algorithm OID description
    pub signature_algorithm: String,
    /// SHA-256 fingerprint of the DER-encoded certificate
    pub sha256_fingerprint: String,
    /// Raw RSA modulus bytes (empty for non-RSA keys).
    /// Suitable for batch-GCD analysis across APK signing key corpora.
    pub rsa_modulus: Vec<u8>,
    /// Raw RSA public exponent bytes (typically [0x01, 0x00, 0x01] = 65537).
    /// Small or unusual exponents are weakness indicators.
    pub rsa_exponent: Vec<u8>,
    /// EC curve name (e.g., "P-256", "P-384") — empty for non-EC keys
    pub ec_curve: String,
    /// Validity window as `SystemTime`. TD-6 — parsed at cert load time
    /// so the audit path can compute `is_not_yet_valid` / `is_expired`
    /// against an explicit `now` argument, rather than calling
    /// `SystemTime::now()` at audit time (which made the finding set
    /// time-dependent and broke droidsaw-mcp's determinism test).
    /// `None` when the cert's not-before/not-after couldn't be parsed —
    /// audit logic treats that as "not expired, not yet-invalid".
    pub not_before_system: Option<std::time::SystemTime>,
    pub not_after_system: Option<std::time::SystemTime>,
}

impl CertInfo {
    /// Whether the certificate's `not_before` is after `now` — i.e. the
    /// cert isn't yet valid relative to the supplied time. `None` time
    /// fields always return `false` (can't prove not-yet-valid).
    pub fn is_not_yet_valid_at(&self, now: std::time::SystemTime) -> bool {
        self.not_before_system.map(|t| t > now).unwrap_or(false)
    }

    /// Whether the certificate's `not_after` is before `now`. Same
    /// `None` semantics as [`Self::is_not_yet_valid_at`].
    pub fn is_expired_at(&self, now: std::time::SystemTime) -> bool {
        self.not_after_system.map(|t| t < now).unwrap_or(false)
    }
}



impl SigningInfo {
    /// Parse the v1 signing certificate from raw PKCS#7 bytes.
    pub fn from_pkcs7(data: &[u8]) -> crate::error::Result<Self> {
        Self::from_pkcs7_inner(data).map_err(|e| crate::error::ApkError::Structural {
            layer: crate::error::ParseLayer::Pkcs7,
            detail: std::borrow::Cow::Owned(e.to_string()),
        })
    }

    fn from_pkcs7_inner(data: &[u8]) -> anyhow::Result<Self> {
        let pkcs7 = extract_cert_from_pkcs7(data)?;
        let cert_info = parse_cert_info(&pkcs7.cert, &pkcs7.cert_der)?;
        // RFC 5280 §4.1.1.3 self-sign verification. The legacy field
        // `v1_self_signed` was computed by `subject == issuer` DN equality
        // alone, which is a *claim* the cert makes about itself, not an
        // *attestation*. We now compute the attestation by verifying the
        // cert's signature under its own embedded SPKI; the legacy bool
        // continues to be load-bearing for downstream consumers but is
        // populated from the conjunction of DN claim and crypto truth.
        let v1_self_signed_claim = compute_v1_self_signed_claim(&pkcs7.cert, &pkcs7.cert_der, &cert_info);
        let self_signed = v1_self_signed_claim.is_verified_self_signed();
        let v1_signature_algorithm = pkcs7
            .signer_signature_algo_oid
            .as_ref()
            .map(sig_algorithm_name);

        // Initial verification pass: works whenever signedAttrs is present
        // (modern CMS). For the canonical JAR-detached case (signedAttrs
        // absent), this returns `NotVerified { DetachedSfNotAvailable }`
        // which downstream callers can refine via `verify_v1_with_sf`
        // once the matching *.SF bytes are available.
        let v1_signature_validity = if pkcs7.signer_encrypted_digest.is_empty() {
            // signerInfos SET was absent or empty in the PKCS#7 envelope.
            // An adversary can strip signerInfos to suppress the SignerInfo
            // verification signal while leaving the cert intact.  Emit
            // NotVerified rather than silence so analysts see the gap.
            // stripped-signerInfos path must not be silent.
            Some(V1SignatureValidity::NotVerified {
                reason: V1NotVerifiedReason::SignerInfosAbsent,
            })
        } else {
            Some(verify_v1_pkcs7_signature(
                pkcs7.signer_signature_algo_oid.as_ref(),
                pkcs7.signer_digest_oid.as_ref(),
                &pkcs7.signer_encrypted_digest,
                pkcs7.signer_signed_attrs_set.as_deref(),
                None,
                &cert_info,
            ))
        };

        Ok(SigningInfo {
            v1_cert: Some(cert_info),
            pkcs7_digest_algorithm: pkcs7.digest_algorithm,
            v2_present: false,
            v3_present: false,
            v4_present: false,
            source_stamp_present: false,
            signing_block_ids: Vec::new(),
            source_stamp_fingerprint: None,
            source_stamp: None,
            signers: Vec::new(),
            v2_digest_verified: None,
            v3_digest_verified: None,
            v1_chain_length: pkcs7.chain_length,
            v1_self_signed: self_signed,
            v1_self_signed_claim: Some(v1_self_signed_claim),
            v1_signature_validity,
            v1_signature_algorithm,
            v1_signer_digest_oid: pkcs7.signer_digest_oid,
            v1_signer_signature_algo_oid: pkcs7.signer_signature_algo_oid,
            v1_signer_encrypted_digest: pkcs7.signer_encrypted_digest,
            v1_signer_signed_attrs_set: pkcs7.signer_signed_attrs_set,
            verity_padding_nonzero_bytes: None,
            play_frosting_present: false,
            v4_signature: None,
            v4_computed_merkle_root: None,
            v4_signed_data: None,
            v4_apk_file_size: None,
            dex_prefix_detected: false,
            signing_block_size_head: None,
            signing_block_size_tail: None,
            x_android_apk_signed: None,
        })
    }

    /// Re-verify the v1 SignerInfo signature using the canonical JAR-detached
    /// path: signature is RSA-PKCS#1v1.5 over `digest(*.SF)` under the
    /// embedded cert's pubkey. Mutates `self.v1_signature_validity` in place.
    ///
    /// Use this from the apk parse path once the matching `*.SF` bytes are
    /// available — `from_pkcs7` alone cannot complete verification on the
    /// signedAttrs-absent JAR path because the signed input is the SF file
    /// content, which is captured at the apk-zip-walk layer rather than the
    /// PKCS#7 layer.
    ///
    /// No-op if `self.v1_cert` is `None` (no v1 signing) or if the prior
    /// verification already produced a definitive `Verified` /
    /// `SignerInfoInvalid` / `AlgorithmUnsupported` outcome (i.e. signedAttrs
    /// was present and verification didn't depend on the SF bytes).
    pub fn verify_v1_with_sf(&mut self, sf_bytes: &[u8]) {
        // The header capture must precede the `v1_cert` / `needs_sf`
        // early-return gates: a downgrade-rollback APK may have valid v1
        // PKCS#7 + an SF header advertising v2 but no v2 block present,
        // and the audit needs the header even when signature-verify
        // early-returns (cert absent or prior pass already definitive).
        let (parsed_sf, _had_lossy) = crate::signing_sf::parse(sf_bytes);
        if parsed_sf.x_android_apk_signed.is_some() {
            self.x_android_apk_signed = parsed_sf.x_android_apk_signed;
        }

        let Some(cert) = self.v1_cert.as_ref() else {
            return;
        };
        // Only re-verify when the prior pass needed SF bytes.
        let needs_sf = matches!(
            self.v1_signature_validity,
            Some(V1SignatureValidity::NotVerified {
                reason: V1NotVerifiedReason::DetachedSfNotAvailable,
            })
        );
        if !needs_sf {
            return;
        }
        let new_validity = verify_v1_pkcs7_signature(
            self.v1_signer_signature_algo_oid.as_ref(),
            self.v1_signer_digest_oid.as_ref(),
            &self.v1_signer_encrypted_digest,
            self.v1_signer_signed_attrs_set.as_deref(),
            Some(sf_bytes),
            cert,
        );
        self.v1_signature_validity = Some(new_validity);
    }

    /// Attach a parsed v4 `.idsig` sidecar and pre-compute the
    /// crypto artifacts the findings pass needs.
    ///
    /// On successful parse: sets `v4_present = true`, captures the
    /// parsed `V4Signature`, and — when `apk_content` is non-empty and
    /// the sidecar's `hash_algorithm = 1` (SHA-256) +
    /// `log2_block_size = 12` (4096 B blocks) — computes the
    /// fs-verity Merkle root over `apk_content` and reconstructs the
    /// AOSP `V4DataForSigning` byte blob (the bytes the sidecar's
    /// `signature` field signs).
    ///
    /// On parse errors: state unchanged. On unsupported
    /// `hash_algorithm` / `log2_block_size`: the parse-side state IS
    /// set (callers can inspect `self.v4_signature.hashing` to see
    /// what was rejected), but `v4_computed_merkle_root` and
    /// `v4_signed_data` stay `None`; the findings pass emits the
    /// appropriate `V4_WEAK_HASH_ALGO` /
    /// `V4_UNSUPPORTED_BLOCK_SIZE` Info finding and skips Merkle +
    /// signature verification.
    ///
    /// Bytes larger than
    /// [`v4_sidecar::MAX_IDSIG_BYTES`](crate::v4_sidecar::MAX_IDSIG_BYTES)
    /// should be rejected by the caller before invoking this. The
    /// Merkle walk is bounded by `apk_content.len()`; on a 1 GiB APK
    /// the streaming walker uses ~20 KiB of memory.
    pub fn attach_v4_sidecar(
        &mut self,
        bytes: &[u8],
        apk_content: &[u8],
    ) -> Result<(), &'static str> {
        let sig = crate::v4_sidecar::V4Signature::parse(bytes)?;

        // Only compute crypto artifacts under the AOSP-mandated v4 parameters
        // (hash_algorithm = 1 SHA-256 and log2_block_size = 12 / 4096 B blocks).
        // Other values are surfaced as findings without attempting the walk —
        // see `V4_WEAK_HASH_ALGO` / `V4_UNSUPPORTED_BLOCK_SIZE`.
        if sig.hashing.hash_algorithm == 1 && sig.hashing.log2_block_size == 12 {
            #[allow(
                clippy::as_conversions,
                reason = "PROOF: usize → u64 widening. `usize` is at most 64 bits wide on every target droidsaw runs on, so the conversion is lossless by construction. Replaces an earlier `u64::try_from(...).unwrap_or(u64::MAX)` sentinel that would have silently produced a wrong `file_size` in the (unreachable on 64-bit) try_from failure case, which then would have made `verify_raw_signature` fail and surface as a false-positive tamper finding."
            )]
            let file_size = apk_content.len() as u64;
            self.v4_apk_file_size = Some(file_size);

            // Merkle root: streaming walk over apk_content. ~20 KiB resident
            // for a 1 GiB APK. On internal walker failure (pathological
            // arithmetic overflow, I/O — neither possible with an in-memory
            // slice + sub-`u32::MAX` length), leave the field None and let
            // the findings pass skip the comparison.
            if let Ok(root) = crate::v4_merkle::compute_fsverity_merkle_root(
                std::io::Cursor::new(apk_content),
                &sig.hashing.salt,
                1usize << 12,
            ) {
                self.v4_computed_merkle_root = Some(root);
            }

            // signed_data: reconstruct AOSP V4DataForSigning. Field-length
            // overflow is impossible at realistic .idsig sizes (AOSP caps
            // signing_info at 7168 B); on overflow leave None.
            if let Ok(signed_data) = sig.build_signed_data(file_size) {
                self.v4_signed_data = Some(signed_data);
            }
        }

        self.v4_present = true;
        self.v4_signature = Some(sig);
        Ok(())
    }

    /// Detect APK Signature Scheme v2/v3 from the raw APK file bytes.
    ///
    /// The APK Signing Block sits before the ZIP central directory and contains
    /// a magic value "APK Sig Block 42" at its end.
    pub fn detect_signing_block(&mut self, apk_data: &[u8]) {
        // Check before the EOCD scan so v1-only APKs (no signing block
        // to walk) still surface the Janus (CVE-2017-13156) finding.
        if apk_data.get(..4) == Some(b"dex\n") {
            self.dex_prefix_detected = true;
        }

        // Find ZIP end of central directory (EOCD) record
        let Some(eocd_offset) = find_eocd(apk_data) else {
            return;
        };

        // EOCD: offset of start of central directory is at EOCD+16.
        // `eocd_offset` is attacker-influenced via the ZIP tail; the
        // `slice_at` chokepoint absorbs both the `eocd_offset + 20`
        // overflow guard and the `> apk_data.len()` range check that
        // hardening's earlier ceremony made explicit.
        let Ok(eocd_chunk) = crate::guard::slice_at(
            apk_data,
            eocd_offset,
            20,
            crate::error::ParseLayer::Zip,
            "zip eocd record",
        ) else {
            return;
        };
        // PROOF: `u32 → usize` widening, lossless on 64-bit; bounded checks
        // (`cd_offset < 24` etc.) follow before any slice access.
        #[allow(clippy::as_conversions, reason = "PROOF: u32 → usize widening, lossless on 64-bit; subsequent bounds checks dominate slice access.")]
        let cd_offset = read_u32_le_at(eocd_chunk, 16) as usize;

        // APK Signing Block magic: "APK Sig Block 42" (16 bytes) at cd_offset - 16
        if cd_offset < 24 {
            return;
        }
        #[allow(clippy::arithmetic_side_effects, reason = "`cd_offset >= 24` is the immediately preceding guard, so `cd_offset - 16 >= 8` cannot underflow.")]
        let magic_offset = cd_offset - 16;
        let Ok(magic) = crate::guard::slice_at(
            apk_data,
            magic_offset,
            16,
            crate::error::ParseLayer::Zip,
            "apk signing block magic",
        ) else {
            return;
        };
        if magic != b"APK Sig Block 42" {
            return;
        }

        // Read the signing block size (8 bytes before magic). `magic_offset >= 8`
        // holds because `cd_offset >= 24` was checked above.
        // PROOF: `magic_offset = cd_offset - 16 >= 24 - 16 = 8`, so
        // `magic_offset - 8 >= 0` cannot underflow.
        #[allow(clippy::arithmetic_side_effects, reason = "`magic_offset = cd_offset - 16 >= 24 - 16 = 8`, so `magic_offset - 8 >= 0` cannot underflow.")]
        let size_offset = magic_offset - 8;
        // `block_size` is attacker-controlled u64 from the ZIP signing
        // block header. On 32-bit targets `as usize` would silently
        // truncate, so use TryFrom and early-return on overflow — the
        // block cannot legitimately exceed `usize::MAX` on any target
        // (APK file sizes are bounded well below 2³²).
        let Ok(size_chunk) = crate::guard::slice_at(
            apk_data,
            size_offset,
            8,
            crate::error::ParseLayer::Zip,
            "apk signing block size field",
        ) else {
            return;
        };
        let block_size_u64 = read_u64_le_head(size_chunk);
        let Ok(block_size) = usize::try_from(block_size_u64) else {
            return;
        };

        // The signing block starts at cd_offset - block_size - 8
        let block_start = cd_offset.saturating_sub(block_size).saturating_sub(8);
        if block_start >= cd_offset {
            return;
        }

        // Read the head copy of `size_of_block` at `block_start` and
        // compare to the tail copy already in `block_size_u64`. AOSP
        // `ApkSigningBlockUtilsLite.findApkSigningBlock` reads both
        // and rejects the APK on disagreement; abort the pair walk
        // here on mismatch so the audit translation site doesn't see
        // `vN_present` on a block layout AOSP refuses to install.
        self.signing_block_size_tail = Some(block_size_u64);
        // `block_start + 8 ≤ cd_offset ≤ apk_data.len()` holds via the
        // outer guards, so this slice is structurally available. The
        // explicit `return` on Err prevents a future refactor of the
        // outer guards from silently re-enabling the pair walk on a
        // block whose head field was unreadable.
        let Ok(head_chunk) = crate::guard::slice_at(
            apk_data,
            block_start,
            8,
            crate::error::ParseLayer::Zip,
            "apk signing block head size field",
        ) else {
            return;
        };
        let head = read_u64_le_head(head_chunk);
        self.signing_block_size_head = Some(head);
        if head != block_size_u64 {
            // Abort the walk: the pair-iteration below would step
            // through bytes that AOSP rejects as malformed.
            return;
        }

        // Skip the first 8 bytes (size) and iterate ID-value pairs
        let Some(mut pos) = block_start.checked_add(8) else {
            return;
        };
        while pos.checked_add(12).is_some_and(|end| end <= size_offset) {
            // `pair_size` is attacker-controlled u64 from the signing
            // block pair header. Narrow via TryFrom to avoid silent
            // truncation on 32-bit targets; overflow means malformed
            // input, so break out of the walk rather than continuing
            // with a truncated size.
            let Ok(pair_hdr) = crate::guard::slice_at(
                apk_data,
                pos,
                12,
                crate::error::ParseLayer::Zip,
                "apk signing block pair header",
            ) else {
                break;
            };
            let pair_size_u64 = read_u64_le_head(pair_hdr);
            let Ok(pair_size) = usize::try_from(pair_size_u64) else {
                break;
            };
            // A pair must be at least 4 bytes to hold its uint32 ID. AOSP's
            // `getLenPrefixedSlice` throws BufferUnderflow on a shorter pair
            // and rejects the whole signing block; abort the walk rather than
            // reading a phantom ID from bytes outside the declared pair — that
            // read would record a spurious `signing_block_id` (and, for a
            // zero-size pair, a duplicate of the prior pair's id).
            if pair_size < 4 {
                break;
            }
            let pair_id = read_u32_le_at(pair_hdr, 8);

            let Some(pair_data_start) = pos.checked_add(12) else {
                break;
            };
            let Some(pair_data_end) = pos.checked_add(8).and_then(|x| x.checked_add(pair_size))
            else {
                break;
            };

            self.signing_block_ids.push(pair_id);

            match pair_id {
                0x7109871a => {
                    self.v2_present = true;
                    if let Some(pair_data) = apk_data.get(pair_data_start..pair_data_end) {
                        self.signers
                            .extend(parse_v2v3_signers(pair_data, SigningScheme::V2));
                    }
                }
                0xf05368c0 => {
                    self.v3_present = true;
                    if let Some(pair_data) = apk_data.get(pair_data_start..pair_data_end) {
                        self.signers
                            .extend(parse_v2v3_signers(pair_data, SigningScheme::V3));
                    }
                }
                0x2b09189e | 0x6dff800d => {
                    self.source_stamp_present = true;
                    if let Some(pair_data) = apk_data.get(pair_data_start..pair_data_end)
                        && let Some(stamp) = parse_source_stamp(pair_data, pair_id)
                    {
                        self.source_stamp_fingerprint = Some(stamp.cert_fingerprint.clone());
                        self.source_stamp = Some(stamp);
                    }
                }
                // TD-11 — Google Play Frosting (`0x2146444e`) is NOT
                // the AOSP padding block. It's a protobuf-wrapped
                // signed attestation injected by Google Play at
                // distribution time, so its content is cryptographic
                // random-looking bytes by design. Presence is a Play-
                // distribution provenance signal; any "nonzero byte"
                // check would false-positive on every Play-shipped
                // APK.
                0x2146444e => {
                    self.play_frosting_present = true;
                }
                // A.5 — real AOSP verity-padding block ("wreB"). Pads the
                // signing block out to a 4 KB multiple; content must be
                // all zeros. Any nonzero byte is post-sign tamper or a
                // stashed-data channel.
                0x42726577 => {
                    if let Some(content) = apk_data.get(pair_data_start..pair_data_end) {
                        let nonzero = content.iter().filter(|&&b| b != 0).count();
                        self.verity_padding_nonzero_bytes = Some(nonzero);
                    }
                }
                _ => {}
            }

            pos = match pos.checked_add(8).and_then(|x| x.checked_add(pair_size)) {
                Some(next) => next,
                None => break,
            };
        }

        // Verify v2 and v3 digests against APK contents
        if self.v2_present {
            self.v2_digest_verified = verify_chunked_digest(
                apk_data,
                block_start,
                cd_offset,
                eocd_offset,
                &self.signers,
                SigningScheme::V2,
            );
        }
        if self.v3_present {
            self.v3_digest_verified = verify_chunked_digest(
                apk_data,
                block_start,
                cd_offset,
                eocd_offset,
                &self.signers,
                SigningScheme::V3,
            );
        }

        // Cryptographic signature verification: for each signer, verify ALL
        // signatures (per AOSP requirement) against signed_data_bytes using
        // the embedded public key. This proves authenticity, where digest
        // verification proves content integrity.
        for signer in self.signers.iter_mut() {
            verify_signer_signatures(signer);
        }

        // Source stamp verification: the stamp signs an encoding of the v2/v3
        // signers' content digests (and, for v2 stamps, a stamp_attributes
        // blob). Verifying the stamp proves the distribution channel signed
        // the same APK our v2/v3 signers did.
        if let Some(stamp) = self.source_stamp.as_mut() {
            verify_source_stamp(stamp, &self.signers);
        }
    }

    /// Security findings from signing info.
    ///
    /// Uses the current system time for cert validity checks. Callers
    /// that need a deterministic / time-frozen audit (tests, golden
    /// fixtures, droidsaw-mcp determinism gate) should use
    /// [`Self::security_findings_at`] instead.
    pub fn security_findings(&self) -> Vec<Finding> {
        self.security_findings_at(std::time::SystemTime::now())
    }

    /// TD-6 — Security findings computed against an explicit `now`.
    /// The only time-dependent outputs in this function are the
    /// `NOT_YET_VALID_CERT` / `EXPIRED_CERT` findings; every other
    /// finding is a pure function of the already-parsed cert / signing
    /// block data.
    ///
    /// Equivalent to [`Self::security_findings_at_with_context`] with the
    /// default [`SigningFindingsContext`]. Callers that have additional
    /// context signals (e.g. co-loaded split APK count from
    /// `CrossLayerContext`) should use the `_with_context` variant so the
    /// APKMirror split-bundle re-sign downgrade gate can fire.
    pub fn security_findings_at(&self, now: std::time::SystemTime) -> Vec<Finding> {
        self.security_findings_at_with_context(now, SigningFindingsContext::default())
    }

    /// Security findings computed against an explicit `now` and an
    /// additional [`SigningFindingsContext`] carrying signals that are not
    /// intrinsic to the parsed signing block.
    ///
    /// Currently, the only context signal is `loaded_split_count`, which
    /// participates in the APKMirror / APKPure / APKCombo split-bundle
    /// re-sign downgrade gate applied to `DEBUG_CERT`: when all four of
    /// (debug-cert subject, recent `notBefore`, no source stamp, multi-APK
    /// split bundle) coincide, the finding is downgraded from `Critical`
    /// to `Info` with `extra` carrying a stable
    /// `confidence=probably_apkmirror_resign` token; three of four (subject
    /// anchor required) downgrades to `Low` with `possible_mirror_resign`.
    /// All other findings are emitted unchanged.
    pub fn security_findings_at_with_context(
        &self,
        now: std::time::SystemTime,
        ctx: SigningFindingsContext,
    ) -> Vec<Finding> {
        let mut findings = Vec::new();

        if let Some(cert) = &self.v1_cert {
            // Debug/self-signed cert detection
            let subj_lower = cert.subject.to_lowercase();
            if subj_lower.contains("android debug") || subj_lower.contains("cn=android debug") {
                findings.push(Finding::new("DEBUG_CERT", droidsaw_common::Layer::Apk, Severity::Critical, format!("signed with debug certificate: {}", cert.subject))
                    .with_cwe(489));
            }

            if cert.is_not_yet_valid_at(now) {
                findings.push(Finding::new("NOT_YET_VALID_CERT", droidsaw_common::Layer::Apk, Severity::High, format!("certificate is not yet valid (starts: {})", cert.not_before))
                    .with_cwe(298));
            }

            if cert.is_expired_at(now) {
                findings.push(Finding::new("EXPIRED_CERT", droidsaw_common::Layer::Apk, Severity::High, format!("certificate is expired (ended: {})", cert.not_after))
                    .with_cwe(298));
            }

            // Weak key
            if cert.key_algorithm == "RSA" && cert.key_size_bits < 2048 {
                findings.push(
                    Finding::new("WEAK_KEY", droidsaw_common::Layer::Apk, Severity::High, format!("RSA key is {} bits (minimum 2048)", cert.key_size_bits))
                        .with_cwe(326)
                        .with_observed(format!("RSA-{}", cert.key_size_bits))
                        .with_expected("RSA-2048 or stronger"),
                );
            }
            if cert.key_algorithm == "EC" && cert.key_size_bits < 256 {
                findings.push(
                    Finding::new("WEAK_KEY", droidsaw_common::Layer::Apk, Severity::High, format!("EC key is {} bits (minimum 256)", cert.key_size_bits))
                        .with_cwe(326)
                        .with_observed(format!("EC-{}", cert.key_size_bits))
                        .with_expected("EC-256 or stronger"),
                );
            }

            // Weak EC curve
            if cert.key_algorithm == "EC" && !cert.ec_curve.is_empty() {
                match cert.ec_curve.as_str() {
                    "P-192" | "P-192v2" | "P-192v3" => {
                        findings.push(Finding::new("WEAK_EC_CURVE", droidsaw_common::Layer::Apk, Severity::High, format!(
                                "EC key uses weak curve {} (minimum P-256)",
                                cert.ec_curve
                            ))
                    .with_cwe(326));
                    }
                    "unknown" => {
                        findings.push(Finding::new("UNKNOWN_EC_CURVE", droidsaw_common::Layer::Apk, Severity::Medium, "EC key uses unrecognized curve OID"));
                    }
                    _ => {}
                }
            }

            // RSA public exponent check
            // Standard exponents are 3, 17 (very rare), 65537 (= 0x010001, the norm).
            // Anything else is suspicious. Tiny exponents (e=3) are vulnerable to
            // Bleichenbacher / low-exponent broadcast attacks.
            if cert.key_algorithm == "RSA" && !cert.rsa_exponent.is_empty() {
                let e = &cert.rsa_exponent;
                let is_65537 = e == &[0x01, 0x00, 0x01];
                let is_3 = e == &[0x03];
                let is_17 = e == &[0x11];
                if is_3 {
                    findings.push(Finding::new("WEAK_RSA_EXPONENT", droidsaw_common::Layer::Apk, Severity::High, "RSA public exponent is 3 (vulnerable to Bleichenbacher / low-exponent broadcast)")
                    .with_cwe(326));
                } else if !is_65537 && !is_17 {
                    findings.push(Finding::new("UNUSUAL_RSA_EXPONENT", droidsaw_common::Layer::Apk, Severity::Medium, format!(
                            "RSA public exponent is {} bytes (not 65537/F4); investigate",
                            e.len()
                        )));
                }
            }

            // N.3 — small prime factor check.
            // Catastrophic: a single small prime divisor fully factors N.
            if cert.key_algorithm == "RSA"
                && !cert.rsa_modulus.is_empty()
                && let Some(p) = small_prime_factor(&cert.rsa_modulus)
            {
                findings.push(Finding::new("RSA_SMALL_PRIME_FACTOR", droidsaw_common::Layer::Apk, Severity::Critical, format!(
                        "RSA modulus ({} bits) divides by small prime {} — key is fully factored",
                        cert.key_size_bits, p
                    ))
                    .with_cwe(310));
            }

            // N.4 — ROCA fingerprint (Infineon CVE-2017-15361).
            if cert.key_algorithm == "RSA"
                && !cert.rsa_modulus.is_empty()
                && is_roca_key(&cert.rsa_modulus)
            {
                findings.push(Finding::new("ROCA_VULNERABLE_KEY", droidsaw_common::Layer::Apk, Severity::Critical, format!(
                        "RSA modulus ({} bits) matches Infineon ROCA fingerprint (CVE-2017-15361)",
                        cert.key_size_bits
                    ))
                    .with_cwe(1240));
            }

            // N.5 — Wiener / Boneh-Durfee small-d heuristic.
            if cert.key_algorithm == "RSA"
                && !cert.rsa_modulus.is_empty()
                && !cert.rsa_exponent.is_empty()
                && wiener_candidate(cert.key_size_bits, &cert.rsa_exponent)
            {
                findings.push(Finding::new("RSA_WIENER_CANDIDATE", droidsaw_common::Layer::Apk, Severity::High, format!(
                        "RSA public exponent uses > 3/4 of the {}-bit modulus budget — small-d Wiener-vulnerable regime",
                        cert.key_size_bits
                    ))
                    .with_cwe(310));
            }

            // N.1 — Fermat factoring for close primes.
            // Catches |p − q| small, a known weak keygen class.
            // 2^14 iterations covers anything realistic in <10 ms; anything
            // beyond that is not worth blocking the audit on.
            if cert.key_algorithm == "RSA"
                && !cert.rsa_modulus.is_empty()
                && let Some((p, q)) = fermat_factor(&cert.rsa_modulus, 16_384)
            {
                let p_hex: String = p.iter().map(|b| format!("{b:02x}")).collect();
                let q_hex: String = q.iter().map(|b| format!("{b:02x}")).collect();
                // Only surface the first 32 hex chars each — full primes
                // are too large to put in a finding detail line.
                let p_short = p_hex.get(..p_hex.len().min(32)).unwrap_or("");
                let q_short = q_hex.get(..q_hex.len().min(32)).unwrap_or("");
                findings.push(Finding::new("RSA_SMALL_DELTA_PRIMES", droidsaw_common::Layer::Apk, Severity::Critical, format!(
                            "RSA modulus ({} bits) factored via Fermat: p≈{}…, q≈{}… — close-prime weak keygen",
                            cert.key_size_bits, p_short, q_short
                        ))
                    .with_cwe(310));
            }

            // RSA modulus emitted for corpus-level analysis.
            // Single-modulus entropy heuristic is subsumed by corpus-level
            // batch-GCD + Fermat (N.1) + small-prime trial (N.3). This
            // finding is now purely informational, flagging that a modulus
            // is available as input to cross-corpus analysis.
            if cert.key_algorithm == "RSA" && cert.rsa_modulus.len() >= 256 {
                let modulus_entropy = crate::entropy::shannon_entropy(&cert.rsa_modulus);
                findings.push(Finding::new("RSA_MODULUS_EMITTED", droidsaw_common::Layer::Apk, Severity::Info, format!(
                        "RSA modulus ({} bits, entropy {:.2}) available for corpus batch-GCD",
                        cert.key_size_bits, modulus_entropy
                    )));
            }

            // Weak signature algorithm (SHA-1 or MD5)
            if cert.signature_algorithm.contains("SHA-1")
                || cert.signature_algorithm.contains("MD5")
                || cert.signature_algorithm.contains("MD2")
                || cert.signature_algorithm.contains("SHA-224")
            {
                findings.push(
                    Finding::new("WEAK_SIGNATURE", droidsaw_common::Layer::Apk, Severity::High, format!("certificate uses {}", cert.signature_algorithm))
                        .with_cwe(328)
                        .with_observed(cert.signature_algorithm.clone())
                        .with_expected("SHA-256 or stronger"),
                );
            }
        }

        // Weak PKCS#7 digest algorithm
        if let Some(ref digest) = self.pkcs7_digest_algorithm {
            if matches!(digest.as_str(), "MD2" | "MD5" | "SHA-1" | "SHA-224") {
                findings.push(
                    Finding::new("WEAK_PKCS7_DIGEST", droidsaw_common::Layer::Apk, Severity::High, format!("PKCS#7 SignedData uses {} digest", digest))
                        .with_cwe(328)
                        .with_observed(digest.clone())
                        .with_expected("SHA-256 or stronger"),
                );
            }

            // Digest/signature algorithm mismatch
            if let Some(cert) = &self.v1_cert {
                let sig_digest = if cert.signature_algorithm.contains("SHA-256") {
                    "SHA-256"
                } else if cert.signature_algorithm.contains("SHA-384") {
                    "SHA-384"
                } else if cert.signature_algorithm.contains("SHA-512") {
                    "SHA-512"
                } else if cert.signature_algorithm.contains("SHA-1") {
                    "SHA-1"
                } else if cert.signature_algorithm.contains("MD5") {
                    "MD5"
                } else {
                    ""
                };

                if !sig_digest.is_empty() && sig_digest != digest {
                    findings.push(Finding::new("DIGEST_ALGORITHM_MISMATCH", droidsaw_common::Layer::Apk, Severity::Medium, format!(
                            "PKCS#7 digest ({}) differs from cert signature algorithm ({})",
                            digest, cert.signature_algorithm
                        )));
                }
            }
        }

        // v1 PKCS#7 SignerInfo signature verification result.
        // This finding emits the load-bearing attestation status per the
        // attestation-vs-measurement separation rationale.
        match self.v1_signature_validity.as_ref() {
            Some(V1SignatureValidity::Verified(verified)) => {
                let claims = verified.get();
                findings.push(Finding::new("V1_PKCS7_VERIFIED", droidsaw_common::Layer::Apk, Severity::Info, format!(
                        "v1 (JAR) PKCS#7 SignerInfo signature verified against embedded certificate ({})",
                        claims.signature_algorithm,
                    )));
            }
            Some(V1SignatureValidity::SignerInfoInvalid { reason }) => {
                findings.push(Finding::new("V1_PKCS7_SIGNERINFO_INVALID", droidsaw_common::Layer::Apk, Severity::Critical, format!(
                        "v1 (JAR) PKCS#7 SignerInfo signature DOES NOT VERIFY: {reason} — tampered SignerInfo digest, wrong cert, or post-sign repackaging"
                    ))
                    .with_cwe(347));
            }
            Some(V1SignatureValidity::AlgorithmUnsupported { algorithm }) => {
                findings.push(Finding::new("V1_PKCS7_ALGORITHM_UNSUPPORTED", droidsaw_common::Layer::Apk, Severity::Medium, format!(
                        "v1 (JAR) PKCS#7 SignerInfo uses {algorithm} — droidsaw v1 verifier only implements RSA-PKCS#1v1.5; signer is neither attested nor impugned"
                    )));
            }
            Some(V1SignatureValidity::NotVerified { reason }) => {
                findings.push(Finding::new("V1_PKCS7_NOT_VERIFIED", droidsaw_common::Layer::Apk, Severity::Medium, format!(
                        "v1 (JAR) PKCS#7 SignerInfo signature could not be verified: {reason}"
                    )));
            }
            None => {}
        }

        // v1 (JAR) certificate self-sign verification per RFC 5280 §4.1.1.3.
        // `v1_self_signed` reflects the conjunction of DN equality and
        // cryptographic verification under the cert's own SPKI. Surface
        // the cross-product with the DN claim.
        match self.v1_self_signed_claim.as_ref() {
            Some(V1SelfSignedClaim::VerifiedSelfSigned(verified)) => {
                let claims = verified.get();
                findings.push(Finding::new("V1_CERT_SELF_SIGN_VERIFIED", droidsaw_common::Layer::Apk, Severity::Info, format!(
                        "v1 (JAR) certificate is self-signed: signature verifies under its own embedded public key (RFC 5280 §4.1.1.3); algorithm={}",
                        claims.signature_algorithm,
                    )));
            }
            Some(V1SelfSignedClaim::VerifiedSelfSignedDnMismatch { subject, issuer }) => {
                findings.push(Finding::new("V1_CERT_DN_ISSUER_FORGED", droidsaw_common::Layer::Apk, Severity::High, format!(
                        "v1 (JAR) certificate is cryptographically self-signed but issuer DN \
                         differs from subject DN — likely forged issuer DN with a self-signed \
                         key (CA-impersonation primitive). subject={subject:?} issuer={issuer:?}"
                    ))
                    .with_cwe(290));
            }
            Some(V1SelfSignedClaim::ClaimedByDnButUnverified { reason }) => {
                findings.push(Finding::new("V1_CERT_SELF_SIGN_CLAIM_UNVERIFIED", droidsaw_common::Layer::Apk, Severity::Critical, format!(
                        "v1 (JAR) certificate claims self-signed (subject DN == issuer DN) but \
                         the signature does NOT verify under its own embedded public key — \
                         tampered signature, swapped pubkey, or DN-only forgery: {reason}"
                    ))
                    .with_cwe(347));
            }
            Some(V1SelfSignedClaim::AlgorithmUnsupported { algorithm }) => {
                findings.push(Finding::new("V1_CERT_SELF_SIGN_ALGORITHM_UNSUPPORTED", droidsaw_common::Layer::Apk, Severity::Medium, format!(
                        "v1 (JAR) certificate uses {algorithm} for its signature; droidsaw's \
                         self-sign verifier does not implement this algorithm — signer is \
                         neither attested nor impugned"
                    )));
            }
            Some(V1SelfSignedClaim::NotSelfSigned) | None => {}
        }

        // A.5 — AOSP verity-padding block sanity. Content should be all
        // zero; any nonzero byte is a tamper or a stashed-data channel.
        if let Some(n) = self.verity_padding_nonzero_bytes
            && n > 0
        {
            findings.push(Finding::new("VERITY_PADDING_NONZERO", droidsaw_common::Layer::Apk, Severity::High, format!(
                        "AOSP verity-padding block (0x42726577) has {n} nonzero byte(s) — expected all-zero; possible tamper or stashed data"
                    ))
                    .with_cwe(693));
        }

        // TD-11 — Google Play Frosting provenance marker. Not a
        // finding about tamper — just "this APK passed through Play
        // distribution", useful for distinguishing direct-download
        // variants from official distribution.
        if self.play_frosting_present {
            findings.push(Finding::new("PLAY_FROSTING_PRESENT", droidsaw_common::Layer::Apk, Severity::Info, "Google Play Frosting (0x2146444e) signed attestation present — APK was distributed via the Play Store"));
        }

        // v1-only signing (Janus vulnerability)
        if self.v1_cert.is_some() && !self.v2_present && !self.v3_present {
            findings.push(Finding::new("V1_ONLY_SIGNING", droidsaw_common::Layer::Apk, Severity::Medium, "APK uses v1 signing only (vulnerable to Janus CVE-2017-13156)"));
        }

        // Janus DEX-prefix (CVE-2017-13156). File begins with `dex\n`
        // magic — simultaneously a valid DEX (loader reads from offset
        // 0) and a valid APK (PackageManager parses the trailing ZIP).
        // Critical because on vulnerable Android versions the prepended
        // DEX bytes execute without being covered by any signature. v2/v3
        // status carried in the detail string so triage can rank
        // exploitability: v1-only is live on pre-patch Android; v2/v3-
        // present narrows the victim class but the dual-interpretation
        // property persists.
        if self.dex_prefix_detected {
            let modern_block = if self.v2_present || self.v3_present || self.v4_present {
                "v2/v3/v4 signing block present"
            } else {
                "v1-only signing"
            };
            findings.push(
                Finding::new(
                    "JANUS_DEX_PREFIX",
                    droidsaw_common::Layer::Apk,
                    Severity::Critical,
                    format!(
                        "APK begins with DEX magic (`dex\\n`) — Janus (CVE-2017-13156): \
                         file is both a valid DEX and a valid APK; on vulnerable \
                         Android versions DexClassLoader executes the prepended \
                         bytes despite no signature covering the file head ({modern_block})"
                    ),
                )
                .with_cwe(345),
            );
        }

        // Signing block head/tail size_of_block disagreement. AOSP
        // `ApkSigningBlockUtilsLite.findApkSigningBlock` reads both and
        // refuses the install on disagreement.
        if let (Some(head), Some(tail)) =
            (self.signing_block_size_head, self.signing_block_size_tail)
            && head != tail
        {
            findings.push(
                Finding::new(
                    "SIGNING_BLOCK_SIZE_MISMATCH",
                    droidsaw_common::Layer::Apk,
                    Severity::Critical,
                    format!(
                        "APK Signing Block head size_of_block ({head}) disagrees with tail \
                         ({tail}); AOSP refuses the install"
                    ),
                )
                .with_cwe(345),
            );
        }

        // `X-Android-APK-Signed:` rollback header. The v1 `.SF` main
        // attributes advertise that v2/v3 signing was applied at sign
        // time, but no v2/v3/v4 block was observed on the parsed APK.
        // Either the modern block was stripped post-sign (downgrade
        // primitive — Android-old installs as v1-only; Android-new
        // rejects entirely) or the SF was crafted to lie. CWE-757
        // (selection of less-secure algorithm during negotiation).
        if let Some(advert) = self.x_android_apk_signed.as_deref()
            && !self.v2_present
            && !self.v3_present
            && !self.v4_present
        {
            findings.push(
                Finding::new(
                    "V1_ROLLBACK_HEADER_MISMATCH",
                    droidsaw_common::Layer::Apk,
                    Severity::Critical,
                    format!(
                        "META-INF/*.SF advertises X-Android-APK-Signed: {advert} but no \
                         v2/v3/v4 signing block is present. Rollback attempt — AOSP-new \
                         rejects install; AOSP-old falls back to v1 stripping"
                    ),
                )
                .with_cwe(757),
            );
        }

        // Unknown signing block IDs
        const KNOWN_BLOCK_IDS: &[u32] = &[
            0x7109871a, // APK Signature Scheme v2
            0xf05368c0, // APK Signature Scheme v3
            0x1b93ad61, // APK Signature Scheme v3.1 (rotation proof)
            0x42726577, // AOSP verity-padding block ("wreB") — v4
            // fs-verity lives in an external .idsig
            // sidecar, not in the signing block (the
            // earlier labeling as "v4" was wrong).
            0x2b09189e, // Google Play source stamp v1
            0x6dff800d, // Google Play source stamp v2
            0x2146444e, // Google Play Frosting (signed attestation)
            0x504b4453, // Dependency info (Android Gradle Plugin)
            0x71777777, // Walle channel (Chinese markets)
            0x20f198ec, // Firebase app distribution
            0x42424242, // OEM signing block (Samsung, etc.)
        ];
        for &block_id in &self.signing_block_ids {
            if !KNOWN_BLOCK_IDS.contains(&block_id) {
                findings.push(Finding::new("UNKNOWN_SIGNING_BLOCK", droidsaw_common::Layer::Apk, Severity::Info, format!("unknown signing block ID 0x{:08x} (informational — may be OEM/market channel/DRM metadata)", block_id)));
            }
        }

        // Distinct certificate SHA-256s observed per signing scheme, in
        // first-seen order across the flattened signer set. The APK Signing
        // Block is an ID→value store; AOSP/apksigner act on the FIRST
        // occurrence of a scheme's block, while dict-backed analysis tools
        // that overwrite on a duplicate key keep the LAST (e.g. androguard
        // <=4.1.1; corrected in 4.1.2). Two v2 (or two v3) blocks carrying
        // different certs make the two ecosystems attribute the APK to
        // different signing keys — the cert-attribution divergence the
        // duplicate-ID and ambiguity findings below report on.
        //
        // Ordering note: `self.signers` is extended in pair-walk (block
        // offset) order, and the closure below preserves first-seen order, so
        // the first distinct cert is the first-occurrence cert — the one
        // apksigner/AOSP first-match block selection acts on. A future change
        // that sorts/dedups `self.signers`, or parses a later scheme before an
        // earlier one, would silently invert which cert is reported as the
        // first-occurrence one; keep the walk order stable.
        let distinct_scheme_certs = |scheme: SigningScheme| -> Vec<String> {
            let mut seen: Vec<String> = Vec::new();
            for signer in &self.signers {
                if signer.scheme != scheme {
                    continue;
                }
                if let Some(fp) = signer.cert_sha256.as_ref()
                    && !seen.iter().any(|s| s == fp)
                {
                    seen.push(fp.clone());
                }
            }
            seen
        };
        let v2_certs = distinct_scheme_certs(SigningScheme::V2);
        let v3_certs = distinct_scheme_certs(SigningScheme::V3);

        // DUPLICATE_SIGNING_BLOCK_ID — any block ID that appears more than
        // once in the in-order, no-dedup `signing_block_ids` vec. AOSP reads
        // the first occurrence; appending a second block under the same ID is
        // an interpretation-conflict primitive (CWE-436): tools that index the
        // store by ID disagree on which occurrence wins.
        let mut id_counts: std::collections::BTreeMap<u32, u32> = std::collections::BTreeMap::new();
        for &block_id in &self.signing_block_ids {
            let count = id_counts.entry(block_id).or_insert(0);
            *count = count.saturating_add(1);
        }
        for (&block_id, &count) in &id_counts {
            if count <= 1 {
                continue;
            }
            // For repeated v2/v3 blocks, note whether the duplicated blocks
            // carry more than one distinct cert (the security-relevant case:
            // a second block under the same ID smuggling a different key).
            let cert_note = match block_id {
                0x7109871a if v2_certs.len() > 1 => " — duplicated v2 blocks carry different certificate SHA-256s (see CERT_ATTRIBUTION_AMBIGUOUS)",
                0xf05368c0 if v3_certs.len() > 1 => " — duplicated v3 blocks carry different certificate SHA-256s (see CERT_ATTRIBUTION_AMBIGUOUS)",
                0x7109871a | 0xf05368c0 => " — duplicated blocks carry the same certificate SHA-256",
                _ => "",
            };
            findings.push(
                Finding::new(
                    "DUPLICATE_SIGNING_BLOCK_ID",
                    droidsaw_common::Layer::Apk,
                    Severity::High,
                    format!(
                        "APK Signing Block ID 0x{block_id:08x} appears {count} times. The block \
                         is an ID→value store; AOSP/apksigner act on the first occurrence while \
                         dict-backed tools keep the last — an interpretation conflict{cert_note}"
                    ),
                )
                .with_cwe(436),
            );
        }

        // CERT_ATTRIBUTION_AMBIGUOUS — a scheme's block ID appears more than
        // once AND the duplicated v2 (or v3) blocks carry DIFFERENT certificate
        // SHA-256s. The duplicated-ID predicate is load-bearing: a single,
        // legitimate AOSP v2/v3 block legally carries a multi-signer set (each
        // signer its own cert), and that benign co-signed shape is read
        // IDENTICALLY by apksigner and by last-wins tools — there is no
        // interpretation conflict. The divergence only exists when two blocks
        // share an ID and the first-match (apksigner/AOSP) selection lands on a
        // different block than a last-wins consumer.
        let scheme_dup = |id: u32| id_counts.get(&id).is_some_and(|&c| c > 1);
        for (scheme_label, scheme_id, certs) in
            [("v2", 0x7109871au32, &v2_certs), ("v3", 0xf05368c0u32, &v3_certs)]
        {
            if !scheme_dup(scheme_id) || certs.len() < 2 {
                continue;
            }
            // First-occurrence cert vs the divergent remainder. `certs` is in
            // pair-walk (offset) order, so `certs.first()` is the cert in the
            // first-occurring block — the one apksigner/AOSP first-match block
            // selection acts on (for v3, see the SDK-windowed caveat below).
            let first_wins = certs.first().map(String::as_str).unwrap_or("");
            let divergent: Vec<&str> = certs
                .iter()
                .skip(1)
                .map(|s| s.get(..16).unwrap_or(s.as_str()))
                .collect();
            findings.push(
                Finding::new(
                    "CERT_ATTRIBUTION_AMBIGUOUS",
                    droidsaw_common::Layer::Apk,
                    Severity::High,
                    format!(
                        "{count} distinct {scheme_label} signing certificates present across \
                         duplicated 0x{scheme_id:08x} blocks. First-occurrence cert {first}; \
                         divergent cert(s) {rest}. apksigner/AOSP (the install-time identity) act \
                         on the first matching block ID; last-wins consumers — any dict-backed \
                         parser that overwrites on a duplicate key, e.g. androguard <=4.1.1 (fixed \
                         in 4.1.2) — attribute the APK to a different cert (cert-identity spoofing \
                         against the analysis pipeline). v3 block selection is \
                         SDK-windowed (min/max-SDK lineage), so the first-matching block is the \
                         general/v2 case; for v3 the selected block can be SDK-dependent",
                        count = certs.len(),
                        first = first_wins.get(..16).unwrap_or(first_wins),
                        rest = divergent.join(", "),
                    ),
                )
                .with_cwe(436),
            );
        }

        // v1 vs v2/v3 cert cross-check
        if let Some(v1_cert) = &self.v1_cert {
            for signer in &self.signers {
                if let Some(ref v2_fp) = signer.cert_sha256
                    && *v2_fp != v1_cert.sha256_fingerprint
                {
                    let scheme = match signer.scheme {
                        SigningScheme::V2 => "v2",
                        SigningScheme::V3 => "v3",
                    };
                    findings.push(Finding::new("SIGNING_CERT_MISMATCH", droidsaw_common::Layer::Apk, Severity::Critical, format!(
                                "v1 cert ({}) differs from {} cert ({}) — possible signature stripping attack surface",
                                v1_cert.sha256_fingerprint.get(..8).unwrap_or(""),
                                scheme,
                                v2_fp.get(..8).unwrap_or(""),
                            )));
                }
            }
        }

        // v2/v3 APK Signature Block certificates-sequence chain verification
        // per RFC 5280 §4.1.1.3. The signing-block `certificates` field
        // (one per signer) is usually a single self-signed leaf because
        // APK signing has no PKI root, but RFC permits multi-cert chains.
        // When a chain ≥2 certs is present, each parent → child hop's
        // signature must verify under the parent's pubkey; a failing hop
        // is a tamper / forgery signal.
        for signer in &self.signers {
            match signer.cert_chain_verification.as_ref() {
                Some(CertChainVerification::SingleCert) | None => {}
                Some(CertChainVerification::Verified(verified)) => {
                    let claims = verified.get();
                    findings.push(Finding::new("CERT_CHAIN_VERIFIED", droidsaw_common::Layer::Apk, Severity::Info, format!(
                            "v{scheme:?} certificate chain ({chain_length} certs): every parent → child hop verifies under RFC 5280 §4.1.1.3",
                            scheme = signer.scheme,
                            chain_length = claims.chain_length,
                        )));
                }
                Some(CertChainVerification::Broken {
                    at_level,
                    reason,
                    chain_length,
                }) => {
                    findings.push(Finding::new("CERT_CHAIN_BREAK", droidsaw_common::Layer::Apk, Severity::Critical, format!(
                            "v{scheme:?} certificate chain BROKEN at hop {at_level}/{chain_length}: child signature does NOT verify under parent pubkey ({reason})",
                            scheme = signer.scheme,
                        ))
                    .with_cwe(347));
                }
                Some(CertChainVerification::Unsupported {
                    at_level,
                    algorithm,
                    chain_length,
                }) => {
                    findings.push(Finding::new("CERT_CHAIN_ALGORITHM_UNSUPPORTED", droidsaw_common::Layer::Apk, Severity::Medium, format!(
                            "v{scheme:?} certificate chain hop {at_level}/{chain_length} uses {algorithm}; droidsaw's chain verifier does not implement this algorithm — hop is neither attested nor impugned",
                            scheme = signer.scheme,
                        )));
                }
                Some(CertChainVerification::Truncated { observed }) => {
                    findings.push(Finding::new("CERT_CHAIN_TRUNCATED", droidsaw_common::Layer::Apk, Severity::Info, format!(
                            "v{scheme:?} certificate chain truncated at MAX_CERT_CHAIN_LEN={observed}; subsequent hops not walked (adversarial-input defense)",
                            scheme = signer.scheme,
                        )));
                }
            }
        }

        // A.2 — v3 key rotation lineage. Each rotated signer carries a
        // proof-of-rotation attribute whose decoded chain of cert
        // fingerprints is stashed in `signer.rotation_lineage`. We
        // surface it as an Info finding because rotation is the *whole
        // point* of v3 and analysts want to see the chain at a glance
        // even when everything is well-formed.
        for signer in &self.signers {
            if signer.scheme != SigningScheme::V3 || signer.rotation_lineage.is_empty() {
                continue;
            }
            let short: Vec<String> = signer
                .rotation_lineage
                .iter()
                .map(|fp| fp.split(':').take(4).collect::<Vec<_>>().join(":"))
                .collect();
            findings.push(Finding::new("V3_KEY_ROTATION_LINEAGE", droidsaw_common::Layer::Apk, Severity::Info, format!(
                    "v3 proof-of-rotation chain ({} levels): {}",
                    signer.rotation_lineage.len(),
                    short.join(" → ")
                )));
        }

        // v3 proof-of-rotation per-hop signature verification per AOSP
        // `SigningCertificateLineage.readFromV3AttributeValue`. Without
        // per-hop verification, a forged lineage with arbitrary new certs
        // (no real prior-key signatures) would silently pass review. The
        // signature in node *i* must verify under node *i-1*'s pubkey.
        for signer in &self.signers {
            match signer.rotation_lineage_verification.as_ref() {
                Some(RotationLineageVerification::NotPresent)
                | Some(RotationLineageVerification::SingleNode)
                | None => {}
                Some(RotationLineageVerification::Verified(verified)) => {
                    let claims = verified.get();
                    findings.push(Finding::new("V3_ROTATION_LINEAGE_VERIFIED", droidsaw_common::Layer::Apk, Severity::Info, format!(
                            "v3 proof-of-rotation lineage ({node_count} levels): every prior-key signature verifies — rotation authorized",
                            node_count = claims.node_count,
                        )));
                }
                Some(RotationLineageVerification::Broken {
                    at_level,
                    reason,
                    node_count,
                }) => {
                    findings.push(Finding::new("V3_ROTATION_HOP_BROKEN", droidsaw_common::Layer::Apk, Severity::Critical, format!(
                            "v3 proof-of-rotation lineage BROKEN at hop {at_level}/{node_count}: signature does NOT verify under prior level's pubkey ({reason}) — forged rotation lineage or tampered prior key"
                        ))
                    .with_cwe(347));
                }
                Some(RotationLineageVerification::Unsupported {
                    at_level,
                    algo_id,
                    node_count,
                }) => {
                    findings.push(Finding::new("V3_ROTATION_HOP_ALGORITHM_UNSUPPORTED", droidsaw_common::Layer::Apk, Severity::Medium, format!(
                            "v3 proof-of-rotation lineage hop {at_level}/{node_count} uses AOSP signature algorithm id 0x{algo_id:04x}; verifier does not implement it — hop is neither attested nor impugned"
                        )));
                }
                Some(RotationLineageVerification::Truncated { observed }) => {
                    findings.push(Finding::new("V3_ROTATION_LINEAGE_TRUNCATED", droidsaw_common::Layer::Apk, Severity::Info, format!(
                            "v3 proof-of-rotation lineage truncated at MAX_CERT_CHAIN_LEN={observed}; subsequent hops not walked (adversarial-input defense)"
                        )));
                }
            }
        }

        // v2/v3 signer weak digest detection
        for signer in &self.signers {
            let scheme = match signer.scheme {
                SigningScheme::V2 => "v2",
                SigningScheme::V3 => "v3",
            };
            for digest in &signer.digest_algorithms {
                if digest == "SHA-1" || digest == "MD5" || digest == "unknown" {
                    findings.push(Finding::new("WEAK_SIGNING_BLOCK_DIGEST", droidsaw_common::Layer::Apk, Severity::High, format!("{scheme} signing block uses {} digest", digest))
                    .with_cwe(328));
                }
            }

            // Emit v2/v3 signer info
            if !signer.signature_algorithms.is_empty() {
                findings.push(Finding::new("SIGNING_BLOCK_INFO", droidsaw_common::Layer::Apk, Severity::Info, format!(
                        "{scheme} signer: {}{}",
                        signer.signature_algorithms.join(", "),
                        signer
                            .cert_sha256
                            .as_ref()
                            .map(|fp| format!(" (cert: {fp})"))
                            .unwrap_or_default()
                    )));
            }
        }

        // v2 digest verification result
        match self.v2_digest_verified {
            Some(true) => {
                findings.push(Finding::new("V2_DIGEST_VERIFIED", droidsaw_common::Layer::Apk, Severity::Info, "v2 signing block digest verified against APK contents"));
            }
            Some(false) => {
                findings.push(Finding::new("V2_DIGEST_MISMATCH", droidsaw_common::Layer::Apk, Severity::Critical, "v2 signing block digest does NOT match APK contents — tampering or parser bug")
                    .with_cwe(347));
            }
            None => {}
        }

        // Source stamp inventory. The stamp is a per-app signature (not a
        // single Play-wide cert), so we can't identify "Play-distributed"
        // from the cert alone — we record presence + fingerprint so callers
        // with an out-of-band allow list can cross-reference.
        if self.source_stamp_present {
            findings.push(Finding::new("SOURCE_STAMP", droidsaw_common::Layer::Apk, Severity::Info, format!(
                    "source stamp present{}",
                    self.source_stamp_fingerprint
                        .as_ref()
                        .map(|fp| format!(" — signer cert SHA-256: {}", fp))
                        .unwrap_or_default()
                )));
        }

        // Source stamp cryptographic verification result. Proves the stamp
        // signing key signed encodings that match our parsed v2/v3 signer
        // content digests (and, for v2 stamps, the stamp_attributes blob).
        if let Some(stamp) = &self.source_stamp {
            let label = match stamp.block_id {
                0x2b09189e => "v1 source stamp",
                0x6dff800d => "v2 source stamp",
                _ => "source stamp",
            };
            match &stamp.verified {
                SignatureValidity::Valid => findings.push(Finding::new("SOURCE_STAMP_VERIFIED", droidsaw_common::Layer::Apk, Severity::Info, format!(
                        "{label} signature verified against APK content digests ({}, {} bits)",
                        stamp.key_algorithm, stamp.key_size_bits
                    ))),
                SignatureValidity::Invalid { reason } => findings.push(Finding::new("SOURCE_STAMP_MISMATCH", droidsaw_common::Layer::Apk, Severity::Critical, format!(
                        "{label} signature DOES NOT VERIFY against APK content digests ({reason}) — tampering or channel forgery"
                    ))
                    .with_cwe(347)),
                SignatureValidity::Unsupported { .. } => {} // unsupported algorithms, silent
            }
        }

        // Cryptographic signature verification (per signer)
        for signer in &self.signers {
            let scheme = match signer.scheme {
                SigningScheme::V2 => "v2",
                SigningScheme::V3 => "v3",
            };
            match &signer.signature_verified {
                SignatureValidity::Valid => {
                    findings.push(Finding::new("SIGNATURE_VERIFIED", droidsaw_common::Layer::Apk, Severity::Info, format!(
                            "{scheme} signer signature verified with embedded public key ({})",
                            signer
                                .signature_algorithms
                                .first()
                                .map(|s| s.as_str())
                                .unwrap_or("?")
                        )));
                }
                SignatureValidity::Invalid { reason } => {
                    findings.push(Finding::new("SIGNATURE_INVALID", droidsaw_common::Layer::Apk, Severity::Critical, format!(
                            "{scheme} signer signature DOES NOT VERIFY against embedded public key ({reason}) — tampering or key mismatch",
                        ))
                    .with_cwe(347));
                }
                SignatureValidity::Unsupported { .. } => {
                    // Algorithm not supported by verifier — silent
                }
            }
        }

        // v3 digest verification result
        match self.v3_digest_verified {
            Some(true) => {
                findings.push(Finding::new("V3_DIGEST_VERIFIED", droidsaw_common::Layer::Apk, Severity::Info, "v3 signing block digest verified against APK contents"));
            }
            Some(false) => {
                findings.push(Finding::new("V3_DIGEST_MISMATCH", droidsaw_common::Layer::Apk, Severity::Critical, "v3 signing block digest does NOT match APK contents — tampering or parser bug")
                    .with_cwe(347));
            }
            None => {}
        }

        // A.3 — v4 `.idsig` sidecar findings.
        if let Some(ref v4) = self.v4_signature {
            // `log2_block_size` is an attacker-controlled byte from the .idsig
            // sidecar (AOSP mandates 12 / 4096 B). `1 << n` overflows for n >= 32,
            // so derive the block size via `checked_shl`, falling back to 0 for
            // implausible exponents. The raw byte is preserved for emit roundtrip
            // and never clamped at parse.
            let block_size = 1u64
                .checked_shl(u32::from(v4.hashing.log2_block_size))
                .unwrap_or(0);
            findings.push(Finding::new("V4_SIDECAR_PRESENT", droidsaw_common::Layer::Apk, Severity::Info, format!(
                    "v4 fs-verity sidecar present (version={}, hash={}, block_size={}, sig_algo={:#x}, apk_digest={} bytes)",
                    v4.version,
                    v4.hash_algorithm_name(),
                    block_size,
                    v4.signing.signature_algorithm_id,
                    v4.signing.apk_digest.len()
                )));

            if v4.hashing.hash_algorithm != 1 {
                findings.push(Finding::new("V4_WEAK_HASH_ALGO", droidsaw_common::Layer::Apk, Severity::High, format!(
                        "v4 sidecar uses non-SHA-256 hash algorithm {} — AOSP currently only standardizes SHA-256",
                        v4.hash_algorithm_name()
                    ))
                    .with_cwe(327));
            }

            // AOSP v4 mandates log2_block_size = 12 (4096 B blocks). Other
            // values are surfaced as a separate finding — Merkle + signature
            // verification are skipped (attach_v4_sidecar gates the walk
            // on this value).
            if v4.hashing.log2_block_size != 12 {
                findings.push(Finding::new(
                    "V4_UNSUPPORTED_BLOCK_SIZE",
                    droidsaw_common::Layer::Apk,
                    Severity::Info,
                    format!(
                        "v4 sidecar uses log2_block_size={} — AOSP currently only standardizes 12 (4096 B blocks); Merkle + signature verification skipped",
                        v4.hashing.log2_block_size
                    ),
                ));
            }

            // v4 signature verification under the sidecar's embedded
            // pubkey. The signed_data buffer was reconstructed at attach
            // time (AOSP V4Signature.getSignedData layout) and is `None`
            // when the Merkle walk was skipped — same gate.
            if let Some(ref signed_data) = self.v4_signed_data {
                let pubkey = parse_spki_to_stamp(&v4.signing.public_key);
                if pubkey.algorithm.is_empty() {
                    // parse_spki is silent on malformed DER; surface that
                    // here so operators can distinguish "couldn't decode
                    // the sidecar pubkey" from "signature didn't verify".
                    findings.push(Finding::new(
                        "V4_SIGNATURE_PUBKEY_UNDECODABLE",
                        droidsaw_common::Layer::Apk,
                        Severity::High,
                        "v4 sidecar public_key DER could not be decoded as SubjectPublicKeyInfo — sidecar pubkey field is malformed; signature verification skipped",
                    )
                    .with_cwe(347));
                } else {
                    match verify_raw_signature(
                        &pubkey,
                        v4.signing.signature_algorithm_id,
                        signed_data,
                        &v4.signing.signature,
                    ) {
                        SignatureValidity::Valid => {
                            findings.push(Finding::new(
                                "V4_SIGNATURE_VERIFIED",
                                droidsaw_common::Layer::Apk,
                                Severity::Info,
                                format!(
                                    "v4 sidecar signature verified under embedded pubkey (algo_id={:#06x}, {} bits)",
                                    v4.signing.signature_algorithm_id,
                                    pubkey.rsa_modulus.len().saturating_mul(8)
                                ),
                            ));
                        }
                        SignatureValidity::Invalid { reason } => {
                            findings.push(
                                Finding::new(
                                    "V4_SIGNATURE_INVALID",
                                    droidsaw_common::Layer::Apk,
                                    Severity::Critical,
                                    format!(
                                        "v4 sidecar signature DOES NOT VERIFY under embedded pubkey ({reason}) — sidecar tampered, repackaged after signing, or signature forged"
                                    ),
                                )
                                .with_cwe(347),
                            );
                        }
                        SignatureValidity::Unsupported { scheme } => {
                            findings.push(Finding::new(
                                "V4_SIGNATURE_SCHEME_UNSUPPORTED",
                                droidsaw_common::Layer::Apk,
                                Severity::Medium,
                                format!(
                                    "v4 sidecar signature algorithm not supported by verifier ({scheme}) — signature integrity not attested"
                                ),
                            ));
                        }
                    }
                }
            }

            // Merkle-root verification against APK content. The root was
            // computed during sidecar attach (compute-during-parse per
            // Phase 0 (a')). `v4_computed_merkle_root` is `None` when the
            // walk was skipped (unsupported hash_algorithm / block size)
            // — silent in that case, the Info finding above tells operators
            // why.
            if let Some(computed) = self.v4_computed_merkle_root {
                let stored = v4.hashing.raw_root_hash.as_slice();

                // Structural-shape surfacing: raw_root_hash must be exactly
                // the SHA-256 digest size (32 bytes). Other lengths still
                // fire MISMATCH below via the length-aware equality check,
                // but operators get a distinct structural-malformation
                // signal here rather than conflating "field structurally
                // wrong" with "field correct length but content mismatch".
                if stored.len() != 32 {
                    findings.push(Finding::new(
                        "V4_MALFORMED_RAW_ROOT_HASH",
                        droidsaw_common::Layer::Apk,
                        Severity::Info,
                        format!(
                            "v4 sidecar raw_root_hash is {} bytes — expected 32 (SHA-256 digest size); field is structurally malformed",
                            stored.len()
                        ),
                    ));
                }

                if stored == computed.as_slice() {
                    findings.push(Finding::new(
                        "V4_MERKLE_ROOT_VERIFIED",
                        droidsaw_common::Layer::Apk,
                        Severity::Info,
                        "v4 fs-verity Merkle root computed over APK content matches sidecar raw_root_hash — content integrity attested",
                    ));
                } else {
                    findings.push(
                        Finding::new(
                            "V4_MERKLE_ROOT_MISMATCH",
                            droidsaw_common::Layer::Apk,
                            Severity::Critical,
                            "v4 fs-verity Merkle root computed over APK content does NOT match sidecar raw_root_hash — APK content does not match what the sidecar attests to; common causes include content tamper after signing, sidecar substitution from a different APK, or sidecar paired with an older/newer APK build (incremental-update mismatch)",
                        )
                        .with_cwe(345)
                        .with_observed(hex_or_empty(&computed))
                        .with_expected(hex_or_empty(stored)),
                    );
                }
            }

            // Cross-check apk_digest against v3 signer content_digests.
            // The v4 apk_digest replays the v3 content digest for the
            // corresponding signature-algorithm-id, so a mismatch means
            // the sidecar doesn't belong to this APK (substituted or
            // tampered).
            let v3_digests: Vec<&Vec<u8>> = self
                .signers
                .iter()
                .filter(|s| s.scheme == SigningScheme::V3)
                .flat_map(|s| s.content_digests.iter().map(|(_, d)| d))
                .collect();

            if !v3_digests.is_empty() {
                let matches = v3_digests
                    .iter()
                    .any(|d| d.as_slice() == v4.signing.apk_digest.as_slice());
                if matches {
                    findings.push(Finding::new("V4_APK_DIGEST_MATCHES_V3", droidsaw_common::Layer::Apk, Severity::Info, "v4 sidecar apk_digest matches v3 content digest — sidecar belongs to this APK"));
                } else {
                    findings.push(Finding::new("V4_APK_DIGEST_MISMATCH", droidsaw_common::Layer::Apk, Severity::Critical, "v4 sidecar apk_digest does NOT match any v3 content digest — sidecar belongs to a different APK (substitution or tamper)")
                    .with_cwe(345));
                }
            }
        }

        apply_resign_artifact_downgrade(&mut findings, self, now, ctx);

        findings
    }
}

/// Apply the APKMirror / APKPure / APKCombo split-bundle re-sign downgrade
/// gate to a freshly-emitted findings vector, in place.
///
/// Mutates any `DEBUG_CERT` finding when the four signals (debug-cert
/// subject, recent `notBefore`, no source stamp, multi-APK split bundle)
/// coincide:
/// - All four → severity `Info`, `extra` carries `confidence=probably_apkmirror_resign`.
/// - Subject + 2 of 3 remaining → severity `Low`, `extra` carries `confidence=possible_mirror_resign`.
/// - Otherwise → no change (preserves `Critical`).
///
/// In both downgrade cases, the original `Critical` severity and the
/// detected signal set are recorded into `extra` for forensic record, and a
/// note is appended to `detail` spelling out that the actual signing
/// posture of the distributed application is unknowable from the artifact.
fn apply_resign_artifact_downgrade(
    findings: &mut [Finding],
    info: &SigningInfo,
    now: std::time::SystemTime,
    ctx: SigningFindingsContext,
) {
    // Subject = anchor signal. No DEBUG_CERT means nothing to downgrade.
    let Some(cert) = info.v1_cert.as_ref() else {
        return;
    };
    let subj_lower = cert.subject.to_lowercase();
    let subject_is_debug =
        subj_lower.contains("android debug") || subj_lower.contains("cn=android debug");
    if !subject_is_debug {
        return;
    }

    let recent_not_before = is_not_before_recent(cert, now);
    let no_source_stamp = !info.source_stamp_present && info.source_stamp.is_none();
    let split_bundle = ctx.loaded_split_count > 0;

    // Subject is required for any downgrade; count the remaining three primary signals.
    // saturating_add covers `clippy::arithmetic_side_effects`; the result is capped at 3.
    let secondary_signal_count = u32::from(recent_not_before)
        .saturating_add(u32::from(no_source_stamp))
        .saturating_add(u32::from(split_bundle));

    let (new_severity, confidence) = match secondary_signal_count {
        3 => (Severity::Info, ResignArtifactConfidence::ProbablyApkmirrorResign),
        2 => (Severity::Low, ResignArtifactConfidence::PossibleMirrorResign),
        _ => return,
    };

    // Fallback signals — recorded in `extra` for forensic detail but don't
    // shift the downgrade tier on their own.
    let digest_algo_mismatch = has_digest_algorithm_mismatch(info);
    let short_validity = is_cert_validity_short(cert);

    for f in findings.iter_mut() {
        if f.id != "DEBUG_CERT" {
            continue;
        }
        // Build the forensic-record `extra` string. Stable key=value;... so
        // downstream callers can pivot without parsing detail.
        let primary_signals = format_signal_list(
            subject_is_debug,
            recent_not_before,
            no_source_stamp,
            split_bundle,
        );
        let mut extra = format!(
            "confidence={};original_severity=critical;signals={};split_count={}",
            confidence.as_token(),
            primary_signals,
            ctx.loaded_split_count,
        );
        if digest_algo_mismatch {
            extra.push_str(";fallback=digest_algorithm_mismatch");
        }
        if short_validity {
            extra.push_str(";fallback=cert_validity_under_365d");
        }

        let note = match confidence {
            ResignArtifactConfidence::ProbablyApkmirrorResign => {
                "artifact appears to be a third-party mirror re-sign (debug cert + recent notBefore + no source stamp + split bundle). Actual signing posture on Google Play is unknowable from this artifact."
            }
            ResignArtifactConfidence::PossibleMirrorResign => {
                "artifact has signals consistent with a third-party mirror re-sign (debug cert + 2 of 3 of recent notBefore / no source stamp / split bundle). Actual signing posture on the original distribution channel is unknowable."
            }
        };
        f.severity = new_severity;
        f.detail.push_str(" — ");
        f.detail.push_str(note);
        f.extra = Some(extra);
    }
}

/// Six-month window for "recent" `notBefore`. Debug keystores generated by
/// third-party mirror re-sign tooling are typically minted within days of
/// the download; six months is a generous bound that still excludes any
/// production cert minted at app release time (production certs run
/// multi-year validity windows from release date).
const RECENT_NOT_BEFORE_SECS: u64 = 180 * 86_400;

/// 365-day fallback signal: cert validity period under one year is the
/// debug-keystore default and not how production code-signing certs are
/// minted.
const SHORT_VALIDITY_SECS: u64 = 365 * 86_400;

fn is_not_before_recent(cert: &CertInfo, now: std::time::SystemTime) -> bool {
    let Some(nb) = cert.not_before_system else {
        return false;
    };
    match now.duration_since(nb) {
        Ok(elapsed) => elapsed.as_secs() < RECENT_NOT_BEFORE_SECS,
        // `notBefore` is in the future relative to `now` — recent enough to
        // be a freshly-minted keystore.
        Err(_) => true,
    }
}

fn is_cert_validity_short(cert: &CertInfo) -> bool {
    let (Some(nb), Some(na)) = (cert.not_before_system, cert.not_after_system) else {
        return false;
    };
    match na.duration_since(nb) {
        Ok(d) => d.as_secs() < SHORT_VALIDITY_SECS,
        Err(_) => false,
    }
}

fn has_digest_algorithm_mismatch(info: &SigningInfo) -> bool {
    let Some(digest) = info.pkcs7_digest_algorithm.as_deref() else {
        return false;
    };
    let Some(cert) = info.v1_cert.as_ref() else {
        return false;
    };
    let sig_digest = if cert.signature_algorithm.contains("SHA-256") {
        "SHA-256"
    } else if cert.signature_algorithm.contains("SHA-384") {
        "SHA-384"
    } else if cert.signature_algorithm.contains("SHA-512") {
        "SHA-512"
    } else if cert.signature_algorithm.contains("SHA-1") {
        "SHA-1"
    } else if cert.signature_algorithm.contains("MD5") {
        "MD5"
    } else {
        return false;
    };
    sig_digest != digest
}

fn format_signal_list(
    subject: bool,
    recent_not_before: bool,
    no_source_stamp: bool,
    split_bundle: bool,
) -> String {
    let mut parts: Vec<&'static str> = Vec::with_capacity(4);
    if subject {
        parts.push("subject");
    }
    if recent_not_before {
        parts.push("recent_not_before");
    }
    if no_source_stamp {
        parts.push("no_source_stamp");
    }
    if split_bundle {
        parts.push("split_bundle");
    }
    parts.join("+")
}

/// Extracted key material from an APK signing certificate.
#[derive(Debug, Clone)]
pub struct KeyMaterial {
    pub package: String,
    pub fingerprint: String,
    pub algorithm: String,
    pub key_size_bits: u32,
    /// RSA modulus as hex string (empty for EC keys)
    pub modulus_hex: String,
    /// RSA public exponent as hex string (typically "010001" = 65537)
    pub exponent_hex: String,
    /// EC curve name (empty for RSA keys)
    pub ec_curve: String,
}

impl From<KeyMaterial> for droidsaw_common::KeyMaterial {
    fn from(m: KeyMaterial) -> Self {
        droidsaw_common::KeyMaterial {
            identifier: m.package,
            fingerprint: m.fingerprint,
            algorithm: m.algorithm,
            key_size_bits: m.key_size_bits,
            modulus_hex: m.modulus_hex,
            exponent_hex: m.exponent_hex,
            ec_curve: m.ec_curve,
        }
    }
}

/// `CryptoExtractor` impl for APK artifacts. Lets corpus tools that operate
/// over multiple layers (apk, dex, hermes, ...) program against a single
/// trait instead of layer-specific functions.
pub struct ApkExtractor;

impl droidsaw_common::CryptoExtractor for ApkExtractor {
    type Artifact = crate::apk::Apk;
    fn extract(&self, artifact: &Self::Artifact) -> Option<droidsaw_common::KeyMaterial> {
        extract_key_material(artifact).map(Into::into)
    }
}

/// Extract signing key data from an APK for corpus analysis (e.g. batch-GCD).
/// Returns named fields for both RSA and EC keys.
///
/// Source priority:
/// 1. v1 PKCS#7 certificate if present
/// 2. v2 signing block signer public key (for modern APKs without v1)
pub fn extract_key_material(apk: &crate::apk::Apk) -> Option<KeyMaterial> {
    let manifest_raw = apk.manifest_raw.as_ref()?;
    let manifest = crate::manifest::Manifest::from_binary_xml(manifest_raw).ok()?;

    // Try v1 first
    if let Some(signing_cert) = apk.v1_signing_cert.as_ref()
        && let Ok(info) = SigningInfo::from_pkcs7(signing_cert)
        && let Some(cert) = info.v1_cert.as_ref()
    {
        let modulus_hex = hex_or_empty(&cert.rsa_modulus);
        let exponent_hex = hex_or_empty(&cert.rsa_exponent);
        return Some(KeyMaterial {
            package: manifest.package,
            fingerprint: cert.sha256_fingerprint.clone(),
            algorithm: cert.key_algorithm.clone(),
            key_size_bits: cert.key_size_bits,
            modulus_hex,
            exponent_hex,
            ec_curve: cert.ec_curve.clone(),
        });
    }

    // Fall back to v2/v3 signing block signer public key (any scheme)
    let signing = apk.signing_info().ok()?;
    let signer = signing
        .signers
        .iter()
        .find(|s| !s.public_key_algorithm.is_empty() && s.public_key_algorithm != "unknown")?;

    let modulus_hex = hex_or_empty(&signer.public_key_rsa_modulus);
    let exponent_hex = hex_or_empty(&signer.public_key_rsa_exponent);

    Some(KeyMaterial {
        package: manifest.package,
        fingerprint: signer.cert_sha256.clone().unwrap_or_default(),
        algorithm: signer.public_key_algorithm.clone(),
        key_size_bits: signer.public_key_size_bits,
        modulus_hex,
        exponent_hex,
        ec_curve: signer.public_key_ec_curve.clone(),
    })
}

fn hex_or_empty(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        String::new()
    } else {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
}

/// Find the End of Central Directory record in a ZIP file.
fn find_eocd(data: &[u8]) -> Option<usize> {
    // EOCD signature: 0x06054b50
    // Search backwards from end (EOCD is at most 65535+22 bytes from end)
    let search_start = data.len().saturating_sub(65557);
    let search_end = data.len().saturating_sub(3);
    (search_start..search_end).rev().find(|&i| {
        // PROOF: the iterator emits `i < search_end = data.len() - 3`
        // (saturating_sub guards underflow when data.len() < 3 by
        #[allow(clippy::arithmetic_side_effects, reason = "the iterator emits `i < search_end = data.len() - 3` (saturating_sub guards underflow when data.len() < 3 by making search_end = 0, which gives an empty range), so `i..i+4 ≤ data.len()`. `.get(i..i+4)` returns Some on the well-formed-input path; the empty fallback is defense-in-depth.")]
        let end = i + 4;
        matches!(data.get(i..end), Some([0x50, 0x4b, 0x05, 0x06]))
    })
}

/// Fuzz-only entry: parse a raw v2/v3 signer-sequence pair value and run
/// per-signer cryptographic verification. Exposed as `#[doc(hidden)] pub`
/// so the out-of-tree `droidsaw-apk-fuzz` crate can drive the otherwise-
/// private `parse_v2v3_signers` + `verify_signer_signatures` DER / PKCS#7 /
/// X.509 / RSA / ECDSA paths with arbitrary bytes.
#[doc(hidden)]
pub fn __fuzz_parse_v2v3_signers(data: &[u8]) -> Vec<SignerInfo> {
    let mut signers = parse_v2v3_signers(data, SigningScheme::V2);
    for s in signers.iter_mut() {
        verify_signer_signatures(s);
    }
    signers
}

/// V3 variant of [`__fuzz_parse_v2v3_signers`] — same fuzz / test surface
/// but routes through the V3 layout (min_sdk + max_sdk extras before
/// attrs_seq, plus proof-of-rotation attribute walk). Used by tests that
/// exercise the V3-specific rotation lineage verifier.
#[doc(hidden)]
pub fn __fuzz_parse_v2v3_signers_v3(data: &[u8]) -> Vec<SignerInfo> {
    let mut signers = parse_v2v3_signers(data, SigningScheme::V3);
    for s in signers.iter_mut() {
        verify_signer_signatures(s);
    }
    signers
}

/// Fuzz/test entry: parse a raw source-stamp block payload. Drives the
/// private `parse_source_stamp` with arbitrary bytes so tests can verify
/// the `signer_pubkey` binding invariant (a stamp's pubkey is bound to its
/// own struct value, not to thread-local state shared across parses).
#[doc(hidden)]
pub fn __fuzz_parse_source_stamp(data: &[u8], block_id: u32) -> Option<SourceStamp> {
    parse_source_stamp(data, block_id)
}

/// Fuzz-only entry: parse a raw PKCS#7 envelope through the v1 path and
/// run SignerInfo verification. Drives `extract_first_signerinfo` +
/// `verify_v1_pkcs7_signature` plus the existing cert-extraction TLV
/// walker with arbitrary bytes. The invariant is the same as the v2/v3
/// fuzz target: adversarial input must produce typed `Err` or one of
/// the [`V1SignatureValidity`] variants — never panic / unwrap on a
/// parser path.
///
/// `sf_bytes` parameter splits the libfuzzer input across PKCS#7 +
/// optional SF — fuzzer can synthesize the SF bytes adversarially as
/// well, exercising both signedAttrs-present and signedAttrs-absent
/// paths.
#[doc(hidden)]
pub fn __fuzz_parse_v1_pkcs7(
    pkcs7_bytes: &[u8],
    sf_bytes: Option<&[u8]>,
) -> Option<V1SignatureValidity> {
    let mut info = SigningInfo::from_pkcs7(pkcs7_bytes).ok()?;
    if let Some(sf) = sf_bytes {
        info.verify_v1_with_sf(sf);
    }
    info.v1_signature_validity
}

// `SigningInfo` has 20+ fields and most unit tests only set 2–3
// (e.g. flip `v3_present`, push one synthetic signer, attach a v4
// sidecar). Struct-literal form with `..Default::default()` would
// dwarf the test logic and obscure which fields each case is
// probing — keep the `let mut info = Default::default(); info.foo = ...`
// builder pattern and silence clippy at the module level.
#[cfg(test)]
#[allow(clippy::field_reassign_with_default)]
mod tests {
    use super::*;

    #[test]
    fn batch_gcd_quasilinear_agrees_with_naive_on_shared_factor() {
        // Three small "moduli" — N₁ and N₂ share a factor p, N₃ is
        // coprime to both. Both algorithms should identify the same
        // (N₁, N₂) pair with the same shared factor. Using tiny primes
        // so the expected values are hand-verifiable.
        use num_bigint::BigUint;
        // p = 101, q = 103, r = 107, s = 109 (distinct primes)
        // N1 = p * q = 10403
        // N2 = p * r = 10807
        // N3 = s * q = 11227  (coprime to N1 since gcd with p = 1)
        //                     (but shares q with N1! so let's pick differently)
        // Use N3 = s * 113 = 12317 — coprime to both N1 and N2.
        let n1 = BigUint::from(101u32) * BigUint::from(103u32); // 10403
        let n2 = BigUint::from(101u32) * BigUint::from(107u32); // 10807
        let n3 = BigUint::from(109u32) * BigUint::from(113u32); // 12317

        let raw = batch_gcd_product_remainder_tree(&[n1.clone(), n2.clone(), n3.clone()]);
        assert_eq!(raw.len(), 3);
        // N1 and N2 share p=101; the tree algorithm returns that as
        // the raw per-key gcd. N3 is coprime to both, raw gcd = 1.
        assert_eq!(raw[0], BigUint::from(101u32));
        assert_eq!(raw[1], BigUint::from(101u32));
        assert_eq!(raw[2], BigUint::from(1u32));
    }

    #[test]
    fn batch_gcd_product_remainder_tree_handles_padding() {
        // Non-power-of-2 size — make sure 1-padding doesn't leak into
        // the results. Three coprime primes: no sharing expected.
        use num_bigint::BigUint;
        let a = BigUint::from(131u32) * BigUint::from(137u32);
        let b = BigUint::from(139u32) * BigUint::from(149u32);
        let c = BigUint::from(151u32) * BigUint::from(157u32);
        let raw = batch_gcd_product_remainder_tree(&[a, b, c]);
        assert_eq!(raw.len(), 3);
        for g in &raw {
            assert_eq!(
                *g,
                BigUint::from(1u32),
                "no sharing expected on coprime input"
            );
        }
    }

    #[test]
    fn batch_gcd_quasilinear_recovers_pair_and_factor() {
        // End-to-end through the public KeyMaterial API. Build two
        // "keys" with a shared 16-bit prime and one unrelated key.
        use num_bigint::BigUint;
        let shared_p: u32 = 65521; // largest prime < 2^16
        let q: u32 = 65519;
        let r: u32 = 65497;
        let s: u32 = 65479;
        let t: u32 = 65449;

        let n_ab = BigUint::from(shared_p) * BigUint::from(q);
        let n_ac = BigUint::from(shared_p) * BigUint::from(r);
        let n_clean = BigUint::from(s) * BigUint::from(t);

        let make = |name: &str, n: &BigUint| KeyMaterial {
            package: name.to_string(),
            fingerprint: String::new(),
            algorithm: "RSA".into(),
            key_size_bits: n.bits() as u32,
            modulus_hex: n.to_str_radix(16),
            exponent_hex: "010001".into(),
            ec_curve: String::new(),
        };

        let keys = [
            make("app.a", &n_ab),
            make("app.b", &n_ac),
            make("app.c", &n_clean),
        ];

        let shared = batch_gcd_quasilinear(&keys);
        assert_eq!(shared.len(), 1, "exactly one pair should share a factor");
        let hit = &shared[0];
        // Packages are whichever order the algorithm emitted, but the
        // shared factor must be the prime we chose.
        assert!(
            (hit.package_a == "app.a" && hit.package_b == "app.b")
                || (hit.package_a == "app.b" && hit.package_b == "app.a"),
            "expected the (app.a, app.b) pair, got ({}, {})",
            hit.package_a,
            hit.package_b
        );
        assert_eq!(u32::from_str_radix(&hit.gcd_hex, 16).unwrap(), shared_p);

        // Naive and quasilinear must agree on this input.
        let naive = batch_gcd(&keys);
        assert_eq!(naive.len(), shared.len());
    }

    #[test]
    fn proof_of_rotation_walks_level_chain() {
        use sha2::{Digest, Sha256};
        // Build a synthetic proof-of-rotation value with two levels, each
        // carrying a distinct cert DER. `parse_proof_of_rotation` should
        // return SHA-256 fingerprints of both, in order.
        fn lp(bytes: &[u8]) -> Vec<u8> {
            let mut v = (bytes.len() as u32).to_le_bytes().to_vec();
            v.extend_from_slice(bytes);
            v
        }

        let cert_a = [0xaa; 32]; // pretend cert DER for level 0 (oldest)
        let cert_b = [0xbb; 48]; // pretend cert DER for level 1 (newer)
        let sig_algo_id = [0x01u8, 0x00, 0x00, 0x00]; // u32 LE
        let flags = [0x00u8; 4];
        let signature = [0x99u8; 16];

        // signed_data := cert(LP) || sig_algo_id(u32)
        let mut sd_a = lp(&cert_a);
        sd_a.extend_from_slice(&sig_algo_id);
        let mut sd_b = lp(&cert_b);
        sd_b.extend_from_slice(&sig_algo_id);

        // level := signed_data(LP) || flags(u32) || sig_algo_id(u32) || signature(LP)
        let mut level_a = lp(&sd_a);
        level_a.extend_from_slice(&flags);
        level_a.extend_from_slice(&sig_algo_id);
        level_a.extend(lp(&signature));

        let mut level_b = lp(&sd_b);
        level_b.extend_from_slice(&flags);
        level_b.extend_from_slice(&sig_algo_id);
        level_b.extend(lp(&signature));

        // value := version(u32) || LP(node_a) || LP(node_b)
        // Each node body is itself length-prefixed inside the value.
        let mut value = vec![0x01u8, 0x00, 0x00, 0x00]; // version = 1
        value.extend(lp(&level_a));
        value.extend(lp(&level_b));

        let (chain, verdict) = parse_and_verify_proof_of_rotation(&value);
        assert_eq!(chain.len(), 2, "both levels should produce a fingerprint");

        // Deterministic: SHA-256 of the known cert bytes.
        let fp_a: String = Sha256::digest(cert_a)
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":");
        let fp_b: String = Sha256::digest(cert_b)
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":");
        assert_eq!(chain[0], fp_a);
        assert_eq!(chain[1], fp_b);
        // The synthetic cert bytes are not valid X.509 DER — parent_cert
        // parse fails for level 0 → verdict is Broken at level 1 with
        // MalformedKey. This locks the new behavior: the legacy walker
        // returned the fingerprints with no verdict; the verifier now
        // additionally returns a non-Verified result whenever the
        // structural prerequisites for verification aren't met.
        match verdict {
            RotationLineageVerification::Broken {
                at_level,
                reason,
                node_count,
            } => {
                assert_eq!(at_level, 1);
                assert_eq!(node_count, 2);
                assert!(matches!(reason, InvalidReason::MalformedKey));
            }
            other => panic!("expected Broken (synthetic bytes fail X.509 parse), got {other:?}"),
        }
    }

    #[test]
    fn oid_tables_resolve_common_algorithms() {
        // Pin OID-object matching (not stringified form) for the algorithms
        // that actually appear in the corpus. Regression fixture for TD-9.
        assert_eq!(sig_algorithm_name(&OID_RSA_SHA256), "SHA-256 with RSA");
        assert_eq!(sig_algorithm_name(&OID_RSA_SHA1), "SHA-1 with RSA");
        assert_eq!(sig_algorithm_name(&OID_ECDSA_SHA256), "ECDSA with SHA-256");
        assert_eq!(digest_algorithm_name(&OID_DIGEST_SHA256), "SHA-256");
        assert_eq!(digest_algorithm_name(&OID_DIGEST_MD5), "MD5");
        assert_eq!(ec_curve_name(&OID_CURVE_P256), "P-256");
        assert_eq!(ec_curve_name(&OID_CURVE_P384), "P-384");
        assert_eq!(key_algorithm_name(&OID_KEY_RSA), "RSA");
        assert_eq!(key_algorithm_name(&OID_KEY_ED25519), "Ed25519");

        // Unknown OID falls through to its string form (sig/digest) or
        // "unknown" (curve/key).
        let unknown = ObjectIdentifier::new_unwrap("1.2.3.4.5");
        assert_eq!(sig_algorithm_name(&unknown), "1.2.3.4.5");
        assert_eq!(ec_curve_name(&unknown), "unknown");
        assert_eq!(key_algorithm_name(&unknown), "unknown");
    }

    #[test]
    fn small_prime_factor_catches_catastrophic_keygen() {
        // N = 3 * p where p is a 256-bit prime. Any reasonable RSA
        // keygen rejects p=3, but a broken one might not.
        use num_bigint::BigUint;
        let p = BigUint::parse_bytes(
            b"fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffb",
            16,
        )
        .unwrap();
        let n = BigUint::from(3u32) * &p;
        let modulus = n.to_bytes_be();
        assert_eq!(small_prime_factor(&modulus), Some(3));
    }

    #[test]
    fn small_prime_factor_silent_on_real_modulus() {
        // Product of two primes both larger than the SMALL_PRIMES table
        // (last entry 997). 1009 and 1013 are the next two primes.
        use num_bigint::BigUint;
        let n = BigUint::from(1009u32) * BigUint::from(1013u32);
        let modulus = n.to_bytes_be();
        assert_eq!(small_prime_factor(&modulus), None);
    }

    #[test]
    fn fermat_factor_recovers_close_primes() {
        // Textbook small-delta case: p = 1000003, q = 1000033.
        // |p − q| = 30, well within a few Fermat iterations.
        use num_bigint::BigUint;
        let p = BigUint::from(1_000_003u64);
        let q = BigUint::from(1_000_033u64);
        let n = &p * &q;
        // fermat_factor guards against n.bits() < 64 — this product is
        // 40 bits, so use a larger case.
        let p2 = BigUint::from(0xFFFF_FFFF_FFFF_FFC5u64); // 64-bit prime
        let q2 = BigUint::from(0xFFFF_FFFF_FFFF_FFEDu64); // also prime, |p-q| = 40
        let n2 = &p2 * &q2;
        let modulus = n2.to_bytes_be();
        let result = fermat_factor(&modulus, 1024);
        assert!(
            result.is_some(),
            "Fermat should factor close-prime 128-bit product"
        );
        let (pr, qr) = result.unwrap();
        let pr_big = BigUint::from_bytes_be(&pr);
        let qr_big = BigUint::from_bytes_be(&qr);
        assert_eq!(&pr_big * &qr_big, n2);
        // Suppress unused warnings for the illustrative first case
        let _ = n;
    }

    #[test]
    fn fermat_factor_gives_up_on_honest_modulus() {
        // Two genuinely far-apart primes — Fermat should run out of
        // iterations before finding a square residue.
        use num_bigint::BigUint;
        let p = BigUint::parse_bytes(
            b"fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffb",
            16,
        )
        .unwrap();
        let q = BigUint::parse_bytes(
            b"100000000000000000000000000000000000000000000000000000000000000003",
            16,
        )
        .unwrap();
        let n = p * q;
        let modulus = n.to_bytes_be();
        // Only give it a handful of iterations — far-apart primes need
        // astronomical iteration counts.
        assert_eq!(fermat_factor(&modulus, 64), None);
    }

    #[test]
    fn wiener_candidate_flags_large_exponent() {
        // e = 2^1500 − 1 against a 2048-bit modulus. e_bits ≈ 1500,
        // > 3/4 * 2048 = 1536? No — 1500 < 1536, so this should NOT fire.
        let big_e = vec![0xFFu8; 188]; // 188 * 8 = 1504 bits
        assert!(!wiener_candidate(2048, &big_e));
        // Now 1600-bit exponent against 2048-bit modulus: e_bits = 1600,
        // 1600 * 4 = 6400 > 2048 * 3 = 6144 → fires.
        let bigger_e = vec![0xFFu8; 200]; // 1600 bits
        assert!(wiener_candidate(2048, &bigger_e));
    }

    #[test]
    fn wiener_candidate_silent_on_65537() {
        // e = 65537 (17 bits) against 2048-bit modulus: not Wiener.
        let e = vec![0x01, 0x00, 0x01];
        assert!(!wiener_candidate(2048, &e));
        assert!(!wiener_candidate(4096, &e));
    }

    #[test]
    fn roca_silent_on_well_formed_modulus() {
        // Two random large primes (from the fermat_factor negative test):
        // the product has no reason to land in the ROCA allowed-residue
        // set across all 39 discriminator primes.
        use num_bigint::BigUint;
        let p = BigUint::parse_bytes(
            b"fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffb",
            16,
        )
        .unwrap();
        let q = BigUint::parse_bytes(
            b"100000000000000000000000000000000000000000000000000000000000000003",
            16,
        )
        .unwrap();
        let n = p * q;
        let modulus = n.to_bytes_be();
        assert!(!is_roca_key(&modulus));
    }

    #[test]
    fn roca_allowed_residues_are_cached_and_sorted() {
        // First-call + second-call must return the same pointer, and
        // each per-prime residue set must be sorted for binary_search.
        let a = roca_allowed_residues();
        let b = roca_allowed_residues();
        assert!(std::ptr::eq(a, b));
        for (_, residues) in a {
            assert!(
                residues.windows(2).all(|w| w[0] < w[1]),
                "residues must be sorted"
            );
        }
        // Sanity: 39 discriminator primes.
        assert_eq!(a.len(), 39);
    }

    #[test]
    fn roca_fires_on_known_vulnerable_modulus() {
        // Structural test vector constructed from the ROCA discriminator
        // definition: Nemec, Sýs, Klinec, Matyas, "The Return of
        // Coppersmith's Attack: Practical Factorization of Widely Used RSA
        // Moduli", ACM CCS 2017, §3.1; CVE-2017-15361.
        //
        // The fingerprint test checks n mod q_i ∈ <65537> (mod q_i) for
        // each discriminator prime q_i.  Set n ≡ 1 (mod M) where
        // M = ∏ ROCA_PRIMES: since 1 = 65537^0 lies in every
        // allowed-residue set, every residue check passes by construction.
        // Specifically: n = k·M + 1 with q_i | M, so n mod q_i = 1 ∀ i.
        // k = ⌈2^511 / M⌉ ensures n ≥ 2^511, satisfying the ≥512-bit guard.
        use num_bigint::BigUint;
        let primes: &[u32] = &[
            11, 13, 17, 19, 37, 53, 61, 71, 73, 79, 89, 97, 103, 107, 109, 127, 151, 157, 163,
            167, 173, 179, 181, 191, 193, 197, 199, 211, 223, 227, 229, 233, 239, 241, 251, 257,
            263, 269, 271,
        ];
        let m: BigUint = primes.iter().map(|&p| BigUint::from(p)).product();
        let threshold = BigUint::from(1u8) << 511_usize;
        let one = BigUint::from(1u8);
        let k = (&threshold + &m - &one) / &m;
        let n = k * &m + one;
        assert!(n.bits() >= 512, "test vector must satisfy ≥512-bit guard");
        assert!(is_roca_key(&n.to_bytes_be()));
    }

    #[test]
    fn ed25519_not_in_v2v3_table_is_intentional() {
        // Android APK signing block (v2/v3/v3.1) does NOT define an
        // algorithm ID for Ed25519. Only RSA and ECDSA P-256/P-384
        // are accepted by AOSP's SignatureAlgorithm enum. Ed25519 IS
        // recognized at the v1 X.509 cert layer via OID 1.3.101.112
        // (see parse_cert_key_info, ~line 220). This test pins the
        // fact that our v2/v3 translator intentionally rejects the
        // hypothetical Ed25519 IDs so a future AOSP addition is
        // visible via a test regression rather than a silent gap.
        assert_eq!(v2v3_algorithm_name(0x0461), "unknown");
        assert_eq!(v2v3_algorithm_name(0x0462), "unknown");
        assert_eq!(sig_algo_to_content_digest_id(0x0461), None);
        assert_eq!(sig_algo_to_content_digest_id(0x0462), None);
    }

    /// Pins the AOSP apksig SignatureAlgorithm.java mapping. If this test
    /// regresses, someone re-introduced the 0x0101/0x0103 swap that took
    /// hours to debug. Source of truth:
    /// android.googlesource.com/platform/tools/apksig SignatureAlgorithm.java
    #[test]
    fn algo_id_pinning() {
        assert_eq!(v2v3_algorithm_name(0x0101), "RSASSA-PSS-SHA2-256");
        assert_eq!(v2v3_algorithm_name(0x0102), "RSASSA-PSS-SHA2-512");
        assert_eq!(v2v3_algorithm_name(0x0103), "RSA-PKCS1-v1_5-SHA2-256");
        assert_eq!(v2v3_algorithm_name(0x0104), "RSA-PKCS1-v1_5-SHA2-512");
        assert_eq!(v2v3_algorithm_name(0x0201), "ECDSA-SHA2-256");
        assert_eq!(v2v3_algorithm_name(0x0202), "ECDSA-SHA2-512");
        assert_eq!(v2v3_algorithm_name(0x0301), "DSA-SHA2-256");
    }

    #[test]
    fn algo_id_digest_pinning() {
        // Both PSS-SHA256 (0x0101) and PKCS1-SHA256 (0x0103) digest with SHA-256
        assert_eq!(v2v3_digest_name(0x0101), "SHA-256");
        assert_eq!(v2v3_digest_name(0x0103), "SHA-256");
        // Both PSS-SHA512 (0x0102) and PKCS1-SHA512 (0x0104) digest with SHA-512
        assert_eq!(v2v3_digest_name(0x0102), "SHA-512");
        assert_eq!(v2v3_digest_name(0x0104), "SHA-512");
    }

    // ---- A.3: v4 .idsig sidecar integration ----

    fn lp(bytes: &[u8]) -> Vec<u8> {
        let mut out = (bytes.len() as u32).to_le_bytes().to_vec();
        out.extend_from_slice(bytes);
        out
    }

    fn synth_idsig(apk_digest: &[u8], hash_algo: u32) -> Vec<u8> {
        let mut hashing = Vec::new();
        hashing.extend_from_slice(&hash_algo.to_le_bytes());
        hashing.push(12);
        hashing.extend_from_slice(&lp(&[0xAA; 8]));
        hashing.extend_from_slice(&lp(&[0xBB; 32]));

        let mut signing = Vec::new();
        signing.extend_from_slice(&lp(apk_digest));
        signing.extend_from_slice(&lp(&[0xCC; 64]));
        signing.extend_from_slice(&lp(&[]));
        signing.extend_from_slice(&lp(&[0xDD; 91]));
        signing.extend_from_slice(&0x0103u32.to_le_bytes());
        signing.extend_from_slice(&lp(&[0xEE; 256]));

        let mut out = Vec::new();
        out.extend_from_slice(&2u32.to_le_bytes());
        out.extend_from_slice(&lp(&hashing));
        out.extend_from_slice(&lp(&signing));
        out
    }

    /// Variant of `synth_idsig` with a caller-chosen `log2_block_size` byte,
    /// for exercising the V4_SIDECAR_PRESENT block-size overflow guard.
    fn synth_idsig_with_block_log2(apk_digest: &[u8], hash_algo: u32, log2_block_size: u8) -> Vec<u8> {
        let mut hashing = Vec::new();
        hashing.extend_from_slice(&hash_algo.to_le_bytes());
        hashing.push(log2_block_size);
        hashing.extend_from_slice(&lp(&[0xAA; 8]));
        hashing.extend_from_slice(&lp(&[0xBB; 32]));

        let mut signing = Vec::new();
        signing.extend_from_slice(&lp(apk_digest));
        signing.extend_from_slice(&lp(&[0xCC; 64]));
        signing.extend_from_slice(&lp(&[]));
        signing.extend_from_slice(&lp(&[0xDD; 91]));
        signing.extend_from_slice(&0x0103u32.to_le_bytes());
        signing.extend_from_slice(&lp(&[0xEE; 256]));

        let mut out = Vec::new();
        out.extend_from_slice(&2u32.to_le_bytes());
        out.extend_from_slice(&lp(&hashing));
        out.extend_from_slice(&lp(&signing));
        out
    }

    #[test]
    fn v4_sidecar_present_no_panic_on_overflow_block_size() {
        // `log2_block_size` is an attacker-controlled byte; `1u32 << n` aborted
        // for n >= 32. The V4_SIDECAR_PRESENT finding must derive block_size via
        // a checked u64 shift and report 0 (rather than abort) once the shift is
        // out of range (n >= 64). Covers 32 and 63 (formerly-aborting u32 range,
        // now valid u64 shifts), 64 (first u64 overflow → 0), and 255 (u8 max).
        let digest = vec![0x42u8; 32];
        let apk_content = vec![0u8; 4096];
        for log2 in [32u8, 63, 64, 255] {
            let sidecar = synth_idsig_with_block_log2(&digest, 1, log2);
            let mut info = SigningInfo::default();
            info.attach_v4_sidecar(&sidecar, &apk_content).expect("attach");
            // Reaching this line at all is the regression check: it aborted on
            // `1u32 << n` overflow for n >= 32.
            let findings = info.security_findings_at(fixed_now());
            let present = findings
                .iter()
                .find(|f| f.id == "V4_SIDECAR_PRESENT")
                .expect("V4_SIDECAR_PRESENT must fire");
            if log2 >= 64 {
                assert!(
                    present.detail.contains("block_size=0"),
                    "out-of-range log2_block_size={log2} must report block_size=0, got: {}",
                    present.detail
                );
            } else {
                assert!(
                    !present.detail.contains("block_size=0"),
                    "in-range log2_block_size={log2} must report a nonzero block_size, got: {}",
                    present.detail
                );
            }
        }
    }

    /// Variant of `synth_idsig` that emits a `raw_root_hash` field of
    /// arbitrary length, for testing `V4_MALFORMED_RAW_ROOT_HASH` against
    /// the structurally-wrong cases (len != 32).
    fn synth_idsig_with_root_len(apk_digest: &[u8], hash_algo: u32, root_len: usize) -> Vec<u8> {
        let mut hashing = Vec::new();
        hashing.extend_from_slice(&hash_algo.to_le_bytes());
        hashing.push(12);
        hashing.extend_from_slice(&lp(&[0xAA; 8]));
        hashing.extend_from_slice(&lp(&vec![0xBB; root_len]));

        let mut signing = Vec::new();
        signing.extend_from_slice(&lp(apk_digest));
        signing.extend_from_slice(&lp(&[0xCC; 64]));
        signing.extend_from_slice(&lp(&[]));
        signing.extend_from_slice(&lp(&[0xDD; 91]));
        signing.extend_from_slice(&0x0103u32.to_le_bytes());
        signing.extend_from_slice(&lp(&[0xEE; 256]));

        let mut out = Vec::new();
        out.extend_from_slice(&2u32.to_le_bytes());
        out.extend_from_slice(&lp(&hashing));
        out.extend_from_slice(&lp(&signing));
        out
    }

    fn synth_v3_signer_with_digest(digest: Vec<u8>) -> SignerInfo {
        SignerInfo {
            scheme: SigningScheme::V3,
            digest_algorithms: vec!["SHA-256".into()],
            signature_algorithms: vec!["RSA-PKCS1-v1_5-SHA2-256".into()],
            cert_sha256: None,
            digest_value: digest.clone(),
            digest_algorithm_id: 0x0103,
            content_digests: vec![(0x0103, digest)],
            public_key_algorithm: "RSA".into(),
            public_key_size_bits: 2048,
            public_key_rsa_modulus: Vec::new(),
            public_key_rsa_exponent: Vec::new(),
            public_key_ec_curve: String::new(),
            public_key_ec_point: Vec::new(),
            public_key_dsa_spki: Vec::new(),
            signed_data_bytes: Vec::new(),
            signatures: Vec::new(),
            signature_results: Vec::new(),
            signature_verified: SignatureValidity::Unsupported {
                scheme: String::new(),
            },
            rotation_lineage: Vec::new(),
            cert_chain_verification: None,
            rotation_lineage_verification: None,
        }
    }

    fn fixed_now() -> std::time::SystemTime {
        std::time::UNIX_EPOCH + std::time::Duration::from_secs(1767225600)
    }

    /// Re-derive the Merkle root the synth_idsig fixture commits to and
    /// patch the sidecar bytes' raw_root_hash to match the freshly-computed
    /// root over `apk_content`. Returns the patched sidecar bytes.
    ///
    /// synth_idsig's raw_root_hash is hardcoded to `[0xBB; 32]`, which
    /// won't match a real APK's Merkle root. For Phase 2b tests that
    /// want to exercise the VERIFIED path, this patches the sidecar in
    /// place so its commitment matches the real content.
    fn patch_sidecar_root_to_match(
        sidecar: &mut [u8],
        apk_content: &[u8],
        salt: &[u8],
    ) -> [u8; 32] {
        let root = crate::v4_merkle::compute_fsverity_merkle_root(
            std::io::Cursor::new(apk_content),
            salt,
            4096,
        )
        .expect("merkle root");
        // synth_idsig layout: version(4) + hashing_lp_len(4) + hashing_body
        // hashing_body: hash_algo(4) + log2(1) + lp(salt:8) + lp(root:32)
        // raw_root_hash sits at: 4 + 4 + 4 + 1 + 4 + 8 + 4 = 29
        let root_offset = 29;
        sidecar[root_offset..root_offset + 32].copy_from_slice(&root);
        root
    }

    #[test]
    fn v4_merkle_root_verified_fires_when_apk_content_matches_sidecar_root() {
        let digest = vec![0x42u8; 32];
        let apk_content = vec![0x99u8; 16384]; // 4 blocks
        let mut sidecar = synth_idsig(&digest, 1);
        // synth_idsig's hardcoded root is [0xBB; 32]; patch it to the real
        // Merkle root over apk_content so the comparison succeeds.
        patch_sidecar_root_to_match(&mut sidecar, &apk_content, &[0xAAu8; 8]);
        let mut info = SigningInfo::default();
        info.attach_v4_sidecar(&sidecar, &apk_content).expect("attach");
        let findings = info.security_findings_at(fixed_now());
        let ids: Vec<&str> = findings.iter().map(|f| f.id.as_str()).collect();
        assert!(
            ids.contains(&"V4_MERKLE_ROOT_VERIFIED"),
            "expected V4_MERKLE_ROOT_VERIFIED, got: {ids:?}"
        );
        assert!(!ids.contains(&"V4_MERKLE_ROOT_MISMATCH"));
    }

    #[test]
    fn v4_merkle_root_mismatch_fires_critical_when_content_tampered() {
        let digest = vec![0x42u8; 32];
        let apk_content = vec![0x99u8; 4096];
        // synth_idsig commits to [0xBB; 32] as raw_root_hash, which never
        // matches the actual content. So MISMATCH fires by default.
        let sidecar = synth_idsig(&digest, 1);
        let mut info = SigningInfo::default();
        info.attach_v4_sidecar(&sidecar, &apk_content).expect("attach");
        let findings = info.security_findings_at(fixed_now());
        let mismatch = findings
            .iter()
            .find(|f| f.id == "V4_MERKLE_ROOT_MISMATCH")
            .expect("expected V4_MERKLE_ROOT_MISMATCH");
        assert_eq!(mismatch.severity, Severity::Critical);
        assert_eq!(mismatch.cwe, Some(345));
        assert!(
            mismatch.observed.as_deref().is_some_and(|s| s.len() == 64),
            "observed must be a 64-char hex string of the computed root"
        );
        assert_eq!(
            mismatch.expected.as_deref(),
            Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
        );
        assert!(!findings.iter().any(|f| f.id == "V4_MERKLE_ROOT_VERIFIED"));
    }

    #[test]
    fn v4_signature_invalid_fires_on_fake_synth_signature() {
        // synth_idsig embeds [0xEE; 256] as the "signature" — not a real
        // signature over signed_data. Expect either V4_SIGNATURE_INVALID
        // (signature parses but doesn't verify) or
        // V4_SIGNATURE_PUBKEY_UNDECODABLE (synth pubkey is [0xDD; 91]
        // which is not valid SPKI DER — pubkey decode fails).
        let digest = vec![0x42u8; 32];
        let apk_content = vec![0u8; 4096];
        let sidecar = synth_idsig(&digest, 1);
        let mut info = SigningInfo::default();
        info.attach_v4_sidecar(&sidecar, &apk_content).expect("attach");
        let findings = info.security_findings_at(fixed_now());
        let ids: Vec<&str> = findings.iter().map(|f| f.id.as_str()).collect();
        // synth pubkey is [0xDD; 91] — not valid SPKI DER, so the pubkey
        // path emits V4_SIGNATURE_PUBKEY_UNDECODABLE rather than INVALID.
        // Real apksigner pubkeys decode cleanly and exercise the INVALID
        // path (covered by the Phase 4 apksigner fixture suite).
        assert!(
            ids.contains(&"V4_SIGNATURE_PUBKEY_UNDECODABLE")
                || ids.contains(&"V4_SIGNATURE_INVALID"),
            "expected pubkey-undecodable or signature-invalid, got: {ids:?}"
        );
        assert!(!ids.contains(&"V4_SIGNATURE_VERIFIED"));
    }

    #[test]
    fn v4_signature_findings_silent_when_walk_skipped() {
        // hash_algo = 0xFE → attach skips signed_data reconstruction; the
        // findings pass must NOT emit any V4_SIGNATURE_* finding (the
        // gate matches the Merkle-walk gate).
        let digest = vec![0x42u8; 32];
        let apk_content = vec![0u8; 4096];
        let sidecar = synth_idsig(&digest, 0xFE);
        let mut info = SigningInfo::default();
        info.attach_v4_sidecar(&sidecar, &apk_content).expect("attach");
        let findings = info.security_findings_at(fixed_now());
        let ids: Vec<&str> = findings.iter().map(|f| f.id.as_str()).collect();
        assert!(!ids.contains(&"V4_SIGNATURE_VERIFIED"));
        assert!(!ids.contains(&"V4_SIGNATURE_INVALID"));
        assert!(!ids.contains(&"V4_SIGNATURE_PUBKEY_UNDECODABLE"));
        assert!(!ids.contains(&"V4_SIGNATURE_SCHEME_UNSUPPORTED"));
    }

    #[test]
    fn v4_malformed_raw_root_hash_fires_on_wrong_length() {
        // A sidecar whose raw_root_hash field is the wrong size (anything
        // other than 32 bytes for SHA-256) must surface a structural
        // finding distinct from the integrity-MISMATCH that fires
        // alongside it. Cover 0, 31, 33.
        let digest = vec![0x42u8; 32];
        let apk_content = vec![0u8; 4096];
        for root_len in [0usize, 31, 33] {
            let sidecar = synth_idsig_with_root_len(&digest, 1, root_len);
            let mut info = SigningInfo::default();
            info.attach_v4_sidecar(&sidecar, &apk_content).expect("attach");
            let findings = info.security_findings_at(fixed_now());
            let malformed = findings
                .iter()
                .find(|f| f.id == "V4_MALFORMED_RAW_ROOT_HASH")
                .unwrap_or_else(|| panic!(
                    "expected V4_MALFORMED_RAW_ROOT_HASH for root_len={root_len}, got: {:?}",
                    findings.iter().map(|f| f.id.as_str()).collect::<Vec<_>>()
                ));
            assert_eq!(malformed.severity, Severity::Info);
            assert!(
                malformed.detail.contains(&root_len.to_string()),
                "detail must include the observed length, got: {}",
                malformed.detail
            );
            // MISMATCH still fires alongside (the lengths don't match the
            // computed 32-byte root, so the equality check correctly fails).
            assert!(
                findings.iter().any(|f| f.id == "V4_MERKLE_ROOT_MISMATCH"),
                "MISMATCH must still fire for root_len={root_len}"
            );
        }
    }

    #[test]
    fn v4_malformed_raw_root_hash_silent_on_correct_32_byte_length() {
        // The default 32-byte root_len must NOT trigger the malformed
        // finding (only the integrity-MISMATCH from the content not
        // matching synth's hardcoded [0xBB; 32] root).
        let digest = vec![0x42u8; 32];
        let apk_content = vec![0u8; 4096];
        let sidecar = synth_idsig(&digest, 1);
        let mut info = SigningInfo::default();
        info.attach_v4_sidecar(&sidecar, &apk_content).expect("attach");
        let findings = info.security_findings_at(fixed_now());
        assert!(
            !findings.iter().any(|f| f.id == "V4_MALFORMED_RAW_ROOT_HASH"),
            "V4_MALFORMED_RAW_ROOT_HASH must NOT fire when raw_root_hash.len() == 32"
        );
    }

    #[test]
    fn v4_merkle_root_mismatch_detail_text_is_neutral_on_causation() {
        // Regression check on item 3: the MISMATCH detail text must not
        // auto-escalate the operator to "tampered" as the only cause.
        // It should list common alternative causes (incremental-update
        // mismatch, sidecar substitution) so analysts don't reflexively
        // open a tamper investigation.
        let digest = vec![0x42u8; 32];
        let apk_content = vec![0u8; 4096];
        let sidecar = synth_idsig(&digest, 1);
        let mut info = SigningInfo::default();
        info.attach_v4_sidecar(&sidecar, &apk_content).expect("attach");
        let findings = info.security_findings_at(fixed_now());
        let mismatch = findings
            .iter()
            .find(|f| f.id == "V4_MERKLE_ROOT_MISMATCH")
            .expect("V4_MERKLE_ROOT_MISMATCH must fire");
        // Old phrasing forbidden (no auto-escalation):
        assert!(
            !mismatch.detail.contains("tampered after sidecar was generated"),
            "MISMATCH detail must not carry old auto-escalation phrasing, got: {}",
            mismatch.detail
        );
        // New phrasing must surface the alternative causes:
        assert!(
            mismatch.detail.contains("incremental-update")
                || mismatch.detail.contains("substitution"),
            "MISMATCH detail must list alternative causes, got: {}",
            mismatch.detail
        );
    }

    #[test]
    fn v4_merkle_findings_silent_when_walk_skipped() {
        // hash_algo = 0xFE → attach skips the Merkle walk; the findings
        // pass must NOT emit Merkle findings, only the unsupported-algo
        // finding.
        let digest = vec![0x42u8; 32];
        let apk_content = vec![0u8; 4096];
        let sidecar = synth_idsig(&digest, 0xFE);
        let mut info = SigningInfo::default();
        info.attach_v4_sidecar(&sidecar, &apk_content).expect("attach");
        let findings = info.security_findings_at(fixed_now());
        let ids: Vec<&str> = findings.iter().map(|f| f.id.as_str()).collect();
        assert!(!ids.contains(&"V4_MERKLE_ROOT_VERIFIED"));
        assert!(!ids.contains(&"V4_MERKLE_ROOT_MISMATCH"));
        assert!(ids.contains(&"V4_WEAK_HASH_ALGO"));
    }

    #[test]
    fn attach_v4_sidecar_computes_merkle_root_over_apk_content() {
        // With real APK content + supported v4 parameters, attach pre-computes
        // both the Merkle root and the AOSP V4DataForSigning blob.
        let digest = vec![0x42u8; 32];
        let apk_content = vec![0x77u8; 8192]; // two 4096-B blocks
        let mut info = SigningInfo::default();
        info.attach_v4_sidecar(&synth_idsig(&digest, 1), &apk_content)
            .expect("attach");
        assert!(info.v4_present);
        assert!(
            info.v4_computed_merkle_root.is_some(),
            "Merkle root must be computed when hash_algorithm=1 and log2_block_size=12"
        );
        assert!(
            info.v4_signed_data.is_some(),
            "signed_data must be reconstructed alongside Merkle root"
        );
        assert_eq!(info.v4_apk_file_size, Some(8192));
    }

    #[test]
    fn attach_v4_sidecar_skips_merkle_on_unsupported_hash_algo() {
        // hash_algorithm = 0xFE → skip Merkle + signed_data. The parsed
        // V4Signature is still attached (callers see what was rejected).
        let digest = vec![0x42u8; 32];
        let apk_content = vec![0u8; 4096];
        let mut info = SigningInfo::default();
        info.attach_v4_sidecar(&synth_idsig(&digest, 0xFE), &apk_content)
            .expect("attach");
        assert!(info.v4_present);
        assert!(info.v4_signature.is_some());
        assert!(
            info.v4_computed_merkle_root.is_none(),
            "Merkle walk MUST be skipped on unsupported hash_algorithm"
        );
        assert!(
            info.v4_signed_data.is_none(),
            "signed_data MUST be skipped on unsupported hash_algorithm"
        );
    }

    #[test]
    fn v4_sidecar_matching_digest_fires_match_finding() {
        let digest = vec![0x42u8; 32];
        let mut info = SigningInfo::default();
        info.v3_present = true;
        info.signers
            .push(synth_v3_signer_with_digest(digest.clone()));
        info.attach_v4_sidecar(&synth_idsig(&digest, 1), &[])
            .expect("attach");
        assert!(info.v4_present);
        assert!(info.v4_signature.is_some());

        let findings = info.security_findings_at(fixed_now());
        let ids: Vec<&str> = findings.iter().map(|f| f.id.as_str()).collect();
        assert!(ids.contains(&"V4_SIDECAR_PRESENT"), "got: {ids:?}");
        assert!(ids.contains(&"V4_APK_DIGEST_MATCHES_V3"), "got: {ids:?}");
        assert!(!ids.contains(&"V4_APK_DIGEST_MISMATCH"));
        assert!(!ids.contains(&"V4_WEAK_HASH_ALGO"));
    }

    #[test]
    fn v4_sidecar_mismatching_digest_fires_critical() {
        let v3_digest = vec![0x01u8; 32];
        let v4_digest = vec![0x02u8; 32]; // different
        let mut info = SigningInfo::default();
        info.v3_present = true;
        info.signers.push(synth_v3_signer_with_digest(v3_digest));
        info.attach_v4_sidecar(&synth_idsig(&v4_digest, 1), &[])
            .expect("attach");

        let findings = info.security_findings_at(fixed_now());
        let mismatch = findings
            .iter()
            .find(|f| f.id == "V4_APK_DIGEST_MISMATCH")
            .expect("expected V4_APK_DIGEST_MISMATCH");
        assert_eq!(mismatch.severity, Severity::Critical);
        assert_eq!(mismatch.cwe, Some(345));
        assert!(!findings.iter().any(|f| f.id == "V4_APK_DIGEST_MATCHES_V3"));
    }

    #[test]
    fn v4_sidecar_non_sha256_hash_flagged() {
        let digest = vec![0x33u8; 32];
        let mut info = SigningInfo::default();
        info.signers
            .push(synth_v3_signer_with_digest(digest.clone()));
        info.attach_v4_sidecar(&synth_idsig(&digest, 0xFE), &[])
            .expect("attach");

        let findings = info.security_findings_at(fixed_now());
        let weak = findings
            .iter()
            .find(|f| f.id == "V4_WEAK_HASH_ALGO")
            .expect("expected V4_WEAK_HASH_ALGO");
        assert_eq!(weak.severity, Severity::High);
        assert_eq!(weak.cwe, Some(327));
    }

    #[test]
    fn v4_sidecar_without_v3_signer_still_emits_presence() {
        let digest = vec![0x77u8; 32];
        let mut info = SigningInfo::default();
        info.attach_v4_sidecar(&synth_idsig(&digest, 1), &[])
            .expect("attach");

        let findings = info.security_findings_at(fixed_now());
        let ids: Vec<&str> = findings.iter().map(|f| f.id.as_str()).collect();
        assert!(ids.contains(&"V4_SIDECAR_PRESENT"));
        // No v3 signer to cross-check against — neither match nor mismatch
        assert!(!ids.contains(&"V4_APK_DIGEST_MATCHES_V3"));
        assert!(!ids.contains(&"V4_APK_DIGEST_MISMATCH"));
    }

    // v1 PKCS#7 SignerInfo verification unit tests.
    // Adversarial-byte / no-panic checks for the TLV parser and
    // verification gate. End-to-end (synthesized v1-signed APK round-
    // tripped through Apk::parse) lives in `tests/v1_pkcs7_sigverify.rs`.

    #[test]
    fn extract_first_signerinfo_returns_absent_on_empty_input() {
        let (digest_oid, sig_oid, encrypted_digest, signed_attrs) =
            extract_first_signerinfo(&[]).expect("empty input is OK");
        assert!(digest_oid.is_none());
        assert!(sig_oid.is_none());
        assert!(encrypted_digest.is_empty());
        assert!(signed_attrs.is_none());
    }

    #[test]
    fn extract_first_signerinfo_returns_absent_on_only_crls() {
        // [1] IMPLICIT crls with empty body, no signerInfos SET.
        let only_crls = vec![0xA1, 0x00];
        let (digest_oid, sig_oid, encrypted_digest, signed_attrs) =
            extract_first_signerinfo(&only_crls).expect("only-crls is OK");
        assert!(digest_oid.is_none());
        assert!(sig_oid.is_none());
        assert!(encrypted_digest.is_empty());
        assert!(signed_attrs.is_none());
    }

    #[test]
    fn extract_first_signerinfo_returns_absent_on_empty_signerinfos_set() {
        // signerInfos SET (0x31) with zero-length body.
        let empty_set = vec![0x31, 0x00];
        let (digest_oid, sig_oid, encrypted_digest, signed_attrs) =
            extract_first_signerinfo(&empty_set).expect("empty SET is OK");
        assert!(digest_oid.is_none());
        assert!(sig_oid.is_none());
        assert!(encrypted_digest.is_empty());
        assert!(signed_attrs.is_none());
    }

    #[test]
    fn extract_first_signerinfo_no_panic_on_random_bytes() {
        // Adversarial fuzz-style smoke: a small grid of arbitrary byte
        // sequences must produce either Ok(...) or Err(...) but never
        // panic. Verifies the bounds-checked TLV walker holds on
        // unstructured input. The lenient-parse contract means the
        // verifier folds Err into all-absent state.
        let inputs: &[&[u8]] = &[
            &[],
            &[0x00],
            &[0x31],
            &[0x31, 0xFF],
            &[0xA1, 0x01],
            &[0x31, 0x05, 0x30, 0x03, 0x02, 0x01, 0x01],
            &[0x31, 0x80, 0xFF, 0xFF],
            // 4 KB of 0xA1's
            &[0xA1; 4096],
        ];
        for input in inputs {
            let _ = extract_first_signerinfo(input);
        }
    }

    #[test]
    fn verify_v1_pkcs7_signature_empty_digest_is_signerinfo_malformed() {
        let cert = CertInfo {
            subject: "CN=test".into(),
            issuer: "CN=test".into(),
            serial: "1".into(),
            not_before: "now".into(),
            not_after: "later".into(),
            key_algorithm: "RSA".into(),
            key_size_bits: 2048,
            signature_algorithm: "SHA-256 with RSA".into(),
            sha256_fingerprint: "00".into(),
            rsa_modulus: vec![1u8; 256],
            rsa_exponent: vec![0x01, 0x00, 0x01],
            ec_curve: String::new(),
            not_before_system: None,
            not_after_system: None,
        };
        let result = verify_v1_pkcs7_signature(
            Some(&OID_KEY_RSA),
            Some(&OID_DIGEST_SHA256),
            &[], // empty digest
            None,
            Some(b"sf"),
            &cert,
        );
        assert!(matches!(
            result,
            V1SignatureValidity::SignerInfoInvalid {
                reason: V1InvalidReason::SignerInfoMalformed,
            }
        ));
    }

    #[test]
    fn verify_v1_pkcs7_signature_dsa_is_algorithm_unsupported() {
        // DSA at SignerInfo signatureAlgorithm OID must hit
        // AlgorithmUnsupported per the RSA-only-for-v1.0 policy.
        let cert = CertInfo {
            subject: "CN=test".into(),
            issuer: "CN=test".into(),
            serial: "1".into(),
            not_before: "now".into(),
            not_after: "later".into(),
            key_algorithm: "DSA".into(),
            key_size_bits: 2048,
            signature_algorithm: "DSA with SHA-256".into(),
            sha256_fingerprint: "00".into(),
            rsa_modulus: Vec::new(),
            rsa_exponent: Vec::new(),
            ec_curve: String::new(),
            not_before_system: None,
            not_after_system: None,
        };
        let result = verify_v1_pkcs7_signature(
            Some(&OID_DSA_SHA256),
            Some(&OID_DIGEST_SHA256),
            b"fake sig",
            None,
            Some(b"sf"),
            &cert,
        );
        assert!(matches!(
            result,
            V1SignatureValidity::AlgorithmUnsupported { .. }
        ));
    }

    #[test]
    fn verify_v1_pkcs7_signature_no_sf_returns_not_verified() {
        // signedAttrs absent + sf_bytes absent → NotVerified
        let cert = CertInfo {
            subject: "CN=test".into(),
            issuer: "CN=test".into(),
            serial: "1".into(),
            not_before: "now".into(),
            not_after: "later".into(),
            key_algorithm: "RSA".into(),
            key_size_bits: 2048,
            signature_algorithm: "SHA-256 with RSA".into(),
            sha256_fingerprint: "00".into(),
            rsa_modulus: vec![1u8; 256],
            rsa_exponent: vec![0x01, 0x00, 0x01],
            ec_curve: String::new(),
            not_before_system: None,
            not_after_system: None,
        };
        let result = verify_v1_pkcs7_signature(
            Some(&OID_KEY_RSA),
            Some(&OID_DIGEST_SHA256),
            b"fake sig",
            None, // no signedAttrs
            None, // no SF
            &cert,
        );
        assert!(matches!(
            result,
            V1SignatureValidity::NotVerified {
                reason: V1NotVerifiedReason::DetachedSfNotAvailable,
            }
        ));
    }

    #[test]
    fn digest_for_combined_oid_round_trips() {
        assert_eq!(
            digest_for_combined_oid(&OID_RSA_SHA256),
            Some(OID_DIGEST_SHA256)
        );
        assert_eq!(
            digest_for_combined_oid(&OID_RSA_SHA1),
            Some(OID_DIGEST_SHA1)
        );
        assert_eq!(digest_for_combined_oid(&OID_KEY_RSA), None); // plain rsaEncryption
    }

    #[test]
    fn is_rsa_signature_oid_distinguishes() {
        assert!(is_rsa_signature_oid(&OID_KEY_RSA));
        assert!(is_rsa_signature_oid(&OID_RSA_SHA256));
        assert!(!is_rsa_signature_oid(&OID_KEY_DSA));
        assert!(!is_rsa_signature_oid(&OID_KEY_EC));
        assert!(!is_rsa_signature_oid(&OID_DSA_SHA256));
        assert!(!is_rsa_signature_oid(&OID_ECDSA_SHA256));
        // SHA-224 is excluded: absent from digest dispatch; routes to
        // AlgorithmUnsupported at the pre-RSA-gate level for consistency.
        assert!(!is_rsa_signature_oid(&OID_RSA_SHA224));
    }

    #[test]
    fn encode_der_length_round_trips_with_parse_length() {
        // Property: every length that parse_length accepts must be the
        // inverse of encode_der_length. Covers all 4 encoding branches.
        for n in [
            0_usize, 1, 0x7F, 0x80, 0xFF, 0x100, 0xFFFF, 0x1_0000, 0xFFFFFF,
        ] {
            let mut enc = Vec::new();
            encode_der_length(n, &mut enc);
            let (parsed, _header_bytes) = parse_length(&enc).expect("round-trip");
            assert_eq!(parsed, n, "round-trip for n={n}");
        }
    }

    // ── APKMirror / APKPure / APKCombo split-bundle re-sign downgrade gate.

    fn make_debug_cert_at(not_before_secs_before_now: u64) -> CertInfo {
        let now = fixed_now();
        let nb = now
            .checked_sub(std::time::Duration::from_secs(not_before_secs_before_now))
            .unwrap();
        let na = nb
            .checked_add(std::time::Duration::from_secs(SHORT_VALIDITY_SECS / 2))
            .unwrap();
        CertInfo {
            subject: "CN=Android Debug, O=Android, C=US".into(),
            issuer: "CN=Android Debug, O=Android, C=US".into(),
            serial: "01".into(),
            not_before: "fake".into(),
            not_after: "fake".into(),
            key_algorithm: "RSA".into(),
            key_size_bits: 2048,
            signature_algorithm: "SHA-384 with RSA".into(),
            sha256_fingerprint: "0".repeat(64),
            rsa_modulus: vec![0xAB; 256],
            rsa_exponent: vec![0x01, 0x00, 0x01],
            ec_curve: String::new(),
            not_before_system: Some(nb),
            not_after_system: Some(na),
        }
    }

    fn make_production_cert() -> CertInfo {
        let now = fixed_now();
        // Minted 2 years before audit, valid for 25 years (production code-sign).
        let nb = now
            .checked_sub(std::time::Duration::from_secs(2 * 365 * 86_400))
            .unwrap();
        let na = nb
            .checked_add(std::time::Duration::from_secs(25 * 365 * 86_400))
            .unwrap();
        CertInfo {
            subject: "CN=Acme Corp, O=Acme, C=US".into(),
            issuer: "CN=Acme Corp, O=Acme, C=US".into(),
            serial: "42".into(),
            not_before: "fake".into(),
            not_after: "fake".into(),
            key_algorithm: "RSA".into(),
            key_size_bits: 2048,
            signature_algorithm: "SHA-256 with RSA".into(),
            sha256_fingerprint: "f".repeat(64),
            rsa_modulus: vec![0xCD; 256],
            rsa_exponent: vec![0x01, 0x00, 0x01],
            ec_curve: String::new(),
            not_before_system: Some(nb),
            not_after_system: Some(na),
        }
    }

    #[test]
    fn apkmirror_resign_all_four_signals_downgrades_to_info() {
        // Field reproducer: debug subject + notBefore 3 weeks pre-audit +
        // no source stamp + split-bundle (loaded_split_count > 0). All four
        // signals coincide → severity downgraded to Info.
        let mut info = SigningInfo::default();
        info.v1_cert = Some(make_debug_cert_at(21 * 86_400)); // 3 weeks ago
        info.pkcs7_digest_algorithm = Some("SHA-256".into()); // mismatches SHA-384 cert sig
        // source_stamp_present remains false; source_stamp remains None
        let ctx = SigningFindingsContext {
            loaded_split_count: 3, // base.apk + 2 splits
        };

        let findings = info.security_findings_at_with_context(fixed_now(), ctx);
        let debug_cert = findings
            .iter()
            .find(|f| f.id == "DEBUG_CERT")
            .expect("expected DEBUG_CERT in findings");
        assert_eq!(
            debug_cert.severity,
            Severity::Info,
            "all-4-signals must downgrade DEBUG_CERT to Info; got {:?}",
            debug_cert.severity
        );
        let extra = debug_cert.extra.as_deref().expect("extra must be set on downgrade");
        assert!(
            extra.contains("confidence=probably_apkmirror_resign"),
            "expected probably_apkmirror_resign in extra; got {extra}"
        );
        assert!(
            extra.contains("original_severity=critical"),
            "expected original_severity=critical preserved; got {extra}"
        );
        assert!(
            extra.contains("signals=subject+recent_not_before+no_source_stamp+split_bundle"),
            "expected all-four-signals list; got {extra}"
        );
        assert!(
            extra.contains("fallback=digest_algorithm_mismatch"),
            "PKCS#7 SHA-256 vs cert SHA-384 mismatch should be recorded; got {extra}"
        );
        assert!(
            extra.contains("split_count=3"),
            "split_count should be propagated; got {extra}"
        );
        assert!(
            debug_cert.detail.contains("third-party mirror re-sign"),
            "detail should explain limitation; got {}",
            debug_cert.detail
        );
    }

    #[test]
    fn debug_cert_single_apk_keeps_critical() {
        // Genuine indie debug-signed app distributed as a single APK:
        // subject + recent_not_before present, but no split bundle. Source
        // stamp absent (single APKs often lack it). That's only 2 of 3
        // secondary signals → no downgrade, finding remains Critical.
        let mut info = SigningInfo::default();
        info.v1_cert = Some(make_debug_cert_at(7 * 86_400)); // 1 week ago
        info.source_stamp_present = true; // pretend stamp exists; only 1-of-3 secondary
        let ctx = SigningFindingsContext::default(); // loaded_split_count=0

        let findings = info.security_findings_at_with_context(fixed_now(), ctx);
        let debug_cert = findings
            .iter()
            .find(|f| f.id == "DEBUG_CERT")
            .expect("expected DEBUG_CERT");
        assert_eq!(
            debug_cert.severity,
            Severity::Critical,
            "genuine debug-signed single APK must stay Critical; got {:?}",
            debug_cert.severity
        );
        assert!(
            debug_cert.extra.is_none(),
            "no downgrade → extra should remain unset; got {:?}",
            debug_cert.extra
        );
    }

    #[test]
    fn production_cert_with_split_bundle_no_downgrade_applied() {
        // Split-bundle structure + no source stamp (signals 3+4) but the
        // cert is a production cert (signal 1 absent). DEBUG_CERT is not
        // emitted at all; the downgrade gate has nothing to act on.
        let mut info = SigningInfo::default();
        info.v1_cert = Some(make_production_cert());
        let ctx = SigningFindingsContext {
            loaded_split_count: 4,
        };

        let findings = info.security_findings_at_with_context(fixed_now(), ctx);
        assert!(
            findings.iter().all(|f| f.id != "DEBUG_CERT"),
            "production cert must not emit DEBUG_CERT; got {:?}",
            findings.iter().map(|f| &f.id).collect::<Vec<_>>()
        );
    }

    #[test]
    fn apkmirror_resign_three_of_four_signals_downgrades_to_low() {
        // Subject + recent_not_before + split_bundle but source stamp IS
        // present (2 of 3 secondary signals). Downgrade applies at the
        // PossibleMirrorResign tier → Low.
        let mut info = SigningInfo::default();
        info.v1_cert = Some(make_debug_cert_at(14 * 86_400));
        info.source_stamp_present = true; // signal 3 absent
        let ctx = SigningFindingsContext {
            loaded_split_count: 2,
        };

        let findings = info.security_findings_at_with_context(fixed_now(), ctx);
        let debug_cert = findings
            .iter()
            .find(|f| f.id == "DEBUG_CERT")
            .expect("expected DEBUG_CERT");
        assert_eq!(
            debug_cert.severity,
            Severity::Low,
            "3-of-4 must downgrade DEBUG_CERT to Low; got {:?}",
            debug_cert.severity
        );
        let extra = debug_cert.extra.as_deref().expect("extra must be set");
        assert!(
            extra.contains("confidence=possible_mirror_resign"),
            "expected possible_mirror_resign; got {extra}"
        );
        assert!(
            !extra.contains("no_source_stamp"),
            "source stamp present → no_source_stamp must not appear in signal list; got {extra}"
        );
        assert!(extra.contains("subject"), "got {extra}");
        assert!(extra.contains("recent_not_before"), "got {extra}");
        assert!(extra.contains("split_bundle"), "got {extra}");
    }

    #[test]
    fn apkmirror_resign_only_subject_no_downgrade() {
        // Subject only — no recent notBefore (cert minted years ago), no
        // split bundle, source stamp present. Zero secondary signals →
        // Critical preserved.
        let mut info = SigningInfo::default();
        // notBefore 18 months ago — outside the 6-month recent window
        info.v1_cert = Some(make_debug_cert_at(540 * 86_400));
        info.source_stamp_present = true;
        let ctx = SigningFindingsContext::default();

        let findings = info.security_findings_at_with_context(fixed_now(), ctx);
        let debug_cert = findings
            .iter()
            .find(|f| f.id == "DEBUG_CERT")
            .expect("expected DEBUG_CERT");
        assert_eq!(
            debug_cert.severity,
            Severity::Critical,
            "subject-only must stay Critical; got {:?}",
            debug_cert.severity
        );
        assert!(debug_cert.extra.is_none());
    }

    /// Janus prefix (CVE-2017-13156). Input that begins with `dex\n`
    /// magic sets `dex_prefix_detected` on the parsed `SigningInfo`,
    /// independent of whether a real ZIP / signing block follows.
    #[test]
    fn detect_signing_block_flags_dex_prefix() {
        let mut info = SigningInfo::default();
        // 4 bytes is enough; the EOCD scan returns None on undersized
        // input, but the prefix check fires before any further parsing.
        info.detect_signing_block(b"dex\n");
        assert!(info.dex_prefix_detected, "dex\\n prefix must set the flag");
    }

    /// Negative: a normal ZIP local-file-header magic (`PK\x03\x04`)
    /// does NOT set the Janus flag.
    #[test]
    fn detect_signing_block_does_not_flag_pk_prefix() {
        let mut info = SigningInfo::default();
        info.detect_signing_block(b"PK\x03\x04");
        assert!(
            !info.dex_prefix_detected,
            "PK prefix must not set the Janus flag"
        );
    }

    /// Negative: an empty / short buffer does not panic and does not
    /// set the flag (defensive against truncated inputs).
    #[test]
    fn detect_signing_block_short_buffer_no_panic() {
        let mut info = SigningInfo::default();
        info.detect_signing_block(&[]);
        info.detect_signing_block(b"de");
        assert!(!info.dex_prefix_detected);
    }

    /// End-to-end: when `dex_prefix_detected` is set, the findings
    /// pass emits a `JANUS_DEX_PREFIX` Critical with CWE-345.
    #[test]
    fn janus_dex_prefix_finding_emitted_when_flag_set() {
        let mut info = SigningInfo::default();
        info.dex_prefix_detected = true;
        let findings =
            info.security_findings_at_with_context(fixed_now(), SigningFindingsContext::default());
        let janus = findings
            .iter()
            .find(|f| f.id == "JANUS_DEX_PREFIX")
            .expect("JANUS_DEX_PREFIX must be emitted");
        assert_eq!(janus.severity, Severity::Critical);
        assert_eq!(janus.cwe, Some(345));
    }

    /// Negative: without the flag, the finding is absent (avoids false
    /// positives on legitimate APKs).
    #[test]
    fn janus_dex_prefix_finding_absent_when_flag_unset() {
        let info = SigningInfo::default();
        let findings =
            info.security_findings_at_with_context(fixed_now(), SigningFindingsContext::default());
        assert!(
            findings.iter().all(|f| f.id != "JANUS_DEX_PREFIX"),
            "JANUS_DEX_PREFIX must not appear on unflagged input"
        );
    }

    /// Build a minimal APK blob that exercises `detect_signing_block`'s
    /// head/tail size comparison. Layout from `block_start`:
    /// - 8 bytes head `size_of_block` = `head_size`
    /// - 8 bytes tail `size_of_block` = `tail_size`
    /// - 16 bytes magic "APK Sig Block 42"
    /// - 22 bytes EOCD (`PK\x05\x06` + zeros + `cd_offset` field)
    ///
    /// The pair-walk region between head and tail is empty (tail = 24).
    /// Mismatched (`head_size`, `tail_size`) trips the audit.
    fn make_apk_with_signing_block_sizes(head_size: u64, tail_size: u64) -> Vec<u8> {
        let pre_padding = vec![0u8; 100];
        let block_start = pre_padding.len() as u64;
        let mut buf = pre_padding;
        // Head size (8 bytes, little-endian).
        buf.extend_from_slice(&head_size.to_le_bytes());
        // Pair-walk region: tail_size - 24 bytes (we use tail_size = 24
        // ⇒ empty walk; mismatch is observed BEFORE the walk anyway).
        // For tail_size = 24, no bytes here. For larger tail values,
        // pad with zeros.
        let walk_bytes = tail_size.saturating_sub(24);
        buf.extend(std::iter::repeat_n(0, walk_bytes as usize));
        // Tail size (8 bytes).
        buf.extend_from_slice(&tail_size.to_le_bytes());
        // Magic.
        buf.extend_from_slice(b"APK Sig Block 42");
        // CD offset is `block_start + tail_size + 8` (per the formula
        // `block_start = cd_offset - block_size - 8`).
        #[allow(
            clippy::as_conversions,
            reason = "PROOF: block_start + tail_size + 8 fits u32 for the small synthetic test inputs (≤ 200 bytes); cast is lossless on these values."
        )]
        let cd_offset = (block_start + tail_size + 8) as u32;
        // Minimal EOCD: PK\x05\x06 + 16 zeros (disk/entry counts +
        // cd_size = 0) + cd_offset (u32) + comment_len (u16) = 0.
        buf.extend_from_slice(b"PK\x05\x06");
        buf.extend_from_slice(&[0u8; 12]); // disk(2) + disk_cd(2) + ents_disk(2) + ents_total(2) + cd_size(4) = 12
        buf.extend_from_slice(&cd_offset.to_le_bytes());
        buf.extend_from_slice(&[0u8; 2]); // comment_len = 0
        buf
    }

    /// Mismatched head/tail size_of_block: capture both copies AND
    /// abort the pair walk (no v2_present / v3_present / v4_present
    /// false-flagging despite a syntactically present block).
    #[test]
    fn detect_signing_block_captures_head_tail_mismatch() {
        // Tail = 24 (minimal walk), head = 9999 (lies). AOSP rejects;
        // droidsaw must too.
        let apk = make_apk_with_signing_block_sizes(9999, 24);
        let mut info = SigningInfo::default();
        info.detect_signing_block(&apk);
        assert_eq!(info.signing_block_size_head, Some(9999));
        assert_eq!(info.signing_block_size_tail, Some(24));
        assert!(!info.v2_present, "walk must abort on size mismatch");
        assert!(!info.v3_present);
    }

    /// Matched sizes: head == tail = 24. No mismatch finding, walk
    /// proceeds normally (empty pair region in this synthetic blob).
    #[test]
    fn detect_signing_block_matched_sizes_no_mismatch() {
        let apk = make_apk_with_signing_block_sizes(24, 24);
        let mut info = SigningInfo::default();
        info.detect_signing_block(&apk);
        assert_eq!(info.signing_block_size_head, Some(24));
        assert_eq!(info.signing_block_size_tail, Some(24));
        // No pairs in the synthetic walk region; neither vN_present
        // should be set.
        assert!(!info.v2_present);
        assert!(!info.v3_present);
    }

    /// End-to-end: mismatched APK → `SIGNING_BLOCK_SIZE_MISMATCH`
    /// Critical CWE-345 emitted in the findings pass.
    #[test]
    fn signing_block_size_mismatch_finding_emitted() {
        let apk = make_apk_with_signing_block_sizes(9999, 24);
        let mut info = SigningInfo::default();
        info.detect_signing_block(&apk);
        let findings =
            info.security_findings_at_with_context(fixed_now(), SigningFindingsContext::default());
        let mismatch = findings
            .iter()
            .find(|f| f.id == "SIGNING_BLOCK_SIZE_MISMATCH")
            .expect("SIGNING_BLOCK_SIZE_MISMATCH must fire on head/tail disagreement");
        assert_eq!(mismatch.severity, Severity::Critical);
        assert_eq!(mismatch.cwe, Some(345));
        assert!(mismatch.detail.contains("9999"));
        assert!(mismatch.detail.contains("24"));
    }

    /// Negative: matched APK does not emit the mismatch finding.
    #[test]
    fn signing_block_size_mismatch_finding_absent_on_match() {
        let apk = make_apk_with_signing_block_sizes(24, 24);
        let mut info = SigningInfo::default();
        info.detect_signing_block(&apk);
        let findings =
            info.security_findings_at_with_context(fixed_now(), SigningFindingsContext::default());
        assert!(
            findings
                .iter()
                .all(|f| f.id != "SIGNING_BLOCK_SIZE_MISMATCH"),
            "no mismatch finding when head == tail"
        );
    }

    /// Regression: a signing-block ID-value pair whose declared size is
    /// less than 4 cannot hold its mandatory uint32 ID. The pair walk must
    /// abort on it (AOSP's `getLenPrefixedSlice` throws BufferUnderflow and
    /// rejects the block) rather than read a phantom ID from bytes outside
    /// the pair. A zero-size pair otherwise re-reads the prior pair's id,
    /// recording a duplicate `signing_block_id`.
    ///
    /// Bytes (synthetic, 112 B): trailing EOCD with `cd_offset = 0x5a` →
    /// APK Signing Block at offset 0 with head == tail size (0x52); pair 1 =
    /// `[len=12][id=0x00000000][8-byte value]`, pair 2 = `[len=0]`
    /// (undersized). The walk must stop at pair 2.
    #[test]
    fn detect_signing_block_undersized_pair_aborts_no_duplicate_id() {
        let apk: [u8; 112] = [
            0x52, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xbe, 0xe5, 0xa5, 0xa5, 0xa5, 0x06, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x70,
            0x5a, 0x5a, 0x5a, 0x5a, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x18, 0x09, 0x2b, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x52, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x41, 0x50, 0x4b, 0x20, 0x53, 0x69, 0x67, 0x20, 0x42, 0x6c,
            0x6f, 0x63, 0x6b, 0x20, 0x34, 0x32, 0x50, 0x4b, 0x05, 0x06, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x5a, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let mut info = SigningInfo::default();
        info.detect_signing_block(&apk); // must not panic

        // Invariant (mirrors the fuzz harness): no duplicate signing_block_ids.
        let mut seen = std::collections::HashSet::new();
        for &id in &info.signing_block_ids {
            assert!(
                seen.insert(id),
                "duplicate signing_block_id {id:#010x}: pair walk read a phantom id from an undersized pair"
            );
        }
        // The walk records only the first (size=12) pair's id and stops at
        // the zero-size pair 2.
        assert_eq!(
            info.signing_block_ids.as_slice(),
            &[0x0000_0000],
            "walk must abort at the sub-4-byte pair, recording only the first pair's id"
        );
    }

    /// `verify_v1_with_sf` parses the SF main attributes and captures
    /// the `X-Android-APK-Signed:` header — independent of cert state.
    /// Header capture must happen even when v1 cert is absent (e.g.,
    /// cert parse failed but SF bytes are still on hand).
    #[test]
    fn verify_v1_with_sf_captures_rollback_header_when_cert_absent() {
        let mut info = SigningInfo::default();
        // No v1_cert set; v1_signature_validity also unset.
        info.verify_v1_with_sf(b"Signature-Version: 1.0\r\nX-Android-APK-Signed: 2\r\n\r\n");
        assert_eq!(info.x_android_apk_signed.as_deref(), Some("2"));
    }

    /// SF without the rollback header leaves `x_android_apk_signed`
    /// unset (no false positives on legacy SHA-1-only signers that
    /// don't emit the header).
    #[test]
    fn verify_v1_with_sf_leaves_field_none_when_header_absent() {
        let mut info = SigningInfo::default();
        info.verify_v1_with_sf(b"Signature-Version: 1.0\r\nSHA-256-Digest-Manifest: aaa=\r\n\r\n");
        assert!(info.x_android_apk_signed.is_none());
    }

    /// End-to-end: SF advertises v2 but no signing block present →
    /// `V1_ROLLBACK_HEADER_MISMATCH` Critical CWE-757.
    #[test]
    fn rollback_header_finding_emitted_when_advertised_but_no_block() {
        let mut info = SigningInfo::default();
        info.x_android_apk_signed = Some("2".to_string());
        // v2_present / v3_present / v4_present all false by default.
        let findings =
            info.security_findings_at_with_context(fixed_now(), SigningFindingsContext::default());
        let rollback = findings
            .iter()
            .find(|f| f.id == "V1_ROLLBACK_HEADER_MISMATCH")
            .expect("V1_ROLLBACK_HEADER_MISMATCH must be emitted");
        assert_eq!(rollback.severity, Severity::Critical);
        assert_eq!(rollback.cwe, Some(757));
        assert!(rollback.detail.contains("X-Android-APK-Signed: 2"));
    }

    /// Negative: header advertises v2 AND v2 block is observed → no
    /// finding (legitimate v1+v2 dual-signed APK).
    #[test]
    fn rollback_header_finding_absent_when_v2_block_observed() {
        let mut info = SigningInfo::default();
        info.x_android_apk_signed = Some("2".to_string());
        info.v2_present = true;
        let findings =
            info.security_findings_at_with_context(fixed_now(), SigningFindingsContext::default());
        assert!(
            findings.iter().all(|f| f.id != "V1_ROLLBACK_HEADER_MISMATCH"),
            "no rollback finding when v2 block observed"
        );
    }

    /// Negative: header advertises v2,3 AND v3 block is observed → no
    /// finding (the comma-separated header is treated verbatim; any
    /// matching modern block satisfies the cross-check).
    #[test]
    fn rollback_header_finding_absent_when_v3_block_observed() {
        let mut info = SigningInfo::default();
        info.x_android_apk_signed = Some("2,3".to_string());
        info.v3_present = true;
        let findings =
            info.security_findings_at_with_context(fixed_now(), SigningFindingsContext::default());
        assert!(findings.iter().all(|f| f.id != "V1_ROLLBACK_HEADER_MISMATCH"));
    }

    /// Negative: header advertises v2 AND only v4 sidecar observed →
    /// no finding (v4 covers v2/v3 by construction).
    #[test]
    fn rollback_header_finding_absent_when_v4_observed() {
        let mut info = SigningInfo::default();
        info.x_android_apk_signed = Some("2".to_string());
        info.v4_present = true;
        let findings =
            info.security_findings_at_with_context(fixed_now(), SigningFindingsContext::default());
        assert!(findings.iter().all(|f| f.id != "V1_ROLLBACK_HEADER_MISMATCH"));
    }

    /// Negative: no header set → no finding (legacy SHA-1-only signers
    /// that don't emit X-Android-APK-Signed don't trip the detector).
    #[test]
    fn rollback_header_finding_absent_when_header_unset() {
        let info = SigningInfo::default();
        let findings =
            info.security_findings_at_with_context(fixed_now(), SigningFindingsContext::default());
        assert!(findings.iter().all(|f| f.id != "V1_ROLLBACK_HEADER_MISMATCH"));
    }

    /// End-to-end pipeline: raw SF bytes → `verify_v1_with_sf` capture →
    /// `security_findings_at_with_context` emits the Critical. Bridges
    /// the gap that the per-stage tests leave (each exercises only one
    /// half of the chain).
    #[test]
    fn rollback_header_finding_via_raw_sf_bytes_end_to_end() {
        let mut info = SigningInfo::default();
        // No v1_cert; header capture must still happen before the
        // cert early-return.
        info.verify_v1_with_sf(b"Signature-Version: 1.0\r\nX-Android-APK-Signed: 2,3\r\n\r\n");
        assert_eq!(info.x_android_apk_signed.as_deref(), Some("2,3"));
        let findings =
            info.security_findings_at_with_context(fixed_now(), SigningFindingsContext::default());
        assert!(
            findings
                .iter()
                .any(|f| f.id == "V1_ROLLBACK_HEADER_MISMATCH"),
            "end-to-end: header captured from raw SF must emit the Critical"
        );
    }
}

// ── Kani formal verification harnesses ────────────────────────────────────────
// Run with: cargo kani --package droidsaw-apk
// Requires: rustup + `cargo kani setup`
//
// Adding a harness here? No-panic proofs on `.get()` + `checked_*` disciplined
// functions, tautologies from bit-width assumes, re-derivations of the production
// codec, and unit-tests-in-proof-clothing are out of scope.
#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// Verify: find_eocd never panics and when it returns Some(i), i+4 ≤ data.len().
    /// Tests the backward EOCD signature search on a small symbolic buffer.
    #[kani::proof]
    fn find_eocd_no_oob() {
        let data: [u8; 32] = kani::any();
        if let Some(i) = find_eocd(&data) {
            kani::assert(
                i + 4 <= data.len(),
                "EOCD offset leaves room for 4-byte signature",
            );
        }
    }

    /// Verify: `read_u32_le_at` produces the byte-weighted little-endian decode
    /// for every in-bounds offset on a symbolic 8-byte slice.
    ///
    /// Independent oracle: arithmetic byte-weight build
    /// `b0 + b1*256 + b2*65536 + b3*16777216`. Computationally distinct from
    /// production's path through `u32::from_le_bytes` (which on LE targets is a
    /// bit-copy and on portable builds is OR-shift) — multiplication-form vs.
    /// bit-op form. Each byte ≤ 255 so the byte-weighted sum is ≤ u32::MAX with
    /// no overflow on the u32 domain.
    ///
    /// Anchors the production decode behavior, not just no-panic (the function
    /// is already `.get(..).unwrap_or(&[])` + `checked_add` disciplined — no-panic
    /// is at the type-system floor).
    ///
    // BOUNDS: unwind-depth = 1; reason = read_u32_le_at is loop-free
    // (checked_add + slice get + from_le_bytes). Tier-1.
    #[kani::proof]
    fn read_u32_le_at_oracle() {
        let slice: [u8; 8] = kani::any();
        let offset: usize = kani::any();
        kani::assume(offset <= 4); // in-bounds: offset + 4 ≤ slice.len() = 8

        let actual = read_u32_le_at(&slice, offset);

        let b0 = slice[offset] as u32;
        let b1 = slice[offset + 1] as u32;
        let b2 = slice[offset + 2] as u32;
        let b3 = slice[offset + 3] as u32;
        let oracle = b0 + b1 * 256 + b2 * 65536 + b3 * 16777216;

        kani::assert(actual == oracle, "read_u32_le_at matches byte-weighted LE oracle");
    }

    /// Verify: `read_u64_le_head` produces the byte-weighted little-endian decode
    /// of the first 8 bytes of an 8-byte symbolic slice.
    ///
    /// Independent oracle: arithmetic byte-weight build
    /// `b0 + b1*2^8 + b2*2^16 + b3*2^24 + b4*2^32 + b5*2^40 + b6*2^48 + b7*2^56`.
    /// Computationally distinct from production's `u64::from_le_bytes` path
    /// (bit-copy on LE targets, OR-shift on portable builds) — multiplication-
    /// form vs. bit-op form. Each byte ≤ 255 so the byte-weighted sum is
    /// ≤ u64::MAX with no overflow on the u64 domain.
    ///
    /// Symbolic 8-byte slice covers the well-formed-input path; the
    /// `.get(..8).unwrap_or(&[])` + `try_into().unwrap_or([0; 8])` empty-
    /// fallback path is unreachable here (slice has length 8) and is
    /// defense-in-depth per the production rustdoc — not the spec being
    /// proved.
    ///
    // BOUNDS: unwind-depth = 1; reason = read_u64_le_head is loop-free
    // (slice get + try_into + from_le_bytes). Tier-1.
    #[kani::proof]
    fn read_u64_le_head_oracle() {
        let slice: [u8; 8] = kani::any();

        let actual = read_u64_le_head(&slice);

        let b0 = slice[0] as u64;
        let b1 = slice[1] as u64;
        let b2 = slice[2] as u64;
        let b3 = slice[3] as u64;
        let b4 = slice[4] as u64;
        let b5 = slice[5] as u64;
        let b6 = slice[6] as u64;
        let b7 = slice[7] as u64;
        let oracle = b0
            + b1 * 256
            + b2 * 65536
            + b3 * 16777216
            + b4 * 4294967296
            + b5 * 1099511627776
            + b6 * 281474976710656
            + b7 * 72057594037927936;

        kani::assert(actual == oracle, "read_u64_le_head matches byte-weighted LE oracle");
    }

    /// Verify: when `read_lp` returns `Some((payload, _))`, the payload length
    /// equals the u32 little-endian-decoded length-prefix.
    ///
    /// Stronger spec sibling of `read_lp_consumed_correct` (which proves
    /// `consumed == 4 + payload.len()`). This one connects the wire-format
    /// declared length to the actual slice length returned: together they
    /// pin both halves of the read_lp contract.
    ///
    /// Independent oracle: byte-weighted arithmetic decode of the 4 length
    /// bytes (same shape as `read_u32_le_at_oracle`). Computationally
    /// distinct from production's `u32::from_le_bytes` path. Each byte ≤ 255
    /// so the sum is ≤ u32::MAX with no u32 overflow.
    ///
    /// In the `Some` branch, all of `read_lp`'s `?` and `.ok()?` short-circuits
    /// did not fire, so `offset + 4 ≤ data.len() = 12` and the indices
    /// `offset..offset+3` are provably in bounds. Kani propagates this
    /// constraint through the symbolic-execution branch condition.
    ///
    // BOUNDS: unwind-depth = 1; reason = read_lp is loop-free
    // (slice_at + try_into + from_le_bytes + checked_add + slice get). Tier-1.
    #[kani::proof]
    fn read_lp_payload_len_matches_declared() {
        let data: [u8; 12] = kani::any();
        let offset: usize = kani::any();
        kani::assume(offset <= 12);

        if let Some((payload, _consumed)) = read_lp(&data, offset) {
            let b0 = data[offset] as u32;
            let b1 = data[offset + 1] as u32;
            let b2 = data[offset + 2] as u32;
            let b3 = data[offset + 3] as u32;
            let declared = b0 + b1 * 256 + b2 * 65536 + b3 * 16777216;

            kani::assert(
                payload.len() == declared as usize,
                "read_lp payload length equals LE-decoded length prefix",
            );
        }
    }

    /// Verify: `parse_lp_pair_sequence` terminates without panic on any
    /// 24-byte input — the first Tier-1.5 (bounded-loop) proof in this
    /// harness module.
    ///
    /// The loop in production advances `pos` by `4 + total_len` each
    /// successful iteration, where `total_len = value_len + 8 ≥ 8` (the
    /// `declared_total != total_len` gate enforces this). So pos advances
    /// by ≥ 12 per iteration, capping iterations at `data.len() / 12 = 2`
    /// for a 24-byte buffer. Plus one final iteration that fails the
    /// `header_end > data.len()` guard and breaks. Total: ≤ 3 iterations.
    ///
    /// `kani::unwind(3)` matches this bound. If a future refactor changes
    /// the per-iter advance lower bound, raise the unwind to match;
    /// "unwinding assertion failed" is the canary.
    ///
    /// What's proved: no panic / no arithmetic overflow / loop terminates
    /// within unwind bound for any 24-byte input. The `#[allow(clippy::
    /// arithmetic_side_effects)]` sites at `pos + 12`, `pos + 4`, `pos + 8`
    /// are reachable only after the prior `header_end ≤ data.len()` check
    /// has bounded pos — Kani verifies this discharges the no-panic claim.
    ///
    // BOUNDS: unwind-depth = 3; reason = per-iter pos advance ≥ 12 on a
    // 24-byte buffer caps real iterations at 2; +1 for the final
    // header-end-overflow break. Tier-1.5 (bounded loop).
    #[kani::proof]
    #[kani::unwind(3)]
    fn parse_lp_pair_sequence_terminates_no_panic() {
        let data: [u8; 24] = kani::any();
        let _ = parse_lp_pair_sequence(&data);
    }
}
