//! Verification-verdict types: `Verified<T>` attestation wrapper plus the
//! claim bundles and validity enums consumed by the signing parser. Pure
//! type definitions — no DER decoding, no cryptographic verification.
//! The actual parser/verifier paths live in the parent module and
//! construct `Verified` values via `pub(super) fn Verified::new`.

/// Type-system-anchored "this value passed cryptographic verification"
/// wrapper. Constructed only via `pub(crate) fn new` within this crate's
/// verifier path; external consumers can read the wrapped value via
/// [`Verified::get`] / [`Verified::into_inner`] but cannot construct one
/// without going through a verifier function.
///
/// The wrapper is used as a *payload* on the `Verified` variant of the
/// signing verdict enums ([`V1SelfSignedClaim`], [`V1SignatureValidity`],
/// [`CertChainVerification`], [`RotationLineageVerification`]). A consumer
/// reading the cryptographically-attested claim bundle for any of these
/// verdicts must pattern-match on the `Verified(verified)` arm — the type
/// system prevents reading the claim without going through the verifier.
///
/// This implements the "attestation-vs-measurement" separation
/// principle at the type-system layer: parsed identity (cert SHA-256, key
/// algorithm, etc.) remains accessible on parser-output structs regardless
/// of verification outcome (that's *measurement*), but the
/// cryptographically-attested *claim* bundle for a given verdict is gated
/// behind `Verified<T>`.
///
/// # Examples
///
/// Success path — pattern-match on the verdict's Verified arm:
///
/// ```
/// use droidsaw_apk::signing::{CertChainVerification, V1SelfSignedClaim};
/// fn handle(verdict: &CertChainVerification) {
///     if let CertChainVerification::Verified(verified) = verdict {
///         let claims = verified.get();
///         println!("attested chain length: {}", claims.chain_length);
///     }
/// }
/// ```
///
/// Bypass attempt — external `Verified::new` is `pub(crate)`, doesn't compile:
///
/// ```compile_fail
/// use droidsaw_apk::signing::Verified;
/// // Compile error: `new` is pub(crate); external crates can't bypass the verifier.
/// let _bypass: Verified<u32> = Verified::new(42);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified<T>(T);

impl<T> Verified<T> {
    /// Construct a `Verified<T>`. Visible only within this crate (i.e.
    /// only verifier functions in `signing.rs`); external code that wants
    /// a `Verified<T>` must call a verifier function.
    ///
    /// The `pub(crate)` gate is the type-system enforcement of the
    /// "no claim without verification" invariant — see the type-level doc.
    pub(crate) fn new(value: T) -> Self {
        Verified(value)
    }

    /// Borrow the wrapped value. The caller has already proved (by holding
    /// a `&Verified<T>`) that the value passed verification.
    pub fn get(&self) -> &T {
        &self.0
    }

    /// Consume the wrapper, returning the wrapped value. Same attestation
    /// guarantee as [`Verified::get`] — by holding `self` the caller has
    /// proved the value passed verification.
    pub fn into_inner(self) -> T {
        self.0
    }
}

/// Test-only `Verified<T>` constructor for bench / fixture-harness consumers
/// that need to synthesize verified values without driving the full crypto
/// path. Gated by the `test-construct-verified` cargo feature; do NOT enable
/// in production builds. The feature must stay off the
/// default-feature-set path so production callers can't bypass the gate.
///
/// Returns a `Verified<T>` that's structurally identical to one a real
/// verifier would produce — there's no runtime "is-test" tag, just the
/// compile-time feature gate.
#[cfg(feature = "test-construct-verified")]
pub fn construct_verified_for_test<T>(value: T) -> Verified<T> {
    Verified(value)
}

/// Cryptographically-attested claim bundle for the
/// [`V1SignatureValidity::Verified`] variant. The fields here are bound by
/// the type system to a successful PKCS#7 SignerInfo signature verification:
/// reading them requires a `Verified<V1Pkcs7VerifiedClaims>`, which the
/// verifier path is the only producer of within the crate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V1Pkcs7VerifiedClaims {
    /// SHA-256 fingerprint of the cert whose pubkey verified the SignerInfo
    /// signature. Same identity as the parser's `v1_cert.sha256_fingerprint`,
    /// but here bound at the type-system layer to the verification success.
    pub cert_sha256: String,
    /// Human-readable signature-algorithm name (e.g. `"sha256WithRSAEncryption"`).
    pub signature_algorithm: String,
}

/// Cryptographically-attested claim bundle for the
/// [`V1SelfSignedClaim::VerifiedSelfSigned`] variant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V1SelfSignedClaims {
    /// SHA-256 fingerprint of the cert that is cryptographically self-signed.
    pub cert_sha256: String,
    /// Public-key algorithm of the cert (e.g. `"RSA"`, `"EC"`).
    pub key_algorithm: String,
    /// Signature-algorithm name (e.g. `"sha256WithRSAEncryption"`).
    pub signature_algorithm: String,
}

/// Cryptographically-attested claim bundle for the
/// [`CertChainVerification::Verified`] variant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertChainClaims {
    /// Total chain length (number of certificates in the sequence).
    pub chain_length: u32,
    /// SHA-256 fingerprint of the leaf certificate (the cert whose pubkey
    /// signs APK content). Bound to the chain's verification success.
    pub leaf_fingerprint: String,
}

/// Cryptographically-attested claim bundle for the
/// [`RotationLineageVerification::Verified`] variant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotationLineageClaims {
    /// Total number of levels in the lineage.
    pub node_count: u32,
    /// SHA-256 fingerprint of the oldest (root) cert in the lineage.
    pub oldest_fingerprint: String,
    /// SHA-256 fingerprint of the newest (current signing) cert in the lineage.
    pub newest_fingerprint: String,
}

/// Outcome of verifying a single APK signature.
///
/// Replaces the older `Option<bool>` encoding: `Some(true)` = Valid,
/// `Some(false)` = Invalid, `None` = Unsupported. The old encoding conflated
/// "malformed key / bit-flipped signature" (which should be reported as a
/// verification failure) with "algorithm or curve this verifier doesn't
/// implement" (which is neither attested nor impugned). A tampered ECDSA
/// signature was indistinguishable from a P-521 curve at the type level.
/// This enum makes the distinction load-bearing so the aggregator can't
/// accidentally aggregate a tampered signature as "unknown".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureValidity {
    /// Signature verified cryptographically against the embedded public key.
    Valid,
    /// Signature, key, or DER structure failed to parse, OR parsed cleanly
    /// but verification cryptographically failed. The `reason` carries the
    /// parser-level category.
    Invalid {
        /// Specific failure mode — see [`InvalidReason`].
        reason: InvalidReason,
    },
    /// The signer uses an algorithm / curve this verifier doesn't implement.
    /// The signer is neither attested nor impugned.
    Unsupported {
        /// Human-readable description of the unsupported scheme/curve/algo id.
        scheme: String,
    },
}

impl SignatureValidity {
    /// `true` if this is [`SignatureValidity::Valid`].
    pub fn is_valid(&self) -> bool {
        matches!(self, SignatureValidity::Valid)
    }

    /// `true` if this is [`SignatureValidity::Invalid`].
    pub fn is_invalid(&self) -> bool {
        matches!(self, SignatureValidity::Invalid { .. })
    }

    /// `true` if this is [`SignatureValidity::Unsupported`].
    pub fn is_unsupported(&self) -> bool {
        matches!(self, SignatureValidity::Unsupported { .. })
    }
}

/// Categorisation of a failed signature verification.
///
/// Not exhaustive — verifier hardening can add finer-grained reasons without
/// breaking pattern matches at downstream consumers.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum InvalidReason {
    /// Public key bytes (RSA modulus/exponent, EC SEC1 point) wouldn't parse.
    MalformedKey,
    /// Signature bytes are the wrong length or otherwise malformed at the
    /// non-DER layer (raw bytes / fixed-size fields).
    MalformedSignature,
    /// DER-specific decode failure of an ECDSA signature.
    DerParseFailed,
    /// Signature parsed cleanly but did not verify against the key and
    /// signed-data. Classic tampering / wrong-key case.
    VerificationFailed,
}

/// Outcome of v1 (JAR / PKCS#7) SignerInfo signature verification per
/// RFC 5652 §5.4. This enum makes the distinction between parse-success
/// and cryptographic verification load-bearing in the audit surface, so
/// a tampered `encryptedDigest` cannot pass review.
///
/// Five outcomes:
///
/// - [`Verified`](V1SignatureValidity::Verified) — the SignerInfo signature
///   verifies cryptographically against the embedded SubjectPublicKeyInfo.
/// - [`SignerInfoInvalid`](V1SignatureValidity::SignerInfoInvalid) — the
///   signature was checked and **did not verify** (or the SignerInfo was
///   malformed in a way that prevents key-consistent reconstruction).
///   This is the load-bearing tamper signal.
/// - [`AlgorithmUnsupported`](V1SignatureValidity::AlgorithmUnsupported) —
///   the SignerInfo's signature algorithm isn't one v1 verification
///   currently implements (e.g. DSA / ECDSA — RSA-only for v1.0;
///   transitional measure). The signer is **neither attested nor
///   impugned** — emit the typed Finding instead of silently treating
///   as valid.
/// - [`NotVerified`](V1SignatureValidity::NotVerified) — verification could
///   not be attempted because a structural prerequisite was missing
///   (typically the matching `*.SF` bytes for the JAR-detached signedAttrs-
///   absent case). Same neutral attestation status as `AlgorithmUnsupported`,
///   but the cause is data-availability, not algorithm support.
/// - `_` (non_exhaustive) — future stream extensions can add finer
///   variants without breaking match exhaustiveness at downstream callers.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum V1SignatureValidity {
    /// SignerInfo signature verified cryptographically. Carries a
    /// type-gated [`Verified<V1Pkcs7VerifiedClaims>`] payload so analysts
    /// can read the attested algorithm + cert fingerprint without bypassing
    /// the verifier path.
    Verified(Verified<V1Pkcs7VerifiedClaims>),
    /// SignerInfo signature was checked and did not verify, OR the
    /// SignerInfo structure was malformed in a load-bearing way
    /// (missing encryptedDigest, key wouldn't reconstruct, etc.).
    /// `reason` carries the specific failure mode.
    SignerInfoInvalid { reason: V1InvalidReason },
    /// Signature algorithm is not implemented by v1 verification.
    /// Carries the human-readable algorithm description for triage.
    AlgorithmUnsupported { algorithm: String },
    /// Verification could not be attempted because a structural
    /// prerequisite was missing.
    NotVerified { reason: V1NotVerifiedReason },
}

impl V1SignatureValidity {
    /// `true` if this is [`V1SignatureValidity::Verified`].
    pub fn is_verified(&self) -> bool {
        matches!(self, V1SignatureValidity::Verified(_))
    }

    /// `true` if this is [`V1SignatureValidity::SignerInfoInvalid`].
    pub fn is_invalid(&self) -> bool {
        matches!(self, V1SignatureValidity::SignerInfoInvalid { .. })
    }
}

/// Reason codes for [`V1SignatureValidity::SignerInfoInvalid`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum V1InvalidReason {
    /// SignerInfo was structurally malformed at the level of the fields
    /// needed for verification (e.g. encryptedDigest empty, signatureAlgorithm
    /// OID absent). The signature could not be checked, but the absence
    /// of recoverable verification fields itself is a tamper / corruption
    /// signal — we conservatively classify as Invalid rather than
    /// NotVerified so the audit surface stays load-bearing.
    SignerInfoMalformed,
    /// The certificate's public key material did not reconstruct
    /// (RSA modulus / exponent absent or unparseable).
    MalformedKey,
    /// Signature parsed cleanly but did not verify under the cert pubkey.
    /// Classic tamper / wrong-cert case.
    VerificationFailed,
}

impl std::fmt::Display for V1InvalidReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            V1InvalidReason::SignerInfoMalformed => "SignerInfo malformed (missing fields)",
            V1InvalidReason::MalformedKey => "certificate public key malformed",
            V1InvalidReason::VerificationFailed => {
                "encryptedDigest does not verify under cert pubkey"
            }
        };
        f.write_str(s)
    }
}

/// Reason codes for [`V1SignatureValidity::NotVerified`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum V1NotVerifiedReason {
    /// SignerInfo has no `signedAttrs` (the canonical JAR-detached case)
    /// AND the matching `*.SF` bytes were not provided to the verifier.
    /// The signature is computed over `digest(*.SF)` in this case, so
    /// without the SF bytes verification is structurally impossible.
    /// Resolved by the apk.rs `v1_signing_sf` capture pathway.
    DetachedSfNotAvailable,
    /// The PKCS#7 `signerInfos` SET was absent or empty — no SignerInfo
    /// to extract. An adversary can strip this SET to suppress the
    /// SignerInfo verification signal while leaving the cert intact.
    /// Emitting this Finding (rather than silence) closes the bypass:
    /// analysts see that verification was not performed and why.
    SignerInfosAbsent,
}

impl std::fmt::Display for V1NotVerifiedReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            V1NotVerifiedReason::DetachedSfNotAvailable => {
                "JAR-detached signature (no signedAttrs) and matching *.SF bytes were not provided"
            }
            V1NotVerifiedReason::SignerInfosAbsent => {
                "PKCS#7 signerInfos SET absent or empty — SignerInfo stripped or malformed; verification not possible"
            }
        };
        f.write_str(s)
    }
}

impl std::fmt::Display for InvalidReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            InvalidReason::MalformedKey => "malformed public key",
            InvalidReason::MalformedSignature => "malformed signature",
            InvalidReason::DerParseFailed => "signature DER parse failed",
            InvalidReason::VerificationFailed => "signature did not verify",
        };
        f.write_str(s)
    }
}

/// Outcome of v1 (JAR / PKCS#7) certificate self-signing verification per
/// RFC 5280 §4.1.1.3. `v1_self_signed` is based on the conjunction of
/// subject DN equality and cryptographic verification of the certificate's
/// signature under its own embedded public key. DN equality is a *claim*;
/// cryptographic self-verification is the *attestation*. This enum carries
/// the attestation truth alongside the DN claim so analysts can distinguish
/// four shapes a plain bool collapses:
///
/// - [`VerifiedSelfSigned`](V1SelfSignedClaim::VerifiedSelfSigned) — DN
///   equality holds AND the signature verifies under the cert's own pubkey.
///   The canonical self-signed cert shape.
/// - [`VerifiedSelfSignedDnMismatch`](V1SelfSignedClaim::VerifiedSelfSignedDnMismatch)
///   — signature verifies under own pubkey BUT subject DN ≠ issuer DN.
///   The cert is cryptographically self-signed but claims a different
///   issuer — CA-impersonation primitive: forged issuer DN (e.g.
///   `O=Google Trust Services`) with the signer's own private key.
/// - [`NotSelfSigned`](V1SelfSignedClaim::NotSelfSigned) — signature does
///   not verify under own pubkey. The cert was signed by something else
///   (typically a parent CA); chain verification at sibling layer.
/// - [`ClaimedByDnButUnverified`](V1SelfSignedClaim::ClaimedByDnButUnverified)
///   — DN equality holds BUT the signature does not verify under own
///   pubkey. The cert claims self-signed but the math doesn't add up —
///   tampered signature, swapped pubkey, or DN-only forgery.
/// - [`AlgorithmUnsupported`](V1SelfSignedClaim::AlgorithmUnsupported) —
///   the cert's signature algorithm isn't one droidsaw's self-sign
///   verifier implements (e.g. SHA-224 / Ed25519). Signer is neither
///   attested nor impugned.
/// - `_` (non_exhaustive) — future stream extensions can add finer
///   variants without breaking match exhaustiveness at downstream callers.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum V1SelfSignedClaim {
    /// Subject DN == issuer DN AND signature verifies under own pubkey.
    /// Canonical self-signed certificate. Carries a type-gated
    /// [`Verified<V1SelfSignedClaims>`] payload bound to the verification
    /// success.
    VerifiedSelfSigned(Verified<V1SelfSignedClaims>),
    /// Signature verifies under own pubkey BUT subject DN ≠ issuer DN.
    /// CA-impersonation primitive: forged issuer DN, real self-sign.
    /// Carries both DNs for the auditor.
    VerifiedSelfSignedDnMismatch {
        /// Subject distinguished name as parsed.
        subject: String,
        /// Issuer distinguished name as parsed (forged-but-different).
        issuer: String,
    },
    /// Signature did not verify under own pubkey. The cert was signed by
    /// something else; chain verification under the parent's pubkey is
    /// out of scope for this gate (see [`CertChainVerification`]).
    NotSelfSigned,
    /// Subject DN == issuer DN BUT signature did not verify under own
    /// pubkey. The cert claims self-signed but the math doesn't add up.
    /// Tampered signature, swapped pubkey, or DN-only forgery (the cert
    /// was issued by something else but the issuer DN was rewritten).
    ClaimedByDnButUnverified {
        /// Specific cryptographic failure mode.
        reason: InvalidReason,
    },
    /// Self-sign verification could not be attempted because the cert's
    /// signature algorithm isn't implemented (e.g. SHA-224 with RSA,
    /// Ed25519). Carries the human-readable algorithm name for triage.
    AlgorithmUnsupported {
        /// Human-readable algorithm description.
        algorithm: String,
    },
}

impl V1SelfSignedClaim {
    /// `true` if the certificate is cryptographically self-signed AND its
    /// DNs claim self-signed (the canonical case). Use this in lieu of the
    /// legacy `SigningInfo::v1_self_signed: bool` for new code.
    pub fn is_verified_self_signed(&self) -> bool {
        matches!(self, V1SelfSignedClaim::VerifiedSelfSigned(_))
    }

    /// `true` if the certificate is cryptographically self-signed (signature
    /// verifies under own pubkey), regardless of DN claim. Useful for the
    /// CA-impersonation primitive: cryptographic truth vs DN claim.
    pub fn is_cryptographically_self_signed(&self) -> bool {
        matches!(
            self,
            V1SelfSignedClaim::VerifiedSelfSigned(_)
                | V1SelfSignedClaim::VerifiedSelfSignedDnMismatch { .. }
        )
    }

    /// `true` if the DNs claim self-signed (subject == issuer), regardless
    /// of cryptographic truth. This is the legacy `subject == issuer`
    /// semantic preserved for callers that need it.
    pub fn dn_claims_self_signed(&self) -> bool {
        matches!(
            self,
            V1SelfSignedClaim::VerifiedSelfSigned(_)
                | V1SelfSignedClaim::ClaimedByDnButUnverified { .. }
        )
    }
}

impl std::fmt::Display for V1SelfSignedClaim {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            V1SelfSignedClaim::VerifiedSelfSigned(_) => {
                f.write_str("self-signed (DN match + signature verifies under own pubkey)")
            }
            V1SelfSignedClaim::VerifiedSelfSignedDnMismatch { subject, issuer } => {
                write!(
                    f,
                    "cryptographically self-signed but DNs disagree: subject={subject:?} issuer={issuer:?} (issuer DN forged)"
                )
            }
            V1SelfSignedClaim::NotSelfSigned => f.write_str("not self-signed"),
            V1SelfSignedClaim::ClaimedByDnButUnverified { reason } => {
                write!(
                    f,
                    "claims self-signed by DN but signature does NOT verify under own pubkey: {reason}"
                )
            }
            V1SelfSignedClaim::AlgorithmUnsupported { algorithm } => {
                write!(
                    f,
                    "self-sign verification unsupported for algorithm {algorithm}"
                )
            }
        }
    }
}

/// Maximum certificate-chain depth droidsaw will walk. APK signing has no
/// PKI root — the signing cert IS the anchor by fingerprint pin — so real
/// chains are typically 1 cert. Multi-cert chains are uncommon (≤3 in
/// practice). Capping at 16 defends against adversarial inputs where a
/// crafted certificates sequence claims millions of levels: at ~1ms per
/// RSA verify, a million-level chain freezes the analyzer ~15 minutes.
/// On hit, a `CERT_CHAIN_TRUNCATED` Info finding surfaces so the cap
/// trip is loud, not silent.
///
/// Applied to both the v2/v3 APK Signature Block `certificates` sequence
/// and the v3 proof-of-rotation lineage walker.
pub const MAX_CERT_CHAIN_LEN: usize = 16;

/// Outcome of v2/v3 APK Signature Block `certificates` sequence
/// verification per RFC 5280 §4.1.1.3. A v2/v3 signer's `certificates`
/// field is a length-prefixed SEQUENCE-OF certificate DERs; in production
/// this is almost always a single self-signed leaf because APK signing
/// has no PKI root (fingerprint pin is the anchor). When the sequence
/// has ≥2 certs, each adjacent (parent, child) pair must verify: child's
/// signature must check under parent's pubkey.
///
/// The four-way enum keeps the attestation result load-bearing: chain
/// length is preserved as a field rather than collapsed into a bool, so
/// downstream consumers (corpus DB, MCP audit) can pivot on it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CertChainVerification {
    /// Single-cert chain — no parent → child verification possible.
    /// Trust is established by external fingerprint pin (the v2/v3 APK
    /// signature model). Not a finding; this is the common case.
    SingleCert,
    /// Multi-cert chain where every parent → child hop's signature
    /// verifies. Carries a type-gated [`Verified<CertChainClaims>`] payload
    /// (chain length + leaf fingerprint), bound to the verification success.
    Verified(Verified<CertChainClaims>),
    /// Multi-cert chain where at least one hop's signature did not verify
    /// (or where a cert/key was structurally malformed at the verify
    /// layer). The first failing hop is reported; the walker stops at
    /// the failure since downstream hops can't be trusted.
    Broken {
        /// Zero-indexed level where verification failed (the *child* in
        /// the parent → child pair; `at_level=1` means certs\[0\] →
        /// certs\[1\] did not verify).
        at_level: u32,
        /// Specific cryptographic failure mode.
        reason: InvalidReason,
        /// Total chain length.
        chain_length: u32,
    },
    /// Chain contains a hop whose signature algorithm isn't implemented
    /// by `verify_cert_signature_under_pubkey`. The signer is neither
    /// attested nor impugned for that hop; emit the typed Finding instead
    /// of silently classifying as verified.
    Unsupported {
        /// Zero-indexed level whose sig algo is unsupported.
        at_level: u32,
        /// Human-readable algorithm description.
        algorithm: String,
        /// Total chain length.
        chain_length: u32,
    },
    /// Chain length exceeded [`MAX_CERT_CHAIN_LEN`]. The walker stopped
    /// at the cap; preceding hops verified (verdict is `Verified` up to
    /// the cap) but the tail is unknown. Memory-safety defense against
    /// adversarial input.
    Truncated {
        /// Number of certs actually walked (== `MAX_CERT_CHAIN_LEN`).
        observed: u32,
    },
}

impl CertChainVerification {
    /// `true` if this verdict indicates a verified or trivially-OK chain
    /// (single cert / fully verified multi-cert).
    pub fn is_acceptable(&self) -> bool {
        matches!(
            self,
            CertChainVerification::SingleCert | CertChainVerification::Verified(_)
        )
    }

    /// `true` if this verdict indicates an active chain-break (signature
    /// failed to verify, or malformed cert at a hop). Distinct from
    /// `Unsupported` and `Truncated` which are neutral attestation
    /// statuses, not impugnments.
    pub fn is_broken(&self) -> bool {
        matches!(self, CertChainVerification::Broken { .. })
    }
}

impl std::fmt::Display for CertChainVerification {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CertChainVerification::SingleCert => f.write_str("single-cert chain (no chain verify)"),
            CertChainVerification::Verified(verified) => {
                let claims = verified.get();
                write!(f, "verified chain ({} certs)", claims.chain_length)
            }
            CertChainVerification::Broken {
                at_level,
                reason,
                chain_length,
            } => write!(
                f,
                "chain BROKEN at level {at_level}/{chain_length}: {reason}"
            ),
            CertChainVerification::Unsupported {
                at_level,
                algorithm,
                chain_length,
            } => write!(
                f,
                "chain hop {at_level}/{chain_length} uses unsupported algorithm {algorithm}"
            ),
            CertChainVerification::Truncated { observed } => write!(
                f,
                "chain truncated at MAX_CERT_CHAIN_LEN={observed} (adversarial-input defense)"
            ),
        }
    }
}

/// Outcome of v3 proof-of-rotation lineage verification per AOSP
/// `SigningCertificateLineage.readFromV3AttributeValue`. The v3 APK
/// signature scheme's rotation lineage is a sequence of levels; each
/// level above the root carries a signature made by the *prior* level's
/// signing key, attesting that the prior key authorized the new cert.
/// Walking only the fingerprints (the legacy behavior) reports the
/// rotation graph but does NOT confirm authorization: a forged lineage
/// with arbitrary new certs but no real prior-key signatures would
/// surface as VERIFIED. Per-hop signature verification closes that gap.
///
/// Per-level signature primitive uses the AOSP `sig_algo_id` (a u32
/// matching the SignatureAlgorithm registry — `0x0103` is RSA-PKCS#1v1.5
/// with SHA-256, `0x0201` is ECDSA P-256 with SHA-256, etc.) not the
/// X.509 OID set used by [`CertChainVerification`]. Hop verification
/// reuses `verify_raw_signature` which already dispatches on the
/// AOSP algo_id.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RotationLineageVerification {
    /// No proof-of-rotation attribute present on this signer. Distinct
    /// from `SingleNode` for downstream pivots (e.g. "has the signer
    /// ever rotated?"). Most v2 signers and never-rotated v3 signers
    /// land here.
    NotPresent,
    /// Lineage has exactly one node (the current signing cert with no
    /// prior key). No hop to verify; common for freshly-minted v3
    /// signers that emit a degenerate lineage. Not a finding.
    SingleNode,
    /// Multi-node lineage where every level *i* ≥ 1's signature verifies
    /// under level *i-1*'s public key. The whole rotation chain is
    /// cryptographically authorized. Carries a type-gated
    /// [`Verified<RotationLineageClaims>`] payload (node count + oldest /
    /// newest fingerprints), bound to the verification success.
    Verified(Verified<RotationLineageClaims>),
    /// Multi-node lineage where at least one level's signature failed
    /// to verify under the prior level's pubkey. The first failing hop
    /// is reported. This is the load-bearing forged-rotation signal.
    Broken {
        /// Zero-indexed level where verification failed.
        at_level: u32,
        /// Specific cryptographic failure mode.
        reason: InvalidReason,
        /// Total node count in the lineage.
        node_count: u32,
    },
    /// Hop's sig algorithm isn't implemented by the verifier. Neither
    /// attested nor impugned; emit the typed Finding so analysts see
    /// the gap.
    Unsupported {
        /// Zero-indexed level whose sig algo is unsupported.
        at_level: u32,
        /// AOSP algorithm id (e.g. `0x0301` for DSA-SHA256).
        algo_id: u32,
        /// Total node count.
        node_count: u32,
    },
    /// Lineage exceeded [`MAX_CERT_CHAIN_LEN`]. Walker stopped at the
    /// cap; subsequent hops not walked. Memory-safety defense against
    /// adversarial inputs claiming millions of levels.
    Truncated {
        /// Number of nodes actually walked (== `MAX_CERT_CHAIN_LEN`).
        observed: u32,
    },
}

impl RotationLineageVerification {
    /// `true` if this verdict indicates a verified or trivially-OK lineage.
    pub fn is_acceptable(&self) -> bool {
        matches!(
            self,
            RotationLineageVerification::NotPresent
                | RotationLineageVerification::SingleNode
                | RotationLineageVerification::Verified(_)
        )
    }

    /// `true` if this verdict indicates an actively-broken lineage (a
    /// hop's signature failed under the prior level's pubkey).
    pub fn is_broken(&self) -> bool {
        matches!(self, RotationLineageVerification::Broken { .. })
    }
}

impl std::fmt::Display for RotationLineageVerification {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RotationLineageVerification::NotPresent => f.write_str("no rotation lineage"),
            RotationLineageVerification::SingleNode => {
                f.write_str("single-node lineage (never rotated)")
            }
            RotationLineageVerification::Verified(verified) => {
                let claims = verified.get();
                write!(
                    f,
                    "verified rotation lineage ({} levels)",
                    claims.node_count
                )
            }
            RotationLineageVerification::Broken {
                at_level,
                reason,
                node_count,
            } => write!(
                f,
                "rotation lineage BROKEN at level {at_level}/{node_count}: {reason}"
            ),
            RotationLineageVerification::Unsupported {
                at_level,
                algo_id,
                node_count,
            } => write!(
                f,
                "rotation lineage hop {at_level}/{node_count} uses unsupported algo_id=0x{algo_id:04x}"
            ),
            RotationLineageVerification::Truncated { observed } => write!(
                f,
                "rotation lineage truncated at MAX_CERT_CHAIN_LEN={observed}"
            ),
        }
    }
}

/// Additional context signals threaded into
/// `SigningInfo::security_findings_at_with_context` that are not intrinsic
/// to a single APK's signing block.
///
/// Currently carries the co-loaded split-APK count from the top binary's
/// `CrossLayerContext::loaded_split_names`. The split-bundle signal is the
/// fourth leg of the APKMirror/APKPure/APKCombo split-bundle re-sign
/// detection gate — `base.apk` + multiple `split_config.*.apk` co-located
/// in the input directory means the artifact was downloaded as a multi-APK
/// bundle (typical of third-party mirrors that unpack the original AAB and
/// re-sign each split with a freshly-generated debug keystore).
///
/// Default = zero (treat input as a standalone APK).
#[derive(Debug, Default, Clone, Copy)]
pub struct SigningFindingsContext {
    /// Number of co-loaded split APKs (`split_config.*.apk`) discovered
    /// alongside the base APK and merged into the analysis bundle by
    /// `CrossLayerContext::parse_with_splits`. Zero for raw APK inputs that
    /// were not auto-discovered as a bundle, and for AAB / XAPK containers
    /// (those carry their own multi-module structure separately).
    pub loaded_split_count: u32,
}

/// Confidence that a `DEBUG_CERT` finding is an artifact of a third-party
/// mirror (APKMirror / APKPure / APKCombo) re-signing a split-bundle
/// download with a freshly-generated debug keystore, rather than evidence
/// that the *distributed* application is debug-signed.
///
/// The two variants correspond to the all-4-signals vs 3-of-4-signals
/// branches of the gate in
/// `SigningInfo::security_findings_at_with_context`:
/// `ProbablyApkmirrorResign` (all four primary signals coincide → downgrade
/// to `Info`), `PossibleMirrorResign` (three of four, subject anchor
/// required → downgrade to `Low`).
///
/// Two-or-fewer signals leave the finding at `Critical`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResignArtifactConfidence {
    /// All four signals present: debug-cert subject + recent `notBefore` +
    /// no source stamp + multi-APK split bundle. Strong indication this is
    /// a third-party mirror re-sign artifact; the actual signing posture
    /// on the original distribution channel is unknowable from this input.
    ProbablyApkmirrorResign,
    /// Three of four signals present (subject required). The artifact has
    /// some properties consistent with a mirror re-sign but lacks one of
    /// the structural indicators; finding is downgraded but not as far.
    PossibleMirrorResign,
}

impl ResignArtifactConfidence {
    /// Stable token rendered into `Finding.extra` so downstream callers can
    /// pivot on the re-sign-artifact judgment without parsing the
    /// human-readable detail string. Stable tokens:
    /// `probably_apkmirror_resign` / `possible_mirror_resign`.
    pub fn as_token(self) -> &'static str {
        match self {
            Self::ProbablyApkmirrorResign => "probably_apkmirror_resign",
            Self::PossibleMirrorResign => "possible_mirror_resign",
        }
    }
}
