//! Well-known OIDs as typed `ObjectIdentifier` constants and the
//! algorithm-name lookup helpers that resolve them to human-readable
//! strings. Matching by value (not by stringified form) hardens against
//! `to_string` format drift in future `der`/`x509-cert` upgrades and
//! makes these tables testable against Wycheproof fixtures.

use der::oid::ObjectIdentifier;


pub(super) const OID_RSA_MD2: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.2");
pub(super) const OID_RSA_MD5: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.4");
pub(super) const OID_RSA_SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.5");
pub(super) const OID_RSA_SHA224: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.14");
pub(super) const OID_RSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
pub(super) const OID_RSA_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.12");
pub(super) const OID_RSA_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.13");
pub(super) const OID_DSA_SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10040.4.3");
pub(super) const OID_DSA_SHA224: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.1");
pub(super) const OID_DSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.2");
pub(super) const OID_ECDSA_SHA224: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.1");
pub(super) const OID_ECDSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
pub(super) const OID_ECDSA_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
pub(super) const OID_ECDSA_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.4");

pub(super) const SIG_ALGORITHM_TABLE: &[(ObjectIdentifier, &str)] = &[
    (OID_RSA_MD2, "MD2 with RSA"),
    (OID_RSA_MD5, "MD5 with RSA"),
    (OID_RSA_SHA1, "SHA-1 with RSA"),
    (OID_RSA_SHA224, "SHA-224 with RSA"),
    (OID_RSA_SHA256, "SHA-256 with RSA"),
    (OID_RSA_SHA384, "SHA-384 with RSA"),
    (OID_RSA_SHA512, "SHA-512 with RSA"),
    (OID_DSA_SHA1, "DSA with SHA-1"),
    (OID_DSA_SHA224, "DSA with SHA-224"),
    (OID_DSA_SHA256, "DSA with SHA-256"),
    (OID_ECDSA_SHA224, "ECDSA with SHA-224"),
    (OID_ECDSA_SHA256, "ECDSA with SHA-256"),
    (OID_ECDSA_SHA384, "ECDSA with SHA-384"),
    (OID_ECDSA_SHA512, "ECDSA with SHA-512"),
    // SignerInfo legacy forms — JAR signing convention puts the bare
    // key-encryption OID (rsaEncryption) or the bare key-type OID
    // (id-ecPublicKey, id-dsa) in `signatureAlgorithm`, with the actual
    // digest specified separately by `digestAlgorithm`. These entries
    // give human-readable labels for the audit-finding triage path.
    (OID_KEY_RSA, "rsaEncryption"),
    (OID_KEY_EC, "ECDSA"),
    (OID_KEY_DSA, "DSA"),
];

pub(super) fn sig_algorithm_name(oid: &ObjectIdentifier) -> String {
    SIG_ALGORITHM_TABLE
        .iter()
        .find(|(o, _)| o == oid)
        .map(|(_, name)| (*name).to_string())
        .unwrap_or_else(|| oid.to_string())
}

pub(super) const OID_DIGEST_MD2: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.2.2");
pub(super) const OID_DIGEST_MD5: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.2.5");
pub(super) const OID_DIGEST_SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.14.3.2.26");
pub(super) const OID_DIGEST_SHA224: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.4");
pub(super) const OID_DIGEST_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
pub(super) const OID_DIGEST_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.2");
pub(super) const OID_DIGEST_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.3");

pub(super) const DIGEST_ALGORITHM_TABLE: &[(ObjectIdentifier, &str)] = &[
    (OID_DIGEST_MD2, "MD2"),
    (OID_DIGEST_MD5, "MD5"),
    (OID_DIGEST_SHA1, "SHA-1"),
    (OID_DIGEST_SHA224, "SHA-224"),
    (OID_DIGEST_SHA256, "SHA-256"),
    (OID_DIGEST_SHA384, "SHA-384"),
    (OID_DIGEST_SHA512, "SHA-512"),
];

pub(super) fn digest_algorithm_name(oid: &ObjectIdentifier) -> String {
    DIGEST_ALGORITHM_TABLE
        .iter()
        .find(|(o, _)| o == oid)
        .map(|(_, name)| (*name).to_string())
        .unwrap_or_else(|| oid.to_string())
}

pub(super) const OID_CURVE_P192: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.1");
pub(super) const OID_CURVE_P256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
pub(super) const OID_CURVE_P384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
pub(super) const OID_CURVE_P521: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.35");
pub(super) const OID_CURVE_SECP256K1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.10");
pub(super) const OID_CURVE_P192V2: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.2");
pub(super) const OID_CURVE_P192V3: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.3");

pub(super) const EC_CURVE_TABLE: &[(ObjectIdentifier, &str)] = &[
    (OID_CURVE_P192, "P-192"),
    (OID_CURVE_P256, "P-256"),
    (OID_CURVE_P384, "P-384"),
    (OID_CURVE_P521, "P-521"),
    (OID_CURVE_SECP256K1, "secp256k1"),
    (OID_CURVE_P192V2, "P-192v2"),
    (OID_CURVE_P192V3, "P-192v3"),
];

pub(super) fn ec_curve_name(oid: &ObjectIdentifier) -> &'static str {
    EC_CURVE_TABLE
        .iter()
        .find(|(o, _)| o == oid)
        .map(|(_, name)| *name)
        .unwrap_or("unknown")
}

pub(super) const OID_KEY_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
pub(super) const OID_KEY_EC: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
pub(super) const OID_KEY_ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");
/// DSA public-key OID per RFC 3279 §2.3.2 (id-dsa).
/// Matches `dsa::OID` (the dsa crate exports the same value as a const) but
/// we declare it here to keep the key-algorithm catalogue self-contained
/// and consistent with the RSA/EC/Ed25519 declarations.
pub(super) const OID_KEY_DSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10040.4.1");

pub(super) const KEY_ALGORITHM_TABLE: &[(ObjectIdentifier, &str)] = &[
    (OID_KEY_RSA, "RSA"),
    (OID_KEY_EC, "EC"),
    (OID_KEY_ED25519, "Ed25519"),
    (OID_KEY_DSA, "DSA"),
];

pub(super) fn key_algorithm_name(oid: &ObjectIdentifier) -> &'static str {
    KEY_ALGORITHM_TABLE
        .iter()
        .find(|(o, _)| o == oid)
        .map(|(_, name)| *name)
        .unwrap_or("unknown")
}
