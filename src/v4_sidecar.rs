//! APK Signature Scheme v4 (`.idsig` fs-verity sidecar) parser.
//!
//! Unlike v1/v2/v3 which live inside the APK, v4 signatures ship as an
//! external `.idsig` file alongside the APK. The format is defined by AOSP
//! in `frameworks/base/core/java/android/os/incremental/V4Signature.java`
//! and mirrored in `external/apksig/.../V4Signature.java`.
//!
//! ## File layout (all integers little-endian)
//!
//! ```text
//! u32  version                 (== 2)
//! u32  hashing_info_size
//! u8   hashing_info[hashing_info_size]
//! u32  signing_info_size
//! u8   signing_info[signing_info_size]
//! (optional merkle tree bytes follow)
//! ```
//!
//! ### `hashing_info` body
//!
//! ```text
//! u32  hash_algorithm           (1 = SHA-256)
//! u8   log2_block_size          (usually 12 → 4096 B blocks)
//! u32  salt_size; u8 salt[salt_size]
//! u32  raw_root_hash_size; u8 raw_root_hash[raw_root_hash_size]
//! ```
//!
//! ### `signing_info` body
//!
//! ```text
//! u32  apk_digest_size; u8 apk_digest[apk_digest_size]
//! u32  certificate_size; u8 certificate[certificate_size]
//! u32  additional_data_size; u8 additional_data[additional_data_size]
//! u32  public_key_size; u8 public_key[public_key_size]
//! u32  signature_algorithm_id
//! u32  signature_size; u8 signature[signature_size]
//! ```
//!
//! The `apk_digest` field re-states the v3 content digest for the
//! corresponding signature-algorithm-id, so callers can cross-check
//! whether the sidecar belongs to the APK without reconstructing the
//! fs-verity Merkle tree. Actual Merkle-root verification against APK
//! content is deferred (it requires a fs-verity SHA-256 tree walk over
//! 4096 B blocks and is much heavier than the digest cross-check).
#![allow(
    clippy::cast_possible_truncation,
    reason = "PROOF: APK Signature Scheme v4 sidecar (.idsig) binary-format parsing. Offsets/counts/lengths are read via bounds-checked `.get()` slices; cast back to usize/u32 is widening on 64-bit and bounded by the slice cap on 32-bit (which `.get()` re-checks)."
)]

#![allow(missing_docs, reason = "internal")]

#![allow(clippy::arithmetic_side_effects, reason = "`Reader::need(n)` pre-gates every `self.pos += n` advance via `self.pos.checked_add(n).map(|e| e > self.buf.len())` before the field-load is allowed to proceed, so each flagged `self.pos += n` expression is proven-by-construction — overflow is impossible at the advance site because `need` has already rejected the unsound cases. This is the preferred shape for a typed reader (bounds pre-gate + advance post-read); no scope-ratchet needed.")]

/// Parsed `.idsig` v4 signature sidecar.
#[derive(Debug, Clone)]
pub struct V4Signature {
    pub version: u32,
    pub hashing: HashingInfo,
    pub signing: SigningInfo,
}

#[derive(Debug, Clone)]
pub struct HashingInfo {
    pub hash_algorithm: u32,
    pub log2_block_size: u8,
    pub salt: Vec<u8>,
    pub raw_root_hash: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct SigningInfo {
    pub apk_digest: Vec<u8>,
    pub certificate: Vec<u8>,
    pub additional_data: Vec<u8>,
    pub public_key: Vec<u8>,
    pub signature_algorithm_id: u32,
    pub signature: Vec<u8>,
}

/// Cap on `.idsig` file size we'll accept (16 MB — real sidecars are
/// well under 1 MB; the Merkle tree tail is proportional to APK size
/// but we don't parse it).
pub const MAX_IDSIG_BYTES: u64 = 16 * 1024 * 1024;

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn need(&self, n: usize) -> Result<(), &'static str> {
        if self
            .pos
            .checked_add(n)
            .map(|e| e > self.buf.len())
            .unwrap_or(true)
        {
            Err("truncated")
        } else {
            Ok(())
        }
    }

    #[allow(
        clippy::indexing_slicing,
        reason = "self.need(4)? on the line above bounds-checks self.pos + 3 against self.buf.len()"
    )]
    fn read_u32(&mut self) -> Result<u32, &'static str> {
        self.need(4)?;
        let v = u32::from_le_bytes([
            self.buf[self.pos],
            self.buf[self.pos + 1],
            self.buf[self.pos + 2],
            self.buf[self.pos + 3],
        ]);
        self.pos += 4;
        Ok(v)
    }

    #[allow(
        clippy::indexing_slicing,
        reason = "self.need(1)? on the line above bounds-checks self.pos against self.buf.len()"
    )]
    fn read_u8(&mut self) -> Result<u8, &'static str> {
        self.need(1)?;
        let v = self.buf[self.pos];
        self.pos += 1;
        Ok(v)
    }

    /// Read a u32-length-prefixed byte slice. Thin wrapper over the
    /// canonical `droidsaw_common::encoding::read_lp` (proven by
    /// `droidsaw-common/proofs/read_lp.rs`); local cursor state is
    /// advanced past prefix + payload on success.
    fn read_lp(&mut self) -> Result<Vec<u8>, &'static str> {
        let (payload, consumed) = droidsaw_common::encoding::read_lp(self.buf, self.pos)
            .ok_or("length prefix overflows buffer")?;
        let payload = payload.to_vec();
        self.pos = self.pos.checked_add(consumed).ok_or("cursor advance overflow")?;
        Ok(payload)
    }
}

impl V4Signature {
    /// Parse a `.idsig` v4 signature from bytes. Accepts trailing Merkle
    /// tree data; only the signed-header portion is parsed.
    #[must_use = "parse result carries V4 signature data; check for errors"]
    pub fn parse(data: &[u8]) -> Result<Self, &'static str> {
        let mut c = Cursor::new(data);
        let version = c.read_u32()?;

        let hashing_bytes = c.read_lp()?;
        let signing_bytes = c.read_lp()?;

        let hashing = Self::parse_hashing_info(&hashing_bytes)?;
        let signing = Self::parse_signing_info(&signing_bytes)?;

        Ok(V4Signature {
            version,
            hashing,
            signing,
        })
    }

    fn parse_hashing_info(bytes: &[u8]) -> Result<HashingInfo, &'static str> {
        let mut c = Cursor::new(bytes);
        let hash_algorithm = c.read_u32()?;
        let log2_block_size = c.read_u8()?;
        let salt = c.read_lp()?;
        let raw_root_hash = c.read_lp()?;
        Ok(HashingInfo {
            hash_algorithm,
            log2_block_size,
            salt,
            raw_root_hash,
        })
    }

    fn parse_signing_info(bytes: &[u8]) -> Result<SigningInfo, &'static str> {
        let mut c = Cursor::new(bytes);
        let apk_digest = c.read_lp()?;
        let certificate = c.read_lp()?;
        let additional_data = c.read_lp()?;
        let public_key = c.read_lp()?;
        let signature_algorithm_id = c.read_u32()?;
        let signature = c.read_lp()?;
        Ok(SigningInfo {
            apk_digest,
            certificate,
            additional_data,
            public_key,
            signature_algorithm_id,
            signature,
        })
    }

    /// Human-readable hash algorithm name. The incremental V4 format
    /// currently only standardizes SHA-256 (`1`); any other value is
    /// reported verbatim for operator visibility.
    pub fn hash_algorithm_name(&self) -> String {
        match self.hashing.hash_algorithm {
            1 => "SHA-256".to_string(),
            other => format!("unknown({other:#x})"),
        }
    }

    /// Reconstruct the canonical AOSP `V4DataForSigning` byte blob that the
    /// v4 sidecar's `signature` field is a signature over.
    ///
    /// Mirrors `V4Signature.getSignedData()` from `external/apksig` (AOSP).
    /// Layout (all integers little-endian):
    ///
    /// ```text
    /// u32  total_size               (= byte length of this entire struct
    ///                                  including the total_size u32 itself)
    /// u64  file_size                (APK content length in bytes — caller
    ///                                  provides; not in sidecar)
    /// u32  hash_algorithm
    /// u8   log2_block_size
    /// LP   salt
    /// LP   raw_root_hash
    /// LP   apk_digest
    /// LP   certificate
    /// LP   additional_data
    /// ```
    ///
    /// `LP` = `u32 LE length` followed by `length` bytes. `file_size` is
    /// the APK content length — it is NOT stored in the parsed
    /// `V4Signature`, so the caller (typically the v4 verify path with
    /// `apk_content.len() as u64` in hand) provides it.
    ///
    /// # Errors
    ///
    /// Returns [`SignedDataBuildError`] if any field length exceeds
    /// `u32::MAX` or if the total reconstructed size exceeds `u32::MAX`
    /// (both pathological — real APK v4 sidecars cap field sizes well
    /// under any 32-bit boundary).
    pub fn build_signed_data(&self, file_size: u64) -> Result<Vec<u8>, SignedDataBuildError> {
        // Build the body first (everything after total_size), then prepend
        // the self-including total_size u32.
        let mut body: Vec<u8> = Vec::with_capacity(estimate_signed_data_body_size(self));
        body.extend_from_slice(&file_size.to_le_bytes());
        body.extend_from_slice(&self.hashing.hash_algorithm.to_le_bytes());
        body.push(self.hashing.log2_block_size);
        append_length_prefixed(&mut body, &self.hashing.salt)?;
        append_length_prefixed(&mut body, &self.hashing.raw_root_hash)?;
        append_length_prefixed(&mut body, &self.signing.apk_digest)?;
        append_length_prefixed(&mut body, &self.signing.certificate)?;
        append_length_prefixed(&mut body, &self.signing.additional_data)?;

        let total = body
            .len()
            .checked_add(4)
            .ok_or(SignedDataBuildError::Overflow)?;
        let total_u32 = u32::try_from(total).map_err(|_e| SignedDataBuildError::Overflow)?;

        let mut out: Vec<u8> = Vec::with_capacity(total);
        out.extend_from_slice(&total_u32.to_le_bytes());
        out.extend_from_slice(&body);
        Ok(out)
    }
}

/// Errors from [`V4Signature::build_signed_data`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignedDataBuildError {
    /// A field length or total length exceeds `u32::MAX`. Pathological;
    /// real `.idsig` field sizes are bounded by AOSP `MAX_SIGNING_INFOS_SIZE`
    /// = 7168 bytes.
    Overflow,
    /// A single length-prefixed field exceeds [`MAX_LP_FIELD_BYTES`].
    /// Defense-in-depth: today the upstream `.idsig` cap at
    /// [`MAX_IDSIG_BYTES`] already prevents oversized fields from reaching
    /// this function, but a future caller invoking `build_signed_data`
    /// outside the standard sidecar pipeline gets a typed error rather
    /// than a giant `Vec` allocation.
    FieldTooLarge(usize),
}

impl std::fmt::Display for SignedDataBuildError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Overflow => write!(f, "v4 signed_data: field length overflows u32"),
            Self::FieldTooLarge(n) => write!(
                f,
                "v4 signed_data: LP field length {n} exceeds {MAX_LP_FIELD_BYTES} byte cap"
            ),
        }
    }
}

impl std::error::Error for SignedDataBuildError {}

/// Defense-in-depth cap on a single length-prefixed field in `signed_data`.
/// AOSP `MAX_SIGNING_INFOS_SIZE` is 7168 bytes for the whole signing_info
/// block; 64 KiB per field is a comfortable upper bound that still catches
/// pathological field lengths a future caller might pass.
const MAX_LP_FIELD_BYTES: usize = 64 * 1024;

/// Append a u32-LE length prefix followed by `data` bytes.
fn append_length_prefixed(out: &mut Vec<u8>, data: &[u8]) -> Result<(), SignedDataBuildError> {
    if data.len() > MAX_LP_FIELD_BYTES {
        return Err(SignedDataBuildError::FieldTooLarge(data.len()));
    }
    let len = u32::try_from(data.len()).map_err(|_e| SignedDataBuildError::Overflow)?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(data);
    Ok(())
}

/// Estimate the body byte count for capacity-hinting. Saturating; an
/// overestimate is harmless (Vec just reserves a bit more).
fn estimate_signed_data_body_size(sig: &V4Signature) -> usize {
    // u64 file_size + u32 hash_algorithm + u8 log2_block_size = 13
    // + 5 length-prefixed fields × (4 byte prefix + data)
    let lp_overhead = 5usize.saturating_mul(4);
    let payload = sig
        .hashing
        .salt
        .len()
        .saturating_add(sig.hashing.raw_root_hash.len())
        .saturating_add(sig.signing.apk_digest.len())
        .saturating_add(sig.signing.certificate.len())
        .saturating_add(sig.signing.additional_data.len());
    13usize.saturating_add(lp_overhead).saturating_add(payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lp(bytes: &[u8]) -> Vec<u8> {
        let mut out = (bytes.len() as u32).to_le_bytes().to_vec();
        out.extend_from_slice(bytes);
        out
    }

    fn synth_idsig(apk_digest: &[u8], hash_algo: u32) -> Vec<u8> {
        let mut hashing = Vec::new();
        hashing.extend_from_slice(&hash_algo.to_le_bytes());
        hashing.push(12); // log2(4096)
        hashing.extend_from_slice(&lp(&[0xAA; 8])); // salt
        hashing.extend_from_slice(&lp(&[0xBB; 32])); // root hash

        let mut signing = Vec::new();
        signing.extend_from_slice(&lp(apk_digest));
        signing.extend_from_slice(&lp(&[0xCC; 64])); // fake cert DER
        signing.extend_from_slice(&lp(&[])); // additional_data
        signing.extend_from_slice(&lp(&[0xDD; 91])); // fake SPKI
        signing.extend_from_slice(&0x0103u32.to_le_bytes()); // RSASSA-PKCS1-v1_5 w/ SHA-256
        signing.extend_from_slice(&lp(&[0xEE; 256])); // fake RSA-2048 sig

        let mut out = Vec::new();
        out.extend_from_slice(&2u32.to_le_bytes()); // version
        out.extend_from_slice(&lp(&hashing));
        out.extend_from_slice(&lp(&signing));
        out
    }

    #[test]
    fn parses_synthetic_idsig_round_trip() {
        let apk_digest = [0x12u8; 32];
        let raw = synth_idsig(&apk_digest, 1);
        let sig = V4Signature::parse(&raw).expect("parse");
        assert_eq!(sig.version, 2);
        assert_eq!(sig.hashing.hash_algorithm, 1);
        assert_eq!(sig.hashing.log2_block_size, 12);
        assert_eq!(sig.hashing.salt, vec![0xAA; 8]);
        assert_eq!(sig.hashing.raw_root_hash, vec![0xBB; 32]);
        assert_eq!(sig.signing.apk_digest, apk_digest.to_vec());
        assert_eq!(sig.signing.signature_algorithm_id, 0x0103);
        assert_eq!(sig.signing.signature, vec![0xEE; 256]);
        assert_eq!(sig.hash_algorithm_name(), "SHA-256");
    }

    #[test]
    fn truncated_header_errors_cleanly() {
        let raw = synth_idsig(&[0; 32], 1);
        for cut in [0, 1, 3, 7, raw.len() - 10] {
            assert!(V4Signature::parse(&raw[..cut]).is_err(), "cut at {cut}");
        }
    }

    #[test]
    fn unknown_hash_algo_surfaced() {
        let raw = synth_idsig(&[0; 32], 0xFF);
        let sig = V4Signature::parse(&raw).expect("parse");
        assert_eq!(sig.hash_algorithm_name(), "unknown(0xff)");
    }

    #[test]
    fn tolerates_trailing_merkle_tree_bytes() {
        let mut raw = synth_idsig(&[0x99; 32], 1);
        raw.extend_from_slice(&[0u8; 8192]); // fake Merkle tree tail
        let sig = V4Signature::parse(&raw).expect("parse");
        assert_eq!(sig.signing.apk_digest, vec![0x99; 32]);
    }

    #[test]
    fn signed_data_layout_matches_aosp_spec() {
        // Reproduce AOSP V4Signature.getSignedData() byte-for-byte:
        //   u32 total_size | u64 file_size | u32 hash_algorithm |
        //   u8 log2_block_size | LP(salt) | LP(raw_root_hash) |
        //   LP(apk_digest) | LP(certificate) | LP(additional_data)
        let raw = synth_idsig(&[0x12; 32], 1);
        let sig = V4Signature::parse(&raw).expect("parse");
        let file_size: u64 = 0xDEAD_BEEF_CAFE;
        let blob = sig.build_signed_data(file_size).expect("build");

        // Hand-assemble the expected blob to cross-check.
        let mut body = Vec::new();
        body.extend_from_slice(&file_size.to_le_bytes());
        body.extend_from_slice(&1u32.to_le_bytes()); // hash_algorithm
        body.push(12); // log2_block_size
        body.extend_from_slice(&lp(&[0xAA; 8])); // salt
        body.extend_from_slice(&lp(&[0xBB; 32])); // raw_root_hash
        body.extend_from_slice(&lp(&[0x12; 32])); // apk_digest
        body.extend_from_slice(&lp(&[0xCC; 64])); // certificate
        body.extend_from_slice(&lp(&[])); // additional_data
        let total = u32::try_from(body.len() + 4).unwrap();
        let mut expected = Vec::new();
        expected.extend_from_slice(&total.to_le_bytes());
        expected.extend_from_slice(&body);

        assert_eq!(
            blob, expected,
            "signed_data must match AOSP getSignedData byte-for-byte"
        );
    }

    #[test]
    fn signed_data_total_size_is_self_inclusive() {
        // The leading u32 must equal blob.len() exactly (self-inclusive).
        let raw = synth_idsig(&[0xAB; 32], 1);
        let sig = V4Signature::parse(&raw).expect("parse");
        let blob = sig.build_signed_data(4096).expect("build");
        let prefix: [u8; 4] = blob[..4].try_into().unwrap();
        let total_size = u32::from_le_bytes(prefix);
        assert_eq!(
            total_size as usize,
            blob.len(),
            "total_size header must include itself"
        );
    }

    #[test]
    fn signed_data_file_size_position_is_offset_4() {
        // After the u32 total_size, the next 8 bytes are file_size (u64 LE).
        let raw = synth_idsig(&[0xAB; 32], 1);
        let sig = V4Signature::parse(&raw).expect("parse");
        let file_size: u64 = 0x0011_2233_4455_6677;
        let blob = sig.build_signed_data(file_size).expect("build");
        let fs_bytes: [u8; 8] = blob[4..12].try_into().unwrap();
        assert_eq!(u64::from_le_bytes(fs_bytes), file_size);
    }
}
