// SPDX-License-Identifier: BSD-3-Clause

//! fs-verity Merkle tree root computation for APK Signature Scheme v4.
//!
//! Implements the streaming hash-tree walk that the v4 `.idsig` sidecar's
//! `raw_root_hash` field is a commitment to. The algorithm is normatively
//! specified in Linux kernel `Documentation/filesystems/fsverity.rst` and
//! mirrored in the userspace `fsverity-utils` `compute_digest.c`.
//!
//! ## Algorithm
//!
//! Given an input stream of length `file_size`:
//!
//! 1. Split into `block_size`-byte data blocks (last block zero-padded).
//! 2. Leaf hash: `H(salt_padded || block)` for each data block.
//! 3. Internal node: concatenate up to `block_size / hash_size` child hashes
//!    into a `block_size`-byte buffer (last buffer zero-padded), then
//!    `H(salt_padded || buffer)`.
//! 4. Walk up until a single hash remains: that is the Merkle root.
//!
//! ## Salt padding rule (kernel `hash_algs.c::fsverity_prepare_hash_state`)
//!
//! The salt is zero-padded to the next multiple of the hash function's
//! compression-function block size (64 bytes for SHA-256) before being fed
//! as input prefix to every block hash. APK v4 specifies `salt = null`
//! today, in which case the prefix is omitted entirely.
//!
//! ## Edge cases (kernel `compute_digest.c::compute_root_hash`)
//!
//! - Empty input (`file_size == 0`): root = `[0u8; 32]` (short-circuit).
//! - Single-block input: root = the single leaf hash (no internal level).

use std::io::Read;

use sha2::{Digest, Sha256};

/// SHA-256 digest size in bytes.
const HASH_SIZE: usize = 32;

/// SHA-256 compression-function input block size in bytes.
const SHA256_BLOCK_BYTES: usize = 64;

/// Errors returned by [`compute_fsverity_merkle_root`].
///
/// These are internal errors of the streaming walker; they do not surface
/// directly as findings — callers translate them to `V4_*` findings or skip
/// the walk silently per the surrounding policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum V4MerkleError {
    /// `block_size` is zero, less than the hash size, or not a multiple of
    /// the hash size.
    InvalidBlockSize(usize),
    /// I/O error while reading the input stream. Carries the kind's display
    /// string so the type stays cheap to clone.
    Io(String),
    /// Arithmetic overflow during level promotion. Indicates a pathological
    /// input far beyond any realistic APK size.
    Overflow,
    /// Internal walker invariant violation. Indicates a bug in this module;
    /// should be unreachable on any input.
    Internal(&'static str),
}

impl std::fmt::Display for V4MerkleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidBlockSize(n) => write!(f, "v4 merkle: invalid block size {n}"),
            Self::Io(s) => write!(f, "v4 merkle: i/o error: {s}"),
            Self::Overflow => write!(f, "v4 merkle: arithmetic overflow"),
            Self::Internal(s) => write!(f, "v4 merkle: internal: {s}"),
        }
    }
}

impl std::error::Error for V4MerkleError {}

/// Compute the fs-verity Merkle root over a streaming reader.
///
/// Reads blocks of exactly `block_size` bytes from `reader`. The final block
/// is zero-padded to `block_size`. Each block hash is
/// `SHA-256(padded_salt || block)`; internal nodes use the same shape over
/// `block_size`-byte buffers of accumulated child hashes (zero-padded if
/// not full).
///
/// Memory bound: `O(levels × block_size)` = `O(log_{fanout} N × block_size)`.
/// For a 1 GiB APK with `block_size = 4096`: ~5 levels × 4 KiB ≈ 20 KiB.
///
/// # Errors
///
/// - [`V4MerkleError::InvalidBlockSize`] if `block_size == 0`, `< HASH_SIZE`,
///   or not a multiple of `HASH_SIZE`.
/// - [`V4MerkleError::Io`] on read failure.
/// - [`V4MerkleError::Overflow`] on `usize` arithmetic overflow (pathological
///   input).
pub fn compute_fsverity_merkle_root<R: Read>(
    mut reader: R,
    salt: &[u8],
    block_size: usize,
) -> Result<[u8; HASH_SIZE], V4MerkleError> {
    if block_size == 0 || block_size < HASH_SIZE {
        return Err(V4MerkleError::InvalidBlockSize(block_size));
    }
    // block_size must be a multiple of HASH_SIZE so an internal-node buffer
    // of accumulated child hashes can fill exactly to block_size.
    if block_size
        .checked_rem(HASH_SIZE)
        .ok_or(V4MerkleError::Internal("checked_rem"))?
        != 0
    {
        return Err(V4MerkleError::InvalidBlockSize(block_size));
    }

    let padded_salt = pad_salt(salt)?;

    // levels[i] = partial buffer at tree level i. Each entry holds 0..block_size
    // bytes. A 1 GiB APK needs ~5 levels.
    let mut levels: Vec<Vec<u8>> = Vec::new();

    let mut block_buf = vec![0u8; block_size];
    let mut total_bytes: u64 = 0;

    loop {
        let n = read_block_or_eof(&mut reader, &mut block_buf)?;
        if n == 0 {
            break;
        }
        let n_u64 = u64::try_from(n).map_err(|_e| V4MerkleError::Overflow)?;
        total_bytes = total_bytes
            .checked_add(n_u64)
            .ok_or(V4MerkleError::Overflow)?;
        // Zero-pad the partial last block per fs-verity spec.
        if n < block_size {
            let tail = block_buf
                .get_mut(n..)
                .ok_or(V4MerkleError::Internal("block tail slice"))?;
            tail.fill(0);
        }
        let leaf = hash_with_salt(&padded_salt, &block_buf);
        push_hash_at_level(&mut levels, 0, &leaf, &padded_salt, block_size)?;
    }

    // Empty file: per spec, root is all zeros.
    if total_bytes == 0 {
        return Ok([0u8; HASH_SIZE]);
    }

    finalize_levels(&mut levels, &padded_salt, block_size)
}

/// Pad the salt to the next multiple of [`SHA256_BLOCK_BYTES`]. An empty
/// salt remains empty (the `H(salt || data)` prefix is then omitted).
fn pad_salt(salt: &[u8]) -> Result<Vec<u8>, V4MerkleError> {
    if salt.is_empty() {
        return Ok(Vec::new());
    }
    let pad_len = salt
        .len()
        .div_ceil(SHA256_BLOCK_BYTES)
        .checked_mul(SHA256_BLOCK_BYTES)
        .ok_or(V4MerkleError::Overflow)?;
    let mut padded = vec![0u8; pad_len];
    let head = padded
        .get_mut(..salt.len())
        .ok_or(V4MerkleError::Internal("padded salt head"))?;
    head.copy_from_slice(salt);
    Ok(padded)
}

/// Compute `SHA-256(padded_salt || data)`. When `padded_salt` is empty the
/// prefix is omitted (matches kernel `hash_one_block` for unsalted trees).
fn hash_with_salt(padded_salt: &[u8], data: &[u8]) -> [u8; HASH_SIZE] {
    let mut h = Sha256::new();
    if !padded_salt.is_empty() {
        h.update(padded_salt);
    }
    h.update(data);
    h.finalize().into()
}

/// Read up to `buf.len()` bytes, returning the actual count read.
///
/// Handles short reads from the underlying reader (which may legally
/// return fewer than requested bytes per `Read::read`'s contract) by
/// looping until either the buffer fills or EOF is reached. `Interrupted`
/// errors are retried; all other I/O errors propagate.
fn read_block_or_eof<R: Read>(mut reader: R, buf: &mut [u8]) -> Result<usize, V4MerkleError> {
    let mut filled: usize = 0;
    while filled < buf.len() {
        let remaining = buf
            .get_mut(filled..)
            .ok_or(V4MerkleError::Internal("read remaining slice"))?;
        match reader.read(remaining) {
            Ok(0) => break,
            Ok(n) => {
                filled = filled.checked_add(n).ok_or(V4MerkleError::Overflow)?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(V4MerkleError::Io(e.to_string())),
        }
    }
    Ok(filled)
}

/// Push a single hash into `levels[target_level]`. If the level buffer fills
/// to `block_size`, hash it and recurse one level up.
fn push_hash_at_level(
    levels: &mut Vec<Vec<u8>>,
    target_level: usize,
    initial_hash: &[u8; HASH_SIZE],
    padded_salt: &[u8],
    block_size: usize,
) -> Result<(), V4MerkleError> {
    let mut level = target_level;
    let mut next_hash: [u8; HASH_SIZE] = *initial_hash;

    loop {
        while levels.len() <= level {
            levels.push(Vec::with_capacity(block_size));
        }
        let target = levels
            .get_mut(level)
            .ok_or(V4MerkleError::Internal("push level idx"))?;
        target.extend_from_slice(&next_hash);

        if target.len() < block_size {
            return Ok(());
        }
        if target.len() != block_size {
            return Err(V4MerkleError::Internal("level overshot block_size"));
        }
        next_hash = hash_with_salt(padded_salt, target.as_slice());
        target.clear();
        level = level
            .checked_add(1)
            .ok_or(V4MerkleError::Overflow)?;
    }
}

/// Drain partial levels bottom-up to produce the root.
///
/// Pre-condition: at least one level has non-empty content (caller checks
/// `total_bytes > 0`).
fn finalize_levels(
    levels: &mut Vec<Vec<u8>>,
    padded_salt: &[u8],
    block_size: usize,
) -> Result<[u8; HASH_SIZE], V4MerkleError> {
    loop {
        let lowest = levels
            .iter()
            .position(|buf| !buf.is_empty())
            .ok_or(V4MerkleError::Internal("no content during finalize"))?;
        let top_idx = levels
            .len()
            .checked_sub(1)
            .ok_or(V4MerkleError::Internal("empty levels stack"))?;

        let len = levels
            .get(lowest)
            .map(Vec::len)
            .ok_or(V4MerkleError::Internal("lowest level idx"))?;

        if lowest == top_idx && len == HASH_SIZE {
            let buf = levels
                .get(lowest)
                .ok_or(V4MerkleError::Internal("root level idx"))?;
            let head = buf
                .as_slice()
                .get(..HASH_SIZE)
                .ok_or(V4MerkleError::Internal("root slice"))?;
            let mut root = [0u8; HASH_SIZE];
            root.copy_from_slice(head);
            return Ok(root);
        }

        // Flush this level: zero-pad to block_size, hash, propagate one up.
        let target = levels
            .get_mut(lowest)
            .ok_or(V4MerkleError::Internal("flush level idx"))?;
        target.resize(block_size, 0);
        let digest = hash_with_salt(padded_salt, target.as_slice());
        target.clear();
        let next_level = lowest
            .checked_add(1)
            .ok_or(V4MerkleError::Overflow)?;
        push_hash_at_level(levels, next_level, &digest, padded_salt, block_size)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// fs-verity block size mandated by APK v4 (`log2_block_size = 12`).
    const APK_V4_BLOCK: usize = 4096;

    fn sha256(data: &[u8]) -> [u8; HASH_SIZE] {
        let mut h = Sha256::new();
        h.update(data);
        h.finalize().into()
    }

    /// Reference implementation: full-buffer Merkle root, allocates the
    /// entire tree in memory. Used to cross-check the streaming walker.
    fn reference_merkle_root(content: &[u8], padded_salt: &[u8], block_size: usize) -> [u8; 32] {
        if content.is_empty() {
            return [0u8; HASH_SIZE];
        }
        let hash_one = |data: &[u8]| -> [u8; HASH_SIZE] {
            let mut h = Sha256::new();
            if !padded_salt.is_empty() {
                h.update(padded_salt);
            }
            h.update(data);
            h.finalize().into()
        };
        // Build level 0 (leaf hashes).
        let mut padded_block = vec![0u8; block_size];
        let mut level: Vec<[u8; HASH_SIZE]> = Vec::new();
        let mut offset = 0;
        while offset < content.len() {
            let end = (offset + block_size).min(content.len());
            padded_block.fill(0);
            padded_block[..end - offset].copy_from_slice(&content[offset..end]);
            level.push(hash_one(&padded_block));
            offset += block_size;
        }
        // Walk up.
        let fanout = block_size / HASH_SIZE;
        while level.len() > 1 {
            let mut next: Vec<[u8; HASH_SIZE]> = Vec::new();
            let mut buf = vec![0u8; block_size];
            let mut idx = 0;
            while idx < level.len() {
                buf.fill(0);
                let count = (level.len() - idx).min(fanout);
                for j in 0..count {
                    buf[j * HASH_SIZE..(j + 1) * HASH_SIZE].copy_from_slice(&level[idx + j]);
                }
                next.push(hash_one(&buf));
                idx += count;
            }
            level = next;
        }
        level[0]
    }

    #[test]
    fn empty_file_root_is_zero() {
        let root = compute_fsverity_merkle_root(Cursor::new(&[]), &[], APK_V4_BLOCK).unwrap();
        assert_eq!(root, [0u8; HASH_SIZE], "empty file → 32 zero bytes per spec");
    }

    #[test]
    fn single_block_zero_filled_matches_sha256_of_zeros() {
        // File is one block of zeros. Per spec the last block is zero-padded
        // to block_size (no-op here since it's already full); root is the
        // single leaf hash with no salt.
        let content = vec![0u8; APK_V4_BLOCK];
        let root = compute_fsverity_merkle_root(Cursor::new(&content), &[], APK_V4_BLOCK).unwrap();
        let expected = sha256(&content);
        assert_eq!(root, expected, "single-block file root = leaf hash");
    }

    #[test]
    fn partial_block_zero_padded() {
        // 100-byte file → zero-padded to 4096 → leaf hash = SHA-256 of padded.
        let mut content = vec![0u8; APK_V4_BLOCK];
        for (i, b) in content.iter_mut().take(100).enumerate() {
            *b = u8::try_from(i % 256).unwrap();
        }
        let short_input = content[..100].to_vec();
        let root =
            compute_fsverity_merkle_root(Cursor::new(&short_input), &[], APK_V4_BLOCK).unwrap();
        let expected = sha256(&content);
        assert_eq!(root, expected, "partial last block zero-padded to 4096");
    }

    #[test]
    fn two_blocks_match_reference() {
        // 2 leaves → 1 internal node = root. Tests level promotion.
        let mut content = Vec::new();
        content.extend(std::iter::repeat_n(0xAAu8, APK_V4_BLOCK));
        content.extend(std::iter::repeat_n(0x55u8, APK_V4_BLOCK));
        let got = compute_fsverity_merkle_root(Cursor::new(&content), &[], APK_V4_BLOCK).unwrap();
        let want = reference_merkle_root(&content, &[], APK_V4_BLOCK);
        assert_eq!(got, want);
    }

    #[test]
    fn full_internal_node_match_reference() {
        // 128 leaves = 1 full internal node. Tests exact-fanout boundary.
        let content = vec![0x42u8; APK_V4_BLOCK * 128];
        let got = compute_fsverity_merkle_root(Cursor::new(&content), &[], APK_V4_BLOCK).unwrap();
        let want = reference_merkle_root(&content, &[], APK_V4_BLOCK);
        assert_eq!(got, want);
    }

    #[test]
    fn full_internal_node_plus_one_match_reference() {
        // 129 leaves → forces two-level tree (level 1 has 2 hashes).
        let content = vec![0x33u8; APK_V4_BLOCK * 129];
        let got = compute_fsverity_merkle_root(Cursor::new(&content), &[], APK_V4_BLOCK).unwrap();
        let want = reference_merkle_root(&content, &[], APK_V4_BLOCK);
        assert_eq!(got, want);
    }

    #[test]
    fn small_block_size_for_cheap_three_level_test() {
        // block_size = 64 (fanout = 2) lets us exercise a three-level tree
        // cheaply: 5 blocks of 64 = 320 bytes; tree depth = 3.
        let block_size = 64;
        let content: Vec<u8> = (0..(block_size * 5))
            .map(|i| u8::try_from(i % 256).unwrap())
            .collect();
        let got = compute_fsverity_merkle_root(Cursor::new(&content), &[], block_size).unwrap();
        let want = reference_merkle_root(&content, &[], block_size);
        assert_eq!(got, want);
    }

    #[test]
    fn salt_changes_root() {
        let content = vec![0u8; APK_V4_BLOCK * 2];
        let no_salt =
            compute_fsverity_merkle_root(Cursor::new(&content), &[], APK_V4_BLOCK).unwrap();
        let with_salt = compute_fsverity_merkle_root(
            Cursor::new(&content),
            &[0xAAu8; 8],
            APK_V4_BLOCK,
        )
        .unwrap();
        assert_ne!(
            no_salt, with_salt,
            "salt MUST influence root per fs-verity spec"
        );
    }

    #[test]
    fn salt_padded_to_64_bytes() {
        // A 1-byte salt and a 64-byte salt that share the same low byte produce
        // different roots iff the 1-byte salt is zero-padded to 64 bytes.
        let content = vec![0u8; APK_V4_BLOCK];
        let root_short =
            compute_fsverity_merkle_root(Cursor::new(&content), &[0x01u8], APK_V4_BLOCK).unwrap();
        // Reference manually constructs the padded salt: [0x01, 0x00, ..., 0x00] (64 B).
        let mut padded = vec![0u8; SHA256_BLOCK_BYTES];
        padded[0] = 0x01;
        let mut padded_block = vec![0u8; APK_V4_BLOCK];
        padded_block.copy_from_slice(&content);
        let mut h = Sha256::new();
        h.update(&padded);
        h.update(&padded_block);
        let expected_leaf: [u8; HASH_SIZE] = h.finalize().into();
        // Single block → leaf is the root.
        assert_eq!(root_short, expected_leaf);
    }

    #[test]
    fn invalid_block_size_rejected() {
        assert!(matches!(
            compute_fsverity_merkle_root(Cursor::new(b""), &[], 0),
            Err(V4MerkleError::InvalidBlockSize(0))
        ));
        assert!(matches!(
            compute_fsverity_merkle_root(Cursor::new(b""), &[], 16),
            Err(V4MerkleError::InvalidBlockSize(16))
        ));
        // 4097 is not a multiple of 32 (HASH_SIZE).
        assert!(matches!(
            compute_fsverity_merkle_root(Cursor::new(b""), &[], 4097),
            Err(V4MerkleError::InvalidBlockSize(4097))
        ));
    }

    #[test]
    fn known_vector_sha256_of_4096_zeros() {
        // Cross-check against an external reference. SHA-256 of 4096 zero
        // bytes is well-known:
        //   ad7facb2586fc6e966c004d7d1d16b024f5805ff7cb47c7a85dabd8b48892ca7
        let content = vec![0u8; APK_V4_BLOCK];
        let root = compute_fsverity_merkle_root(Cursor::new(&content), &[], APK_V4_BLOCK).unwrap();
        let expected: [u8; HASH_SIZE] = [
            0xad, 0x7f, 0xac, 0xb2, 0x58, 0x6f, 0xc6, 0xe9, 0x66, 0xc0, 0x04, 0xd7, 0xd1, 0xd1,
            0x6b, 0x02, 0x4f, 0x58, 0x05, 0xff, 0x7c, 0xb4, 0x7c, 0x7a, 0x85, 0xda, 0xbd, 0x8b,
            0x48, 0x89, 0x2c, 0xa7,
        ];
        assert_eq!(root, expected);
    }

    /// Reader that returns one byte at a time, simulating a fragmented
    /// stream. Tests that `read_block_or_eof` correctly aggregates short reads.
    struct OneByteReader<'a> {
        data: &'a [u8],
        pos: usize,
    }
    impl<'a> Read for OneByteReader<'a> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.pos >= self.data.len() || buf.is_empty() {
                return Ok(0);
            }
            buf[0] = self.data[self.pos];
            self.pos += 1;
            Ok(1)
        }
    }

    /// Env-gated large-input smoke. Confirms the streaming walker completes
    /// over an input large enough to exercise three full Merkle levels
    /// (128 × 128 = 16,384 leaves × 4 KiB = 64 MiB). Skipped unless
    /// `DROIDSAW_V4_LARGE_APK_TEST=1` is set in the environment, since
    /// 64 MiB allocation isn't appropriate for default `cargo test`.
    ///
    /// The structural memory bound (`O(levels × block_size)` ≈ 20 KiB
    /// for any input size, by construction) makes a strict RSS ceiling
    /// redundant; this test catches accidental O(N) buffering regressions
    /// via wall-clock budget instead — SHA-256 over 64 MiB with
    /// hardware acceleration runs in < 100 ms on Apple silicon, so any
    /// run over a few seconds indicates a non-streaming regression.
    #[test]
    fn large_input_smoke_env_gated() {
        if std::env::var("DROIDSAW_V4_LARGE_APK_TEST").as_deref() != Ok("1") {
            return;
        }
        let n_blocks = 128usize * 128; // 64 MiB exactly — fills two internal levels
        let content = vec![0xA5u8; n_blocks * APK_V4_BLOCK];
        let started = std::time::Instant::now();
        let root =
            compute_fsverity_merkle_root(Cursor::new(&content), &[], APK_V4_BLOCK).unwrap();
        let elapsed = started.elapsed();
        assert_ne!(root, [0u8; HASH_SIZE], "non-empty input must produce non-zero root");
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "Merkle walk over 64 MiB took {elapsed:?} — suspected O(N) buffering regression"
        );
    }

    #[test]
    fn short_reads_aggregated_correctly() {
        let content = vec![0x77u8; APK_V4_BLOCK * 3];
        let reader = OneByteReader { data: &content, pos: 0 };
        let got = compute_fsverity_merkle_root(reader, &[], APK_V4_BLOCK).unwrap();
        let want = reference_merkle_root(&content, &[], APK_V4_BLOCK);
        assert_eq!(got, want, "short reads must produce same root as bulk reads");
    }
}
