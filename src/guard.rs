//! Amplification-defense and bounds-check guards for the APK parsers.
//!
//! Every parser site that reads a count from input and feeds it to
//! `Vec::with_capacity(n)` / `for _ in 0..n` / `vec![0; n]` is a DoS
//! vector if `n` is not cross-checked against the physical size of the
//! buffer. A one-byte `string_count = 0xFFFF_FFFF` in an AXML header is
//! enough to ask for ~24 GiB of `Vec<String>` before the per-entry loop
//! runs.
//!
//! Use [`droidsaw_common::guard::bound_count`] at the moment the count
//! is parsed, passing the minimum number of bytes one item consumes in
//! the serialized form (`stride`). The helper rejects inputs that claim
//! more items than the remaining input can physically hold; its error
//! shape is [`droidsaw_common::guard::CountExceeded`], which lifts into
//! [`crate::error::ApkError::QuotaExceeded`] via the `From` impl in
//! `src/error.rs` (or via explicit `.map_err()` at call sites that want
//! to tag a specific [`crate::error::ParseLayer`]).
//!
//! Use [`slice_at`] at every attacker-controlled `&data[pos..pos + n]`
//! read. It concentrates the `pos + n` arithmetic in a single audited
//! chokepoint, returning a borrowed sub-slice (not a fresh offset) so
//! call sites index into the returned slice rather than re-adding at
//! file scope. The two error shapes are tagged via [`ParseLayer`]:
//! overflow → [`ApkError::ArithmeticOverflow`], range-out-of-bounds →
//! [`ApkError::Truncated`].

use crate::error::{ApkError, ParseLayer};

/// Returns `&data[pos..pos + n]` or a typed [`ApkError`] tagged with
/// `layer` when `pos + n` overflows `usize` or the range exceeds
/// `data.len()`; callers must index into the returned slice instead of
/// recomputing `pos + n` at the call site, so raw parse-offset
/// arithmetic stays inside this chokepoint.
///
/// `context` is a static site-name (e.g. `"eocd.cdh_offset"`) that
/// surfaces in the [`ApkError::ArithmeticOverflow`] diagnostic.
#[inline]
pub fn slice_at<'a>(
    data: &'a [u8],
    pos: usize,
    n: usize,
    layer: ParseLayer,
    context: &'static str,
) -> Result<&'a [u8], ApkError> {
    let end = pos
        .checked_add(n)
        .ok_or(ApkError::ArithmeticOverflow { layer, context })?;
    // PROOF: `n: usize` → `u64`, `pos: usize` → `u64`, `data.len(): usize`
    // → `u64`: all are `usize` → `u64` widening, lossless on every target
    // droidsaw supports (32-bit usize fits in u64; 64-bit usize == u64).
    #[allow(clippy::as_conversions, reason = "PROOF: usize → u64 widening, lossless on all supported targets.")]
    {
        data.get(pos..end).ok_or_else(|| ApkError::Truncated {
            layer,
            need: n as u64,
            have: (data.len() as u64).saturating_sub(pos as u64),
            offset: pos as u64,
        })
    }
}

/// Default archive-wide decompressed-bytes ceiling. Selected to:
/// - Pass the largest legitimate APK in the wild (Android Auto
///   ≈ 1.5 GiB inflated across all entries).
/// - Reject 100 × 512-MiB-entry adversarial archives that would each
///   pass the per-entry [`crate::apk::MAX_ENTRY_BYTES`] = 512 MiB cap
///   but sum to ~50 GiB.
pub(crate) const MAX_ARCHIVE_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Archive-wide cumulative decompressed-bytes budget.
///
/// Pre-existing parse paths already cap each ZIP entry at
/// [`crate::apk::MAX_ENTRY_BYTES`] = 512 MiB via
/// `entry.by_ref().take(MAX_ENTRY_BYTES)`. The per-entry cap fails to
/// bound the archive total: an attacker with 32+ entries each
/// declaring just-under-512-MiB decompressed content consumes 16+ GiB
/// without tripping any per-entry guard — same shape as the
/// zip-bomb / archive-inflation class of bugs.
///
/// Each parse-loop site constructs a fresh `ArchiveByteBudget` at the
/// archive-walk entry and calls [`Self::consume`] after each
/// per-entry `read_to_end`. The first attempted consumption that
/// would drop `remaining` below zero returns `Err(QuotaExceeded)` with
/// the observed-vs-limit diagnostic so the parser halts before the
/// next entry decompresses.
#[derive(Debug, Clone)]
pub(crate) struct ArchiveByteBudget {
    remaining: u64,
    limit: u64,
}

impl ArchiveByteBudget {
    /// Construct a budget with `limit` total bytes available for the
    /// archive's decompressed content. Use [`MAX_ARCHIVE_BYTES`] for
    /// production-default sizing.
    pub(crate) fn new(limit: u64) -> Self {
        Self {
            remaining: limit,
            limit,
        }
    }

    /// Charge `n` bytes against the remaining budget. Returns
    /// `Err(QuotaExceeded)` when the consume would exceed `limit`;
    /// otherwise decrements `remaining` and returns `Ok(())`.
    pub(crate) fn consume(&mut self, n: u64) -> Result<(), ApkError> {
        let observed = self.limit.saturating_sub(self.remaining).saturating_add(n);
        if n > self.remaining {
            return Err(ApkError::QuotaExceeded {
                layer: ParseLayer::Zip,
                detail: std::borrow::Cow::Owned(format!(
                    "archive-wide decompressed-bytes budget exceeded: observed ≈ {observed} bytes after this entry, limit {limit}",
                    limit = self.limit,
                )),
            });
        }
        self.remaining = self.remaining.saturating_sub(n);
        Ok(())
    }

    /// Bytes consumed so far. Diagnostic accessor; not used in
    /// production parse paths.
    #[cfg(test)]
    pub(crate) fn consumed(&self) -> u64 {
        self.limit.saturating_sub(self.remaining)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // `bound_count` tests retired: canonical implementation + 9 unit
    // tests live in droidsaw-common @ `5edb93d`. The 5 apk-side tests
    // here (4 behavior + 1 saturating-mul edge) were structurally
    // redundant with common's coverage and are deleted per the
    // `common-hoist-bound-count-apk` migration.

    #[test]
    fn slice_at_happy_path_returns_bounded_subslice() {
        let data = b"abcdef";
        let out = slice_at(data, 1, 3, ParseLayer::Zip, "test").unwrap();
        assert_eq!(out, b"bcd");
        let whole = slice_at(data, 0, 6, ParseLayer::Zip, "test").unwrap();
        assert_eq!(whole, data);
        let empty_at_end = slice_at(data, 6, 0, ParseLayer::Zip, "test").unwrap();
        assert_eq!(empty_at_end, b"");
    }

    #[test]
    fn slice_at_rejects_checked_add_overflow_as_arithmetic_overflow() {
        let data = b"abcdef";
        let err = slice_at(data, usize::MAX, 1, ParseLayer::Arsc, "overflow-site")
            .expect_err("usize::MAX + 1 must overflow");
        match err {
            ApkError::ArithmeticOverflow { layer, context } => {
                assert!(matches!(layer, ParseLayer::Arsc));
                assert_eq!(context, "overflow-site");
            }
            other => panic!("expected ArithmeticOverflow, got {other:?}"),
        }
        let err2 = slice_at(data, 10, usize::MAX, ParseLayer::Arsc, "overflow-site")
            .expect_err("10 + usize::MAX must overflow");
        assert!(matches!(err2, ApkError::ArithmeticOverflow { .. }));
    }

    #[test]
    fn slice_at_rejects_out_of_range_as_truncated() {
        let data = b"abcdef";
        let err = slice_at(data, 3, 10, ParseLayer::AndroidXml, "truncation-site")
            .expect_err("pos + n > data.len() must report Truncated");
        match err {
            ApkError::Truncated {
                layer,
                need,
                have,
                offset,
            } => {
                assert!(matches!(layer, ParseLayer::AndroidXml));
                assert_eq!(need, 10);
                assert_eq!(have, 3);
                assert_eq!(offset, 3);
            }
            other => panic!("expected Truncated, got {other:?}"),
        }
    }

    #[test]
    fn slice_at_pos_past_end_is_truncated_even_for_zero_length_read() {
        let data = b"abcdef";
        let err = slice_at(data, 100, 0, ParseLayer::Elf, "pos-past-end")
            .expect_err("pos > data.len() rejects even zero-length reads");
        assert!(matches!(err, ApkError::Truncated { .. }));
    }

    #[test]
    fn slice_at_on_empty_data_rejects_any_nonzero_read() {
        let empty: &[u8] = &[];
        let ok = slice_at(empty, 0, 0, ParseLayer::Dex, "empty-zero").unwrap();
        assert_eq!(ok, b"");
        let err = slice_at(empty, 0, 1, ParseLayer::Dex, "empty-one")
            .expect_err("empty buffer rejects any nonzero read");
        assert!(matches!(
            err,
            ApkError::Truncated {
                need: 1,
                have: 0,
                ..
            }
        ));
    }

    #[test]
    fn archive_byte_budget_consume_within_limit() {
        let mut b = ArchiveByteBudget::new(1024);
        b.consume(512).unwrap();
        b.consume(512).unwrap();
        assert_eq!(b.consumed(), 1024);
    }

    #[test]
    fn archive_byte_budget_consume_at_limit_passes() {
        let mut b = ArchiveByteBudget::new(1024);
        b.consume(1024).expect("consuming exactly the limit must succeed");
        assert_eq!(b.consumed(), 1024);
    }

    #[test]
    fn archive_byte_budget_one_byte_over_rejects() {
        let mut b = ArchiveByteBudget::new(1024);
        b.consume(1000).unwrap();
        let err = b
            .consume(25)
            .expect_err("25 > 24 remaining — must reject as QuotaExceeded");
        match err {
            ApkError::QuotaExceeded { layer, detail } => {
                assert_eq!(layer, ParseLayer::Zip);
                assert!(detail.contains("archive-wide decompressed-bytes budget exceeded"));
                assert!(detail.contains("limit 1024"));
            }
            other => panic!("expected QuotaExceeded, got {other:?}"),
        }
        // Failed consume must not mutate remaining (otherwise the next
        // consume could spuriously succeed). Consumed stays at 1000.
        assert_eq!(b.consumed(), 1000);
    }

    #[test]
    fn archive_byte_budget_max_archive_bytes_is_2gib() {
        let b = ArchiveByteBudget::new(MAX_ARCHIVE_BYTES);
        assert_eq!(b.consumed(), 0);
        assert_eq!(MAX_ARCHIVE_BYTES, 2 * 1024 * 1024 * 1024);
    }
}
