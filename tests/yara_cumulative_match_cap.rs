//! Unit tests for [`YaraMatchBudget`] and the cumulative-match-data cap
//! (P2 HIGH, defense-in-depth).
//!
//! The end-to-end path (synthesising an APK that triggers 16 MiB+ of
//! cumulative YARA match data) requires hand-crafted rule packs and is
//! left to the bench corpus's adversarial fixtures. These tests pin the
//! budget machinery directly: cap arithmetic, dedup of the overflow
//! Finding, and the Finding payload shape.

use droidsaw_apk::yara_scan::{
    MAX_YARA_CUMULATIVE_MATCH_BYTES, YARA_CUMULATIVE_MATCH_OVERFLOW, YaraMatchBudget,
};

#[test]
fn budget_accepts_up_to_cap() {
    let mut b = YaraMatchBudget::new();
    assert!(b.try_consume(1024));
    assert!(b.try_consume(MAX_YARA_CUMULATIVE_MATCH_BYTES - 1024));
    // Exactly at cap; next byte must reject.
    assert!(!b.try_consume(1));
    assert!(b.into_overflow_finding().is_none(), "no truncation recorded yet");
}

#[test]
fn budget_rejects_oversize_first_match() {
    let mut b = YaraMatchBudget::new();
    assert!(
        !b.try_consume(MAX_YARA_CUMULATIVE_MATCH_BYTES + 1),
        "single push over the cap must be rejected"
    );
    b.record_truncation();
    let f = b
        .into_overflow_finding()
        .expect("Finding must materialise after a recorded truncation");
    assert_eq!(f.id, YARA_CUMULATIVE_MATCH_OVERFLOW);
    assert!(f.detail.contains("1 match"), "detail must name the count");
    let extra = f.extra.as_deref().unwrap_or("");
    assert!(
        extra.contains(&format!("byte_cap={MAX_YARA_CUMULATIVE_MATCH_BYTES}")),
        "extra must carry the cap: {extra}"
    );
}

#[test]
fn budget_does_not_partially_consume_on_overshoot() {
    // A push that would cross the cap must not consume the
    // partial-fits portion; the next acceptable push must still see
    // headroom equal to whatever was previously committed.
    let mut b = YaraMatchBudget::new();
    assert!(b.try_consume(MAX_YARA_CUMULATIVE_MATCH_BYTES - 100));
    assert!(!b.try_consume(200), "partial overshoot must be all-or-nothing");
    // 100 bytes still available.
    assert!(b.try_consume(100));
    assert!(!b.try_consume(1));
}

#[test]
fn truncation_count_accumulates() {
    let mut b = YaraMatchBudget::new();
    assert!(b.try_consume(MAX_YARA_CUMULATIVE_MATCH_BYTES));
    for _ in 0..7 {
        assert!(!b.try_consume(1));
        b.record_truncation();
    }
    let f = b
        .into_overflow_finding()
        .expect("Finding must materialise");
    assert!(
        f.detail.contains("7 match"),
        "detail must report 7 truncations: {}",
        f.detail
    );
    let extra = f.extra.as_deref().unwrap_or("");
    assert!(extra.contains("matches_truncated=7"), "extra: {extra}");
}

#[test]
fn budget_with_zero_truncations_emits_no_finding() {
    let b = YaraMatchBudget::new();
    assert!(b.into_overflow_finding().is_none());
}
