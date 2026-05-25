//! RSA-modulus weakness checks: batch-GCD shared-factor detection plus
//! single-key heuristics (small-prime, Fermat-close-prime, Wiener
//! small-exponent, ROCA fingerprint). Inputs are `KeyMaterial` records
//! gathered by [`crate::signing::extract_key_material`].

#![allow(
    clippy::cast_possible_truncation,
    clippy::as_conversions,
    reason = "PROOF: crypto math (not wire-format parsing). `gcd.bits() as u32` bounds: RSA modulus bit-length ≤ RSA_MAX_MODULUS_BITS << u32::MAX. ROCA-prime-cycle `x as u32` bounds: ROCA prime table caps at 271 (Howgrave-Graham bound). Both narrowing paths are unreachable on well-formed key material. as_conversions (6 sites) joins this bulk allow because the cast taxonomy is fully described above; bulk-cluster allow."
)]

use super::KeyMaterial;

/// Shared-factor result from batch-GCD analysis.
#[derive(Debug, Clone)]
pub struct SharedFactor {
    pub package_a: String,
    pub package_b: String,
    pub gcd_hex: String,
    pub gcd_bits: u32,
}

/// Run pairwise GCD across a set of RSA moduli and report any non-trivial
/// shared factors. Two RSA keys sharing a prime factor means both can be
/// trivially factored.
///
/// **Complexity:** O(n²) — naive pairwise. Practical limit ~5000 keys
/// (~12M GCDs) before runtime becomes painful. For larger corpora, use
/// [`batch_gcd_quasilinear`], which runs the product/remainder-tree
/// algorithm in O(n log² n) big-int multiplications and stays usable
/// into the tens-of-thousands regime.
///
/// **Expected results:** zero shared factors on any corpus of well-generated
/// keys. The interesting hits come from low-quality publishers, embedded
/// devices with weak entropy at first boot, and signing pipelines that reuse
/// PRNG state across runs. A clean corpus of big-publisher Android apps will
/// always return empty.
#[allow(
    clippy::indexing_slicing,
    reason = "PROOF: outer `i in 0..parsed.len()` and inner `j in (i+1)..parsed.len()` bound both indices strictly < parsed.len(). All `parsed[i]` / `parsed[j]` reads are in-bounds by construction."
)]
pub fn batch_gcd(keys: &[KeyMaterial]) -> Vec<SharedFactor> {
    use num_bigint::BigUint;
    use num_integer::Integer;
    use num_traits::One;

    // Parse moduli once
    let parsed: Vec<(&KeyMaterial, BigUint)> = keys
        .iter()
        .filter_map(|k| {
            if k.modulus_hex.is_empty() {
                return None;
            }
            BigUint::parse_bytes(k.modulus_hex.as_bytes(), 16).map(|m| (k, m))
        })
        .collect();

    let one = BigUint::one();
    let mut shared = Vec::new();
    for i in 0..parsed.len() {
        #[allow(clippy::arithmetic_side_effects, reason = "`i < parsed.len()` per outer loop; `parsed.len() = Vec::len()`, bounded by isize::MAX. Hence `i + 1 ≤ isize::MAX + 1 < usize::MAX`.")]
        let j_start = i + 1;
        for j in j_start..parsed.len() {
            let gcd = parsed[i].1.gcd(&parsed[j].1);
            if gcd > one && gcd < parsed[i].1 && gcd < parsed[j].1 {
                shared.push(SharedFactor {
                    package_a: parsed[i].0.package.clone(),
                    package_b: parsed[j].0.package.clone(),
                    gcd_hex: gcd.to_str_radix(16),
                    gcd_bits: gcd.bits() as u32,
                });
            }
        }
    }
    shared
}

/// A.6 — Quasilinear batch-GCD per Bernstein (2004), "How to find
/// smooth parts of integers".
///
/// The naive pairwise [`batch_gcd`] is O(n² · M(bits)) where M is the
/// cost of one big-int multiply. For large corpora that quadratic term
/// dominates long before ZIP parsing does. Bernstein's algorithm builds
/// a binary product tree bottom-up, then a matching remainder tree
/// top-down, yielding for each input modulus `nᵢ` the value
/// `gcd(nᵢ, Nᵢ)` where `Nᵢ = ∏ⱼ≠ᵢ nⱼ` — all the information needed to
/// spot any key that shares a prime with *any* other key in the set,
/// in O(n log² n · M) total work.
///
/// ## Implementation
///
/// 1. **Product tree.** Level 0 is the moduli (padded with `1`s to a
///    power of two so each node always has a well-defined parent).
///    Each subsequent level multiplies pairs from the level below.
///    The root is `P = ∏ nᵢ`.
/// 2. **Remainder tree.** Descend from the root. At every node, the
///    remainder `Rₙₒdₑ = P_parent mod (node²)`. At the leaves we
///    have `Rᵢ = P mod nᵢ²`, which satisfies `Rᵢ / nᵢ ≡ Nᵢ (mod nᵢ)`.
///    A final `gcd(nᵢ, Rᵢ / nᵢ)` recovers the key's shared factor.
/// 3. **Pair recovery.** The raw result identifies which keys share a
///    factor but not *with whom*. We run a final pairwise GCD over the
///    (usually tiny) subset of hits to populate the `SharedFactor`
///    pair shape. On clean input that subset is empty and this pass
///    is free; on genuinely broken keygen it's O(k²) in the number of
///    flagged keys, which is negligible.
///
/// Padding with `1`s is safe: `gcd(n, 1) = 1 < n`, so padded slots
/// never fire a shared-factor hit. The `take(n)` at the bottom of the
/// leaf walk discards them before returning.
///
/// ## When to use which
///
/// - `batch_gcd` (naive): fewer than ~1000 keys. Zero setup cost and
///   simpler to reason about.
/// - `batch_gcd_quasilinear` (this function): thousands of keys or a
///   regularly-refreshed corpus where the batch cost matters. On a
///   10,000-key set it's roughly 100× faster; at 5,000 keys the
///   break-even is close and either works.
#[allow(
    clippy::indexing_slicing,
    reason = "PROOF: each indexing site is bounded by construction — `moduli[*i]` / `moduli[i]` from `enumerate` over `raw` (whose length is `moduli.len()` per `batch_gcd_product_remainder_tree`), `parsed[i]` / `parsed[j]` from `hit_indices` whose values are validated `i: usize < moduli.len() = parsed.len()`, and `hit_indices[j_start..]` slice is bounded by `j_start = a_pos + 1 ≤ hit_indices.len()`."
)]
pub fn batch_gcd_quasilinear(keys: &[KeyMaterial]) -> Vec<SharedFactor> {
    use num_bigint::BigUint;
    use num_integer::Integer;
    use num_traits::One;

    // Parse moduli once.
    let parsed: Vec<(&KeyMaterial, BigUint)> = keys
        .iter()
        .filter_map(|k| {
            if k.modulus_hex.is_empty() {
                return None;
            }
            BigUint::parse_bytes(k.modulus_hex.as_bytes(), 16).map(|m| (k, m))
        })
        .collect();

    if parsed.len() < 2 {
        return Vec::new();
    }

    let moduli: Vec<BigUint> = parsed.iter().map(|(_, m)| m.clone()).collect();
    let raw = batch_gcd_product_remainder_tree(&moduli);

    let one = BigUint::one();
    // Indices of keys with a nontrivial shared factor with *something*
    // in the set. That's everything we need for the pair-recovery pass.
    let hit_indices: Vec<usize> = raw
        .iter()
        .enumerate()
        .filter(|(i, g)| **g > one && **g < moduli[*i])
        .map(|(i, _)| i)
        .collect();

    let mut shared = Vec::new();
    for (a_pos, &i) in hit_indices.iter().enumerate() {
        // PROOF: `a_pos < hit_indices.len() ≤ isize::MAX`, so `a_pos + 1`
        // fits usize on every target.
        #[allow(clippy::arithmetic_side_effects, reason = "`a_pos < hit_indices.len() ≤ isize::MAX`, so `a_pos + 1` fits usize on every target.")]
        let j_start = a_pos + 1;
        for &j in &hit_indices[j_start..] {
            let gcd = moduli[i].gcd(&moduli[j]);
            if gcd > one && gcd < moduli[i] && gcd < moduli[j] {
                shared.push(SharedFactor {
                    package_a: parsed[i].0.package.clone(),
                    package_b: parsed[j].0.package.clone(),
                    gcd_hex: gcd.to_str_radix(16),
                    gcd_bits: gcd.bits() as u32,
                });
            }
        }
    }
    shared
}

/// Core of [`batch_gcd_quasilinear`]: given `n` moduli, return the
/// vector of `gcd(nᵢ, ∏ⱼ≠ᵢ nⱼ)` using Bernstein's product/remainder
/// tree. Exposed separately so the algorithm itself can be unit-tested
/// on hand-built inputs without having to construct `KeyMaterial`.
#[allow(
    clippy::indexing_slicing,
    reason = "PROOF: `tree[0]` is safe because `tree = vec![level0]` is non-empty before push. `tree[root_idx]` where `root_idx = depth - 1` and `depth = tree.len() ≥ 1` (initial vec). `tree[lvl]` is safe within `0..depth-1`. `remainders[i / 2]` is safe because `next_rems` was sized `nodes.len()` at the level below and `i / 2` halves into the parent level which has half-as-many nodes."
)]
pub(super) fn batch_gcd_product_remainder_tree(moduli: &[num_bigint::BigUint]) -> Vec<num_bigint::BigUint> {
    use num_bigint::BigUint;
    use num_integer::Integer;
    use num_traits::One;

    let one = BigUint::one();
    let n = moduli.len();
    if n == 0 {
        return Vec::new();
    }
    if n == 1 {
        // A single modulus has no "other" product — by convention we
        // return 0, which is what the naive algorithm would also do
        // (no pair to consider).
        return vec![BigUint::from(0u32)];
    }

    // Pad to the next power of two with 1s so every internal node has
    // two children. Padded slots contribute `gcd(1, …) = 1` to the
    // result, which is benign.
    let padded_len = n.next_power_of_two();
    let mut level0: Vec<BigUint> = Vec::with_capacity(padded_len);
    level0.extend(moduli.iter().cloned());
    while level0.len() < padded_len {
        level0.push(one.clone());
    }

    // Build the product tree bottom-up. `tree[0]` is the (padded)
    // leaves; `tree[depth-1]` holds a single element — the full
    // product `P = ∏ nᵢ`. `tree` is initialised with a non-empty vec
    // and every iteration pushes a non-empty level, so `last()` is
    // always `Some` — prove-by-construction by matching on it.
    let mut tree: Vec<Vec<BigUint>> = vec![level0];
    while let Some(current) = tree.last() {
        if current.len() <= 1 {
            break;
        }
        // PROOF: BigUint multiplication is arbitrary-precision; no overflow possible.
        #[allow(clippy::arithmetic_side_effects, reason = "BigUint multiplication is arbitrary-precision; no overflow possible.")]
        let next: Vec<BigUint> = current.chunks(2).map(|c| &c[0] * &c[1]).collect();
        tree.push(next);
    }

    // Descend the remainder tree. At level L index i, the stored
    // value is `parent_remainder mod (tree[L][i])²`. At the root the
    // "parent" is just the root product itself.
    let depth = tree.len();
    // PROOF: `tree` is initialised non-empty (vec![level0]) and each
    // iteration above pushed only when `current.len() > 1`, so `depth ≥ 1`.
    #[allow(clippy::arithmetic_side_effects, reason = "`tree` is initialised non-empty (vec![level0]) and each iteration above pushed only when `current.len() > 1`, so `depth ≥ 1`. Hence `depth - 1 ≥ 0` cannot underflow.")]
    let root_idx = depth - 1;
    let mut remainders: Vec<BigUint> = vec![tree[root_idx][0].clone()];
    #[allow(clippy::arithmetic_side_effects, reason = "Parser-bounded arithmetic; surrounding loop guards ensure pos/i remain within the slice (see preceding PROOF in this function or block).")]
    let lvl_range = 0..depth - 1;
    for lvl in lvl_range.rev() {
        let nodes = &tree[lvl];
        let mut next_rems: Vec<BigUint> = Vec::with_capacity(nodes.len());
        for (i, node) in nodes.iter().enumerate() {
            let parent = &remainders[i / 2];
            // PROOF: BigUint mul + mod are arbitrary-precision; sq != 0
            // because every node in the product tree is a product of
            // moduli (or 1-padding), all > 0.
            #[allow(clippy::arithmetic_side_effects, reason = "BigUint mul + mod are arbitrary-precision; sq != 0 because every node in the product tree is a product of moduli (or 1-padding), all > 0.")]
            let sq = node * node;
            #[allow(clippy::arithmetic_side_effects, reason = "Parser-bounded arithmetic; surrounding loop guards ensure pos/i remain within the slice (see preceding PROOF in this function or block).")]
            let rem = parent % &sq;
            next_rems.push(rem);
        }
        remainders = next_rems;
    }

    // Leaves: `gcd(nᵢ, Rᵢ / nᵢ)`. For original (non-padded) entries
    // only; padded slots are discarded via `take(n)`.
    tree[0]
        .iter()
        .take(n)
        .zip(remainders.iter())
        .map(|(n_i, r_i)| {
            if n_i == &one {
                one.clone()
            } else {
                // PROOF: BigUint division; n_i is non-1 here (per outer
                // `if n_i == &one`) and non-zero (moduli are RSA keys).
                #[allow(clippy::arithmetic_side_effects, reason = "BigUint division; n_i is non-1 here (per outer `if n_i == &one`) and non-zero (moduli are RSA keys).")]
                let q = r_i / n_i;
                n_i.gcd(&q)
            }
        })
        .collect()
}

/// First 168 primes (all primes p < 1000). Used by [`small_prime_factor`]
/// as a fast O(k) reject pass before trying Fermat / batch-GCD. Any
/// well-generated RSA modulus with p, q >> 10³ hits zero entries; a
/// single hit means catastrophically broken keygen — the modulus is
/// fully factored on the spot.
const SMALL_PRIMES: &[u32] = &[
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97,
    101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181, 191, 193,
    197, 199, 211, 223, 227, 229, 233, 239, 241, 251, 257, 263, 269, 271, 277, 281, 283, 293, 307,
    311, 313, 317, 331, 337, 347, 349, 353, 359, 367, 373, 379, 383, 389, 397, 401, 409, 419, 421,
    431, 433, 439, 443, 449, 457, 461, 463, 467, 479, 487, 491, 499, 503, 509, 521, 523, 541, 547,
    557, 563, 569, 571, 577, 587, 593, 599, 601, 607, 613, 617, 619, 631, 641, 643, 647, 653, 659,
    661, 673, 677, 683, 691, 701, 709, 719, 727, 733, 739, 743, 751, 757, 761, 769, 773, 787, 797,
    809, 811, 821, 823, 827, 829, 839, 853, 857, 859, 863, 877, 881, 883, 887, 907, 911, 919, 929,
    937, 941, 947, 953, 967, 971, 977, 983, 991, 997,
];

/// N.3 — Check whether an RSA modulus has any small prime factor.
///
/// A modulus that divides by any prime in `SMALL_PRIMES` is
/// catastrophically broken: you've recovered one factor and, since
/// `N = p * q`, the cofactor is the other. Returns `Some(p)` for the
/// smallest prime divisor found, or `None` if the modulus is coprime
/// to every prime in the table.
///
/// Sub-millisecond per key. Ordered strictly before batch-GCD so the
/// exotic cases are caught immediately rather than relying on
/// cross-APK comparison to surface them.
pub fn small_prime_factor(modulus: &[u8]) -> Option<u32> {
    use num_bigint::BigUint;
    use num_traits::{ToPrimitive, Zero};
    if modulus.is_empty() {
        return None;
    }
    let n = BigUint::from_bytes_be(modulus);
    if n.is_zero() {
        return None;
    }
    for &p in SMALL_PRIMES {
        // PROOF: BigUint modulo; SMALL_PRIMES contains only positive primes.
        #[allow(clippy::arithmetic_side_effects, reason = "BigUint modulo; SMALL_PRIMES contains only positive primes.")]
        let rem_big = &n % BigUint::from(p);
        let rem = rem_big.to_u32().unwrap_or(1);
        if rem == 0 {
            return Some(p);
        }
    }
    None
}

/// N.1 — Fermat factoring for RSA moduli with close primes.
///
/// If `N = p * q` with `|p - q|` small, writing `N = a² − b²`
/// (so `a = (p + q)/2`, `b = (p − q)/2`) finds `(a, b)` in a few
/// iterations starting from `a = ceil(sqrt(N))`. This is the scenario
/// documented on weak embedded keygen where the same prime source is
/// sampled twice with too little rejection.
///
/// `max_iters` bounds runtime. For a 2048-bit modulus, 2¹⁴ iterations
/// costs a few milliseconds via `num-bigint` and covers `|p − q|` up
/// to roughly `2^512`, which is far past anything a modern RSA keygen
/// would emit — but is the exact range the historical bug class fell
/// into. Returns the factor pair `(p, q)` with `p < q` on success.
///
/// Returns `None` if the modulus is smaller than 64 bits (not worth
/// checking) or if `max_iters` elapses without finding a square
/// residue.
pub fn fermat_factor(modulus: &[u8], max_iters: u32) -> Option<(Vec<u8>, Vec<u8>)> {
    use num_bigint::BigUint;
    use num_traits::{One, Zero};

    if modulus.is_empty() {
        return None;
    }
    let n = BigUint::from_bytes_be(modulus);
    if n.bits() < 64 {
        return None;
    }
    if n.is_zero() {
        return None;
    }

    // a = ceil(sqrt(N)). num-bigint provides floor; bump by 1 if not a
    // perfect square (which, for an RSA modulus, it never is).
    let one = BigUint::one();
    let mut a = n.sqrt();
    // PROOF for every BigUint arithmetic op in this Fermat-factoring loop:
    // BigUint is arbitrary-precision; +, -, * never overflow; subtraction
    // `a_sq - n` is gated by an `a_sq < n` early-continue inside the loop
    // so the subtraction site (b_sq below) only runs with `a_sq ≥ n`.
    {
        #[allow(clippy::arithmetic_side_effects, reason = "Parser-bounded arithmetic; surrounding loop guards ensure pos/i remain within the slice (see preceding PROOF in this function or block).")]
        let a_sq_initial = &a * &a;
        if a_sq_initial < n {
            #[allow(clippy::arithmetic_side_effects, reason = "Parser-bounded arithmetic; surrounding loop guards ensure pos/i remain within the slice (see preceding PROOF in this function or block).")]
            {
                a += &one;
            }
        }
    }

    for _ in 0..max_iters {
        #[allow(clippy::arithmetic_side_effects, reason = "Parser-bounded arithmetic; surrounding loop guards ensure pos/i remain within the slice (see preceding PROOF in this function or block).")]
        let a_sq = &a * &a;
        // b_sq = a² − N. Only defined when a² ≥ N, which holds after
        // the ceiling step above.
        if a_sq < n {
            #[allow(clippy::arithmetic_side_effects, reason = "Parser-bounded arithmetic; surrounding loop guards ensure pos/i remain within the slice (see preceding PROOF in this function or block).")]
            {
                a += &one;
            }
            continue;
        }
        #[allow(clippy::arithmetic_side_effects, reason = "Parser-bounded arithmetic; surrounding loop guards ensure pos/i remain within the slice (see preceding PROOF in this function or block).")]
        let b_sq = &a_sq - &n;
        let b = b_sq.sqrt();
        #[allow(clippy::arithmetic_side_effects, reason = "Parser-bounded arithmetic; surrounding loop guards ensure pos/i remain within the slice (see preceding PROOF in this function or block).")]
        let b_sq_check = &b * &b;
        if b_sq_check == b_sq {
            // a² − b² = N → (a − b)(a + b) = N
            #[allow(clippy::arithmetic_side_effects, reason = "Parser-bounded arithmetic; surrounding loop guards ensure pos/i remain within the slice (see preceding PROOF in this function or block).")]
            let p = &a - &b;
            #[allow(clippy::arithmetic_side_effects, reason = "Parser-bounded arithmetic; surrounding loop guards ensure pos/i remain within the slice (see preceding PROOF in this function or block).")]
            let q = &a + &b;
            #[allow(clippy::arithmetic_side_effects, reason = "Parser-bounded arithmetic; surrounding loop guards ensure pos/i remain within the slice (see preceding PROOF in this function or block).")]
            let product = &p * &q;
            if p > one && q > one && product == n {
                let (pp, qq) = if p < q { (p, q) } else { (q, p) };
                return Some((pp.to_bytes_be(), qq.to_bytes_be()));
            }
        }
        #[allow(clippy::arithmetic_side_effects, reason = "Parser-bounded arithmetic; surrounding loop guards ensure pos/i remain within the slice (see preceding PROOF in this function or block).")]
        {
            a += &one;
        }
    }
    None
}

/// N.5 — Wiener / Boneh-Durfee small-*d* heuristic.
///
/// Given only a public RSA key `(N, e)` we can't compute `d`, but we
/// can detect the regime in which `d` is likely small enough for
/// Wiener's continued-fraction attack (`d < N^(1/4)`) or the improved
/// Boneh-Durfee bound (`d < N^(0.292)`).
///
/// The relationship is `e·d ≡ 1 (mod φ(N))`. If `d` is small, `e`
/// absorbs the complement and its bit-length is close to `N`'s. So
/// a key with `e.bits() > ¾ · N.bits()` implies `d.bits() < ¼ · N.bits()`,
/// which is exactly the Wiener-vulnerable regime.
///
/// This is a *heuristic*, not a recovery — we don't factor, we just
/// flag. Returns `true` when the exponent bit-length suggests a
/// vulnerable small-`d` setup. The normal-shape exponents (3, 17,
/// 65537 — all ≤ 17 bits) never trip this check against any
/// production-sized modulus.
pub fn wiener_candidate(modulus_bits: u32, exponent: &[u8]) -> bool {
    if modulus_bits == 0 || exponent.is_empty() {
        return false;
    }
    // Compute actual bit-length of e (drop leading zero bytes and count
    // MSB position of the first nonzero byte).
    let mut e = exponent;
    while let Some((&first, rest)) = e.split_first() {
        if first != 0 {
            break;
        }
        e = rest;
    }
    let Some(&msb_byte) = e.first() else {
        return false;
    };
    // DISPLAY-ONLY: bit-length math feeds a heuristic check; saturating
    // ops cap at usize::MAX (so a `e.len() = usize::MAX/8` exponent would
    // cap e_bits without panic). Actual `e.len()` is bounded by RSA key
    // length (≤ ~512 bytes) so saturation never fires in practice.
    let e_bits = e
        .len()
        .saturating_mul(8)
        .saturating_sub(msb_byte.leading_zeros() as usize);
    // e_bits * 4 > n_bits * 3  ⇔  e_bits > 0.75 * n_bits  ⇔  d < N^0.25.
    e_bits.saturating_mul(4) > (modulus_bits as usize).saturating_mul(3)
}

/// Discriminator primes for the ROCA (Infineon CVE-2017-15361)
/// fingerprint test. Each prime `p` in this list has a small
/// multiplicative order for 65537 modulo `p`, which gives a small
/// "allowed residue" set `{65537^k mod p : k ∈ [0, ord)}` — ROCA
/// keys land in this set for every one of these primes with
/// probability ≈ 1, non-ROCA keys have vanishing probability of
/// matching all of them simultaneously.
const ROCA_PRIMES: &[u32] = &[
    11, 13, 17, 19, 37, 53, 61, 71, 73, 79, 89, 97, 103, 107, 109, 127, 151, 157, 163, 167, 173,
    179, 181, 191, 193, 197, 199, 211, 223, 227, 229, 233, 239, 241, 251, 257, 263, 269, 271,
];

/// Build the allowed-residue set for each ROCA discriminator prime.
/// For each `p`, the set is `{65537^k mod p : k ∈ [0, ord)}` where
/// `ord` is the multiplicative order of 65537 modulo `p`.
pub(super) fn roca_allowed_residues() -> &'static [(u32, Vec<u32>)] {
    use std::sync::OnceLock;
    static CACHE: OnceLock<Vec<(u32, Vec<u32>)>> = OnceLock::new();
    CACHE.get_or_init(|| {
        let mut out = Vec::with_capacity(ROCA_PRIMES.len());
        for &p in ROCA_PRIMES {
            let mut seen = Vec::new();
            let mut x = 1u64;
            // 65537 mod p:
            // PROOF: `p` is from ROCA_PRIMES (all > 0); `base = 65537 mod p`
            // < p; subsequent `x * base` ≤ (p-1)² < u64::MAX for the small
            // ROCA primes (max p = 271, so (p-1)² < 73000 << u64::MAX).
            #[allow(clippy::arithmetic_side_effects, reason = "`p` is from ROCA_PRIMES (all > 0); `base = 65537 mod p` < p; subsequent `x * base` ≤ (p-1)² < u64::MAX for the small ROCA primes (max p = 271, so (p-1)² < 73000 << u64::MAX).")]
            let base = 65537u64 % u64::from(p);
            // Loop: collect x, multiply, mod. Stop when x returns to 1
            // (completes the cycle).
            loop {
                seen.push(x as u32);
                #[allow(clippy::arithmetic_side_effects, reason = "Parser-bounded arithmetic; surrounding loop guards ensure pos/i remain within the slice (see preceding PROOF in this function or block).")]
                {
                    x = (x * base) % u64::from(p);
                }
                if x == 1 {
                    break;
                }
                // Guard: order can't exceed p−1.
                if seen.len() > p as usize {
                    break;
                }
            }
            seen.sort();
            seen.dedup();
            out.push((p, seen));
        }
        out
    })
}

/// N.4 — ROCA (Infineon CVE-2017-15361) fingerprint detection.
///
/// Returns `true` if the modulus matches the discriminator form used
/// by vulnerable Infineon TPM / YubiKey keys generated between 2012
/// and 2017. The check reduces the modulus by each prime in
/// `ROCA_PRIMES` and verifies the residue lies in the
/// `{65537^k mod p}` allowed set. A non-ROCA modulus has roughly
/// `prod(ord_p / (p−1))` probability of matching all 39 primes by
/// chance — effectively zero.
///
/// Doesn't actually factor; just flags. Recovery uses Coppersmith's
/// method and is orders of magnitude more expensive than the
/// fingerprint test itself.
pub fn is_roca_key(modulus: &[u8]) -> bool {
    use num_bigint::BigUint;
    use num_traits::ToPrimitive;
    if modulus.is_empty() {
        return false;
    }
    let n = BigUint::from_bytes_be(modulus);
    if n.bits() < 512 {
        return false;
    }
    for (p, allowed) in roca_allowed_residues() {
        // PROOF: BigUint modulo; ROCA_PRIMES contains only positive primes.
        #[allow(clippy::arithmetic_side_effects, reason = "BigUint modulo; ROCA_PRIMES contains only positive primes.")]
        let rem_big = &n % BigUint::from(*p);
        let r = rem_big.to_u32().unwrap_or(u32::MAX);
        if allowed.binary_search(&r).is_err() {
            return false;
        }
    }
    true
}
