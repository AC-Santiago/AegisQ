//! Rounding and hints, FIPS 204 §7.4. `r` is in [0, Q) and may be secret, except in
//! [`use_hint`]. See `poly.rs` about `wrapping_*`.
//!
//! The functions of a whole polynomial are not inlined so that `secret-branches.yml` finds them
//! in the WebAssembly code.

use core::hint::black_box;

use crate::mldsa::params::{D, Params, Q};
use crate::mldsa::poly::{Poly, add, negative_mask, sub};

/// [`negative_mask`] of a value whose range the compiler knows. Without `black_box` it compares
/// it: rustc 1.101 then uses a branch on x86-64, and a `select` on WebAssembly.
const fn hidden_mask(x: u32) -> u32 {
    negative_mask(black_box(x))
}

/// Algorithm 35. Returns `r1` and `r0 mod Q`.
pub const fn power2_round(r: u32) -> (u32, u32) {
    let high = r.wrapping_add((1 << (D - 1)) - 1) >> D;
    (high, sub(r, high << D))
}

/// Algorithm 36. Returns `r1` and `r0 mod Q`.
///
/// The quotient by 2 * gamma2 comes from a product and a shift, as in the reference code of
/// Dilithium: a division may take a time that depends on `r`. The test compares every `r`.
pub const fn decompose(r: u32, p: &Params) -> (u32, u32) {
    let scaled = r.wrapping_add(127) >> 7;
    let high = if p.gamma2 == (Q - 1) / 32 {
        (scaled.wrapping_mul(1025).wrapping_add(1 << 21) >> 22) & 15
    } else {
        let high = scaled.wrapping_mul(11_275).wrapping_add(1 << 23) >> 24;
        // 44 becomes 0.
        high & !hidden_mask(43u32.wrapping_sub(high))
    };
    (high, sub(r, high.wrapping_mul(2 * p.gamma2)))
}

/// Algorithm 39: 1 if the high bits of `a` and `b` differ, 0 otherwise.
pub const fn make_hint(a: u32, b: u32, p: &Params) -> u32 {
    let difference = decompose(a, p).0 ^ decompose(b, p).0;
    hidden_mask(difference.wrapping_neg()) & 1
}

/// Algorithm 37 for a polynomial.
#[inline(never)]
pub fn high_bits(w: &Poly, p: &Params) -> Poly {
    Poly(w.0.map(|r| decompose(r, p).0))
}

/// Algorithm 38 for a polynomial.
#[inline(never)]
pub fn low_bits(w: &Poly, p: &Params) -> Poly {
    Poly(w.0.map(|r| decompose(r, p).1))
}

/// Replaces each coefficient of `change` with the hint for adding it to `w`. Returns how many
/// ones there are, 256 at most.
#[inline(never)]
pub fn make_hints(w: &Poly, change: &mut Poly, p: &Params) -> u32 {
    let mut ones = 0u32;
    for (change, w) in change.0.iter_mut().zip(&w.0) {
        *change = make_hint(add(*w, *change), *w, p);
        ones = ones.wrapping_add(*change);
    }
    ones
}

/// Algorithm 40. Only for verification, where everything is public.
pub fn use_hint(hint: bool, r: u32, p: &Params) -> u32 {
    let (high, low) = decompose(r, p);
    let m = (Q - 1) / (2 * p.gamma2);
    match (hint, (1..=p.gamma2).contains(&low)) {
        (false, _) => high,
        (true, true) => (high + 1) % m,
        (true, false) => (high + m - 1) % m,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mldsa::params::{ML_DSA_44, ML_DSA_65};

    /// r mod± alpha, as FIPS 204 §2.3 defines it.
    fn centered(r: u32, alpha: u32) -> i64 {
        let (r, alpha) = (i64::from(r % alpha), i64::from(alpha));
        if r > alpha / 2 { r - alpha } else { r }
    }

    #[test]
    fn rounding_matches_the_standard_for_every_value() {
        let q = i64::from(Q);
        for r in 0..Q {
            let low = centered(r, 1 << D);
            let high = (i64::from(r) - low) >> D;
            assert_eq!(power2_round(r), (high as u32, low.rem_euclid(q) as u32));
            for p in [&ML_DSA_44, &ML_DSA_65] {
                let alpha = 2 * p.gamma2;
                let mut low = centered(r, alpha);
                let mut high = (i64::from(r) - low) / i64::from(alpha);
                if i64::from(r) - low == q - 1 {
                    (high, low) = (0, low - 1);
                }
                assert_eq!(
                    decompose(r, p),
                    (high as u32, low.rem_euclid(q) as u32),
                    "{r}"
                );
            }
        }
    }

    #[test]
    fn a_hint_recovers_the_high_bits() {
        for p in [&ML_DSA_44, &ML_DSA_65] {
            for r in (0..Q).step_by(997) {
                for change in [0, 1, p.gamma2 / 2, p.gamma2, Q - 1, Q - p.gamma2] {
                    let changed = (r + change) % Q;
                    let hint = make_hint(r, changed, p);
                    assert!(hint < 2);
                    assert_eq!(use_hint(hint == 1, changed, p), decompose(r, p).0);
                }
            }
        }
    }
}
