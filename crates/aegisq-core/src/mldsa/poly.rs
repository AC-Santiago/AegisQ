//! Arithmetic in Z_q and in its ring of polynomials, FIPS 204 §7.5 and §7.6.
//!
//! The values may be secret: no branches, divisions or addresses that depend on them.
//!
//! SAFETY of `wrapping_*` in this file: every coefficient is in [0, Q), with Q < 2^23, so
//! sums of a few of them fit in 32 bits. The checks that it omits would never fire, would be
//! branches on secrets and would prevent vectorization. Where a value does wrap, a comment
//! says so.

use alloc::vec::Vec;
use zeroize::Zeroize;

use crate::ct::opaque;
use crate::mldsa::params::{N, Q};

/// -1 / Q mod 2^32, by Newton's method.
const MINUS_Q_INVERSE: u32 = {
    let mut inverse = 1u32;
    let mut i = 0;
    while i < 5 {
        inverse = inverse.wrapping_mul(2u32.wrapping_sub(Q.wrapping_mul(inverse)));
        i += 1;
    }
    inverse.wrapping_neg()
};

/// All ones if `x`, in [-2^31, 2^31), is negative. Otherwise zero.
#[inline]
pub const fn negative_mask(x: u32) -> u32 {
    opaque(((x as i32) >> 31) as u32)
}

/// Reduces a value in [0, 2 * Q) to [0, Q). The subtraction wraps if the value is < Q, and
/// adding Q undoes it.
#[inline]
const fn reduce_once(x: u32) -> u32 {
    let difference = x.wrapping_sub(Q);
    difference.wrapping_add(Q & negative_mask(difference))
}

/// a + b mod Q.
#[inline]
pub const fn add(a: u32, b: u32) -> u32 {
    reduce_once(a.wrapping_add(b))
}

/// a - b mod Q.
#[inline]
pub const fn sub(a: u32, b: u32) -> u32 {
    reduce_once(a.wrapping_add(Q).wrapping_sub(b))
}

/// a * b / 2^32 mod Q: Montgomery reduction, FIPS 204 Algorithm 49.
///
/// `m` wraps by design. The sum is below Q^2 + 2^32 * Q < 2^56 and is a multiple of 2^32.
#[inline]
const fn montgomery_mul(a: u32, b: u32) -> u32 {
    let product = (a as u64).wrapping_mul(b as u64);
    let m = (product as u32).wrapping_mul(MINUS_Q_INVERSE);
    let sum = product.wrapping_add((m as u64).wrapping_mul(Q as u64));
    reduce_once((sum >> 32) as u32)
}

/// zeta^BitRev8(i) * 2^32 mod Q, with zeta = 1753. Only for constants: it divides by Q.
static ZETAS: [u32; N] = {
    let mut powers = [0u32; N];
    let mut power = (1u64 << 32) % Q as u64;
    let mut i = 0;
    while i < N {
        powers[(i as u8).reverse_bits() as usize] = power as u32;
        power = power * 1753 % Q as u64;
        i += 1;
    }
    powers
};

/// 2^64 / 256 mod Q. See [`Poly::ntt_inverse`].
const INVERSE_FACTOR: u32 = {
    let r = (1u64 << 32) % Q as u64;
    let mut factor = r * r % Q as u64;
    let mut i = 0;
    while i < 8 {
        factor = if factor.is_multiple_of(2) {
            factor / 2
        } else {
            (factor + Q as u64) / 2
        };
        i += 1;
    }
    factor as u32
};

/// Polynomial, or its NTT. Each coefficient is in [0, Q). Cleared on drop.
#[derive(Clone)]
pub struct Poly(pub [u32; N]);

/// A vector of polynomials, on the heap.
pub type PolyVec = Vec<Poly>;

impl Drop for Poly {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl Poly {
    /// The polynomial 0.
    pub const fn zero() -> Self {
        Self([0; N])
    }

    /// FIPS 204 Algorithm 41.
    pub fn ntt(&mut self) {
        let mut m = 0;
        let mut len = N / 2;
        while len >= 1 {
            for block in self.0.chunks_exact_mut(2 * len) {
                m += 1;
                let zeta = ZETAS[m];
                let (low, high) = block.split_at_mut(len);
                for (a, b) in low.iter_mut().zip(high) {
                    let t = montgomery_mul(zeta, *b);
                    *b = sub(*a, t);
                    *a = add(*a, t);
                }
            }
            len /= 2;
        }
    }

    /// FIPS 204 Algorithm 42, for a sum of [`add_product`](Self::add_product): it also
    /// cancels the factor 2^-32 that they leave.
    pub fn ntt_inverse(&mut self) {
        let mut m = N;
        let mut len = 1;
        while len < N {
            for block in self.0.chunks_exact_mut(2 * len) {
                m -= 1;
                let zeta = Q - ZETAS[m];
                let (low, high) = block.split_at_mut(len);
                for (a, b) in low.iter_mut().zip(high) {
                    let t = *a;
                    *a = add(t, *b);
                    *b = montgomery_mul(zeta, sub(t, *b));
                }
            }
            len *= 2;
        }
        for a in &mut self.0 {
            *a = montgomery_mul(INVERSE_FACTOR, *a);
        }
    }

    /// Adds a * b / 2^32, all in the NTT domain.
    pub fn add_product(&mut self, a: &Self, b: &Self) {
        for (sum, (a, b)) in self.0.iter_mut().zip(a.0.iter().zip(&b.0)) {
            *sum = add(*sum, montgomery_mul(*a, *b));
        }
    }

    /// Adds `other`, FIPS 204 Algorithm 44.
    pub fn add_assign(&mut self, other: &Self) {
        for (a, b) in self.0.iter_mut().zip(&other.0) {
            *a = add(*a, *b);
        }
    }

    /// Subtracts `other`.
    pub fn sub_assign(&mut self, other: &Self) {
        for (a, b) in self.0.iter_mut().zip(&other.0) {
            *a = sub(*a, *b);
        }
    }

    /// Whether the infinity norm is at least `bound`, which is at most Q / 2. It looks at
    /// every coefficient, whatever the result.
    pub fn norm_reaches(&self, bound: u32) -> bool {
        let mut reached = 0;
        for &a in &self.0 {
            // |a| = min(a, Q - a), and one of them is < bound if its difference is negative.
            let small = a.wrapping_sub(bound) | Q.wrapping_sub(a).wrapping_sub(bound);
            reached |= !negative_mask(small);
        }
        reached != 0
    }
}

/// Inverse NTT of `c` times each polynomial of `v`, both in the NTT domain.
pub fn scale(c: &Poly, v: &[Poly]) -> PolyVec {
    let product = |poly: &Poly| {
        let mut result = Poly::zero();
        result.add_product(c, poly);
        result.ntt_inverse();
        result
    };
    v.iter().map(product).collect()
}

/// Product of a matrix, by rows, and a vector. Everything is in the NTT domain, and the
/// result keeps the factor 2^-32 of [`Poly::add_product`].
pub fn matrix_mul(matrix: &[Poly], v: &[Poly]) -> PolyVec {
    let row_mul = |row: &[Poly]| {
        let mut sum = Poly::zero();
        for (a, b) in row.iter().zip(v) {
            sum.add_product(a, b);
        }
        sum
    };
    matrix.chunks_exact(v.len()).map(row_mul).collect()
}

/// The NTT of each polynomial.
pub fn ntt_all(mut v: PolyVec) -> PolyVec {
    v.iter_mut().for_each(Poly::ntt);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Coefficients that cover the whole range, from a simple generator.
    fn sample(seed: u64) -> Poly {
        let mut state = seed;
        Poly(core::array::from_fn(|_| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            ((state >> 33) % u64::from(Q)) as u32
        }))
    }

    #[test]
    fn constants_match_the_standard() {
        assert_eq!(Q.wrapping_mul(MINUS_Q_INVERSE), u32::MAX);
        // FIPS 204 Appendix B, first and last values of the table.
        let plain = |i: usize| montgomery_mul(ZETAS[i], 1);
        assert_eq!(
            [1, 2, 3, 255].map(plain),
            [4_808_194, 3_765_607, 3_761_513, 7_648_983]
        );
        // f = 256^-1 mod Q, Algorithm 42.
        assert_eq!(
            montgomery_mul(montgomery_mul(INVERSE_FACTOR, 1), 1),
            8_347_681
        );
    }

    #[test]
    fn arithmetic_matches_integers_at_the_edges() {
        let q = u64::from(Q);
        let r = (1u64 << 32) % q;
        let edges = [0, 1, 2, Q / 2, Q / 2 + 1, Q - 2, Q - 1];
        for a in edges {
            for b in edges {
                let (x, y) = (u64::from(a), u64::from(b));
                assert_eq!(u64::from(add(a, b)), (x + y) % q);
                assert_eq!(u64::from(sub(a, b)), (x + q - y) % q);
                assert_eq!(u64::from(montgomery_mul(a, b)) * r % q, x * y % q);
            }
        }
    }

    #[test]
    fn ntt_multiplies_polynomials() {
        let (a, b) = (sample(1), sample(2));
        let mut expected = [0u64; N];
        for (i, x) in a.0.iter().enumerate() {
            for (j, y) in b.0.iter().enumerate() {
                let product = u64::from(*x) * u64::from(*y) % u64::from(Q);
                // X^256 = -1.
                let term = if i + j < N {
                    product
                } else {
                    u64::from(Q) - product
                };
                expected[(i + j) % N] += term;
            }
        }
        let (mut a_hat, mut b_hat) = (a.clone(), b.clone());
        a_hat.ntt();
        b_hat.ntt();
        let product = &scale(&a_hat, &[b_hat])[0];
        for (value, expected) in product.0.iter().zip(expected) {
            assert_eq!(u64::from(*value), expected % u64::from(Q));
        }
    }

    #[test]
    fn norm_is_exact_at_the_bound() {
        for bound in [1, 78, (1 << 17) - 78, (Q - 1) / 32, (1 << 19) - 196] {
            for (value, reached) in [
                (0, false),
                (bound - 1, false),
                (Q - (bound - 1), bound == 1),
                (bound, true),
                (Q - bound, true),
                (Q / 2, true),
                (Q / 2 + 1, true),
            ] {
                let mut poly = Poly::zero();
                poly.0[255] = value % Q;
                let reached = reached && value % Q != 0;
                assert_eq!(poly.norm_reaches(bound), reached, "{value} {bound}");
            }
        }
    }
}
