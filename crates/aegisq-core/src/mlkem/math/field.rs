//! Aritmetica en Z_q, q = 3329 (FIPS 203 §4.2). Los valores pueden ser secretos: ni saltos,
//! ni divisiones, ni accesos a memoria que dependan de ellos.

use crate::mlkem::params::Q;

// Barrett: for a in [0, Q^2), (a * MULTIPLIER) >> SHIFT is at most 1 below a / Q, so one
// conditional subtraction gives a mod Q.
const BARRETT_SHIFT: u32 = 26;
const BARRETT_MULTIPLIER: u64 = 20158; // floor(2^26 / 3329)

/// Reduces a value in [0, 2*Q) to [0, Q) without branching: the sign of x - Q is the mask.
///
/// For x < Q the subtraction wraps, and adding Q back undoes it.
#[inline]
const fn ct_reduce_once(x: u16) -> u16 {
    let diff = x.wrapping_sub(Q);
    let mask = ((diff as i16) >> 15) as u16;
    diff.wrapping_add(Q & mask)
}

/// Without branching: 0xFFFF if x != 0, 0x0000 if x == 0.
#[inline]
const fn ct_nonzero_mask_u16(x: u16) -> u16 {
    let x32 = x as u32;
    let v = (x32 | x32.wrapping_neg()) >> 31;
    0u16.wrapping_sub(v as u16)
}

/// `a mod Q` for `a` in [0, Q*Q). `a` may be secret: no division and no branch.
#[inline]
const fn barrett_reduce(a: u32) -> u16 {
    let t = ((a as u64 * BARRETT_MULTIPLIER) >> BARRETT_SHIFT) as u32;
    let r = (a - t * Q as u32) as u16;
    ct_reduce_once(r)
}

/// Element of Z_q, always in [0, Q). It may be secret: do not branch on it or use it as
/// an address.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FieldElement(u16);

impl zeroize::DefaultIsZeroes for FieldElement {}

impl FieldElement {
    /// Zero element of Z_q.
    pub const ZERO: Self = Self(0);

    /// Multiplicative identity of Z_q.
    pub const ONE: Self = Self(1);

    /// Reduces any `u16` mod Q.
    ///
    /// The value may be secret, so this must not use `%`. The quotient is exact:
    /// Q * 20159 = 2^26 + 447, and `u16::MAX` * 447 < 2^26. The product fits in
    /// 31 bits.
    #[inline]
    pub const fn new(value: u16) -> Self {
        const RECIPROCAL: u32 = BARRETT_MULTIPLIER as u32 + 1; // ceil(2^26 / Q)
        let quotient = ((value as u32 * RECIPROCAL) >> BARRETT_SHIFT) as u16;
        // SAFETY: quotient = floor(value / Q), so quotient * Q <= value and neither
        // operation wraps. `wrapping_*` omits checks that prevent vectorization.
        Self(value.wrapping_sub(quotient.wrapping_mul(Q)))
    }

    /// The caller MUST guarantee `value < Q`: otherwise the cryptographic results are wrong.
    #[allow(dead_code)]
    #[inline]
    pub(crate) const fn from_reduced(value: u16) -> Self {
        debug_assert!(value < Q);
        Self(value)
    }

    /// Returns the inner value as `u16`. Always in [0, Q).
    #[inline]
    pub const fn value(self) -> u16 {
        self.0
    }

    /// Addition mod Q. The sum is < 2*Q, so one reduction suffices.
    #[inline]
    pub const fn add(self, rhs: Self) -> Self {
        let sum = self.0.wrapping_add(rhs.0);
        Self(ct_reduce_once(sum))
    }

    /// Subtraction mod Q. Adding Q first avoids the underflow.
    #[inline]
    pub const fn sub(self, rhs: Self) -> Self {
        let diff = self.0.wrapping_add(Q).wrapping_sub(rhs.0);
        Self(ct_reduce_once(diff))
    }

    /// Multiplication mod Q.
    #[inline]
    pub const fn mul(self, rhs: Self) -> Self {
        let product = self.0 as u32 * rhs.0 as u32;
        Self(barrett_reduce(product))
    }

    /// Negation mod Q. The mask handles zero without branching.
    #[inline]
    pub const fn neg(self) -> Self {
        let nonzero_mask = ct_nonzero_mask_u16(self.0);
        Self((Q.wrapping_sub(self.0)) & nonzero_mask)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_new_reduces_mod_q() {
        assert_eq!(FieldElement::new(0).value(), 0);
        assert_eq!(FieldElement::new(1).value(), 1);
        assert_eq!(FieldElement::new(3328).value(), 3328);
        assert_eq!(FieldElement::new(3329).value(), 0);
        assert_eq!(FieldElement::new(3330).value(), 1);
        assert_eq!(FieldElement::new(6658).value(), 0); // 2*Q
        assert_eq!(FieldElement::new(u16::MAX).value(), u16::MAX % Q);
    }

    #[test]
    fn test_new_matches_remainder_for_every_u16() {
        for x in 0..=u16::MAX {
            assert_eq!(FieldElement::new(x).value(), x % Q, "x={x}");
        }
    }

    #[test]
    fn test_zero_and_one_constants() {
        assert_eq!(FieldElement::ZERO.value(), 0);
        assert_eq!(FieldElement::ONE.value(), 1);
    }

    #[test]
    fn test_add_no_wrap() {
        let a = FieldElement::new(100);
        let b = FieldElement::new(200);
        assert_eq!(a.add(b).value(), 300);
    }

    #[test]
    fn test_add_wrap() {
        let a = FieldElement::new(3000);
        let b = FieldElement::new(500);
        assert_eq!(a.add(b).value(), 171);
    }

    #[test]
    fn test_add_identity() {
        let a = FieldElement::new(1234);
        assert_eq!(a.add(FieldElement::ZERO).value(), 1234);
        assert_eq!(FieldElement::ZERO.add(a).value(), 1234);
    }

    #[test]
    fn test_add_max_values() {
        let a = FieldElement::new(Q - 1);
        let b = FieldElement::new(Q - 1);
        assert_eq!(a.add(b).value(), 3327);
    }

    #[test]
    fn test_add_commutative() {
        let a = FieldElement::new(1234);
        let b = FieldElement::new(2345);
        assert_eq!(a.add(b).value(), b.add(a).value());
    }

    #[test]
    fn test_add_associative() {
        let a = FieldElement::new(1111);
        let b = FieldElement::new(2222);
        let c = FieldElement::new(3000);
        assert_eq!(a.add(b).add(c).value(), a.add(b.add(c)).value());
    }

    #[test]
    fn test_sub_no_wrap() {
        let a = FieldElement::new(500);
        let b = FieldElement::new(200);
        assert_eq!(a.sub(b).value(), 300);
    }

    #[test]
    fn test_sub_wrap() {
        let a = FieldElement::new(100);
        let b = FieldElement::new(200);
        assert_eq!(a.sub(b).value(), 3229);
    }

    #[test]
    fn test_sub_self_is_zero() {
        let a = FieldElement::new(1234);
        assert_eq!(a.sub(a).value(), 0);
    }

    #[test]
    fn test_sub_zero_identity() {
        let a = FieldElement::new(1234);
        assert_eq!(a.sub(FieldElement::ZERO).value(), 1234);
    }

    #[test]
    fn test_sub_from_zero() {
        let a = FieldElement::new(100);
        assert_eq!(FieldElement::ZERO.sub(a).value(), 3229);
    }

    #[test]
    fn test_mul_small() {
        let a = FieldElement::new(100);
        let b = FieldElement::new(20);
        assert_eq!(a.mul(b).value(), 2000);
    }

    #[test]
    fn test_mul_wrap() {
        let a = FieldElement::new(2000);
        let b = FieldElement::new(3);
        assert_eq!(a.mul(b).value(), 2671);
    }

    #[test]
    fn test_mul_identity() {
        let a = FieldElement::new(1234);
        assert_eq!(a.mul(FieldElement::ONE).value(), 1234);
        assert_eq!(FieldElement::ONE.mul(a).value(), 1234);
    }

    #[test]
    fn test_mul_zero() {
        let a = FieldElement::new(1234);
        assert_eq!(a.mul(FieldElement::ZERO).value(), 0);
        assert_eq!(FieldElement::ZERO.mul(a).value(), 0);
    }

    #[test]
    fn test_mul_max_values() {
        let a = FieldElement::new(Q - 1);
        let b = FieldElement::new(Q - 1);
        let expected = (3328u32 * 3328u32 % Q as u32) as u16;
        assert_eq!(a.mul(b).value(), expected);
    }

    #[test]
    fn test_mul_commutative() {
        let a = FieldElement::new(1234);
        let b = FieldElement::new(2345);
        assert_eq!(a.mul(b).value(), b.mul(a).value());
    }

    #[test]
    fn test_mul_associative() {
        let a = FieldElement::new(1111);
        let b = FieldElement::new(2222);
        let c = FieldElement::new(3000);
        assert_eq!(a.mul(b).mul(c).value(), a.mul(b.mul(c)).value());
    }

    #[test]
    fn test_distributive() {
        let a = FieldElement::new(1234);
        let b = FieldElement::new(567);
        let c = FieldElement::new(890);
        let lhs = a.mul(b.add(c));
        let rhs = a.mul(b).add(a.mul(c));
        assert_eq!(lhs.value(), rhs.value());
    }

    #[test]
    fn test_neg_basic() {
        let a = FieldElement::new(100);
        assert_eq!(a.neg().value(), 3229);
    }

    #[test]
    fn test_neg_zero() {
        assert_eq!(FieldElement::ZERO.neg().value(), 0);
    }

    #[test]
    fn test_neg_double_is_identity() {
        let a = FieldElement::new(1234);
        assert_eq!(a.neg().neg().value(), a.value());
    }

    #[test]
    fn test_add_neg_is_zero() {
        let a = FieldElement::new(1234);
        assert_eq!(a.add(a.neg()).value(), 0);
    }

    #[test]
    fn test_neg_one() {
        assert_eq!(FieldElement::ONE.neg().value(), Q - 1);
    }

    #[test]
    fn test_barrett_reduce_small_range() {
        for a in 0..10_000u32 {
            let expected = (a % Q as u32) as u16;
            let got = barrett_reduce(a);
            assert_eq!(got, expected, "Barrett failed for a={a}");
        }
    }

    #[test]
    fn test_barrett_reduce_near_q_squared() {
        let q32 = Q as u32;
        for a in (q32 * q32 - 100)..=(q32 * q32 - 1) {
            let expected = (a % q32) as u16;
            let got = barrett_reduce(a);
            assert_eq!(got, expected, "Barrett failed for a={a}");
        }
    }

    #[test]
    fn test_barrett_reduce_exact_multiples() {
        let q32 = Q as u32;
        for k in 0..3330u32 {
            assert_eq!(barrett_reduce(k * q32), 0, "Failed for {k}*Q");
        }
    }

    #[test]
    fn test_barrett_constant_is_correct() {
        let expected = (1u64 << BARRETT_SHIFT) / Q as u64;
        assert_eq!(BARRETT_MULTIPLIER, expected);
    }

    #[test]
    fn test_ct_reduce_once_below_q() {
        for x in 0..Q {
            assert_eq!(ct_reduce_once(x), x, "ct_reduce_once({x}) should be {x}");
        }
    }

    #[test]
    fn test_ct_reduce_once_at_and_above_q() {
        assert_eq!(ct_reduce_once(Q), 0);
        assert_eq!(ct_reduce_once(Q + 1), 1);
        assert_eq!(ct_reduce_once(2 * Q - 1), Q - 1);
    }

    /// FIPS 203: zeta = 17 is a primitive 256th root of unity in Z_q.
    #[test]
    fn test_zeta_is_primitive_256th_root() {
        let zeta = FieldElement::new(crate::mlkem::params::ZETA);
        let mut power = FieldElement::ONE;

        for _ in 0..128 {
            power = power.mul(zeta);
        }
        assert_ne!(power.value(), 1, "zeta^128 should not be 1");

        for _ in 128..256 {
            power = power.mul(zeta);
        }
        assert_eq!(power.value(), 1, "zeta^256 must be 1");
    }

    #[test]
    fn test_q_is_prime() {
        let q = Q as u32;
        let mut i = 2u32;
        while i * i <= q {
            assert_ne!(q % i, 0, "Q={q} is divisible by {i}");
            i += 1;
        }
    }

    #[test]
    fn test_fermat_little_theorem() {
        for &a_val in &[1u16, 2, 17, 100, 1000, 3328] {
            let a = FieldElement::new(a_val);
            let mut result = FieldElement::ONE;
            let exp = Q - 1;
            let mut base = a;
            let mut e = exp;
            while e > 0 {
                if e & 1 == 1 {
                    result = result.mul(base);
                }
                base = base.mul(base);
                e >>= 1;
            }
            assert_eq!(result.value(), 1, "a^(q-1) != 1 for a={a_val}");
        }
    }

    #[test]
    fn test_add_sub_inverse_exhaustive() {
        for a_val in 0..Q {
            let a = FieldElement::new(a_val);
            assert_eq!(a.add(a.neg()).value(), 0, "a + (-a) != 0 for a={a_val}");
            assert_eq!(a.sub(a).value(), 0, "a - a != 0 for a={a_val}");
        }
    }
}
