//! Polinomios en `R_q = Z_q[X]/(X^256 + 1)`.

use crate::mlkem::math::field::FieldElement;
use crate::mlkem::math::ntt;
use crate::mlkem::params::N;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Polynomial in R_q. The caller tracks whether it is in the coefficient or the NTT domain.
#[derive(Clone)]
pub struct Poly {
    pub(crate) coeffs: [FieldElement; N],
}

/// Every polynomial is cleared, public or not: telling them apart would need another
/// type, and forgetting it once would leave a secret behind.
impl Drop for Poly {
    fn drop(&mut self) {
        self.coeffs[..].zeroize();
    }
}

impl ZeroizeOnDrop for Poly {}

impl Poly {
    /// Creates a zero polynomial (all coefficients = 0).
    pub fn zero() -> Self {
        Self {
            coeffs: [FieldElement::ZERO; N],
        }
    }

    /// Creates a polynomial from an array of `FieldElement` coefficients.
    pub fn from_coeffs(coeffs: [FieldElement; N]) -> Self {
        Self { coeffs }
    }

    /// Returns a reference to the coefficient array.
    #[inline]
    pub fn coeffs(&self) -> &[FieldElement; N] {
        &self.coeffs
    }

    /// Returns a mutable reference to the coefficient array.
    #[inline]
    pub fn coeffs_mut(&mut self) -> &mut [FieldElement; N] {
        &mut self.coeffs
    }

    /// Coefficient-wise addition. Both polynomials must be in the same domain.
    pub fn add(&self, rhs: &Self) -> Self {
        let mut result = Self::zero();
        for i in 0..N {
            result.coeffs[i] = self.coeffs[i].add(rhs.coeffs[i]);
        }
        result
    }

    /// Coefficient-wise subtraction. Both polynomials must be in the same domain.
    pub fn sub(&self, rhs: &Self) -> Self {
        let mut result = Self::zero();
        for i in 0..N {
            result.coeffs[i] = self.coeffs[i].sub(rhs.coeffs[i]);
        }
        result
    }

    /// In-place addition: self += rhs.
    pub fn add_assign(&mut self, rhs: &Self) {
        for i in 0..N {
            self.coeffs[i] = self.coeffs[i].add(rhs.coeffs[i]);
        }
    }

    /// In-place subtraction: self -= rhs.
    pub fn sub_assign(&mut self, rhs: &Self) {
        for i in 0..N {
            self.coeffs[i] = self.coeffs[i].sub(rhs.coeffs[i]);
        }
    }

    /// Forward NTT in place, FIPS 203 Algorithm 9.
    pub fn ntt(&mut self) {
        ntt::ntt(&mut self.coeffs);
    }

    /// Inverse NTT in place, FIPS 203 Algorithm 10.
    pub fn ntt_inverse(&mut self) {
        ntt::ntt_inverse(&mut self.coeffs);
    }

    /// Product of two polynomials in the NTT domain, FIPS 203 Algorithm 11 on each pair.
    pub fn ntt_multiply(&self, rhs: &Self) -> Self {
        let mut result = Self::zero();
        ntt::ntt_multiply(&self.coeffs, &rhs.coeffs, &mut result.coeffs);
        result
    }

    /// ByteEncode_12, FIPS 203 Algorithm 5.
    pub fn to_bytes(&self) -> [u8; 384] {
        let mut buf = [0u8; 384];
        for i in 0..128 {
            let c0 = self.coeffs[2 * i].value() as u32;
            let c1 = self.coeffs[2 * i + 1].value() as u32;
            buf[3 * i] = c0 as u8;
            buf[3 * i + 1] = ((c0 >> 8) | (c1 << 4)) as u8;
            buf[3 * i + 2] = (c1 >> 4) as u8;
        }
        buf
    }

    /// ByteDecode_12, FIPS 203 Algorithm 6. Coefficients are reduced mod Q.
    pub fn from_bytes(buf: &[u8; 384]) -> Self {
        let mut poly = Self::zero();
        for i in 0..128 {
            let b0 = buf[3 * i] as u32;
            let b1 = buf[3 * i + 1] as u32;
            let b2 = buf[3 * i + 2] as u32;
            let c0 = (b0 | ((b1 & 0x0F) << 8)) as u16;
            let c1 = (((b1 >> 4) | (b2 << 4)) & 0xFFF) as u16;
            poly.coeffs[2 * i] = FieldElement::new(c0);
            poly.coeffs[2 * i + 1] = FieldElement::new(c1);
        }
        poly
    }

    /// ByteEncode_d for d < 12, FIPS 203 Algorithm 5.
    pub fn encode_d(&self, d: usize) -> alloc::vec::Vec<u8> {
        let out_len = N * d / 8;
        let mut buf = alloc::vec![0u8; out_len];
        let mut bit_pos = 0usize;
        for coeff in &self.coeffs {
            let val = coeff.value() as u32;
            for bit in 0..d {
                // The bit may be secret (re-encryption in Decaps): do not branch on it.
                buf[bit_pos / 8] |= (((val >> bit) & 1) as u8) << (bit_pos % 8);
                bit_pos += 1;
            }
        }
        buf
    }

    /// ByteDecode_d for d < 12, FIPS 203 Algorithm 6.
    pub fn decode_d(buf: &[u8], d: usize) -> Self {
        let mut poly = Self::zero();
        let mut bit_pos = 0usize;
        for coeff in &mut poly.coeffs {
            let mut val = 0u32;
            for bit in 0..d {
                if bit_pos / 8 < buf.len() {
                    val |= (((buf[bit_pos / 8] >> (bit_pos % 8)) & 1) as u32) << bit;
                }
                bit_pos += 1;
            }
            *coeff = FieldElement::new(val as u16);
        }
        poly
    }
}

/// Vector of `k` polynomials.
pub struct PolyVec {
    polys: alloc::vec::Vec<Poly>,
}

impl PolyVec {
    /// Creates a zero vector of `k` polynomials.
    pub fn zero(k: usize) -> Self {
        let mut polys = alloc::vec::Vec::with_capacity(k);
        for _ in 0..k {
            polys.push(Poly::zero());
        }
        Self { polys }
    }

    /// Creates a `PolyVec` from an existing vector of polynomials.
    pub fn from_polys(polys: alloc::vec::Vec<Poly>) -> Self {
        Self { polys }
    }

    /// Returns the dimension (number of polynomials).
    pub fn len(&self) -> usize {
        self.polys.len()
    }

    /// Returns true if the vector is empty.
    pub fn is_empty(&self) -> bool {
        self.polys.is_empty()
    }

    /// Returns a reference to the i-th polynomial.
    pub fn poly(&self, i: usize) -> &Poly {
        &self.polys[i]
    }

    /// Returns a mutable reference to the i-th polynomial.
    pub fn poly_mut(&mut self, i: usize) -> &mut Poly {
        &mut self.polys[i]
    }

    /// Forward NTT on all polynomials (in-place).
    pub fn ntt(&mut self) {
        for p in self.polys.iter_mut() {
            p.ntt();
        }
    }

    /// Inverse NTT on all polynomials (in-place).
    pub fn ntt_inverse(&mut self) {
        for p in self.polys.iter_mut() {
            p.ntt_inverse();
        }
    }

    /// Pointwise addition: self + rhs.
    pub fn add(&self, rhs: &Self) -> Self {
        debug_assert_eq!(self.len(), rhs.len());
        let polys = self
            .polys
            .iter()
            .zip(rhs.polys.iter())
            .map(|(a, b)| a.add(b))
            .collect();
        Self { polys }
    }

    /// Inner product of two vectors in the NTT domain.
    pub fn inner_product_ntt(&self, rhs: &Self) -> Poly {
        debug_assert_eq!(self.len(), rhs.len());
        let mut result = Poly::zero();
        for (a, b) in self.polys.iter().zip(rhs.polys.iter()) {
            let product = a.ntt_multiply(b);
            result.add_assign(&product);
        }
        result
    }

    /// ByteEncode_12 of each polynomial.
    pub fn to_bytes(&self) -> alloc::vec::Vec<u8> {
        let mut buf = alloc::vec::Vec::with_capacity(self.len() * 384);
        for p in &self.polys {
            buf.extend_from_slice(Zeroizing::new(p.to_bytes()).as_slice());
        }
        buf
    }

    /// ByteDecode_12 of `k` polynomials. `buf` must have length `k * 384`.
    pub fn from_bytes(buf: &[u8], k: usize) -> Self {
        debug_assert_eq!(buf.len(), k * 384);
        let mut polys = alloc::vec::Vec::with_capacity(k);
        for i in 0..k {
            let chunk = &buf[i * 384..(i + 1) * 384];
            polys.push(Poly::from_bytes(
                chunk.try_into().expect("slice length mismatch"),
            ));
        }
        Self { polys }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mlkem::params::Q;

    /// `encode_d` before removing its branch.
    fn encode_d_branching(p: &Poly, d: usize) -> alloc::vec::Vec<u8> {
        let mut buf = alloc::vec![0u8; N * d / 8];
        let mut bit_pos = 0usize;
        for coeff in &p.coeffs {
            for bit in 0..d {
                if (coeff.value() >> bit) & 1 == 1 {
                    buf[bit_pos / 8] |= 1 << (bit_pos % 8);
                }
                bit_pos += 1;
            }
        }
        buf
    }

    #[test]
    fn test_encode_d_matches_branching_version_for_every_value() {
        for d in [1usize, 4, 5, 10, 11] {
            let values = 1usize << d;
            // Bit alignment repeats every 8 coefficients: shift each value through all.
            for start in (0..values).step_by(N) {
                for shift in 0..8 {
                    let p = Poly::from_coeffs(core::array::from_fn(|i| {
                        FieldElement::new(((start + i + shift) % values) as u16)
                    }));
                    assert_eq!(p.encode_d(d), encode_d_branching(&p, d), "d={d}");
                }
            }
        }
    }

    #[test]
    fn test_zero_poly() {
        let p = Poly::zero();
        for (i, coeff) in p.coeffs.iter().enumerate() {
            assert_eq!(coeff.value(), 0, "coefficient {i} should be 0");
        }
    }

    #[test]
    fn test_from_coeffs() {
        let mut coeffs = [FieldElement::ZERO; N];
        coeffs[0] = FieldElement::new(42);
        coeffs[1] = FieldElement::new(100);
        let p = Poly::from_coeffs(coeffs);
        assert_eq!(p.coeffs[0].value(), 42);
        assert_eq!(p.coeffs[1].value(), 100);
        assert_eq!(p.coeffs[2].value(), 0);
    }

    #[test]
    fn test_add() {
        let mut a_coeffs = [FieldElement::ZERO; N];
        let mut b_coeffs = [FieldElement::ZERO; N];
        a_coeffs[0] = FieldElement::new(100);
        a_coeffs[1] = FieldElement::new(3000);
        b_coeffs[0] = FieldElement::new(200);
        b_coeffs[1] = FieldElement::new(500);

        let a = Poly::from_coeffs(a_coeffs);
        let b = Poly::from_coeffs(b_coeffs);
        let c = a.add(&b);

        assert_eq!(c.coeffs[0].value(), 300);
        assert_eq!(c.coeffs[1].value(), 171);
    }

    #[test]
    fn test_sub() {
        let mut a_coeffs = [FieldElement::ZERO; N];
        let mut b_coeffs = [FieldElement::ZERO; N];
        a_coeffs[0] = FieldElement::new(100);
        b_coeffs[0] = FieldElement::new(200);

        let a = Poly::from_coeffs(a_coeffs);
        let b = Poly::from_coeffs(b_coeffs);
        let c = a.sub(&b);

        assert_eq!(c.coeffs[0].value(), 3229);
    }

    #[test]
    fn test_add_sub_inverse() {
        let mut a_coeffs = [FieldElement::ZERO; N];
        for (i, coeff) in a_coeffs.iter_mut().enumerate() {
            *coeff = FieldElement::new(((i * 37 + 13) % 3329) as u16);
        }
        let a = Poly::from_coeffs(a_coeffs);
        let b = a.add(&a).sub(&a);

        for i in 0..N {
            assert_eq!(b.coeffs[i].value(), a.coeffs[i].value(), "at index {i}");
        }
    }

    #[test]
    fn test_ntt_roundtrip() {
        let mut coeffs = [FieldElement::ZERO; N];
        for (i, coeff) in coeffs.iter_mut().enumerate() {
            *coeff = FieldElement::new(((i * 17 + 5) % 3329) as u16);
        }
        let original_coeffs = coeffs;
        let mut p = Poly::from_coeffs(coeffs);

        p.ntt();
        p.ntt_inverse();

        for i in 0..N {
            assert_eq!(
                p.coeffs[i].value(),
                original_coeffs[i].value(),
                "NTT roundtrip mismatch at {i}"
            );
        }
    }

    #[test]
    fn test_ntt_multiply_by_one() {
        let mut f_coeffs = [FieldElement::ZERO; N];
        for (i, coeff) in f_coeffs.iter_mut().enumerate() {
            *coeff = FieldElement::new(((i * 13 + 7) % 3329) as u16);
        }
        let original = f_coeffs;

        let mut one_coeffs = [FieldElement::ZERO; N];
        one_coeffs[0] = FieldElement::ONE;

        let mut f = Poly::from_coeffs(f_coeffs);
        let mut one = Poly::from_coeffs(one_coeffs);
        f.ntt();
        one.ntt();

        let mut result = f.ntt_multiply(&one);
        result.ntt_inverse();

        for i in 0..N {
            assert_eq!(
                result.coeffs[i].value(),
                original[i].value(),
                "multiply by 1 failed at {i}"
            );
        }
    }

    #[test]
    fn test_to_from_bytes_roundtrip() {
        let mut coeffs = [FieldElement::ZERO; N];
        for (i, coeff) in coeffs.iter_mut().enumerate() {
            *coeff = FieldElement::new(((i * 37 + 13) % 3329) as u16);
        }
        let p = Poly::from_coeffs(coeffs);

        let bytes = p.to_bytes();
        assert_eq!(bytes.len(), 384);

        let p2 = Poly::from_bytes(&bytes);
        for i in 0..N {
            assert_eq!(
                p2.coeffs[i].value(),
                p.coeffs[i].value(),
                "byte roundtrip mismatch at {i}"
            );
        }
    }

    #[test]
    fn test_to_from_bytes_zero() {
        let p = Poly::zero();
        let bytes = p.to_bytes();
        assert!(bytes.iter().all(|&b| b == 0));

        let p2 = Poly::from_bytes(&bytes);
        for coeff in &p2.coeffs {
            assert_eq!(coeff.value(), 0);
        }
    }

    #[test]
    fn test_to_from_bytes_max() {
        let coeffs = [FieldElement::new(Q - 1); N];
        let p = Poly::from_coeffs(coeffs);

        let bytes = p.to_bytes();
        let p2 = Poly::from_bytes(&bytes);
        for (i, coeff) in p2.coeffs.iter().enumerate() {
            assert_eq!(coeff.value(), Q - 1, "max value roundtrip at {i}");
        }
    }

    #[test]
    fn test_encode_decode_d_roundtrip() {
        let mut coeffs = [FieldElement::ZERO; N];
        for (i, coeff) in coeffs.iter_mut().enumerate() {
            *coeff = FieldElement::new((i % 16) as u16);
        }
        let p = Poly::from_coeffs(coeffs);

        let encoded = p.encode_d(4);
        assert_eq!(encoded.len(), 256 * 4 / 8);

        let p2 = Poly::decode_d(&encoded, 4);
        for i in 0..N {
            assert_eq!(
                p2.coeffs[i].value(),
                p.coeffs[i].value(),
                "encode_d/decode_d roundtrip at {i}"
            );
        }
    }

    #[test]
    fn test_encode_decode_d_10() {
        let mut coeffs = [FieldElement::ZERO; N];
        for (i, coeff) in coeffs.iter_mut().enumerate() {
            *coeff = FieldElement::new(((i * 7 + 3) % 1024) as u16);
        }
        let p = Poly::from_coeffs(coeffs);

        let encoded = p.encode_d(10);
        assert_eq!(encoded.len(), 256 * 10 / 8);

        let p2 = Poly::decode_d(&encoded, 10);
        for i in 0..N {
            assert_eq!(
                p2.coeffs[i].value(),
                p.coeffs[i].value(),
                "encode_d(10) roundtrip at {i}"
            );
        }
    }

    #[test]
    fn test_encode_decode_d_1() {
        let mut coeffs = [FieldElement::ZERO; N];
        for (i, coeff) in coeffs.iter_mut().enumerate() {
            *coeff = FieldElement::new((i % 2) as u16);
        }
        let p = Poly::from_coeffs(coeffs);

        let encoded = p.encode_d(1);
        assert_eq!(encoded.len(), 32);

        let p2 = Poly::decode_d(&encoded, 1);
        for i in 0..N {
            assert_eq!(
                p2.coeffs[i].value(),
                p.coeffs[i].value(),
                "encode_d(1) roundtrip at {i}"
            );
        }
    }

    #[test]
    fn test_polyvec_zero() {
        let pv = PolyVec::zero(3);
        assert_eq!(pv.len(), 3);
        for i in 0..3 {
            for j in 0..N {
                assert_eq!(pv.poly(i).coeffs[j].value(), 0);
            }
        }
    }

    #[test]
    fn test_polyvec_add() {
        let mut a = PolyVec::zero(2);
        let mut b = PolyVec::zero(2);
        a.poly_mut(0).coeffs[0] = FieldElement::new(100);
        b.poly_mut(0).coeffs[0] = FieldElement::new(200);

        let c = a.add(&b);
        assert_eq!(c.poly(0).coeffs[0].value(), 300);
    }

    #[test]
    fn test_polyvec_inner_product_ntt() {
        let mut a = PolyVec::zero(2);
        let mut b = PolyVec::zero(2);

        a.poly_mut(0).coeffs[0] = FieldElement::new(1);
        b.poly_mut(0).coeffs[0] = FieldElement::new(2);

        a.ntt();
        b.ntt();

        let mut result = a.inner_product_ntt(&b);
        result.ntt_inverse();

        assert_eq!(result.coeffs[0].value(), 2);
        for (i, coeff) in result.coeffs.iter().enumerate().skip(1) {
            assert_eq!(coeff.value(), 0, "non-zero at {i}");
        }
    }

    #[test]
    fn test_polyvec_to_from_bytes() {
        let mut pv = PolyVec::zero(3);
        for k in 0..3 {
            for i in 0..N {
                pv.poly_mut(k).coeffs[i] = FieldElement::new(((k * 1000 + i * 37) % 3329) as u16);
            }
        }

        let bytes = pv.to_bytes();
        assert_eq!(bytes.len(), 3 * 384);

        let pv2 = PolyVec::from_bytes(&bytes, 3);
        for k in 0..3 {
            for i in 0..N {
                assert_eq!(
                    pv2.poly(k).coeffs[i].value(),
                    pv.poly(k).coeffs[i].value(),
                    "polyvec byte roundtrip mismatch at poly {k}, coeff {i}"
                );
            }
        }
    }

    #[test]
    fn test_polyvec_is_empty() {
        assert!(PolyVec::zero(0).is_empty());
        assert!(!PolyVec::zero(1).is_empty());
    }
}
