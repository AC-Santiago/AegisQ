//! Number Theoretic Transform sobre Z_q (FIPS 203 §4.3).

use crate::mlkem::math::field::FieldElement;
use crate::mlkem::params::N;

/// `ZETAS[i] = 17^{BitRev_7(i)} mod q`, FIPS 203 §4.3.
const ZETAS: [u16; 128] = [
    1, 1729, 2580, 3289, 2642, 630, 1897, 848, 1062, 1919, 193, 797, 2786, 3260, 569, 1746, 296,
    2447, 1339, 1476, 3046, 56, 2240, 1333, 1426, 2094, 535, 2882, 2393, 2879, 1974, 821, 289, 331,
    3253, 1756, 1197, 2304, 2277, 2055, 650, 1977, 2513, 632, 2865, 33, 1320, 1915, 2319, 1435,
    807, 452, 1438, 2868, 1534, 2402, 2647, 2617, 1481, 648, 2474, 3110, 1227, 910, 17, 2761, 583,
    2649, 1637, 723, 2288, 1100, 1409, 2662, 3281, 233, 756, 2156, 3015, 3050, 1703, 1651, 2789,
    1789, 1847, 952, 1461, 2687, 939, 2308, 2437, 2388, 733, 2337, 268, 641, 1584, 2298, 2037,
    3220, 375, 2549, 2090, 1645, 1063, 319, 2773, 757, 2099, 561, 2466, 2594, 2804, 1092, 403,
    1026, 1143, 2150, 2775, 886, 1722, 1212, 1874, 1029, 2110, 2935, 885, 2154,
];

/// 128^{-1} mod q. Not 256^{-1}: the transform works on 128 pairs of coefficients.
const N_INV: u16 = 3303;

/// Forward NTT in place, FIPS 203 Algorithm 9.
pub fn ntt(coeffs: &mut [FieldElement; N]) {
    let mut k: usize = 1;
    let mut len: usize = 128;

    while len >= 2 {
        let mut start: usize = 0;
        while start < N {
            let zeta = FieldElement::new(ZETAS[k]);
            k += 1;

            let mut j = start;
            while j < start + len {
                let t = zeta.mul(coeffs[j + len]);
                coeffs[j + len] = coeffs[j].sub(t);
                coeffs[j] = coeffs[j].add(t);
                j += 1;
            }

            start += 2 * len;
        }
        len >>= 1;
    }
}

/// Inverse NTT in place, FIPS 203 Algorithm 10.
pub fn ntt_inverse(coeffs: &mut [FieldElement; N]) {
    let mut k: usize = 127;
    let mut len: usize = 2;

    while len <= 128 {
        let mut start: usize = 0;
        while start < N {
            // Walking the table in reverse needs the negated zetas; equivalent to Algorithm 10.
            let zeta = FieldElement::new(ZETAS[k]).neg();
            k = k.wrapping_sub(1);
            let mut j = start;
            while j < start + len {
                let t = coeffs[j];
                coeffs[j] = t.add(coeffs[j + len]);
                coeffs[j + len] = zeta.mul(t.sub(coeffs[j + len]));
                j += 1;
            }

            start += 2 * len;
        }
        len <<= 1;
    }

    let n_inv = FieldElement::new(N_INV);
    for coeff in coeffs.iter_mut() {
        *coeff = coeff.mul(n_inv);
    }
}

/// Product of two polynomials mod X^2 - gamma, FIPS 203 Algorithm 11.
#[inline]
pub fn basemul(
    a0: FieldElement,
    a1: FieldElement,
    b0: FieldElement,
    b1: FieldElement,
    gamma: FieldElement,
) -> (FieldElement, FieldElement) {
    let c0 = a0.mul(b0).add(a1.mul(b1).mul(gamma));
    let c1 = a0.mul(b1).add(a1.mul(b0));
    (c0, c1)
}

/// Multiplies two polynomials that are already in the NTT domain.
pub fn ntt_multiply(a: &[FieldElement; N], b: &[FieldElement; N], result: &mut [FieldElement; N]) {
    for i in 0..64 {
        let gamma_pos = FieldElement::new(ZETAS[64 + i]);
        let (c0, c1) = basemul(a[4 * i], a[4 * i + 1], b[4 * i], b[4 * i + 1], gamma_pos);
        result[4 * i] = c0;
        result[4 * i + 1] = c1;

        let gamma_neg = gamma_pos.neg();
        let (c0, c1) = basemul(
            a[4 * i + 2],
            a[4 * i + 3],
            b[4 * i + 2],
            b[4 * i + 3],
            gamma_neg,
        );
        result[4 * i + 2] = c0;
        result[4 * i + 3] = c1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    fn zero_poly() -> [FieldElement; N] {
        [FieldElement::ZERO; N]
    }

    fn poly_from_slice(values: &[u16]) -> [FieldElement; N] {
        let mut poly = zero_poly();
        for (i, &v) in values.iter().enumerate() {
            if i < N {
                poly[i] = FieldElement::new(v);
            }
        }
        poly
    }

    #[test]
    fn test_ntt_inverse_roundtrip_zero() {
        let mut poly = zero_poly();
        ntt(&mut poly);
        ntt_inverse(&mut poly);
        for (i, c) in poly.iter().enumerate() {
            assert_eq!(c.value(), 0, "coefficient {i} should be 0 after roundtrip");
        }
    }

    #[test]
    fn test_ntt_inverse_roundtrip_one() {
        let original = poly_from_slice(&[1]);
        let mut poly = original;
        ntt(&mut poly);
        ntt_inverse(&mut poly);
        for (i, c) in poly.iter().enumerate() {
            assert_eq!(
                c.value(),
                original[i].value(),
                "coefficient {i} mismatch after roundtrip"
            );
        }
    }

    #[test]
    fn test_ntt_inverse_roundtrip_x() {
        let original = poly_from_slice(&[0, 1]);
        let mut poly = original;
        ntt(&mut poly);
        ntt_inverse(&mut poly);
        for (i, c) in poly.iter().enumerate() {
            assert_eq!(
                c.value(),
                original[i].value(),
                "coefficient {i} mismatch after roundtrip"
            );
        }
    }

    #[test]
    fn test_ntt_inverse_roundtrip_arbitrary() {
        let mut values = [0u16; N];
        for (i, v) in values.iter_mut().enumerate() {
            *v = ((i * 37 + 13) % 3329) as u16;
        }
        let original = poly_from_slice(&values);
        let mut poly = original;
        ntt(&mut poly);
        ntt_inverse(&mut poly);
        for (i, c) in poly.iter().enumerate() {
            assert_eq!(
                c.value(),
                original[i].value(),
                "coefficient {i} mismatch after arbitrary roundtrip"
            );
        }
    }

    #[test]
    fn test_ntt_inverse_roundtrip_all_ones() {
        let values = [1u16; N];
        let original = poly_from_slice(&values);
        let mut poly = original;
        ntt(&mut poly);
        ntt_inverse(&mut poly);
        for (i, c) in poly.iter().enumerate() {
            assert_eq!(
                c.value(),
                original[i].value(),
                "coefficient {i} mismatch for all-ones roundtrip"
            );
        }
    }

    #[test]
    fn test_ntt_inverse_roundtrip_max_values() {
        let values = [3328u16; N];
        let original = poly_from_slice(&values);
        let mut poly = original;
        ntt(&mut poly);
        ntt_inverse(&mut poly);
        for (i, c) in poly.iter().enumerate() {
            assert_eq!(
                c.value(),
                original[i].value(),
                "coefficient {i} mismatch for max-values roundtrip"
            );
        }
    }

    #[test]
    fn test_ntt_is_not_identity() {
        let original = poly_from_slice(&[1, 2, 3, 4, 5]);
        let mut poly = original;
        ntt(&mut poly);

        let mut all_same = true;
        for i in 0..N {
            if poly[i].value() != original[i].value() {
                all_same = false;
                break;
            }
        }
        assert!(!all_same, "NTT should transform the polynomial");
    }

    #[test]
    fn test_ntt_linearity() {
        let a_vals: Vec<u16> = (0..N).map(|i| ((i * 7 + 3) % 3329) as u16).collect();
        let b_vals: Vec<u16> = (0..N).map(|i| ((i * 11 + 5) % 3329) as u16).collect();

        let mut a = poly_from_slice(&a_vals);
        let mut b = poly_from_slice(&b_vals);

        let mut sum = zero_poly();
        for i in 0..N {
            sum[i] = a[i].add(b[i]);
        }

        ntt(&mut a);
        ntt(&mut b);
        ntt(&mut sum);

        for i in 0..N {
            let expected = a[i].add(b[i]);
            assert_eq!(
                sum[i].value(),
                expected.value(),
                "NTT linearity failed at coefficient {i}"
            );
        }
    }

    #[test]
    fn test_ntt_multiply_by_one() {
        let f_vals: Vec<u16> = (0..N).map(|i| ((i * 13 + 7) % 3329) as u16).collect();
        let mut f = poly_from_slice(&f_vals);
        let mut one = poly_from_slice(&[1]);

        ntt(&mut f);
        ntt(&mut one);

        let mut result = zero_poly();
        ntt_multiply(&f, &one, &mut result);

        ntt_inverse(&mut result);

        for (i, &v) in f_vals.iter().enumerate() {
            let expected = v % 3329;
            assert_eq!(
                result[i].value(),
                expected,
                "multiply by 1 failed at coefficient {i}"
            );
        }
    }

    #[test]
    fn test_ntt_multiply_by_zero() {
        let f_vals: Vec<u16> = (0..N).map(|i| ((i * 13 + 7) % 3329) as u16).collect();
        let mut f = poly_from_slice(&f_vals);
        let mut zero = zero_poly();

        ntt(&mut f);
        ntt(&mut zero);

        let mut result = zero_poly();
        ntt_multiply(&f, &zero, &mut result);

        ntt_inverse(&mut result);

        for (i, c) in result.iter().enumerate() {
            assert_eq!(c.value(), 0, "multiply by 0 not zero at coefficient {i}");
        }
    }

    #[test]
    fn test_ntt_multiply_commutativity() {
        let a_vals: Vec<u16> = (0..N).map(|i| ((i * 7 + 3) % 3329) as u16).collect();
        let b_vals: Vec<u16> = (0..N).map(|i| ((i * 11 + 5) % 3329) as u16).collect();

        let mut a = poly_from_slice(&a_vals);
        let mut b = poly_from_slice(&b_vals);

        ntt(&mut a);
        ntt(&mut b);

        let mut ab = zero_poly();
        let mut ba = zero_poly();
        ntt_multiply(&a, &b, &mut ab);
        ntt_multiply(&b, &a, &mut ba);

        for i in 0..N {
            assert_eq!(
                ab[i].value(),
                ba[i].value(),
                "commutativity failed at coefficient {i}"
            );
        }
    }

    #[test]
    fn test_zetas_table_correctness() {
        let zeta = FieldElement::new(crate::mlkem::params::ZETA);

        for (i, &table_zeta) in ZETAS.iter().enumerate() {
            let mut br = 0usize;
            let mut x = i;
            for _ in 0..7 {
                br = (br << 1) | (x & 1);
                x >>= 1;
            }

            let mut power = FieldElement::ONE;
            for _ in 0..br {
                power = power.mul(zeta);
            }

            assert_eq!(
                table_zeta,
                power.value(),
                "ZETAS[{i}] should be zeta^{br} = {} but got {}",
                power.value(),
                table_zeta
            );
        }
    }

    #[test]
    fn test_n_inv_constant() {
        let n = FieldElement::new(128);
        let n_inv = FieldElement::new(N_INV);
        assert_eq!(n.mul(n_inv).value(), 1, "128 * N_INV should be 1 mod Q");
    }

    #[test]
    fn test_basemul_identity() {
        let one = FieldElement::ONE;
        let zero = FieldElement::ZERO;
        let a0 = FieldElement::new(1234);
        let a1 = FieldElement::new(5678 % 3329);
        let gamma = FieldElement::new(17);

        let (c0, c1) = basemul(one, zero, a0, a1, gamma);
        assert_eq!(c0.value(), a0.value());
        assert_eq!(c1.value(), a1.value());
    }

    #[test]
    fn test_basemul_zero() {
        let a0 = FieldElement::new(1234);
        let a1 = FieldElement::new(2345);
        let zero = FieldElement::ZERO;
        let gamma = FieldElement::new(17);

        let (c0, c1) = basemul(a0, a1, zero, zero, gamma);
        assert_eq!(c0.value(), 0);
        assert_eq!(c1.value(), 0);
    }

    #[test]
    fn test_ntt_multiply_vs_schoolbook_small() {
        let f_coeffs: [u16; 256] = {
            let mut c = [0u16; 256];
            c[0] = 1;
            c[1] = 2;
            c[2] = 3;
            c
        };
        let g_coeffs: [u16; 256] = {
            let mut c = [0u16; 256];
            c[0] = 4;
            c[1] = 5;
            c
        };

        let mut schoolbook = [0u32; 256];
        for (i, &f_coeff) in f_coeffs.iter().enumerate() {
            if f_coeff == 0 {
                continue;
            }
            for (j, &g_coeff) in g_coeffs.iter().enumerate() {
                if g_coeff == 0 {
                    continue;
                }
                let idx = i + j;
                if idx < 256 {
                    schoolbook[idx] += f_coeff as u32 * g_coeff as u32;
                } else {
                    // X^256 = -1, so X^(256+k) = -X^k
                    let wrap_idx = idx - 256;
                    schoolbook[wrap_idx] += 3329 * 3329; // add enough to avoid underflow
                    schoolbook[wrap_idx] -= f_coeff as u32 * g_coeff as u32;
                }
            }
        }
        let expected: Vec<u16> = schoolbook.iter().map(|&v| (v % 3329) as u16).collect();

        let mut f = poly_from_slice(&f_coeffs);
        let mut g = poly_from_slice(&g_coeffs);
        ntt(&mut f);
        ntt(&mut g);
        let mut result = zero_poly();
        ntt_multiply(&f, &g, &mut result);
        ntt_inverse(&mut result);

        for i in 0..256 {
            assert_eq!(
                result[i].value(),
                expected[i],
                "NTT multiply vs schoolbook mismatch at coefficient {i}: got {}, expected {}",
                result[i].value(),
                expected[i]
            );
        }
    }
}
