use crate::mlkem::math::field::FieldElement;
use crate::mlkem::math::poly::Poly;
use crate::mlkem::params::{N, Q};
use sha3::{Digest, Sha3_256, Sha3_512};
use shake::digest::{ExtendableOutput, Update, XofReader};
use shake::{Shake128, Shake256};
use zeroize::Zeroizing;

/// G = SHA3-512, FIPS 203 §4.1.
pub fn hash_g(input: &[u8]) -> Zeroizing<[u8; 64]> {
    let mut hasher = Sha3_512::new();
    Digest::update(&mut hasher, input);
    let mut output = Zeroizing::new([0u8; 64]);
    Digest::finalize_into_reset(&mut hasher, (&mut *output).into());
    output
}

/// H = SHA3-256, FIPS 203 §4.1.
pub fn hash_h(input: &[u8]) -> [u8; 32] {
    Sha3_256::digest(input).into()
}

/// J = SHAKE-256 with 32 bytes of output, FIPS 203 §4.1.
pub fn hash_j(input: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut hasher = Shake256::default();
    Update::update(&mut hasher, input);
    let mut output = Zeroizing::new([0u8; 32]);
    hasher.finalize_xof().read(&mut *output);
    output
}

/// XOF = SHAKE-128, FIPS 203 §4.1.
pub fn xof(rho: &[u8], i: u8, j: u8) -> impl XofReader {
    let mut hasher = Shake128::default();
    Update::update(&mut hasher, rho);
    Update::update(&mut hasher, &[j, i]); // FIPS 203: j before i
    hasher.finalize_xof()
}

/// PRF_eta(s, b) = SHAKE-256(s || b), FIPS 203 §4.1.
pub fn prf(seed: &[u8], nonce: u8, output: &mut [u8]) {
    let mut hasher = Shake256::default();
    Update::update(&mut hasher, seed);
    Update::update(&mut hasher, &[nonce]);
    let mut reader = hasher.finalize_xof();
    reader.read(output);
}

/// SampleNTT: rejection sampling, FIPS 203 Algorithm 7.
pub fn sample_ntt(rho: &[u8], i: u8, j: u8) -> Poly {
    let mut reader = xof(rho, i, j);
    let mut poly = Poly::zero();
    let mut count = 0usize;

    while count < N {
        let mut buf = [0u8; 3];
        reader.read(&mut buf);

        let d1 = (buf[0] as u16) | (((buf[1] & 0x0F) as u16) << 8);
        let d2 = ((buf[1] >> 4) as u16) | ((buf[2] as u16) << 4);

        if d1 < Q && count < N {
            poly.coeffs_mut()[count] = FieldElement::new(d1);
            count += 1;
        }
        if d2 < Q && count < N {
            poly.coeffs_mut()[count] = FieldElement::new(d2);
            count += 1;
        }
    }

    poly
}

/// SamplePolyCBD_eta: centered binomial distribution, FIPS 203 Algorithm 8.
pub fn sample_poly_cbd(bytes: &[u8], eta: usize) -> Poly {
    match eta {
        2 => sample_poly_cbd_2(bytes),
        3 => sample_poly_cbd_3(bytes),
        _ => panic!("unsupported eta value: {}", eta),
    }
}

fn sample_poly_cbd_2(bytes: &[u8]) -> Poly {
    debug_assert_eq!(bytes.len(), 128);
    let mut poly = Poly::zero();

    for (i, &byte) in bytes.iter().enumerate().take(N / 2) {
        let x0 = (byte & 1) + ((byte >> 1) & 1);
        let y0 = ((byte >> 2) & 1) + ((byte >> 3) & 1);
        let x1 = ((byte >> 4) & 1) + ((byte >> 5) & 1);
        let y1 = ((byte >> 6) & 1) + ((byte >> 7) & 1);

        poly.coeffs_mut()[2 * i] = field_sub_small(x0, y0);
        poly.coeffs_mut()[2 * i + 1] = field_sub_small(x1, y1);
    }

    poly
}

fn sample_poly_cbd_3(bytes: &[u8]) -> Poly {
    debug_assert_eq!(bytes.len(), 192);
    let mut poly = Poly::zero();

    let mut bit_offset = 0usize;

    for i in 0..N {
        let mut x = 0u8;
        let mut y = 0u8;

        for _ in 0..3 {
            let byte_idx = bit_offset / 8;
            let bit_idx = bit_offset % 8;
            x += (bytes[byte_idx] >> bit_idx) & 1;
            bit_offset += 1;
        }

        for _ in 0..3 {
            let byte_idx = bit_offset / 8;
            let bit_idx = bit_offset % 8;
            y += (bytes[byte_idx] >> bit_idx) & 1;
            bit_offset += 1;
        }

        poly.coeffs_mut()[i] = field_sub_small(x, y);
    }

    poly
}

/// (x - y) mod Q. Both are secret noise: do not branch on them. Q + x - y stays positive
/// for any `u8` and `FieldElement::new` reduces it.
#[inline]
fn field_sub_small(x: u8, y: u8) -> FieldElement {
    FieldElement::new(Q + x as u16 - y as u16)
}

/// SamplePolyCBD_eta(PRF_eta(sigma, nonce)).
pub fn sample_noise_poly(sigma: &[u8], nonce: u8, eta: usize) -> Poly {
    let prf_len = 64 * eta;
    let mut bytes = Zeroizing::new(alloc::vec![0u8; prf_len]);
    prf(sigma, nonce, &mut bytes);
    sample_poly_cbd(&bytes, eta)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Stops compiling if the `zeroize` feature of `sha3` or `shake`, or the cleanup of
    /// `Poly`, is lost. `tests/zeroize.rs` checks the memory.
    #[test]
    fn secret_types_are_zeroized_on_drop() {
        fn requires<T: zeroize::ZeroizeOnDrop>() {}
        requires::<Poly>();
        requires::<Sha3_256>();
        requires::<Sha3_512>();
        requires::<Shake256>();
    }

    #[test]
    fn test_field_sub_small_matches_branching_version_for_every_pair() {
        for x in 0..=u8::MAX {
            for y in 0..=u8::MAX {
                let expected = if x >= y {
                    (x - y) as u16
                } else {
                    Q - (y - x) as u16
                };
                assert_eq!(field_sub_small(x, y).value(), expected, "x={x}, y={y}");
            }
        }
    }

    #[test]
    fn test_hash_g_deterministic() {
        let input = b"test input";
        let h1 = hash_g(input);
        let h2 = hash_g(input);
        assert_eq!(h1, h2);
    }

    #[test]
    fn test_hash_g_different_inputs() {
        let h1 = hash_g(b"input1");
        let h2 = hash_g(b"input2");
        assert_ne!(h1, h2);
    }

    #[test]
    fn test_hash_h_deterministic() {
        let h1 = hash_h(b"test");
        let h2 = hash_h(b"test");
        assert_eq!(h1, h2);
    }

    #[test]
    fn test_hash_j_deterministic() {
        let h1 = hash_j(b"test");
        let h2 = hash_j(b"test");
        assert_eq!(h1, h2);
    }

    #[test]
    fn test_hash_g_output_split() {
        let output = hash_g(b"seed");
        let rho = &output[..32];
        let sigma = &output[32..];
        assert_eq!(rho.len(), 32);
        assert_eq!(sigma.len(), 32);
        assert_ne!(rho, sigma);
    }

    #[test]
    fn test_prf_deterministic() {
        let seed = [42u8; 32];
        let mut out1 = [0u8; 128];
        let mut out2 = [0u8; 128];
        prf(&seed, 0, &mut out1);
        prf(&seed, 0, &mut out2);
        assert_eq!(out1, out2);
    }

    #[test]
    fn test_prf_different_nonces() {
        let seed = [42u8; 32];
        let mut out1 = [0u8; 128];
        let mut out2 = [0u8; 128];
        prf(&seed, 0, &mut out1);
        prf(&seed, 1, &mut out2);
        assert_ne!(out1, out2);
    }

    #[test]
    fn test_sample_ntt_in_range() {
        let rho = [0u8; 32];
        let poly = sample_ntt(&rho, 0, 0);
        for i in 0..N {
            assert!(
                poly.coeffs()[i].value() < Q,
                "coefficient {i} = {} >= Q",
                poly.coeffs()[i].value()
            );
        }
    }

    #[test]
    fn test_sample_ntt_deterministic() {
        let rho = [0u8; 32];
        let p1 = sample_ntt(&rho, 0, 0);
        let p2 = sample_ntt(&rho, 0, 0);
        for i in 0..N {
            assert_eq!(p1.coeffs()[i].value(), p2.coeffs()[i].value());
        }
    }

    #[test]
    fn test_sample_ntt_different_positions() {
        let rho = [0u8; 32];
        let p1 = sample_ntt(&rho, 0, 0);
        let p2 = sample_ntt(&rho, 0, 1);
        let mut differs = false;
        for i in 0..N {
            if p1.coeffs()[i].value() != p2.coeffs()[i].value() {
                differs = true;
                break;
            }
        }
        assert!(
            differs,
            "different (i,j) should produce different polynomials"
        );
    }

    #[test]
    fn test_sample_ntt_fills_all_256() {
        let rho = [1u8; 32];
        let poly = sample_ntt(&rho, 0, 0);
        let all_zero = poly.coeffs().iter().all(|c| c.value() == 0);
        assert!(!all_zero, "sampled polynomial should not be all zeros");
    }

    #[test]
    fn test_cbd_2_in_range() {
        let seed = [42u8; 32];
        let poly = sample_noise_poly(&seed, 0, 2);
        let valid = [0, 1, 2, Q - 2, Q - 1];
        for i in 0..N {
            let v = poly.coeffs()[i].value();
            assert!(
                valid.contains(&v),
                "CBD_2 coefficient {i} = {v}, not in {{-2..2}}"
            );
        }
    }

    #[test]
    fn test_cbd_3_in_range() {
        let seed = [42u8; 32];
        let poly = sample_noise_poly(&seed, 0, 3);
        let valid = [0, 1, 2, 3, Q - 3, Q - 2, Q - 1];
        for i in 0..N {
            let v = poly.coeffs()[i].value();
            assert!(
                valid.contains(&v),
                "CBD_3 coefficient {i} = {v}, not in {{-3..3}}"
            );
        }
    }

    #[test]
    fn test_cbd_deterministic() {
        let seed = [0u8; 32];
        let p1 = sample_noise_poly(&seed, 0, 2);
        let p2 = sample_noise_poly(&seed, 0, 2);
        for i in 0..N {
            assert_eq!(p1.coeffs()[i].value(), p2.coeffs()[i].value());
        }
    }

    #[test]
    fn test_cbd_different_nonces() {
        let seed = [0u8; 32];
        let p1 = sample_noise_poly(&seed, 0, 2);
        let p2 = sample_noise_poly(&seed, 1, 2);
        let mut differs = false;
        for i in 0..N {
            if p1.coeffs()[i].value() != p2.coeffs()[i].value() {
                differs = true;
                break;
            }
        }
        assert!(differs, "different nonces should produce different noise");
    }

    #[test]
    fn test_cbd_2_distribution() {
        let seed = [123u8; 32];
        let poly = sample_noise_poly(&seed, 0, 2);
        let mut sum = 0i64;
        for i in 0..N {
            let v = poly.coeffs()[i].value();
            let signed = if v <= 2 {
                v as i64
            } else {
                v as i64 - Q as i64
            };
            sum += signed;
        }
        // The standard deviation is about 16: 100 is far beyond chance.
        assert!(sum.abs() < 100, "CBD_2 sum = {sum}, too far from 0");
    }

    #[test]
    fn test_cbd_all_zeros_input() {
        let bytes = [0u8; 128];
        let poly = sample_poly_cbd(&bytes, 2);
        for i in 0..N {
            assert_eq!(poly.coeffs()[i].value(), 0, "all-zero input at {i}");
        }
    }

    #[test]
    fn test_cbd_all_ones_input() {
        let bytes = [0xFFu8; 128];
        let poly = sample_poly_cbd(&bytes, 2);
        for i in 0..N {
            assert_eq!(
                poly.coeffs()[i].value(),
                0,
                "all-ones input should give 0 (x=2, y=2) at {i}"
            );
        }
    }
}
