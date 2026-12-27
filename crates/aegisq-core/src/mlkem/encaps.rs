use crate::error::AegisQError;
use crate::kem::{SecurityLevel, validate_public_key};
use crate::mlkem::math::compress::{compress_poly, decompress};
use crate::mlkem::math::poly::{Poly, PolyVec};
use crate::mlkem::params::{MlKemParams, N, params_for_level};
use crate::mlkem::sampling::{hash_g, hash_h, sample_noise_poly, sample_ntt};
use getrandom::fill;
use zeroize::Zeroizing;

struct OsRng;

impl OsRng {
    fn try_fill_bytes(&self, dest: &mut [u8]) -> Result<(), getrandom::Error> {
        fill(dest)
    }
}

/// K-PKE.Encrypt, FIPS 203 Algorithm 13. Decaps also uses it to re-encrypt.
pub(crate) fn k_pke_encrypt(
    ek_pke: &[u8],
    m: &[u8; 32],
    r_coins: &[u8],
    params: &MlKemParams,
) -> alloc::vec::Vec<u8> {
    let k = params.k;
    let eta1 = params.eta1;
    let eta2 = params.eta2;
    let du = params.du;
    let dv = params.dv;

    let t_hat_bytes = &ek_pke[..k * 384];
    let rho = &ek_pke[k * 384..k * 384 + 32];
    let t_hat = PolyVec::from_bytes(t_hat_bytes, k);

    let mut a_hat = alloc::vec::Vec::with_capacity(k * k);
    for i in 0..k {
        for j in 0..k {
            a_hat.push(sample_ntt(rho, i as u8, j as u8));
        }
    }

    let mut y = PolyVec::zero(k);
    for i in 0..k {
        *y.poly_mut(i) = sample_noise_poly(r_coins, i as u8, eta1);
    }

    let mut e1 = PolyVec::zero(k);
    for i in 0..k {
        *e1.poly_mut(i) = sample_noise_poly(r_coins, (k + i) as u8, eta2);
    }

    let e2 = sample_noise_poly(r_coins, (2 * k) as u8, eta2);

    y.ntt();

    // Row j of Â^T is column j of Â.
    let mut u = PolyVec::zero(k);
    for j in 0..k {
        let u_j = u.poly_mut(j);
        for i in 0..k {
            let product = a_hat[i * k + j].ntt_multiply(y.poly(i));
            u_j.add_assign(&product);
        }
        u_j.ntt_inverse();
        u_j.add_assign(e1.poly(j));
    }

    let mu = decode_message(m);

    let mut v = t_hat.inner_product_ntt(&y);
    v.ntt_inverse();
    v.add_assign(&e2);
    v.add_assign(&mu);

    // In Decaps this is c', which must stay secret: the caller clears `c`.
    let mut c = alloc::vec::Vec::with_capacity(k * N * du / 8 + N * dv / 8);
    for i in 0..k {
        let compressed = compress_poly(u.poly(i), du as u32);
        c.extend_from_slice(&Zeroizing::new(compressed.encode_d(du)));
    }

    let compressed_v = compress_poly(&v, dv as u32);
    c.extend_from_slice(&Zeroizing::new(compressed_v.encode_d(dv)));

    c
}

/// μ = Decompress₁(ByteDecode₁(m)), FIPS 203 Algorithm 13: a 1 bit becomes round(Q/2) = 1665.
fn decode_message(m: &[u8; 32]) -> Poly {
    let mut poly = Poly::zero();
    for i in 0..N {
        let byte_idx = i / 8;
        let bit_idx = i % 8;
        let bit = (m[byte_idx] >> bit_idx) & 1;
        poly.coeffs_mut()[i] = decompress(bit as u16, 1);
    }
    poly
}

/// m = ByteEncode₁(Compress₁(w)), FIPS 203 Algorithm 14.
#[allow(dead_code)]
pub(crate) fn encode_message(p: &Poly) -> Zeroizing<[u8; 32]> {
    use crate::mlkem::math::compress::compress;
    let mut m = Zeroizing::new([0u8; 32]);
    for i in 0..N {
        let bit = compress(p.coeffs()[i], 1);
        m[i / 8] |= (bit as u8) << (i % 8);
    }
    m
}

/// ML-KEM.Encaps, FIPS 203 Algorithm 16. Returns `(shared_secret, capsule)`.
///
/// # Errors
/// - `AegisQError::InvalidParameter` if `ek` has the wrong size or a coefficient >= q
/// - `AegisQError::RngError` if the OS CSPRNG is unavailable
pub fn ml_kem_encaps(
    ek: &[u8],
    level: SecurityLevel,
) -> Result<(Zeroizing<alloc::vec::Vec<u8>>, alloc::vec::Vec<u8>), AegisQError> {
    validate_public_key(ek, level)?;

    let mut m = Zeroizing::new([0u8; 32]);
    OsRng
        .try_fill_bytes(&mut *m)
        .map_err(|_| AegisQError::RngError)?;

    Ok(ml_kem_encaps_deterministic(ek, &m, level))
}

/// ML-KEM.Encaps from a given message: the shared part of [`ml_kem_encaps`], and for KAT
/// vectors. Never use it alone in production. `ek` must already be validated.
pub(crate) fn ml_kem_encaps_deterministic(
    ek: &[u8],
    m: &[u8; 32],
    level: SecurityLevel,
) -> (Zeroizing<alloc::vec::Vec<u8>>, alloc::vec::Vec<u8>) {
    let params = params_for_level(level);

    let h_ek = hash_h(ek);
    let mut g_input = Zeroizing::new([0u8; 64]);
    g_input[..32].copy_from_slice(m);
    g_input[32..].copy_from_slice(&h_ek);
    let g_output = hash_g(&*g_input);
    let (shared_secret, r_coins) = g_output.split_at(32);

    let capsule = k_pke_encrypt(ek, m, r_coins, &params);

    (Zeroizing::new(shared_secret.to_vec()), capsule)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mlkem::keygen::{ml_kem_keygen, ml_kem_keygen_deterministic};

    #[test]
    fn test_encaps_512_capsule_size() {
        let level = SecurityLevel::MlKem512;
        let (ek, _) = ml_kem_keygen(level).expect("keygen should succeed");
        let (ss, capsule) = ml_kem_encaps(&ek, level).expect("encaps should succeed");

        assert_eq!(
            capsule.len(),
            level.capsule_size(),
            "capsule size for ML-KEM-512"
        );
        assert_eq!(ss.len(), 32, "shared secret size");
    }

    #[test]
    fn test_encaps_768_capsule_size() {
        let level = SecurityLevel::MlKem768;
        let (ek, _) = ml_kem_keygen(level).expect("keygen should succeed");
        let (ss, capsule) = ml_kem_encaps(&ek, level).expect("encaps should succeed");

        assert_eq!(
            capsule.len(),
            level.capsule_size(),
            "capsule size for ML-KEM-768"
        );
        assert_eq!(ss.len(), 32, "shared secret size");
    }

    #[test]
    fn test_encaps_1024_capsule_size() {
        let level = SecurityLevel::MlKem1024;
        let (ek, _) = ml_kem_keygen(level).expect("keygen should succeed");
        let (ss, capsule) = ml_kem_encaps(&ek, level).expect("encaps should succeed");

        assert_eq!(
            capsule.len(),
            level.capsule_size(),
            "capsule size for ML-KEM-1024"
        );
        assert_eq!(ss.len(), 32, "shared secret size");
    }

    #[test]
    fn test_encaps_deterministic_consistent() {
        let d = [0x42u8; 32];
        let z = [0x13u8; 32];
        let m = [0x55u8; 32];
        let level = SecurityLevel::MlKem768;

        let (ek, _) = ml_kem_keygen_deterministic(&d, &z, level);

        let (ss1, c1) = ml_kem_encaps_deterministic(&ek, &m, level);
        let (ss2, c2) = ml_kem_encaps_deterministic(&ek, &m, level);

        assert_eq!(ss1, ss2, "deterministic encaps: same shared secret");
        assert_eq!(c1, c2, "deterministic encaps: same capsule");
    }

    #[test]
    fn test_encaps_different_messages() {
        let d = [0x01u8; 32];
        let z = [0x02u8; 32];
        let level = SecurityLevel::MlKem768;

        let (ek, _) = ml_kem_keygen_deterministic(&d, &z, level);

        let m1 = [0xAAu8; 32];
        let m2 = [0xBBu8; 32];

        let (ss1, c1) = ml_kem_encaps_deterministic(&ek, &m1, level);
        let (ss2, c2) = ml_kem_encaps_deterministic(&ek, &m2, level);

        assert_ne!(
            ss1, ss2,
            "different messages should give different shared secrets"
        );
        assert_ne!(c1, c2, "different messages should give different capsules");
    }

    #[test]
    fn test_encaps_random_different() {
        let level = SecurityLevel::MlKem768;
        let (ek, _) = ml_kem_keygen(level).expect("keygen should succeed");

        let (ss1, c1) = ml_kem_encaps(&ek, level).expect("encaps should succeed");
        let (ss2, c2) = ml_kem_encaps(&ek, level).expect("encaps should succeed");

        assert_ne!(
            ss1, ss2,
            "random encaps should produce different shared secrets"
        );
        assert_ne!(c1, c2, "random encaps should produce different capsules");
    }

    #[test]
    fn test_encaps_invalid_ek_size() {
        let level = SecurityLevel::MlKem768;
        let bad_ek = alloc::vec![0u8; 100];

        let result = ml_kem_encaps(&bad_ek, level);
        assert!(result.is_err(), "encaps should reject wrong ek size");
    }

    #[test]
    fn test_message_encode_decode_roundtrip() {
        let m: [u8; 32] = [
            0xFF, 0x00, 0xAA, 0x55, 0x0F, 0xF0, 0x33, 0xCC, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20,
            0x40, 0x80, 0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE, 0x12, 0x34, 0x56, 0x78,
            0x9A, 0xBC, 0xDE, 0xF0,
        ];

        let poly = decode_message(&m);
        let m_recovered = encode_message(&poly);

        assert_eq!(m, *m_recovered, "message encode/decode roundtrip failed");
    }

    #[test]
    fn test_message_decode_bits() {
        let mut m = [0u8; 32];
        m[0] = 0b10101010; // bits: 0,1,0,1,0,1,0,1

        let poly = decode_message(&m);

        assert_eq!(poly.coeffs()[0].value(), 0);
        assert_eq!(poly.coeffs()[1].value(), 1665);
        assert_eq!(poly.coeffs()[2].value(), 0);
        assert_eq!(poly.coeffs()[3].value(), 1665);
    }

    #[test]
    fn test_encaps_all_levels() {
        for level in [
            SecurityLevel::MlKem512,
            SecurityLevel::MlKem768,
            SecurityLevel::MlKem1024,
        ] {
            let (ek, _) = ml_kem_keygen(level).expect("keygen should succeed");
            let result = ml_kem_encaps(&ek, level);
            assert!(result.is_ok(), "encaps should succeed for {:?}", level);

            let (ss, capsule) = result.expect("already checked");
            assert_eq!(ss.len(), 32);
            assert_eq!(capsule.len(), level.capsule_size());
        }
    }

    #[test]
    fn test_capsule_component_sizes() {
        let level = SecurityLevel::MlKem768;
        let params = params_for_level(level);
        let c1_len = params.k * N * params.du / 8;
        let c2_len = N * params.dv / 8;
        assert_eq!(c1_len + c2_len, level.capsule_size());

        let level = SecurityLevel::MlKem512;
        let params = params_for_level(level);
        let c1_len = params.k * N * params.du / 8;
        let c2_len = N * params.dv / 8;
        assert_eq!(c1_len + c2_len, level.capsule_size());

        let level = SecurityLevel::MlKem1024;
        let params = params_for_level(level);
        let c1_len = params.k * N * params.du / 8;
        let c2_len = N * params.dv / 8;
        assert_eq!(c1_len + c2_len, level.capsule_size());
    }
}
