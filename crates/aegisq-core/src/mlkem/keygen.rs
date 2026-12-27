use crate::error::AegisQError;
use crate::kem::SecurityLevel;
use crate::mlkem::math::poly::PolyVec;
use crate::mlkem::params::{MlKemParams, params_for_level};
use crate::mlkem::sampling::{hash_g, hash_h, sample_noise_poly, sample_ntt};
use getrandom::fill;
use zeroize::Zeroizing;

struct OsRng;

impl OsRng {
    fn try_fill_bytes(&self, dest: &mut [u8]) -> Result<(), getrandom::Error> {
        fill(dest)
    }
}

struct CpaKeyPair {
    ek_pke: alloc::vec::Vec<u8>,
    dk_pke: Zeroizing<alloc::vec::Vec<u8>>,
}

/// K-PKE.KeyGen, FIPS 203 Algorithm 12.
fn k_pke_keygen(d: &[u8; 32], params: &MlKemParams) -> CpaKeyPair {
    let k = params.k;
    let eta1 = params.eta1;

    let mut g_input = Zeroizing::new([0u8; 33]);
    g_input[..32].copy_from_slice(d);
    g_input[32] = k as u8;
    let g_output = hash_g(&*g_input);
    let (rho, sigma) = g_output.split_at(32);

    // Row-major: Â[i][j] is a_hat[i * k + j].
    let mut a_hat = alloc::vec::Vec::with_capacity(k * k);
    for i in 0..k {
        for j in 0..k {
            a_hat.push(sample_ntt(rho, i as u8, j as u8));
        }
    }

    let mut s = PolyVec::zero(k);
    for i in 0..k {
        *s.poly_mut(i) = sample_noise_poly(sigma, i as u8, eta1);
    }

    let mut e = PolyVec::zero(k);
    for i in 0..k {
        *e.poly_mut(i) = sample_noise_poly(sigma, (k + i) as u8, eta1);
    }

    s.ntt();
    e.ntt();

    let mut t_hat = PolyVec::zero(k);
    for i in 0..k {
        let t_i = t_hat.poly_mut(i);
        for j in 0..k {
            let product = a_hat[i * k + j].ntt_multiply(s.poly(j));
            t_i.add_assign(&product);
        }
        t_i.add_assign(e.poly(i));
    }

    let t_hat_bytes = t_hat.to_bytes();
    let mut ek_pke = alloc::vec::Vec::with_capacity(t_hat_bytes.len() + 32);
    ek_pke.extend_from_slice(&t_hat_bytes);
    ek_pke.extend_from_slice(rho);

    let dk_pke = Zeroizing::new(s.to_bytes());

    CpaKeyPair { ek_pke, dk_pke }
}

/// ML-KEM.KeyGen, FIPS 203 Algorithm 15. Returns `(ek, dk)`, dk = dk_pke || ek || H(ek) || z.
///
/// # Errors
/// Returns `AegisQError::RngError` if the OS CSPRNG is unavailable.
pub fn ml_kem_keygen(
    level: SecurityLevel,
) -> Result<(alloc::vec::Vec<u8>, Zeroizing<alloc::vec::Vec<u8>>), AegisQError> {
    let mut d = Zeroizing::new([0u8; 32]);
    let mut z = Zeroizing::new([0u8; 32]);
    OsRng
        .try_fill_bytes(&mut *d)
        .map_err(|_| AegisQError::RngError)?;
    OsRng
        .try_fill_bytes(&mut *z)
        .map_err(|_| AegisQError::RngError)?;

    Ok(ml_kem_keygen_deterministic(&d, &z, level))
}

#[cfg(test)]
fn k_pke_keygen_deterministic(d: &[u8; 32], level: SecurityLevel) -> CpaKeyPair {
    let params = params_for_level(level);
    k_pke_keygen(d, &params)
}

/// ML-KEM.KeyGen from given seeds: the shared part of [`ml_kem_keygen`], and for KAT vectors.
/// Never use it alone in production.
pub(crate) fn ml_kem_keygen_deterministic(
    d: &[u8; 32],
    z: &[u8; 32],
    level: SecurityLevel,
) -> (alloc::vec::Vec<u8>, Zeroizing<alloc::vec::Vec<u8>>) {
    let params = params_for_level(level);
    let cpa_keys = k_pke_keygen(d, &params);

    let ek = cpa_keys.ek_pke;
    let h_ek = hash_h(&ek);
    let dk_len = cpa_keys.dk_pke.len() + ek.len() + 32 + 32;
    let mut dk = Zeroizing::new(alloc::vec::Vec::with_capacity(dk_len));
    dk.extend_from_slice(&cpa_keys.dk_pke);
    dk.extend_from_slice(&ek);
    dk.extend_from_slice(&h_ek);
    dk.extend_from_slice(z);

    (ek, dk)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kem::SecurityLevel;

    #[test]
    fn test_keygen_512_sizes() {
        let level = SecurityLevel::MlKem512;
        let (ek, dk) = ml_kem_keygen(level).expect("keygen should succeed");

        assert_eq!(ek.len(), level.public_key_size(), "ek size for ML-KEM-512");
        assert_eq!(dk.len(), level.secret_key_size(), "dk size for ML-KEM-512");
    }

    #[test]
    fn test_keygen_768_sizes() {
        let level = SecurityLevel::MlKem768;
        let (ek, dk) = ml_kem_keygen(level).expect("keygen should succeed");

        assert_eq!(ek.len(), level.public_key_size(), "ek size for ML-KEM-768");
        assert_eq!(dk.len(), level.secret_key_size(), "dk size for ML-KEM-768");
    }

    #[test]
    fn test_keygen_1024_sizes() {
        let level = SecurityLevel::MlKem1024;
        let (ek, dk) = ml_kem_keygen(level).expect("keygen should succeed");

        assert_eq!(ek.len(), level.public_key_size(), "ek size for ML-KEM-1024");
        assert_eq!(dk.len(), level.secret_key_size(), "dk size for ML-KEM-1024");
    }

    #[test]
    fn test_keygen_deterministic_consistent() {
        let d = [0x42u8; 32];
        let z = [0x13u8; 32];

        let (ek1, dk1) = ml_kem_keygen_deterministic(&d, &z, SecurityLevel::MlKem768);
        let (ek2, dk2) = ml_kem_keygen_deterministic(&d, &z, SecurityLevel::MlKem768);

        assert_eq!(ek1, ek2, "deterministic keygen must produce same ek");
        assert_eq!(dk1, dk2, "deterministic keygen must produce same dk");
    }

    #[test]
    fn test_keygen_different_seeds() {
        let d1 = [0x01u8; 32];
        let d2 = [0x02u8; 32];
        let z = [0x00u8; 32];

        let (ek1, _) = ml_kem_keygen_deterministic(&d1, &z, SecurityLevel::MlKem768);
        let (ek2, _) = ml_kem_keygen_deterministic(&d2, &z, SecurityLevel::MlKem768);

        assert_ne!(ek1, ek2, "different d seeds must produce different ek");
    }

    #[test]
    fn test_keygen_dk_structure_768() {
        let d = [0xAAu8; 32];
        let z = [0xBBu8; 32];
        let level = SecurityLevel::MlKem768;
        let k = 3usize;

        let (ek, dk) = ml_kem_keygen_deterministic(&d, &z, level);

        // dk layout: dk_pke (k*384) || ek (k*384 + 32) || H(ek) (32) || z (32)
        let dk_pke_len = k * 384;
        let ek_len = ek.len();

        assert_eq!(dk.len(), dk_pke_len + ek_len + 32 + 32);

        let ek_in_dk = &dk[dk_pke_len..dk_pke_len + ek_len];
        assert_eq!(ek_in_dk, &ek[..], "ek must be embedded in dk");

        let h_ek = hash_h(&ek);
        let h_ek_in_dk = &dk[dk_pke_len + ek_len..dk_pke_len + ek_len + 32];
        assert_eq!(h_ek_in_dk, &h_ek[..], "H(ek) must be in dk");

        let z_in_dk = &dk[dk.len() - 32..];
        assert_eq!(z_in_dk, &z[..], "z must be the last 32 bytes of dk");
    }

    #[test]
    fn test_keygen_dk_structure_512() {
        let d = [0xCCu8; 32];
        let z = [0xDDu8; 32];
        let level = SecurityLevel::MlKem512;
        let k = 2usize;

        let (ek, dk) = ml_kem_keygen_deterministic(&d, &z, level);

        let dk_pke_len = k * 384;
        let ek_len = ek.len();

        assert_eq!(dk.len(), dk_pke_len + ek_len + 32 + 32);

        assert_eq!(&dk[dk_pke_len..dk_pke_len + ek_len], &ek[..]);

        assert_eq!(&dk[dk.len() - 32..], &z[..]);
    }

    #[test]
    fn test_keygen_dk_structure_1024() {
        let d = [0xEEu8; 32];
        let z = [0xFFu8; 32];
        let level = SecurityLevel::MlKem1024;
        let k = 4usize;

        let (ek, dk) = ml_kem_keygen_deterministic(&d, &z, level);

        let dk_pke_len = k * 384;
        let ek_len = ek.len();

        assert_eq!(dk.len(), dk_pke_len + ek_len + 32 + 32);

        assert_eq!(&dk[dk_pke_len..dk_pke_len + ek_len], &ek[..]);

        assert_eq!(&dk[dk.len() - 32..], &z[..]);
    }

    #[test]
    fn test_keygen_ek_ends_with_rho() {
        let d = [0x55u8; 32];
        let z1 = [0x01u8; 32];
        let z2 = [0x02u8; 32];

        let (ek1, _) = ml_kem_keygen_deterministic(&d, &z1, SecurityLevel::MlKem768);
        let (ek2, _) = ml_kem_keygen_deterministic(&d, &z2, SecurityLevel::MlKem768);

        assert_eq!(ek1, ek2, "same d must produce same ek regardless of z");

        let rho1 = &ek1[ek1.len() - 32..];
        let rho2 = &ek2[ek2.len() - 32..];
        assert_eq!(rho1, rho2);
    }

    #[test]
    fn test_keygen_random_different() {
        let level = SecurityLevel::MlKem768;
        let (ek1, dk1) = ml_kem_keygen(level).expect("keygen should succeed");
        let (ek2, dk2) = ml_kem_keygen(level).expect("keygen should succeed");

        assert_ne!(ek1, ek2, "random keygen should produce different ek");
        assert_ne!(dk1, dk2, "random keygen should produce different dk");
    }

    #[test]
    fn test_keygen_dk_pke_decodable() {
        let d = [0x77u8; 32];
        let z = [0x88u8; 32];
        let level = SecurityLevel::MlKem768;
        let k = 3usize;

        let (_, dk) = ml_kem_keygen_deterministic(&d, &z, level);

        let dk_pke = &dk[..k * 384];

        let s_hat = PolyVec::from_bytes(dk_pke, k);
        assert_eq!(s_hat.len(), k);

        for i in 0..k {
            for j in 0..256 {
                assert!(
                    s_hat.poly(i).coeffs()[j].value() < 3329,
                    "coefficient out of range at poly {i}, coeff {j}"
                );
            }
        }
    }

    #[test]
    fn test_keygen_all_levels() {
        for level in [
            SecurityLevel::MlKem512,
            SecurityLevel::MlKem768,
            SecurityLevel::MlKem1024,
        ] {
            let result = ml_kem_keygen(level);
            assert!(result.is_ok(), "keygen should succeed for {:?}", level);
        }
    }

    #[test]
    fn test_cpa_keygen_deterministic() {
        let d = [0x33u8; 32];

        let kp1 = k_pke_keygen_deterministic(&d, SecurityLevel::MlKem768);
        let kp2 = k_pke_keygen_deterministic(&d, SecurityLevel::MlKem768);

        assert_eq!(
            kp1.ek_pke, kp2.ek_pke,
            "deterministic CPA keygen: same ek_pke"
        );
        assert_eq!(
            kp1.dk_pke, kp2.dk_pke,
            "deterministic CPA keygen: same dk_pke"
        );
    }
}
