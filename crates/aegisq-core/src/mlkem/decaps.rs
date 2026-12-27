use crate::error::AegisQError;
use crate::kem::{SecurityLevel, validate_secret_key};
use crate::mlkem::encaps::{encode_message, k_pke_encrypt};
use crate::mlkem::math::compress::decompress_poly;
use crate::mlkem::math::poly::{Poly, PolyVec};
use crate::mlkem::params::{MlKemParams, N, params_for_level};
use crate::mlkem::sampling::{hash_g, hash_j};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// K-PKE.Decrypt, FIPS 203 Algorithm 14.
fn k_pke_decrypt(dk_pke: &[u8], c: &[u8], params: &MlKemParams) -> Zeroizing<[u8; 32]> {
    let k = params.k;
    let du = params.du;
    let dv = params.dv;

    let c1_len = k * N * du / 8;
    let c1 = &c[..c1_len];
    let c2 = &c[c1_len..];

    let mut u_prime = PolyVec::zero(k);
    for i in 0..k {
        let chunk = &c1[i * (N * du / 8)..(i + 1) * (N * du / 8)];
        let encoded = Poly::decode_d(chunk, du);
        *u_prime.poly_mut(i) = decompress_poly(&encoded, du as u32);
    }

    let encoded_v = Poly::decode_d(c2, dv);
    let v_prime = decompress_poly(&encoded_v, dv as u32);

    let s_hat = PolyVec::from_bytes(dk_pke, k);

    u_prime.ntt();
    let mut inner = s_hat.inner_product_ntt(&u_prime);
    inner.ntt_inverse();
    let w = v_prime.sub(&inner);

    encode_message(&w)
}

/// ML-KEM.Decaps, FIPS 203 Algorithm 17.
///
/// Never returns an error for an invalid ciphertext: it returns the pseudorandom key
/// `J(z || c)` (implicit rejection, §7.3). An error would be an oracle for CCA2 attacks.
///
/// # Errors
/// - `AegisQError::InvalidParameter` if `dk` or `c` have the wrong size, or `dk`
///   does not match its stored H(ek)
///   (structural errors only — NOT for invalid ciphertext content)
pub fn ml_kem_decaps(
    c: &[u8],
    dk: &[u8],
    level: SecurityLevel,
) -> Result<Zeroizing<alloc::vec::Vec<u8>>, AegisQError> {
    let params = params_for_level(level);
    let k = params.k;

    // Structural checks only: they do not depend on the content of `c`.
    validate_secret_key(dk, level)?;

    let expected_c_len = level.capsule_size();
    if c.len() != expected_c_len {
        return Err(AegisQError::InvalidParameter("capsule has incorrect size"));
    }

    // dk = dk_pke || ek || H(ek) || z
    let dk_pke_len = k * 384;
    let ek_len = k * 384 + 32;

    let dk_pke = &dk[..dk_pke_len];
    let ek = &dk[dk_pke_len..dk_pke_len + ek_len];
    let (h, z) = dk[dk_pke_len + ek_len..].split_at(32);

    let m_prime = k_pke_decrypt(dk_pke, c, &params);

    let mut g_input = Zeroizing::new([0u8; 64]);
    g_input[..32].copy_from_slice(&*m_prime);
    g_input[32..].copy_from_slice(h);
    let g_output = hash_g(&*g_input);
    let (k_bar_prime, r_prime) = g_output.split_at(32);

    let mut j_input = Zeroizing::new(alloc::vec::Vec::with_capacity(32 + c.len()));
    j_input.extend_from_slice(z);
    j_input.extend_from_slice(c);
    let k_bar_reject = hash_j(&j_input);

    let c_prime = Zeroizing::new(k_pke_encrypt(ek, &m_prime, r_prime, &params));

    // FIPS 203 §7.3: MUST be constant-time to prevent CCA2 attacks.
    let capsules_match: subtle::Choice = c.ct_eq(c_prime.as_slice());

    let mut shared_secret = Zeroizing::new(alloc::vec![0u8; 32]);
    for i in 0..32 {
        shared_secret[i] = subtle::ConditionallySelectable::conditional_select(
            &k_bar_reject[i],
            &k_bar_prime[i],
            capsules_match,
        );
    }

    Ok(shared_secret)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mlkem::encaps::{ml_kem_encaps, ml_kem_encaps_deterministic};
    use crate::mlkem::keygen::{ml_kem_keygen, ml_kem_keygen_deterministic};

    #[test]
    fn test_roundtrip_768() {
        let level = SecurityLevel::MlKem768;
        let (ek, dk) = ml_kem_keygen(level).expect("keygen");
        let (ss_encaps, capsule) = ml_kem_encaps(&ek, level).expect("encaps");
        let ss_decaps = ml_kem_decaps(&capsule, &dk, level).expect("decaps");

        assert_eq!(
            ss_encaps, ss_decaps,
            "shared secrets must match after roundtrip"
        );
    }

    #[test]
    fn test_roundtrip_512() {
        let level = SecurityLevel::MlKem512;
        let (ek, dk) = ml_kem_keygen(level).expect("keygen");
        let (ss_encaps, capsule) = ml_kem_encaps(&ek, level).expect("encaps");
        let ss_decaps = ml_kem_decaps(&capsule, &dk, level).expect("decaps");

        assert_eq!(ss_encaps, ss_decaps, "roundtrip ML-KEM-512");
    }

    #[test]
    fn test_roundtrip_1024() {
        let level = SecurityLevel::MlKem1024;
        let (ek, dk) = ml_kem_keygen(level).expect("keygen");
        let (ss_encaps, capsule) = ml_kem_encaps(&ek, level).expect("encaps");
        let ss_decaps = ml_kem_decaps(&capsule, &dk, level).expect("decaps");

        assert_eq!(ss_encaps, ss_decaps, "roundtrip ML-KEM-1024");
    }

    #[test]
    fn test_roundtrip_deterministic() {
        let d = [0x42u8; 32];
        let z = [0x13u8; 32];
        let m = [0xAAu8; 32];
        let level = SecurityLevel::MlKem768;

        let (ek, dk) = ml_kem_keygen_deterministic(&d, &z, level);
        let (ss_encaps, capsule) = ml_kem_encaps_deterministic(&ek, &m, level);
        let ss_decaps = ml_kem_decaps(&capsule, &dk, level).expect("decaps");

        assert_eq!(ss_encaps, ss_decaps, "deterministic roundtrip");
    }

    #[test]
    fn test_implicit_rejection_tampered_capsule() {
        let level = SecurityLevel::MlKem768;
        let (ek, dk) = ml_kem_keygen(level).expect("keygen");
        let (ss_encaps, mut capsule) = ml_kem_encaps(&ek, level).expect("encaps");

        capsule[0] ^= 0xFF;
        capsule[100] ^= 0xFF;
        capsule[500] ^= 0xFF;

        let ss_decaps = ml_kem_decaps(&capsule, &dk, level).expect("decaps must not fail");

        assert_ne!(
            ss_encaps, ss_decaps,
            "tampered capsule must produce different shared secret (implicit rejection)"
        );

        assert_eq!(ss_decaps.len(), 32);
    }

    #[test]
    fn test_implicit_rejection_deterministic() {
        let d = [0x01u8; 32];
        let z = [0x02u8; 32];
        let m = [0x03u8; 32];
        let level = SecurityLevel::MlKem768;

        let (ek, dk) = ml_kem_keygen_deterministic(&d, &z, level);
        let (_, mut capsule) = ml_kem_encaps_deterministic(&ek, &m, level);

        capsule[0] ^= 0xFF;

        let ss1 = ml_kem_decaps(&capsule, &dk, level).expect("decaps");
        let ss2 = ml_kem_decaps(&capsule, &dk, level).expect("decaps");

        assert_eq!(
            ss1, ss2,
            "implicit rejection must be deterministic for same (z, c)"
        );
    }

    #[test]
    fn test_wrong_dk_different_secret() {
        let level = SecurityLevel::MlKem768;
        let (ek, _dk_correct) = ml_kem_keygen(level).expect("keygen");
        let (_ek2, dk_wrong) = ml_kem_keygen(level).expect("keygen2");

        let (ss_encaps, capsule) = ml_kem_encaps(&ek, level).expect("encaps");
        let ss_decaps = ml_kem_decaps(&capsule, &dk_wrong, level).expect("decaps");

        assert_ne!(
            ss_encaps, ss_decaps,
            "wrong dk should produce different shared secret"
        );
    }

    #[test]
    fn test_decaps_invalid_dk_size() {
        let level = SecurityLevel::MlKem768;
        let bad_dk = alloc::vec![0u8; 100];
        let capsule = alloc::vec![0u8; level.capsule_size()];

        let result = ml_kem_decaps(&capsule, &bad_dk, level);
        assert!(result.is_err(), "decaps should reject wrong dk size");
    }

    #[test]
    fn test_decaps_invalid_capsule_size() {
        let level = SecurityLevel::MlKem768;
        let (_, dk) = ml_kem_keygen(level).expect("keygen");
        let bad_capsule = alloc::vec![0u8; 100];

        let result = ml_kem_decaps(&bad_capsule, &dk, level);
        assert!(result.is_err(), "decaps should reject wrong capsule size");
    }

    #[test]
    fn test_multiple_roundtrips_same_keypair() {
        let level = SecurityLevel::MlKem768;
        let (ek, dk) = ml_kem_keygen(level).expect("keygen");

        for _ in 0..5 {
            let (ss_enc, capsule) = ml_kem_encaps(&ek, level).expect("encaps");
            let ss_dec = ml_kem_decaps(&capsule, &dk, level).expect("decaps");
            assert_eq!(ss_enc, ss_dec, "roundtrip must succeed with same keypair");
        }
    }

    #[test]
    fn test_shared_secret_size() {
        let level = SecurityLevel::MlKem768;
        let (ek, dk) = ml_kem_keygen(level).expect("keygen");
        let (_, capsule) = ml_kem_encaps(&ek, level).expect("encaps");
        let ss = ml_kem_decaps(&capsule, &dk, level).expect("decaps");

        assert_eq!(ss.len(), 32, "shared secret must be 32 bytes");
    }

    #[test]
    fn test_roundtrip_all_levels() {
        for level in [
            SecurityLevel::MlKem512,
            SecurityLevel::MlKem768,
            SecurityLevel::MlKem1024,
        ] {
            let (ek, dk) = ml_kem_keygen(level).expect("keygen");
            let (ss_enc, capsule) = ml_kem_encaps(&ek, level).expect("encaps");
            let ss_dec = ml_kem_decaps(&capsule, &dk, level).expect("decaps");
            assert_eq!(ss_enc, ss_dec, "roundtrip failed for {:?}", level);
        }
    }
}
