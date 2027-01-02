//! ML-DSA, FIPS 204. Design in `docs/adr/0005-sender-signature.md`.
//!
//! The functions here take their randomness as an argument: the callers in `signature.rs` get
//! it from the system.

pub mod encode;
pub mod params;
pub mod poly;
pub mod round;
pub mod sample;

use alloc::vec::Vec;
use shake::Shake256;
use shake::digest::{ExtendableOutput, Update, XofReader};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::AegisQError;
use encode::{pack, pack_from, pack_hint, unpack, unpack_from, unpack_hint};
use params::{D, Params, SEED_SIZE, T1_BITS};
use poly::{Poly, PolyVec, matrix_mul, ntt_all, scale};
use round::{high_bits, low_bits, make_hints, power2_round, use_hint};
use sample::{expand_a, expand_mask, hash, sample_in_ball, sample_short};

/// Size of the message representative and of the hash of the public key.
pub const MU_SIZE: usize = 64;

/// Largest context, FIPS 204 Algorithm 2.
pub const MAX_CONTEXT_SIZE: usize = 255;

/// ML-DSA.KeyGen_internal, Algorithm 6. Returns the public and the secret key.
pub fn keygen(seed: &[u8; SEED_SIZE], p: &Params) -> (Vec<u8>, Zeroizing<Vec<u8>>) {
    let expanded = hash::<128>(&[seed, &[p.k as u8, p.l as u8]]);
    let (rho, rest) = expanded.split_at(32);
    let (rho_prime, key) = rest.split_at(64);

    let s1: PolyVec = (0..p.l).map(|i| sample_short(rho_prime, i, p)).collect();
    let s2: PolyVec = (p.l..p.l + p.k)
        .map(|i| sample_short(rho_prime, i, p))
        .collect();
    let mut t = matrix_mul(&expand_a(rho, p), &ntt_all(s1.clone()));
    for (t, s2) in t.iter_mut().zip(&s2) {
        t.ntt_inverse();
        t.add_assign(s2);
    }

    let mut public = Vec::with_capacity(p.public_key_size());
    public.extend_from_slice(rho);
    for t in &t {
        pack(&mut public, T1_BITS, t.0.iter().map(|r| power2_round(*r).0));
    }

    let mut secret = Zeroizing::new(Vec::with_capacity(p.secret_key_size()));
    secret.extend_from_slice(rho);
    secret.extend_from_slice(key);
    secret.extend_from_slice(&*hash::<MU_SIZE>(&[&public]));
    for s in s1.iter().chain(&s2) {
        pack_from(&mut secret, p.eta_bits, p.eta, s);
    }
    for t in &mut t {
        for r in &mut t.0 {
            *r = power2_round(*r).1;
        }
        pack_from(&mut secret, D, 1 << (D - 1), t);
    }
    (public, secret)
}

/// Message representative of FIPS 204 Algorithm 7, line 6, for a message that arrives in
/// pieces. Where they are cut does not change it.
pub struct MessageHash(Shake256);

impl MessageHash {
    /// `public_key_hash` is `tr`.
    pub fn new(public_key_hash: &[u8]) -> Self {
        let mut hasher = Shake256::default();
        hasher.update(public_key_hash);
        Self(hasher)
    }

    /// The same for ML-DSA.Sign and ML-DSA.Verify, Algorithms 2 and 3, which add a context.
    ///
    /// # Errors
    /// `AegisQError::InvalidParameter` if `context` is too long.
    pub fn with_context(public_key_hash: &[u8], context: &[u8]) -> Result<Self, AegisQError> {
        if context.len() > MAX_CONTEXT_SIZE {
            return Err(AegisQError::InvalidParameter(
                "signature context is longer than 255 bytes",
            ));
        }
        let mut hash = Self::new(public_key_hash);
        hash.update(&[0, context.len() as u8]);
        hash.update(context);
        Ok(hash)
    }

    /// Adds the next piece of the message.
    pub fn update(&mut self, piece: &[u8]) {
        self.0.update(piece);
    }

    /// The representative of all the pieces together.
    pub fn finalize(self) -> Zeroizing<[u8; MU_SIZE]> {
        let mut mu = Zeroizing::new([0; MU_SIZE]);
        self.0.finalize_xof().read(&mut *mu);
        mu
    }
}

/// The hash `tr` of a secret key from [`keygen`].
pub fn public_key_hash_of(secret: &[u8]) -> &[u8] {
    &secret[64..128]
}

/// The hash `tr` of a public key.
pub fn hash_public_key(public: &[u8]) -> Zeroizing<[u8; MU_SIZE]> {
    hash(&[public])
}

/// ML-DSA.Sign_internal, Algorithm 7. `randomness` is `rnd`: fresh bytes from the system, or
/// zeros only for the vectors of the deterministic variant.
///
/// The number of attempts, and so the time, varies from one signature to another. It does
/// not depend on the key: FIPS 204 chooses the limits for that.
///
/// # Errors
/// `AegisQError::InvalidParameter` if the size of the key is wrong, or if no attempt is
/// valid. With a key from [`keygen`], the latter does not happen in practice.
pub fn sign(
    secret: &[u8],
    mu: &[u8; MU_SIZE],
    randomness: &[u8; 32],
    p: &Params,
) -> Result<Vec<u8>, AegisQError> {
    if secret.len() != p.secret_key_size() {
        return Err(AegisQError::InvalidParameter(
            "signing key size does not match its level",
        ));
    }
    let (rho, key) = (&secret[..32], &secret[32..64]);
    let (short, t0) = secret[128..].split_at(32 * (p.k + p.l) * p.eta_bits as usize);
    let s: PolyVec = short
        .chunks_exact(32 * p.eta_bits as usize)
        .map(|bytes| unpack_from(bytes, p.eta_bits, p.eta))
        .collect();
    let s = ntt_all(s);
    let (s1, s2) = s.split_at(p.l);
    let t0: PolyVec = t0
        .chunks_exact(32 * D as usize)
        .map(|bytes| unpack_from(bytes, D, 1 << (D - 1)))
        .collect();
    let t0 = ntt_all(t0);
    let matrix = expand_a(rho, p);
    let mask_seed = hash::<64>(&[key, randomness, mu]);
    let reaches = |v: &[Poly], bound| v.iter().fold(false, |any, v| any | v.norm_reaches(bound));

    for counter in (0..=u16::MAX - p.l as u16).step_by(p.l) {
        let mut z = expand_mask(&*mask_seed, counter, p);
        let mut w = matrix_mul(&matrix, &ntt_all(z.clone()));
        w.iter_mut().for_each(Poly::ntt_inverse);

        let c_tilde = hash_commitment(mu, w.iter().map(|w| high_bits(w, p)), p);
        let c_tilde = &c_tilde[..p.c_tilde_size];
        let mut c = sample_in_ball(c_tilde, p);
        c.ntt();

        for (z, cs1) in z.iter_mut().zip(scale(&c, s1)) {
            z.add_assign(&cs1);
        }
        let mut low = PolyVec::with_capacity(p.k);
        for (w, cs2) in w.iter_mut().zip(scale(&c, s2)) {
            w.sub_assign(&cs2);
            low.push(low_bits(w, p));
        }
        let rejected = reaches(&z, p.gamma1() - p.beta()) | reaches(&low, p.gamma2 - p.beta());
        if rejected {
            continue;
        }

        let mut hint = scale(&c, &t0);
        let too_large = reaches(&hint, p.gamma2);
        // SAFETY of `wrapping_add`: at most 8 * 256 ones. Its check would depend on secrets.
        let ones = hint.iter_mut().zip(&w).fold(0u32, |ones, (ct0, w)| {
            ones.wrapping_add(make_hints(w, ct0, p))
        });
        if too_large | (ones > p.omega as u32) {
            continue;
        }

        let mut signature = Vec::with_capacity(p.signature_size());
        signature.extend_from_slice(c_tilde);
        for z in &z {
            pack_from(&mut signature, p.z_bits, p.gamma1(), z);
        }
        pack_hint(&mut signature, &hint, p);
        return Ok(signature);
    }
    Err(AegisQError::InvalidParameter(
        "the signing key does not give valid signatures",
    ))
}

/// H(mu || w1Encode(w1)), Algorithms 7 and 28. Only the first `c_tilde_size` bytes are used.
fn hash_commitment(
    mu: &[u8; MU_SIZE],
    w1: impl Iterator<Item = Poly>,
    p: &Params,
) -> Zeroizing<[u8; 64]> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(32 * p.k * p.w1_bits as usize));
    for w1 in w1 {
        pack(&mut bytes, p.w1_bits, w1.0.iter().copied());
    }
    hash(&[mu, &bytes])
}

/// ML-DSA.Verify_internal, Algorithm 8. `public` has the size of its level.
pub fn verify(public: &[u8], mu: &[u8; MU_SIZE], signature: &[u8], p: &Params) -> bool {
    if public.len() != p.public_key_size() || signature.len() != p.signature_size() {
        return false;
    }
    let (c_tilde, rest) = signature.split_at(p.c_tilde_size);
    let (z, hint) = rest.split_at(32 * p.l * p.z_bits as usize);
    let Some(hint) = unpack_hint(hint, p) else {
        return false;
    };
    let z: PolyVec = z
        .chunks_exact(32 * p.z_bits as usize)
        .map(|bytes| unpack_from(bytes, p.z_bits, p.gamma1()))
        .collect();
    if z.iter().any(|z| z.norm_reaches(p.gamma1() - p.beta())) {
        return false;
    }

    let (rho, t1) = public.split_at(32);
    let mut c = sample_in_ball(c_tilde, p);
    c.ntt();
    // w = A * z - c * t1 * 2^D.
    let mut w = matrix_mul(&expand_a(rho, p), &ntt_all(z));
    for (w, t1) in w.iter_mut().zip(t1.chunks_exact(32 * T1_BITS as usize)) {
        let mut t1 = unpack(t1, T1_BITS, |value| value << D);
        t1.ntt();
        let mut ct1 = Poly::zero();
        ct1.add_product(&c, &t1);
        w.sub_assign(&ct1);
        w.ntt_inverse();
    }
    let commitment = w
        .iter()
        .zip(&hint)
        .map(|(w, hint)| Poly(core::array::from_fn(|i| use_hint(hint[i], w.0[i], p))));
    let expected = hash_commitment(mu, commitment, p);
    c_tilde.ct_eq(&expected[..p.c_tilde_size]).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use params::{ML_DSA_44, ML_DSA_65, ML_DSA_87};
    use zeroize::Zeroize;

    /// The NIST vectors pass without this limit, which is what prevents forgeries. With a
    /// public key whose t1 is 0, anyone can make a signature with the `z` they want.
    #[test]
    fn a_signature_with_a_large_z_is_rejected() {
        for p in [&ML_DSA_44, &ML_DSA_65, &ML_DSA_87] {
            let mut public = alloc::vec![7; p.public_key_size()];
            public[32..].zeroize();
            let mu = [9; MU_SIZE];
            let limit = p.gamma1() - p.beta();
            for (value, valid) in [
                (limit - 1, true),
                (params::Q - (limit - 1), true),
                (limit, false),
                (params::Q - limit, false),
            ] {
                let z = alloc::vec![Poly([value; params::N]); p.l];
                let mut w = matrix_mul(&expand_a(&public[..32], p), &ntt_all(z.clone()));
                w.iter_mut().for_each(Poly::ntt_inverse);
                let c_tilde = hash_commitment(&mu, w.iter().map(|w| high_bits(w, p)), p);

                let mut signature = c_tilde[..p.c_tilde_size].to_vec();
                for z in &z {
                    pack_from(&mut signature, p.z_bits, p.gamma1(), z);
                }
                signature.resize(p.signature_size(), 0);
                assert_eq!(verify(&public, &mu, &signature, p), valid, "{value}");
            }
        }
    }
}
