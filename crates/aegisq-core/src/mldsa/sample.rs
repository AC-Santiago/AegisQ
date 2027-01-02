//! Hashing and pseudorandom sampling, FIPS 204 §3.7 and §7.3.

use shake::digest::{ExtendableOutput, Update, XofReader};
use shake::{Shake128, Shake256};
use zeroize::Zeroizing;

use crate::mldsa::encode::unpack_from;
use crate::mldsa::params::{N, Params, Q};
use crate::mldsa::poly::{Poly, PolyVec, sub};

/// H = SHAKE256 of the concatenation of `parts`.
fn h(parts: &[&[u8]]) -> impl XofReader + use<> {
    let mut hasher = Shake256::default();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize_xof()
}

/// The first `SIZE` bytes of H.
pub fn hash<const SIZE: usize>(parts: &[&[u8]]) -> Zeroizing<[u8; SIZE]> {
    let mut output = Zeroizing::new([0; SIZE]);
    h(parts).read(&mut *output);
    output
}

/// Algorithm 32: the matrix A in the NTT domain, by rows. It is public.
pub fn expand_a(rho: &[u8], p: &Params) -> PolyVec {
    let entries = (0..p.k as u8).flat_map(|row| (0..p.l as u8).map(move |column| [column, row]));
    let mut matrix = PolyVec::with_capacity(p.k * p.l);
    matrix.extend(entries.map(|index| sample_uniform(rho, index)));
    matrix
}

/// Algorithm 30.
fn sample_uniform(rho: &[u8], index: [u8; 2]) -> Poly {
    let mut hasher = Shake128::default();
    hasher.update(rho);
    hasher.update(&index);
    let mut reader = hasher.finalize_xof();
    let mut poly = Poly::zero();
    let mut free = poly.0.iter_mut();
    let mut block = [0u8; 168];
    loop {
        reader.read(&mut block);
        for bytes in block.chunks_exact(3) {
            let value = u32::from_le_bytes([bytes[0], bytes[1], bytes[2] & 0x7f, 0]);
            if value < Q {
                let Some(slot) = free.next() else {
                    return poly;
                };
                *slot = value;
            }
        }
    }
}

/// Algorithm 31: coefficients in [-eta, eta]. `index` counts s1 first and then s2.
pub fn sample_short(seed: &[u8], index: usize, p: &Params) -> Poly {
    let mut reader = h(&[seed, &(index as u16).to_le_bytes()]);
    let mut poly = Poly::zero();
    let mut free = poly.0.iter_mut();
    let mut block = Zeroizing::new([0u8; 136]);
    let limit = if p.eta == 2 { 15 } else { 9 };
    loop {
        reader.read(&mut *block);
        for half in block.iter().flat_map(|byte| [byte & 15, byte >> 4]) {
            // The branch tells which values were discarded, and nothing about the others.
            if half < limit {
                let Some(slot) = free.next() else {
                    return poly;
                };
                let value = u32::from(half);
                // For eta = 2, value mod 5 without a division. SAFETY: value < 16, so nothing
                // wraps, and an overflow check would be a branch on a secret.
                let value = if p.eta == 2 {
                    value.wrapping_sub((value.wrapping_mul(205) >> 10).wrapping_mul(5))
                } else {
                    value
                };
                *slot = sub(p.eta, value);
            }
        }
    }
}

/// Algorithm 34: the mask `y`, with coefficients in (-gamma1, gamma1].
pub fn expand_mask(seed: &[u8], counter: u16, p: &Params) -> PolyVec {
    let mut bytes = Zeroizing::new([0u8; 32 * 20]);
    let bytes = &mut bytes[..32 * p.z_bits as usize];
    let mut sample = |index: u16| {
        h(&[seed, &(counter + index).to_le_bytes()]).read(bytes);
        unpack_from(bytes, p.z_bits, p.gamma1())
    };
    (0..p.l as u16).map(&mut sample).collect()
}

/// Algorithm 29: the challenge, with `tau` coefficients 1 or -1 and the rest 0.
///
/// It does not run in constant time. `c_tilde` is part of the signature, or belongs to a
/// discarded attempt: then it is a hash of `w1`, which nobody can guess, and reveals nothing.
pub fn sample_in_ball(c_tilde: &[u8], p: &Params) -> Poly {
    let mut reader = h(&[c_tilde]);
    let mut signs = [0; 8];
    reader.read(&mut signs);
    let mut signs = u64::from_le_bytes(signs);
    let mut challenge = Poly::zero();
    for i in N - p.tau..N {
        let mut position = [0u8];
        reader.read(&mut position);
        while usize::from(position[0]) > i {
            reader.read(&mut position);
        }
        let j = usize::from(position[0]);
        challenge.0[i] = challenge.0[j];
        // 1, or Q - 1 if the bit is set.
        challenge.0[j] = 1 + (signs as u32 & 1) * (Q - 2);
        signs >>= 1;
    }
    challenge
}
