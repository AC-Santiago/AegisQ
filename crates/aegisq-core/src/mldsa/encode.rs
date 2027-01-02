//! Packing of polynomials and hints, FIPS 204 §7.1.

use alloc::vec::Vec;

use crate::mldsa::params::{N, Params};
use crate::mldsa::poly::{Poly, sub};

/// Algorithm 16: appends the low `bits` of each value. Reserve the capacity before: if `out`
/// grows, it leaves a copy of the secrets behind.
pub fn pack(out: &mut Vec<u8>, bits: u32, values: impl Iterator<Item = u32>) {
    let (mut buffer, mut filled) = (0u64, 0);
    for value in values {
        buffer |= u64::from(value) << filled;
        filled += bits;
        while filled >= 8 {
            out.push(buffer as u8);
            buffer >>= 8;
            filled -= 8;
        }
    }
}

/// Algorithm 18, with each value through `map`. `bytes` has 32 * `bits` bytes.
pub fn unpack(bytes: &[u8], bits: u32, map: impl Fn(u32) -> u32) -> Poly {
    let mut poly = Poly::zero();
    let (mut buffer, mut filled) = (0u64, 0);
    let mut bytes = bytes.iter();
    for value in &mut poly.0 {
        while filled < bits {
            buffer |= u64::from(bytes.next().copied().unwrap_or(0)) << filled;
            filled += 8;
        }
        *value = map(buffer as u32 & ((1 << bits) - 1));
        buffer >>= bits;
        filled -= bits;
    }
    poly
}

/// Algorithm 17: packs `top` - w for each coefficient w.
pub fn pack_from(out: &mut Vec<u8>, bits: u32, top: u32, poly: &Poly) {
    pack(out, bits, poly.0.iter().map(|w| sub(top, *w)));
}

/// Algorithm 19. `bits` is less than 23, so every value is in [0, Q).
pub fn unpack_from(bytes: &[u8], bits: u32, top: u32) -> Poly {
    unpack(bytes, bits, |value| sub(top, value))
}

/// Algorithm 20, for a hint with at most `omega` ones. They are public: the signature
/// contains them.
pub fn pack_hint(out: &mut Vec<u8>, hint: &[Poly], p: &Params) {
    let start = out.len();
    out.resize(start + p.omega + p.k, 0);
    let (positions, ends) = out[start..].split_at_mut(p.omega);
    let mut index = 0;
    for (poly, end) in hint.iter().zip(ends) {
        for (j, bit) in (0..=u8::MAX).zip(&poly.0) {
            if *bit == 1 {
                positions[index] = j;
                index += 1;
            }
        }
        *end = index as u8;
    }
}

/// Algorithm 21. `None` if the encoding is not the only one that `pack_hint` gives: without
/// these checks, anyone could turn a signature into another valid one.
pub fn unpack_hint(bytes: &[u8], p: &Params) -> Option<Vec<[bool; N]>> {
    let (positions, ends) = bytes.split_at_checked(p.omega)?;
    let mut hint = alloc::vec![[false; N]; p.k];
    let mut index = 0;
    for (poly, end) in hint.iter_mut().zip(ends) {
        // Fails if the end goes back or is greater than omega.
        let ones = positions.get(index..usize::from(*end))?;
        if !ones.is_sorted_by(|a, b| a < b) {
            return None;
        }
        for one in ones {
            poly[usize::from(*one)] = true;
        }
        index = usize::from(*end);
    }
    positions[index..]
        .iter()
        .all(|byte| *byte == 0)
        .then_some(hint)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mldsa::params::{ML_DSA_44, Q};

    #[test]
    fn packing_round_trips() {
        for (bits, top) in [(3, 2), (4, 4), (13, 1 << 12), (18, 1 << 17), (20, 1 << 19)] {
            let mut poly = Poly::zero();
            for (i, value) in poly.0.iter_mut().enumerate() {
                // From `top` down to the lowest value that fits.
                *value = sub(top, (i as u32 * 4_099) & ((1 << bits) - 1));
            }
            let mut bytes = Vec::new();
            pack_from(&mut bytes, bits, top, &poly);
            assert_eq!(bytes.len(), 32 * bits as usize);
            assert_eq!(unpack_from(&bytes, bits, top).0, poly.0);
        }
        let bytes: Vec<u8> = (0..32 * 10).map(|i| (i * 7) as u8).collect();
        let mut again = Vec::new();
        pack(
            &mut again,
            10,
            unpack(&bytes, 10, |value| value).0.iter().copied(),
        );
        assert_eq!(again, bytes);
        assert!(unpack(&[0xff; 32 * 20], 20, |v| v).0.iter().all(|v| *v < Q));
    }

    #[test]
    fn only_the_canonical_hint_is_accepted() {
        let p = &ML_DSA_44;
        let mut hint: Vec<Poly> = (0..p.k).map(|_| Poly::zero()).collect();
        for (i, j) in [(0, 0), (0, 255), (2, 7), (2, 8), (3, 100)] {
            hint[i].0[j] = 1;
        }
        let mut bytes = Vec::new();
        pack_hint(&mut bytes, &hint, p);
        assert_eq!(bytes.len(), p.omega + p.k);
        let decoded = unpack_hint(&bytes, p).unwrap();
        for (poly, expected) in decoded.iter().zip(&hint) {
            assert!(
                poly.iter()
                    .zip(&expected.0)
                    .all(|(a, b)| u32::from(*a) == *b)
            );
        }

        let change = |edits: &[(usize, u8)]| {
            let mut bytes = bytes.clone();
            for (i, value) in edits {
                bytes[*i] = *value;
            }
            unpack_hint(&bytes, p).is_none()
        };
        assert!(change(&[(2, 8), (3, 7)]), "positions out of order");
        assert!(change(&[(3, 7)]), "repeated position");
        assert!(change(&[(5, 1)]), "byte after the last position");
        assert!(change(&[(p.omega + 1, 1)]), "end that goes back");
        assert!(
            change(&[(p.omega + 3, p.omega as u8 + 1)]),
            "end past omega"
        );
        assert!(unpack_hint(&bytes[..p.omega - 1], p).is_none());
    }
}
