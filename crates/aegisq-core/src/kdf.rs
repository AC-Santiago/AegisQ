//! HMAC y HKDF (RFC 5869) con SHA3-256, escritos aqui para no agregar dependencias.

#![allow(dead_code)]

use sha3::{Digest, Sha3_256};
use zeroize::Zeroizing;

/// Rate de SHA3-256, 1088 bits (FIPS 202). No son los 64 bytes de SHA-256.
const SHA3_256_BLOCK_SIZE: usize = 136;

fn sha3_256(parts: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    let mut hasher = Sha3_256::new();
    for part in parts {
        Digest::update(&mut hasher, part);
    }
    let mut out = Zeroizing::new([0u8; 32]);
    Digest::finalize_into_reset(&mut hasher, (&mut *out).into());
    out
}

pub(crate) fn hmac_sha3_256(key: &[u8], data: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut key_block = Zeroizing::new([0u8; SHA3_256_BLOCK_SIZE]);
    if key.len() > SHA3_256_BLOCK_SIZE {
        key_block[..32].copy_from_slice(&*sha3_256(&[key]));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = Zeroizing::new([0x36u8; SHA3_256_BLOCK_SIZE]);
    let mut opad = Zeroizing::new([0x5Cu8; SHA3_256_BLOCK_SIZE]);
    for i in 0..SHA3_256_BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let inner = sha3_256(&[&*ipad, data]);

    sha3_256(&[&*opad, &*inner])
}

/// HKDF (RFC 5869) con un solo bloque T(1): la salida mide siempre 32 bytes.
pub(crate) fn hkdf_sha3_256(password: &[u8], salt: &[u8; 16], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let prk = hmac_sha3_256(salt, password);

    let mut expand_input = Zeroizing::new([0u8; 256]);
    let mut expand_len = 0;
    if info.len() < 255 {
        expand_input[..info.len()].copy_from_slice(info);
        expand_len = info.len();
        expand_input[expand_len] = 0x01;
        expand_len += 1;
    }
    hmac_sha3_256(&*prk, &expand_input[..expand_len])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Valor de Python: hmac.new(b"", b"", hashlib.sha3_256).hexdigest()
    #[test]
    fn hmac_sha3_256_empty_inputs_matches_python_stdlib() {
        let result = hmac_sha3_256(b"", b"");
        let hex: alloc::string::String =
            result.iter().map(|b| alloc::format!("{:02x}", b)).collect();
        assert_eq!(
            hex, "e841c164e5b4f10c9f3985587962af72fd607a951196fc92fb3a5251941784ea",
            "HMAC-SHA3-256 de inputs vacios debe coincidir con hmac stdlib de Python (hashlib.sha3_256)"
        );
    }

    /// RFC 4231, caso 1, con SHA3-256.
    /// Valor de Python: hmac.new(b"\x0b"*20, b"Hi There", hashlib.sha3_256).hexdigest()
    #[test]
    fn hmac_sha3_256_rfc4231_test_case_1_matches_python() {
        let key = [0x0bu8; 20];
        let data = b"Hi There";
        let result = hmac_sha3_256(&key, data);
        let hex: alloc::string::String =
            result.iter().map(|b| alloc::format!("{:02x}", b)).collect();
        assert_eq!(
            hex, "ba85192310dffa96e2a3a40e69774351140bb7185e1202cdcc917589f95e16bb",
            "HMAC-SHA3-256 con clave 0x0b*20 y data 'Hi There' debe coincidir con Python"
        );
    }

    #[test]
    fn hkdf_sha3_256_is_deterministic() {
        let salt = [1u8; 16];
        let info = b"aegisq-test";
        let a = hkdf_sha3_256(b"password", &salt, info);
        let b = hkdf_sha3_256(b"password", &salt, info);
        assert_eq!(a, b, "HKDF debe ser deterministico para los mismos inputs");
    }

    #[test]
    fn hkdf_sha3_256_changes_with_salt() {
        let info = b"aegisq-test";
        let a = hkdf_sha3_256(b"password", &[1u8; 16], info);
        let b = hkdf_sha3_256(b"password", &[2u8; 16], info);
        assert_ne!(a, b, "Diferentes salts deben producir diferente OKM");
    }

    #[test]
    fn hkdf_sha3_256_changes_with_info() {
        let salt = [1u8; 16];
        let a = hkdf_sha3_256(b"password", &salt, b"info-v1");
        let b = hkdf_sha3_256(b"password", &salt, b"info-v2");
        assert_ne!(a, b, "Diferentes info strings deben producir diferente OKM");
    }

    #[test]
    fn hkdf_sha3_256_changes_with_password() {
        let salt = [1u8; 16];
        let info = b"aegisq-test";
        let a = hkdf_sha3_256(b"password-A", &salt, info);
        let b = hkdf_sha3_256(b"password-B", &salt, info);
        assert_ne!(a, b, "Diferentes contrasenas deben producir diferente OKM");
    }

    #[test]
    fn hkdf_sha3_256_empty_inputs_does_not_panic() {
        let salt = [0u8; 16];
        let info: &[u8] = b"";
        let _ = hkdf_sha3_256(b"", &salt, info);
    }
}
