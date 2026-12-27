//! Llave secreta cifrada con contrasena: HKDF-SHA3-256 y AES-256-GCM.
//!
//! `[ "AQPK" | version (1B) | level_id (1B) | salt (16B) | nonce (12B) | ciphertext | tag (16B) ]`
//!
//! - `salt` y `nonce` se generan aqui; el caller no los elige.
//! - Contrasena incorrecta y blob corrupto dan el mismo error, para no informar al atacante.

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use alloc::vec::Vec;
use zeroize::Zeroizing;

use crate::error::AegisQError;
use crate::kdf::hkdf_sha3_256;
use crate::kem::{SecurityLevel, validate_secret_key};

/// Magic bytes que identifican un blob AegisQ.
pub const MAGIC: &[u8; 4] = b"AQPK";

/// Version actual del formato de blob.
pub const VERSION: u8 = 1;

/// Header fijo del blob: magic(4) + version(1) + level_id(1) = 6 bytes.
pub const HEADER_SIZE: usize = 6;

/// Tamano del salt HKDF en bytes.
pub const SALT_SIZE: usize = 16;

/// Tamano del nonce AES-GCM en bytes (96 bits, mismo que hybrid.rs).
pub const NONCE_SIZE: usize = 12;

/// Tamano del tag AES-GCM en bytes (128 bits, mismo que hybrid.rs).
pub const TAG_SIZE: usize = 16;

/// Domain separation string para HKDF-Expand (NIST SP 800-108 style).
const HKDF_INFO: &[u8] = b"aegisq-key-wrap-v1";

fn level_to_id(level: SecurityLevel) -> u8 {
    match level {
        SecurityLevel::MlKem512 => 0,
        SecurityLevel::MlKem768 => 1,
        SecurityLevel::MlKem1024 => 2,
    }
}

fn id_to_level(id: u8) -> Result<SecurityLevel, AegisQError> {
    match id {
        0 => Ok(SecurityLevel::MlKem512),
        1 => Ok(SecurityLevel::MlKem768),
        2 => Ok(SecurityLevel::MlKem1024),
        _ => Err(AegisQError::KeySerializationError(
            "unknown level_id in wrapped blob",
        )),
    }
}

/// Cifra una llave secreta ML-KEM con una contrasena, retorna blob binario opaco.
///
/// # Errors
/// - `AegisQError::InvalidParameter` si `secret_key.len()` no coincide con `level.secret_key_size()`.
/// - `AegisQError::RngError` si el CSPRNG no esta disponible.
pub fn wrap_secret_key(
    secret_key: &[u8],
    password: &[u8],
    level: SecurityLevel,
) -> Result<Vec<u8>, AegisQError> {
    let mut salt = [0u8; SALT_SIZE];
    let mut nonce = [0u8; NONCE_SIZE];
    getrandom::fill(&mut salt).map_err(|_| AegisQError::RngError)?;
    getrandom::fill(&mut nonce).map_err(|_| AegisQError::RngError)?;
    wrap_secret_key_with(secret_key, password, level, salt, nonce)
}

/// Privada: repetir `rng_salt` y `rng_nonce` con la misma contrasena rompe AES-GCM.
fn wrap_secret_key_with(
    secret_key: &[u8],
    password: &[u8],
    level: SecurityLevel,
    rng_salt: [u8; SALT_SIZE],
    rng_nonce: [u8; NONCE_SIZE],
) -> Result<Vec<u8>, AegisQError> {
    if secret_key.len() != level.secret_key_size() {
        return Err(AegisQError::InvalidParameter(
            "secret key size does not match the specified security level",
        ));
    }

    let wrap_key = hkdf_sha3_256(password, &rng_salt, HKDF_INFO);

    let cipher = Aes256Gcm::new_from_slice(&*wrap_key)
        .map_err(|_| AegisQError::KeySerializationError("invalid derived key length"))?;
    let nonce = Nonce::try_from(&rng_nonce[..])
        .map_err(|_| AegisQError::KeySerializationError("invalid nonce length"))?;
    let ct_with_tag = cipher
        .encrypt(&nonce, secret_key)
        .map_err(|_| AegisQError::KeySerializationError("AES-GCM encrypt failed"))?;

    let mut blob = Vec::with_capacity(HEADER_SIZE + SALT_SIZE + NONCE_SIZE + ct_with_tag.len());
    blob.extend_from_slice(MAGIC);
    blob.push(VERSION);
    blob.push(level_to_id(level));
    blob.extend_from_slice(&rng_salt);
    blob.extend_from_slice(&rng_nonce);
    blob.extend_from_slice(&ct_with_tag);

    Ok(blob)
}

/// Nivel escrito en el header, que solo queda autenticado al descifrar el blob.
fn read_level(blob: &[u8]) -> Result<SecurityLevel, AegisQError> {
    if blob.len() < HEADER_SIZE + SALT_SIZE + NONCE_SIZE + TAG_SIZE {
        return Err(AegisQError::KeySerializationError(
            "wrapped blob is too short to contain a valid header",
        ));
    }

    if &blob[..4] != MAGIC {
        return Err(AegisQError::KeySerializationError(
            "invalid magic bytes in wrapped blob",
        ));
    }

    if blob[4] != VERSION {
        return Err(AegisQError::KeySerializationError(
            "unsupported wrapped blob version",
        ));
    }

    id_to_level(blob[5])
}

/// Nivel de un blob sin su contrasena. No esta autenticado: solo se comprueba que el
/// tamano corresponda.
///
/// # Errors
/// - `AegisQError::KeySerializationError` si el header o el tamano no son validos.
pub fn wrapped_level(blob: &[u8]) -> Result<SecurityLevel, AegisQError> {
    let level = read_level(blob)?;
    if blob.len() != HEADER_SIZE + SALT_SIZE + NONCE_SIZE + level.secret_key_size() + TAG_SIZE {
        return Err(AegisQError::KeySerializationError(
            "wrapped blob size does not match its security level",
        ));
    }
    Ok(level)
}

/// Descifra un blob y retorna la llave secreta en `Zeroizing<Vec<u8>>`.
///
/// # Errors
/// - `AegisQError::KeySerializationError` si magic/version son invalidos o el blob esta truncado.
/// - `AegisQError::DecryptionFailed` si la contrasena es incorrecta o el tag AES-GCM no verifica.
///   (El error es INDISTINGUIBLE entre "contrasena incorrecta" y "blob corrupto".)
/// - `AegisQError::InvalidParameter` si la llave ya estaba danada al guardarla.
pub fn unwrap_secret_key(
    blob: &[u8],
    password: &[u8],
) -> Result<(Zeroizing<Vec<u8>>, SecurityLevel), AegisQError> {
    let level = read_level(blob)?;

    let salt: [u8; SALT_SIZE] = blob[HEADER_SIZE..HEADER_SIZE + SALT_SIZE]
        .try_into()
        .map_err(|_| AegisQError::KeySerializationError("failed to extract salt from blob"))?;
    let nonce_bytes: [u8; NONCE_SIZE] = blob
        [HEADER_SIZE + SALT_SIZE..HEADER_SIZE + SALT_SIZE + NONCE_SIZE]
        .try_into()
        .map_err(|_| AegisQError::KeySerializationError("failed to extract nonce from blob"))?;

    let ct_with_tag = &blob[HEADER_SIZE + SALT_SIZE + NONCE_SIZE..];

    let wrap_key = hkdf_sha3_256(password, &salt, HKDF_INFO);

    // Un tag invalido es DecryptionFailed, nunca KeySerializationError.
    let cipher = Aes256Gcm::new_from_slice(&*wrap_key)
        .map_err(|_| AegisQError::KeySerializationError("invalid derived key length"))?;
    let nonce = Nonce::try_from(&nonce_bytes[..])
        .map_err(|_| AegisQError::KeySerializationError("invalid nonce length"))?;
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(&nonce, ct_with_tag)
            .map_err(|_| AegisQError::DecryptionFailed)?,
    );

    if plaintext.len() != level.secret_key_size() {
        // Tratar como fallo de autenticacion (no filtrar que el tamano fue incorrecto)
        return Err(AegisQError::DecryptionFailed);
    }
    // El blob es autentico: si falla, la llave ya estaba danada al guardarla.
    validate_secret_key(&plaintext, level)?;

    Ok((plaintext, level))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kem::generate_keypair;

    #[test]
    fn key_damaged_before_wrapping_is_rejected() {
        let level = SecurityLevel::MlKem512;
        let mut sk = generate_keypair(level).unwrap().secret_key;
        let hash_start = sk.len() - 64;
        sk[hash_start] ^= 1;
        let blob = wrap_secret_key(&sk, b"pwd", level).unwrap();
        assert!(matches!(
            unwrap_secret_key(&blob, b"pwd"),
            Err(AegisQError::InvalidParameter(_))
        ));
    }

    #[test]
    fn roundtrip_ml_kem_768() {
        let sk = generate_keypair(SecurityLevel::MlKem768)
            .unwrap()
            .secret_key;
        let salt = [1u8; SALT_SIZE];
        let nonce = [2u8; NONCE_SIZE];
        let blob = wrap_secret_key_with(
            &sk,
            b"correct-horse-battery-staple",
            SecurityLevel::MlKem768,
            salt,
            nonce,
        )
        .expect("wrap must succeed");
        let (recovered, level) = unwrap_secret_key(&blob, b"correct-horse-battery-staple")
            .expect("unwrap with correct password must succeed");
        assert_eq!(level, SecurityLevel::MlKem768);
        assert_eq!(&*recovered, &sk[..]);
    }

    #[test]
    fn roundtrip_all_levels() {
        for level in [
            SecurityLevel::MlKem512,
            SecurityLevel::MlKem768,
            SecurityLevel::MlKem1024,
        ] {
            let sk = generate_keypair(level).unwrap().secret_key;
            let salt = [3u8; SALT_SIZE];
            let nonce = [4u8; NONCE_SIZE];
            let blob =
                wrap_secret_key_with(&sk, b"pwd", level, salt, nonce).expect("wrap must succeed");
            let (recovered, recovered_level) =
                unwrap_secret_key(&blob, b"pwd").expect("unwrap must succeed");
            assert_eq!(recovered_level, level);
            assert_eq!(&*recovered, &sk[..]);
        }
    }

    #[test]
    fn wrong_password_raises_decryption_failed() {
        let sk = alloc::vec![0x42u8; SecurityLevel::MlKem768.secret_key_size()];
        let salt = [5u8; SALT_SIZE];
        let nonce = [6u8; NONCE_SIZE];
        let blob = wrap_secret_key_with(&sk, b"correct", SecurityLevel::MlKem768, salt, nonce)
            .expect("wrap must succeed");
        let result = unwrap_secret_key(&blob, b"WRONG");
        assert!(
            matches!(result, Err(AegisQError::DecryptionFailed)),
            "contrasena incorrecta DEBE producir DecryptionFailed (no KeySerializationError) — requisito de seguridad"
        );
    }

    #[test]
    fn invalid_magic_raises_key_serialization_error() {
        let mut blob = alloc::vec![0u8; 100];
        blob[..4].copy_from_slice(b"XXXX");
        let result = unwrap_secret_key(&blob, b"pwd");
        assert!(matches!(result, Err(AegisQError::KeySerializationError(_))));
    }

    #[test]
    fn truncated_blob_raises_key_serialization_error() {
        let blob = alloc::vec![0u8; 10];
        let result = unwrap_secret_key(&blob, b"pwd");
        assert!(matches!(result, Err(AegisQError::KeySerializationError(_))));
    }

    #[test]
    fn wrong_version_raises_key_serialization_error() {
        let mut blob = alloc::vec![0u8; 100];
        blob[..4].copy_from_slice(MAGIC);
        blob[4] = 99;
        let result = unwrap_secret_key(&blob, b"pwd");
        assert!(matches!(result, Err(AegisQError::KeySerializationError(_))));
    }

    #[test]
    fn unknown_level_id_raises_key_serialization_error() {
        let mut blob = alloc::vec![0u8; 100];
        blob[..4].copy_from_slice(MAGIC);
        blob[4] = VERSION;
        blob[5] = 99;
        let result = unwrap_secret_key(&blob, b"pwd");
        assert!(matches!(result, Err(AegisQError::KeySerializationError(_))));
    }

    #[test]
    fn wrong_size_secret_key_raises_invalid_parameter() {
        let sk = alloc::vec![0u8; 100];
        let salt = [7u8; SALT_SIZE];
        let nonce = [8u8; NONCE_SIZE];
        let result = wrap_secret_key_with(&sk, b"pwd", SecurityLevel::MlKem768, salt, nonce);
        assert!(matches!(result, Err(AegisQError::InvalidParameter(_))));
    }

    #[test]
    fn blob_has_correct_layout() {
        let sk = alloc::vec![0u8; SecurityLevel::MlKem768.secret_key_size()];
        let salt = [0xABu8; SALT_SIZE];
        let nonce = [0xCDu8; NONCE_SIZE];
        let blob = wrap_secret_key_with(&sk, b"pwd", SecurityLevel::MlKem768, salt, nonce)
            .expect("wrap must succeed");

        assert_eq!(&blob[..4], b"AQPK");
        assert_eq!(blob[4], 1);
        assert_eq!(blob[5], 1);
        assert_eq!(&blob[6..22], &salt[..]);
        assert_eq!(&blob[22..34], &nonce[..]);
        assert_eq!(
            blob.len(),
            HEADER_SIZE + SALT_SIZE + NONCE_SIZE + sk.len() + TAG_SIZE
        );
    }
}
