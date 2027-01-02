//! Llave secreta cifrada con contrasena. Diseno en `docs/adr/0003-password-key-format.md`.
//! De una llave ML-DSA se guarda su semilla (`docs/adr/0005-sender-signature.md`).
//!
//! - v2, la que se escribe, con Argon2id:
//!   `[ "AQPK" | 2 | level_id (1B) | memoria en KiB (4B, BE) | pasadas (1B) | carriles (1B)
//!   | salt (16B) | nonce (12B) | ciphertext | tag (16B) ]`. Todo lo anterior al nonce son
//!   los datos asociados de AES-256-GCM.
//! - v1, hasta 1.8, solo se lee. Con HKDF-SHA3-256 y sin datos asociados:
//!   `[ "AQPK" | 1 | level_id (1B) | salt (16B) | nonce (12B) | ciphertext | tag (16B) ]`
//!
//! `salt` y `nonce` se generan aqui; el caller no los elige. Contrasena incorrecta y blob
//! alterado dan el mismo error, para no informar al atacante.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use alloc::vec::Vec;
use argon2::{Algorithm, Argon2, Block, Params, Version};
use zeroize::Zeroizing;

use crate::error::AegisQError;
use crate::kdf::hkdf_sha3_256;
use crate::kem::{SecurityLevel, validate_secret_key};
use crate::mldsa::params::SEED_SIZE;
use crate::signature::SignatureLevel;
use crate::stack::on_clean_stack;

/// Magic bytes que identifican un blob AegisQ.
pub const MAGIC: &[u8; 4] = b"AQPK";

/// Version del formato que se escribe.
pub const VERSION: u8 = 2;

/// Version anterior, que solo se lee.
pub const LEGACY_VERSION: u8 = 1;

/// Tamano del salt en bytes.
pub const SALT_SIZE: usize = 16;

/// Tamano del nonce AES-GCM en bytes (96 bits, mismo que hybrid.rs).
pub const NONCE_SIZE: usize = 12;

/// Tamano del tag AES-GCM en bytes (128 bits, mismo que hybrid.rs).
pub const TAG_SIZE: usize = 16;

/// magic(4) + version(1) + level_id(1).
const LEGACY_HEADER_SIZE: usize = 6;

/// Lo mismo y el coste de Argon2id: memoria(4) + pasadas(1) + carriles(1).
const HEADER_SIZE: usize = 12;

/// Domain separation string para HKDF-Expand (NIST SP 800-108 style).
const HKDF_INFO: &[u8] = b"aegisq-key-wrap-v1";

/// Coste de Argon2id, tal como va en el header.
#[derive(Clone, Copy)]
struct Cost {
    memory_kib: u32,
    passes: u8,
    lanes: u8,
}

impl Cost {
    /// Memoria y pasadas de la segunda opcion de RFC 9106, seccion 4.
    const DEFAULT: Self = Self {
        memory_kib: 64 * 1024,
        passes: 3,
        lanes: 1,
    };

    const MAX_LANES: u8 = 4;
    const MAX_MEMORY_KIB: u32 = 256 * 1024;
    /// Memoria por pasadas: limita el tiempo que puede exigir un archivo manipulado.
    const MAX_WORK_KIB: u64 = 1024 * 1024;

    /// Un archivo no puede pedir memoria ni tiempo sin tope.
    fn check(self) -> Result<Self, AegisQError> {
        let work = u64::from(self.memory_kib) * u64::from(self.passes);
        let valid = (1..=Self::MAX_LANES).contains(&self.lanes)
            && (8 * u32::from(self.lanes)..=Self::MAX_MEMORY_KIB).contains(&self.memory_kib)
            && (1..=Self::MAX_WORK_KIB).contains(&work);
        if valid {
            Ok(self)
        } else {
            Err(AegisQError::KeySerializationError(
                "Argon2id cost out of range in wrapped blob",
            ))
        }
    }
}

/// Como se deriva la clave de cifrado.
enum Kdf {
    Hkdf,
    Argon2id(Cost),
}

/// Partes de un blob. Nada esta autenticado hasta descifrarlo.
struct Parts<'a> {
    kind: Kind,
    kdf: Kdf,
    aad: &'a [u8],
    salt: &'a [u8; SALT_SIZE],
    nonce: &'a [u8; NONCE_SIZE],
    ciphertext: &'a [u8],
}

/// Que llave guarda un blob.
#[derive(Clone, Copy)]
enum Kind {
    Kem(SecurityLevel),
    Signing(SignatureLevel),
}

impl Kind {
    fn id(self) -> u8 {
        match self {
            Self::Kem(SecurityLevel::MlKem512) => 0,
            Self::Kem(SecurityLevel::MlKem768) => 1,
            Self::Kem(SecurityLevel::MlKem1024) => 2,
            Self::Signing(SignatureLevel::MlDsa44) => 3,
            Self::Signing(SignatureLevel::MlDsa65) => 4,
            Self::Signing(SignatureLevel::MlDsa87) => 5,
        }
    }

    fn from_id(id: u8) -> Result<Self, AegisQError> {
        match id {
            0 => Ok(Self::Kem(SecurityLevel::MlKem512)),
            1 => Ok(Self::Kem(SecurityLevel::MlKem768)),
            2 => Ok(Self::Kem(SecurityLevel::MlKem1024)),
            3 => Ok(Self::Signing(SignatureLevel::MlDsa44)),
            4 => Ok(Self::Signing(SignatureLevel::MlDsa65)),
            5 => Ok(Self::Signing(SignatureLevel::MlDsa87)),
            _ => Err(AegisQError::KeySerializationError(
                "unknown level_id in wrapped blob",
            )),
        }
    }

    fn secret_size(self) -> usize {
        match self {
            Self::Kem(level) => level.secret_key_size(),
            Self::Signing(_) => SEED_SIZE,
        }
    }

    fn kem(self) -> Result<SecurityLevel, AegisQError> {
        match self {
            Self::Kem(level) => Ok(level),
            Self::Signing(_) => Err(AegisQError::KeySerializationError(
                "the wrapped blob holds a signing key, not an ML-KEM key",
            )),
        }
    }

    fn signing(self) -> Result<SignatureLevel, AegisQError> {
        match self {
            Self::Signing(level) => Ok(level),
            Self::Kem(_) => Err(AegisQError::KeySerializationError(
                "the wrapped blob holds an ML-KEM key, not a signing key",
            )),
        }
    }
}

/// Argon2id con memoria propia: `hash_password_into` no borra la que reserva.
fn argon2id(
    password: &[u8],
    salt: &[u8; SALT_SIZE],
    cost: Cost,
) -> Result<Zeroizing<[u8; 32]>, AegisQError> {
    let rejected = |_| AegisQError::InvalidParameter("Argon2id rejected the password or its cost");
    let (passes, lanes) = (u32::from(cost.passes), u32::from(cost.lanes));
    let params = Params::new(cost.memory_kib, passes, lanes, Some(32)).map_err(rejected)?;
    let mut memory = Zeroizing::new(Vec::new());
    memory
        .try_reserve_exact(params.block_count())
        .map_err(|_| AegisQError::OutOfMemory)?;
    memory.resize(params.block_count(), Block::default());

    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into_with_memory(password, salt, &mut *key, memory.as_mut_slice())
        .map_err(rejected)?;
    Ok(key)
}

fn wrap_cipher(wrap_key: &[u8; 32]) -> Result<Aes256Gcm, AegisQError> {
    Aes256Gcm::new_from_slice(wrap_key)
        .map_err(|_| AegisQError::KeySerializationError("invalid derived key length"))
}

/// Cifra una llave secreta ML-KEM con una contrasena, retorna blob binario opaco.
///
/// # Errors
/// - `AegisQError::InvalidParameter` si `password` esta vacia o `secret_key.len()` no coincide
///   con `level.secret_key_size()`.
/// - `AegisQError::RngError` si el CSPRNG no esta disponible.
/// - `AegisQError::OutOfMemory` si no hay memoria para Argon2id.
pub fn wrap_secret_key(
    secret_key: &[u8],
    password: &[u8],
    level: SecurityLevel,
) -> Result<Vec<u8>, AegisQError> {
    wrap(secret_key, password, Kind::Kem(level))
}

/// Lo mismo para la semilla de una llave ML-DSA.
///
/// # Errors
/// Los de [`wrap_secret_key`].
pub fn wrap_signing_seed(
    seed: &[u8],
    password: &[u8],
    level: SignatureLevel,
) -> Result<Vec<u8>, AegisQError> {
    wrap(seed, password, Kind::Signing(level))
}

fn wrap(secret_key: &[u8], password: &[u8], kind: Kind) -> Result<Vec<u8>, AegisQError> {
    on_clean_stack(|| {
        // Solo al guardar: Python hasta 1.9 lo permitia y esas llaves se siguen abriendo.
        if password.is_empty() {
            return Err(AegisQError::InvalidParameter("password must not be empty"));
        }
        let mut salt = [0u8; SALT_SIZE];
        let mut nonce = [0u8; NONCE_SIZE];
        getrandom::fill(&mut salt).map_err(|_| AegisQError::RngError)?;
        getrandom::fill(&mut nonce).map_err(|_| AegisQError::RngError)?;
        wrap_with(secret_key, password, kind, Cost::DEFAULT, salt, nonce)
    })
}

/// Privada: repetir `rng_salt` y `rng_nonce` con la misma contrasena rompe AES-GCM.
fn wrap_with(
    secret_key: &[u8],
    password: &[u8],
    kind: Kind,
    cost: Cost,
    rng_salt: [u8; SALT_SIZE],
    rng_nonce: [u8; NONCE_SIZE],
) -> Result<Vec<u8>, AegisQError> {
    if secret_key.len() != kind.secret_size() {
        return Err(AegisQError::InvalidParameter(
            "secret key size does not match the specified security level",
        ));
    }

    let mut blob =
        Vec::with_capacity(HEADER_SIZE + SALT_SIZE + NONCE_SIZE + secret_key.len() + TAG_SIZE);
    blob.extend_from_slice(MAGIC);
    blob.push(VERSION);
    blob.push(kind.id());
    blob.extend_from_slice(&cost.memory_kib.to_be_bytes());
    blob.push(cost.passes);
    blob.push(cost.lanes);
    blob.extend_from_slice(&rng_salt);

    let cipher = wrap_cipher(&*argon2id(password, &rng_salt, cost)?)?;
    let payload = Payload {
        msg: secret_key,
        aad: &blob,
    };
    let ct_with_tag = cipher
        .encrypt(&Nonce::from(rng_nonce), payload)
        .map_err(|_| AegisQError::KeySerializationError("AES-GCM encrypt failed"))?;

    blob.extend_from_slice(&rng_nonce);
    blob.extend_from_slice(&ct_with_tag);
    Ok(blob)
}

/// Separa un blob y comprueba el coste de Argon2id antes de que se reserve su memoria.
fn parse(blob: &[u8]) -> Result<Parts<'_>, AegisQError> {
    const TOO_SHORT: AegisQError =
        AegisQError::KeySerializationError("wrapped blob is too short to contain a valid header");
    if blob.len() < LEGACY_HEADER_SIZE + SALT_SIZE + NONCE_SIZE + TAG_SIZE {
        return Err(TOO_SHORT);
    }
    if &blob[..4] != MAGIC {
        return Err(AegisQError::KeySerializationError(
            "invalid magic bytes in wrapped blob",
        ));
    }

    let (kind, kdf, header_size) = match blob[4] {
        LEGACY_VERSION => {
            let kind = Kind::Kem(Kind::from_id(blob[5])?.kem()?);
            (kind, Kdf::Hkdf, LEGACY_HEADER_SIZE)
        }
        VERSION => {
            let kind = Kind::from_id(blob[5])?;
            check_size(blob, HEADER_SIZE, kind)?;
            let cost = Cost {
                memory_kib: u32::from_be_bytes([blob[6], blob[7], blob[8], blob[9]]),
                passes: blob[10],
                lanes: blob[11],
            };
            (kind, Kdf::Argon2id(cost.check()?), HEADER_SIZE)
        }
        _ => {
            return Err(AegisQError::KeySerializationError(
                "unsupported wrapped blob version",
            ));
        }
    };

    let aad = match kdf {
        Kdf::Hkdf => &[][..],
        Kdf::Argon2id(_) => &blob[..HEADER_SIZE + SALT_SIZE],
    };
    let (salt, rest) = blob[header_size..].split_first_chunk().ok_or(TOO_SHORT)?;
    let (nonce, ciphertext) = rest.split_first_chunk().ok_or(TOO_SHORT)?;
    Ok(Parts {
        kind,
        kdf,
        aad,
        salt,
        nonce,
        ciphertext,
    })
}

fn check_size(blob: &[u8], header_size: usize, kind: Kind) -> Result<(), AegisQError> {
    if blob.len() != header_size + SALT_SIZE + NONCE_SIZE + kind.secret_size() + TAG_SIZE {
        return Err(AegisQError::KeySerializationError(
            "wrapped blob size does not match its security level",
        ));
    }
    Ok(())
}

/// Nivel de un blob sin su contrasena. No esta autenticado: solo se comprueba que el
/// tamano corresponda y que el coste de Argon2id este dentro de los limites.
///
/// # Errors
/// - `AegisQError::KeySerializationError` si el header o el tamano no son validos, o si la
///   llave es de firma.
pub fn wrapped_level(blob: &[u8]) -> Result<SecurityLevel, AegisQError> {
    let parts = parse(blob)?;
    if matches!(parts.kdf, Kdf::Hkdf) {
        check_size(blob, LEGACY_HEADER_SIZE, parts.kind)?;
    }
    parts.kind.kem()
}

/// Descifra un blob v1 o v2 y retorna la llave secreta en `Zeroizing<Vec<u8>>`.
///
/// # Errors
/// - `AegisQError::KeySerializationError` si magic, version, tamano o coste son invalidos.
/// - `AegisQError::DecryptionFailed` si la contrasena es incorrecta o el tag AES-GCM no verifica.
///   (El error es INDISTINGUIBLE entre "contrasena incorrecta" y "blob corrupto".)
/// - `AegisQError::InvalidParameter` si la llave ya estaba danada al guardarla.
/// - `AegisQError::OutOfMemory` si no hay memoria para Argon2id.
pub fn unwrap_secret_key(
    blob: &[u8],
    password: &[u8],
) -> Result<(Zeroizing<Vec<u8>>, SecurityLevel), AegisQError> {
    on_clean_stack(|| {
        let parts = parse(blob)?;
        let level = parts.kind.kem()?;
        let secret_key = unwrap(&parts, password)?;
        // El blob es autentico: si falla, la llave ya estaba danada al guardarla.
        validate_secret_key(&secret_key, level)?;
        Ok((secret_key, level))
    })
}

/// Lo mismo para la semilla de una llave ML-DSA.
///
/// # Errors
/// Los de [`unwrap_secret_key`], salvo `InvalidParameter`.
pub fn unwrap_signing_seed(
    blob: &[u8],
    password: &[u8],
) -> Result<(Zeroizing<Vec<u8>>, SignatureLevel), AegisQError> {
    on_clean_stack(|| {
        let parts = parse(blob)?;
        let level = parts.kind.signing()?;
        Ok((unwrap(&parts, password)?, level))
    })
}

fn unwrap(parts: &Parts<'_>, password: &[u8]) -> Result<Zeroizing<Vec<u8>>, AegisQError> {
    let wrap_key = match parts.kdf {
        Kdf::Hkdf => hkdf_sha3_256(password, parts.salt, HKDF_INFO),
        Kdf::Argon2id(cost) => argon2id(password, parts.salt, cost)?,
    };

    // Un tag invalido es DecryptionFailed, nunca KeySerializationError.
    let payload = Payload {
        msg: parts.ciphertext,
        aad: parts.aad,
    };
    let plaintext = Zeroizing::new(
        wrap_cipher(&wrap_key)?
            .decrypt(&Nonce::from(*parts.nonce), payload)
            .map_err(|_| AegisQError::DecryptionFailed)?,
    );

    if plaintext.len() != parts.kind.secret_size() {
        // Tratar como fallo de autenticacion (no filtrar que el tamano fue incorrecto)
        return Err(AegisQError::DecryptionFailed);
    }
    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kem::generate_keypair;
    use argon2::{AssociatedData, ParamsBuilder};

    /// El coste minimo: el de verdad solo hace falta en `tests/key_formats.rs`.
    const CHEAP: Cost = Cost {
        memory_kib: 8,
        passes: 1,
        lanes: 1,
    };

    fn wrap_secret_key_with(
        secret_key: &[u8],
        password: &[u8],
        level: SecurityLevel,
        cost: Cost,
        salt: [u8; SALT_SIZE],
        nonce: [u8; NONCE_SIZE],
    ) -> Result<Vec<u8>, AegisQError> {
        wrap_with(secret_key, password, Kind::Kem(level), cost, salt, nonce)
    }

    #[test]
    fn a_signing_seed_and_an_ml_kem_key_are_not_mixed_up() {
        let seed = [0x5a; SEED_SIZE];
        for (i, &level) in SignatureLevel::all().iter().enumerate() {
            let kind = Kind::Signing(level);
            let blob = wrap_with(&seed, b"pwd", kind, CHEAP, [1; 16], [2; 12]).unwrap();
            assert_eq!((blob[5], blob.len()), (3 + i as u8, 12 + 16 + 12 + 32 + 16));
            let (read, found) = unwrap_signing_seed(&blob, b"pwd").unwrap();
            assert_eq!((&read[..], found), (&seed[..], level));
            assert_eq!(
                unwrap_signing_seed(&blob, b"other"),
                Err(AegisQError::DecryptionFailed)
            );
            assert!(matches!(
                unwrap_secret_key(&blob, b"pwd"),
                Err(AegisQError::KeySerializationError(_))
            ));
            assert!(matches!(
                wrapped_level(&blob),
                Err(AegisQError::KeySerializationError(_))
            ));
            for at in 0..blob.len() {
                let mut altered = blob.clone();
                altered[at] ^= 1;
                assert!(unwrap_signing_seed(&altered, b"pwd").is_err(), "byte {at}");
            }
        }
        let level = SecurityLevel::MlKem512;
        let sk = generate_keypair(level).unwrap().secret_key;
        let blob = wrap_secret_key_with(&sk, b"pwd", level, CHEAP, [1; 16], [2; 12]).unwrap();
        assert!(matches!(
            unwrap_signing_seed(&blob, b"pwd"),
            Err(AegisQError::KeySerializationError(_))
        ));
    }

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
            CHEAP,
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
            let blob = wrap_secret_key_with(&sk, b"pwd", level, CHEAP, salt, nonce)
                .expect("wrap must succeed");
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
        let blob =
            wrap_secret_key_with(&sk, b"correct", SecurityLevel::MlKem768, CHEAP, salt, nonce)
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
        let result = wrap_secret_key_with(&sk, b"pwd", SecurityLevel::MlKem768, CHEAP, salt, nonce);
        assert!(matches!(result, Err(AegisQError::InvalidParameter(_))));
    }

    #[test]
    fn blob_has_correct_layout() {
        let sk = alloc::vec![0u8; SecurityLevel::MlKem768.secret_key_size()];
        let salt = [0xABu8; SALT_SIZE];
        let nonce = [0xCDu8; NONCE_SIZE];
        let blob = wrap_secret_key_with(&sk, b"pwd", SecurityLevel::MlKem768, CHEAP, salt, nonce)
            .expect("wrap must succeed");

        assert_eq!(&blob[..4], b"AQPK");
        assert_eq!(blob[4], 2);
        assert_eq!(blob[5], 1);
        assert_eq!(&blob[6..12], &[0, 0, 0, 8, 1, 1]);
        assert_eq!(&blob[12..28], &salt[..]);
        assert_eq!(&blob[28..40], &nonce[..]);
        assert_eq!(
            blob.len(),
            HEADER_SIZE + SALT_SIZE + NONCE_SIZE + sk.len() + TAG_SIZE
        );
    }

    /// RFC 9106, seccion 5.3.
    #[test]
    fn argon2id_rfc9106_vector() {
        let params = ParamsBuilder::new()
            .m_cost(32)
            .t_cost(3)
            .p_cost(4)
            .data(AssociatedData::new(&[4; 12]).unwrap())
            .build()
            .unwrap();
        let mut memory = alloc::vec![Block::default(); params.block_count()];
        let mut tag = [0; 32];
        Argon2::new_with_secret(&[3; 8], Algorithm::Argon2id, Version::V0x13, params)
            .unwrap()
            .hash_password_into_with_memory(&[1; 32], &[2; 16], &mut tag, &mut memory[..])
            .unwrap();
        let expected = [
            0x0d, 0x64, 0x0d, 0xf5, 0x8d, 0x78, 0x76, 0x6c, 0x08, 0xc0, 0x37, 0xa3, 0x4a, 0x8b,
            0x53, 0xc9, 0xd0, 0x1e, 0xf0, 0x45, 0x2d, 0x75, 0xb6, 0x5e, 0xb5, 0x25, 0x20, 0xe9,
            0x6b, 0x01, 0xe6, 0x59,
        ];
        assert_eq!(tag, expected);
    }

    #[test]
    fn altered_or_resized_blob_is_rejected() {
        for &level in SecurityLevel::all() {
            let sk = generate_keypair(level).unwrap().secret_key;
            let (salt, nonce) = ([9; SALT_SIZE], [10; NONCE_SIZE]);
            let blob = wrap_secret_key_with(&sk, b"pwd", level, CHEAP, salt, nonce).unwrap();
            assert!(unwrap_secret_key(&blob, b"pwd").is_ok());

            for at in 0..blob.len() {
                let mut altered = blob.clone();
                altered[at] ^= 1;
                assert!(unwrap_secret_key(&altered, b"pwd").is_err(), "byte {at}");
            }
            // Un coste valido pero distinto no llega a abrir la llave.
            for (at, value) in [(9, 16), (10, 2)] {
                let mut altered = blob.clone();
                altered[at] = value;
                let result = unwrap_secret_key(&altered, b"pwd");
                assert_eq!(result, Err(AegisQError::DecryptionFailed), "byte {at}");
            }
            let longer = [&blob[..], &[0]].concat();
            for resized in (0..blob.len()).map(|n| &blob[..n]).chain([&longer[..]]) {
                for result in [
                    unwrap_secret_key(resized, b"pwd").map(|_| ()),
                    wrapped_level(resized).map(|_| ()),
                ] {
                    assert!(matches!(result, Err(AegisQError::KeySerializationError(_))));
                }
            }
        }
    }
}
