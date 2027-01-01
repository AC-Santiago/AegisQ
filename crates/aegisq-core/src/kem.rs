use crate::error::AegisQError;
use crate::mlkem::decaps::ml_kem_decaps;
use crate::mlkem::encaps::{ml_kem_encaps, ml_kem_encaps_deterministic};
use crate::mlkem::keygen::{ml_kem_keygen, ml_kem_keygen_deterministic};
use crate::mlkem::params::Q;
use crate::mlkem::sampling::hash_h;
use crate::stack::on_clean_stack;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Nivel de seguridad ML-KEM segun FIPS 203.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SecurityLevel {
    /// ML-KEM-512 — Nivel NIST 1 (pk: 800B, sk: 1632B, ct: 768B)
    MlKem512,
    /// ML-KEM-768 — Nivel NIST 3 (pk: 1184B, sk: 2400B, ct: 1088B) — Default
    #[default]
    MlKem768,
    /// ML-KEM-1024 — Nivel NIST 5 (pk: 1568B, sk: 3168B, ct: 1568B)
    MlKem1024,
}

impl SecurityLevel {
    /// Returns the supported parameter sets in ascending order, without allocating.
    pub const fn all() -> &'static [Self] {
        &[Self::MlKem512, Self::MlKem768, Self::MlKem1024]
    }

    /// FIPS 203 name: `ML-KEM-512`, `ML-KEM-768` or `ML-KEM-1024`. It will not change, so
    /// it can be stored or compared. The text of `Debug` can.
    pub const fn name(&self) -> &'static str {
        match self {
            Self::MlKem512 => "ML-KEM-512",
            Self::MlKem768 => "ML-KEM-768",
            Self::MlKem1024 => "ML-KEM-1024",
        }
    }

    /// Tamano de la clave publica en bytes.
    pub const fn public_key_size(&self) -> usize {
        match self {
            SecurityLevel::MlKem512 => 800,
            SecurityLevel::MlKem768 => 1184,
            SecurityLevel::MlKem1024 => 1568,
        }
    }

    /// Tamano de la clave secreta en bytes.
    pub const fn secret_key_size(&self) -> usize {
        match self {
            SecurityLevel::MlKem512 => 1632,
            SecurityLevel::MlKem768 => 2400,
            SecurityLevel::MlKem1024 => 3168,
        }
    }

    /// Tamano de la capsula (ciphertext KEM) en bytes.
    pub const fn capsule_size(&self) -> usize {
        match self {
            SecurityLevel::MlKem512 => 768,
            SecurityLevel::MlKem768 => 1088,
            SecurityLevel::MlKem1024 => 1568,
        }
    }

    /// Tamano del shared secret en bytes (32 para todos los niveles).
    pub const fn shared_secret_size(&self) -> usize {
        32
    }
}

/// Par de claves ML-KEM.
pub struct KeyPair {
    /// Clave publica (encryption key).
    pub public_key: alloc::vec::Vec<u8>,
    /// Clave secreta (decapsulation key).
    pub secret_key: Zeroizing<alloc::vec::Vec<u8>>,
    /// Nivel de seguridad con el que se genero.
    pub level: SecurityLevel,
}

/// Resultado de una encapsulacion ML-KEM.
pub struct EncapsulationResult {
    /// Capsula (ciphertext KEM) para enviar al receptor.
    pub capsule: alloc::vec::Vec<u8>,
    /// Shared secret de 32 bytes.
    pub shared_secret: Zeroizing<alloc::vec::Vec<u8>>,
}

/// Resultado de una encapsulacion determinista (para KAT vector validation).
pub struct DeterministicEncapsulationResult {
    /// Capsula (ciphertext KEM) para enviar al receptor.
    pub capsule: alloc::vec::Vec<u8>,
    /// Shared secret de 32 bytes.
    pub shared_secret: Zeroizing<alloc::vec::Vec<u8>>,
    /// Mensaje `m` usado (32 bytes) — útil para debugging.
    pub m: [u8; 32],
}

/// Genera un par de claves ML-KEM para el nivel de seguridad dado.
///
/// Corresponde a FIPS 203 Alg. 15 (ML-KEM.KeyGen).
///
/// # Errors
/// Returns `AegisQError::RngError` if the OS CSPRNG is unavailable.
pub fn generate_keypair(level: SecurityLevel) -> Result<KeyPair, AegisQError> {
    on_clean_stack(|| {
        let (public_key, secret_key) = ml_kem_keygen(level)?;
        Ok(KeyPair {
            public_key,
            secret_key,
            level,
        })
    })
}

/// Encapsula un shared secret usando la clave publica del receptor.
///
/// Corresponde a FIPS 203 Alg. 16 (ML-KEM.Encaps).
///
/// # Errors
/// - `AegisQError::InvalidParameter` if `public_key` is not valid for the level
/// - `AegisQError::RngError` if the OS CSPRNG is unavailable
pub fn encapsulate(
    public_key: &[u8],
    level: SecurityLevel,
) -> Result<EncapsulationResult, AegisQError> {
    on_clean_stack(|| {
        let (shared_secret, capsule) = ml_kem_encaps(public_key, level)?;
        Ok(EncapsulationResult {
            capsule,
            shared_secret,
        })
    })
}

/// Desencapsula el shared secret usando la clave secreta propia.
///
/// Corresponde a FIPS 203 Alg. 17 (ML-KEM.Decaps).
///
/// Never returns an error for an invalid ciphertext (implicit rejection, FIPS 203 §7.3):
/// the result is then a pseudorandom secret.
///
/// # Errors
/// - `AegisQError::InvalidParameter` if `capsule` has the wrong size or `secret_key`
///   is not valid (NOT for invalid ciphertext content)
pub fn decapsulate(
    capsule: &[u8],
    secret_key: &[u8],
    level: SecurityLevel,
) -> Result<Zeroizing<alloc::vec::Vec<u8>>, AegisQError> {
    on_clean_stack(|| ml_kem_decaps(capsule, secret_key, level))
}

/// KeyGen (FIPS 203 Alg. 15) con seeds dados. DETERMINISTA: solo para vectores KAT,
/// nunca en produccion.
pub fn generate_keypair_deterministic(d: &[u8; 32], z: &[u8; 32], level: SecurityLevel) -> KeyPair {
    on_clean_stack(|| {
        let (public_key, secret_key) = ml_kem_keygen_deterministic(d, z, level);
        KeyPair {
            public_key,
            secret_key,
            level,
        }
    })
}

/// Encaps (FIPS 203 Alg. 16) con un mensaje dado. DETERMINISTA: solo para vectores KAT,
/// nunca en produccion.
///
/// # Errors
/// - `AegisQError::InvalidParameter` si la clave publica no es valida
pub fn encapsulate_deterministic(
    public_key: &[u8],
    m: &[u8; 32],
    level: SecurityLevel,
) -> Result<DeterministicEncapsulationResult, AegisQError> {
    on_clean_stack(|| {
        validate_public_key(public_key, level)?;

        let (shared_secret, capsule) = ml_kem_encaps_deterministic(public_key, m, level);
        Ok(DeterministicEncapsulationResult {
            capsule,
            shared_secret,
            m: *m,
        })
    })
}

/// Base64 URL-safe sin padding (RFC 4648 §5). Solo para la llave PUBLICA.
pub fn public_key_to_b64(public_key: &[u8]) -> alloc::string::String {
    URL_SAFE_NO_PAD.encode(public_key)
}

/// Lee una llave publica en Base64 URL-safe, con o sin padding, y la valida.
///
/// # Errors
/// - `AegisQError::Base64DecodeError` si el string no es Base64 valido.
/// - `AegisQError::InvalidParameter` si los bytes decodificados no son una
///   llave publica valida del nivel indicado.
pub fn public_key_from_b64(
    b64: &str,
    level: SecurityLevel,
) -> Result<alloc::vec::Vec<u8>, AegisQError> {
    // Env vars and files often add a trailing newline.
    let b64 = b64.trim();
    let bytes = URL_SAFE_NO_PAD
        .decode(b64.trim_end_matches('='))
        .map_err(|_| AegisQError::Base64DecodeError("invalid base64 URL-safe string"))?;

    validate_public_key(&bytes, level)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;

    #[test]
    fn public_key_from_b64_trims_whitespace() {
        let keypair = generate_keypair(SecurityLevel::MlKem768).unwrap();
        let pk_b64 = public_key_to_b64(&keypair.public_key);

        let with_whitespace = format!("\n  {}\t\n", pk_b64);

        let decoded = public_key_from_b64(&with_whitespace, SecurityLevel::MlKem768)
            .expect("decode should succeed with surrounding whitespace");
        assert_eq!(decoded, keypair.public_key);
    }
}

/// Comprueba una llave publica antes de usarla (FIPS 203 §7.2): tamano del nivel
/// y coeficientes menores que q. La llave es publica: no requiere tiempo constante.
///
/// # Errors
/// - `AegisQError::InvalidParameter` si alguna de las dos comprobaciones falla.
pub fn validate_public_key(pk: &[u8], level: SecurityLevel) -> Result<(), AegisQError> {
    let expected = level.public_key_size();
    if pk.len() != expected {
        return Err(AegisQError::InvalidParameter(
            "public key size does not match the specified security level",
        ));
    }
    // t_hat || rho: dos coeficientes de 12 bits cada 3 bytes, y 32 bytes de semilla.
    let reduced = pk[..expected - 32].chunks_exact(3).all(|b| {
        let (b0, b1, b2) = (u16::from(b[0]), u16::from(b[1]), u16::from(b[2]));
        (b0 | (b1 & 0x0f) << 8) < Q && (b1 >> 4 | b2 << 4) < Q
    });
    if !reduced {
        return Err(AegisQError::InvalidParameter(
            "public key has a coefficient out of range",
        ));
    }
    Ok(())
}

/// Comprueba una llave secreta antes de usarla (FIPS 203 §7.3): tamano del nivel y
/// H(ek) guardado igual al calculado. No detecta danos en `dk_pke` ni en `z`.
///
/// # Errors
/// - `AegisQError::InvalidParameter` si alguna de las dos comprobaciones falla.
pub fn validate_secret_key(sk: &[u8], level: SecurityLevel) -> Result<(), AegisQError> {
    if sk.len() != level.secret_key_size() {
        return Err(AegisQError::InvalidParameter(
            "secret key size does not match the specified security level",
        ));
    }
    // dk = dk_pke || ek || H(ek) || z, y dk_pke mide lo que ek sin su semilla.
    let ek_size = level.public_key_size();
    let (ek, rest) = sk[ek_size - 32..].split_at(ek_size);
    if !bool::from(hash_h(ek).ct_eq(&rest[..32])) {
        return Err(AegisQError::InvalidParameter(
            "secret key is damaged: its public key does not match the stored hash",
        ));
    }
    Ok(())
}

/// Primeros 8 bytes de SHA3-256(clave publica) en hex. Identifica la clave en `repr` y logs
/// sin mostrarla.
pub fn public_key_fingerprint(public_key: &[u8]) -> alloc::string::String {
    use sha3::{Digest, Sha3_256};
    let mut hasher = Sha3_256::new();
    Digest::update(&mut hasher, public_key);
    let digest = hasher.finalize();
    let mut hex = alloc::string::String::with_capacity(16);
    for byte in &digest[..8] {
        let _ = alloc::fmt::Write::write_fmt(&mut hex, format_args!("{:02x}", byte));
    }
    hex
}

#[cfg(test)]
mod validation_tests {
    use super::*;

    fn set_coefficient(pk: &mut [u8], index: usize, value: u16) {
        let [low, high] = value.to_le_bytes();
        let b = &mut pk[index / 2 * 3..][..3];
        if index.is_multiple_of(2) {
            b[0] = low;
            b[1] = b[1] & 0xf0 | high;
        } else {
            b[1] = b[1] & 0x0f | low << 4;
            b[2] = low >> 4 | high << 4;
        }
    }

    #[test]
    fn every_public_key_use_rejects_coefficients_from_q() {
        for &level in SecurityLevel::all() {
            let valid = generate_keypair(level).unwrap().public_key;
            let last = (valid.len() - 32) / 3 * 2 - 1;
            for index in [0, 1, last - 1, last] {
                for (value, accepted) in [(3328, true), (3329, false), (4095, false)] {
                    let mut pk = valid.clone();
                    set_coefficient(&mut pk, index, value);
                    let results = [
                        validate_public_key(&pk, level),
                        encapsulate(&pk, level).map(drop),
                        encapsulate_deterministic(&pk, &[0; 32], level).map(drop),
                        public_key_from_b64(&public_key_to_b64(&pk), level).map(drop),
                        crate::hybrid::encrypt(&pk, b"x", level).map(drop),
                        crate::stream::StreamEncryptor::for_recipient(&pk, level, 64).map(drop),
                    ];
                    for (use_case, result) in results.into_iter().enumerate() {
                        let expected = match result {
                            Ok(()) => accepted,
                            Err(AegisQError::InvalidParameter(_)) => !accepted,
                            Err(_) => false,
                        };
                        assert!(expected, "{level:?} {index} {value} use {use_case}");
                    }
                }
            }
        }
    }

    #[test]
    fn validate_public_key_accepts_correct_sizes() {
        for level in [
            SecurityLevel::MlKem512,
            SecurityLevel::MlKem768,
            SecurityLevel::MlKem1024,
        ] {
            let pk = alloc::vec![0u8; level.public_key_size()];
            assert!(
                validate_public_key(&pk, level).is_ok(),
                "valid size for {level:?} must be accepted"
            );
        }
    }

    #[test]
    fn validate_public_key_rejects_wrong_sizes() {
        let pk = alloc::vec![0u8; 100];
        assert!(matches!(
            validate_public_key(&pk, SecurityLevel::MlKem768),
            Err(AegisQError::InvalidParameter(_))
        ));
    }

    #[test]
    fn validate_public_key_rejects_empty() {
        let pk: &[u8] = &[];
        assert!(matches!(
            validate_public_key(pk, SecurityLevel::MlKem768),
            Err(AegisQError::InvalidParameter(_))
        ));
    }

    #[test]
    fn secret_key_check_covers_public_key_and_hash_only() {
        for &level in SecurityLevel::all() {
            let valid = generate_keypair(level).unwrap().secret_key;
            let ek_start = level.public_key_size() - 32;
            let z_start = valid.len() - 32;
            assert!(validate_secret_key(&valid, level).is_ok());
            for at in [
                0,
                ek_start - 1,
                ek_start,
                z_start - 33,
                z_start - 32,
                z_start - 1,
                z_start,
            ] {
                let mut sk = valid.clone();
                sk[at] ^= 1;
                let covered = (ek_start..z_start).contains(&at);
                assert_eq!(
                    validate_secret_key(&sk, level).is_err(),
                    covered,
                    "{level:?} {at}"
                );
            }
        }
    }

    #[test]
    fn validate_secret_key_rejects_wrong_sizes() {
        let sk = alloc::vec![0u8; 100];
        assert!(matches!(
            validate_secret_key(&sk, SecurityLevel::MlKem768),
            Err(AegisQError::InvalidParameter(_))
        ));
    }
}
