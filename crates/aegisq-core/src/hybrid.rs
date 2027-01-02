//! Cifrado hibrido: el secreto ML-KEM de 32 bytes es la clave AES-256-GCM, sin KDF.
//!
//! `[ ML-KEM Capsule | AES Nonce (12B) | AES Auth Tag (16B) | Ciphertext ]`
//!
//! Un paquete firmado tiene la misma forma, lleva `[ firma | mensaje ]` cifrado y anade
//! [`SIGNED_PACKAGE`] a los datos asociados. Diseno en `docs/adr/0005-sender-signature.md`.

use alloc::vec::Vec;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce, P_MAX};
use getrandom::fill;
use zeroize::Zeroizing;

use crate::error::AegisQError;
use crate::kem::SecurityLevel;
use crate::mlkem::decaps::ml_kem_decaps;
use crate::mlkem::encaps::ml_kem_encaps;
use crate::mlkem::sampling::hash_h;
use crate::signature::{SigningKey, VerifyingKey};
use crate::stack::on_clean_stack;

struct OsRng;

impl OsRng {
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), AegisQError> {
        // Propagate the failure: never silently use zero-entropy random data.
        fill(dest).map_err(|_| AegisQError::RngError)?;
        Ok(())
    }
}

/// Tamano del nonce AES-GCM en bytes (96 bits).
pub const AES_GCM_NONCE_SIZE: usize = 12;

/// Tamano del auth tag AES-GCM en bytes (128 bits).
pub const AES_GCM_TAG_SIZE: usize = 16;

/// Contexto de la firma y datos asociados de un paquete firmado. Con ellos `decrypt` no lo abre:
/// devolveria la firma como parte del mensaje.
const SIGNED_PACKAGE: &[u8] = b"aegisq-signed-package-v1";

/// Unico fallo posible al cifrar con AES-GCM (NIST SP 800-38D).
pub(crate) const PLAINTEXT_TOO_LARGE: AegisQError =
    AegisQError::InvalidParameter("plaintext exceeds the AES-GCM limit of 2^36 - 32 bytes");

/// Calcula el overhead fijo del Transit Package (capsule + nonce + tag).
pub const fn transit_package_overhead(level: SecurityLevel) -> usize {
    level.capsule_size() + AES_GCM_NONCE_SIZE + AES_GCM_TAG_SIZE
}

/// Cifra `plaintext` (puede ser vacio) y devuelve el Transit Package.
///
/// # Errors
/// - `AegisQError::InvalidParameter` si `recipient_public_key` no es valida para el nivel
///   o `plaintext` supera los 2^36 - 32 bytes
/// - `AegisQError::RngError` si el CSPRNG del OS no esta disponible
pub fn encrypt(
    recipient_public_key: &[u8],
    plaintext: &[u8],
    level: SecurityLevel,
) -> Result<Vec<u8>, AegisQError> {
    on_clean_stack(|| {
        check_plaintext_size(plaintext.len() as u64)?;
        seal(recipient_public_key, plaintext, &[], level)
    })
}

/// Descifra un Transit Package usando la clave secreta propia.
///
/// # Errors
/// - `AegisQError::InvalidParameter` si el package tiene tamano incorrecto o secret_key no es valida
/// - `AegisQError::DecryptionFailed` si el Auth Tag de AES-GCM es invalido
///   (indica payload manipulado o clave incorrecta)
///
/// Una capsula manipulada da un secreto pseudoaleatorio (implicit rejection, FIPS 203 §7.3)
/// y el fallo lo detecta el tag de AES-GCM.
pub fn decrypt(
    encrypted_package: &[u8],
    secret_key: &[u8],
    level: SecurityLevel,
) -> Result<Vec<u8>, AegisQError> {
    on_clean_stack(|| open(encrypted_package, secret_key, &[], level))
}

/// Firma `plaintext` para este destinatario y cifra la firma con el mensaje.
///
/// La firma cubre SHA3-256 de la clave publica del destinatario: quien recibe el paquete no
/// puede cifrarlo otra vez para otra persona como si el remitente se lo enviara.
///
/// # Errors
/// Los de [`encrypt`].
pub fn encrypt_signed(
    recipient_public_key: &[u8],
    plaintext: &[u8],
    level: SecurityLevel,
    sender: &SigningKey,
) -> Result<Vec<u8>, AegisQError> {
    on_clean_stack(|| {
        let size = sender.level().signature_size() + plaintext.len();
        check_plaintext_size(size as u64)?;
        let recipient = hash_h(recipient_public_key);
        let signature = sender.sign_parts(&[&recipient, plaintext], SIGNED_PACKAGE)?;
        let mut signed = Zeroizing::new(Vec::with_capacity(size));
        signed.extend_from_slice(&signature);
        signed.extend_from_slice(plaintext);
        seal(recipient_public_key, &signed, SIGNED_PACKAGE, level)
    })
}

/// Descifra un paquete de [`encrypt_signed`] y comprueba quien lo firmo.
///
/// # Errors
/// - Los de [`decrypt`]. Un paquete sin firma da `AegisQError::DecryptionFailed`.
/// - `AegisQError::InvalidSignature` si no lo firmo el dueno de `sender` para esta clave.
pub fn decrypt_verified(
    encrypted_package: &[u8],
    secret_key: &[u8],
    level: SecurityLevel,
    sender: &VerifyingKey,
) -> Result<Vec<u8>, AegisQError> {
    on_clean_stack(|| {
        let mut signed =
            Zeroizing::new(open(encrypted_package, secret_key, SIGNED_PACKAGE, level)?);
        // H(ek) dentro de dk = dk_pke || ek || H(ek) || z: `open` ya lo comprobo.
        let recipient = &secret_key[secret_key.len() - 64..secret_key.len() - 32];
        let (signature, plaintext) = signed
            .split_at_checked(sender.level().signature_size())
            .ok_or(AegisQError::InvalidSignature)?;
        sender.verify_parts(&[recipient, plaintext], signature, SIGNED_PACKAGE)?;
        signed.drain(..sender.level().signature_size());
        Ok(core::mem::take(&mut *signed))
    })
}

/// Cifra y ensambla el paquete. El caller comprueba antes el tamano.
fn seal(
    recipient_public_key: &[u8],
    plaintext: &[u8],
    aad: &[u8],
    level: SecurityLevel,
) -> Result<Vec<u8>, AegisQError> {
    let (shared_secret, capsule) = ml_kem_encaps(recipient_public_key, level)?;

    let mut nonce_bytes = [0u8; AES_GCM_NONCE_SIZE];
    OsRng.fill_bytes(&mut nonce_bytes)?;

    let ct_with_tag = aes_gcm_encrypt(&shared_secret, &nonce_bytes, plaintext, aad)?;

    // aes-gcm retorna ciphertext || tag; el paquete lleva el tag delante.
    let ct_len = ct_with_tag.len() - AES_GCM_TAG_SIZE;
    let ciphertext = &ct_with_tag[..ct_len];
    let tag = &ct_with_tag[ct_len..];

    let total_size = capsule.len() + AES_GCM_NONCE_SIZE + AES_GCM_TAG_SIZE + ciphertext.len();
    let mut package = Vec::with_capacity(total_size);
    package.extend_from_slice(&capsule);
    package.extend_from_slice(&nonce_bytes);
    package.extend_from_slice(tag);
    package.extend_from_slice(ciphertext);

    Ok(package)
}

fn open(
    encrypted_package: &[u8],
    secret_key: &[u8],
    aad: &[u8],
    level: SecurityLevel,
) -> Result<Vec<u8>, AegisQError> {
    let overhead = transit_package_overhead(level);

    if encrypted_package.len() < overhead {
        return Err(AegisQError::InvalidParameter(
            "Encrypted package too small for the given security level",
        ));
    }

    let capsule_size = level.capsule_size();
    let capsule = &encrypted_package[..capsule_size];
    let nonce_start = capsule_size;
    let nonce_end = nonce_start + AES_GCM_NONCE_SIZE;
    let nonce_bytes = &encrypted_package[nonce_start..nonce_end];
    let tag_start = nonce_end;
    let tag_end = tag_start + AES_GCM_TAG_SIZE;
    let tag = &encrypted_package[tag_start..tag_end];
    let ciphertext = &encrypted_package[tag_end..];

    let shared_secret = ml_kem_decaps(capsule, secret_key, level)?;

    aes_gcm_decrypt(&shared_secret, nonce_bytes, ciphertext, tag, aad)
}

/// Antes de cifrar: `aes-gcm` copia el mensaje entero y solo despues mira su tamano.
fn check_plaintext_size(len: u64) -> Result<(), AegisQError> {
    if len > P_MAX {
        return Err(PLAINTEXT_TOO_LARGE);
    }
    Ok(())
}

fn aes_gcm_encrypt(
    key: &[u8],
    nonce_bytes: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, AegisQError> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| AegisQError::InvalidParameter("AES-256-GCM key must be 32 bytes"))?;

    let nonce = Nonce::try_from(nonce_bytes)
        .map_err(|_| AegisQError::InvalidParameter("AES-256-GCM nonce must be 12 bytes"))?;

    cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| PLAINTEXT_TOO_LARGE)
}

fn aes_gcm_decrypt(
    key: &[u8],
    nonce_bytes: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, AegisQError> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| AegisQError::InvalidParameter("AES-256-GCM key must be 32 bytes"))?;

    let nonce = Nonce::try_from(nonce_bytes)
        .map_err(|_| AegisQError::InvalidParameter("AES-256-GCM nonce must be 12 bytes"))?;

    // aes-gcm expects payload as: ciphertext || tag
    let mut ct_with_tag = Vec::with_capacity(ciphertext.len() + tag.len());
    ct_with_tag.extend_from_slice(ciphertext);
    ct_with_tag.extend_from_slice(tag);

    let msg = ct_with_tag.as_ref();
    cipher
        .decrypt(&nonce, Payload { msg, aad })
        .map_err(|_| AegisQError::DecryptionFailed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kem;
    use alloc::vec;

    #[test]
    fn test_plaintext_size_limit() {
        assert_eq!(check_plaintext_size((1 << 36) - 32), Ok(()));
        assert_eq!(
            check_plaintext_size((1 << 36) - 31),
            Err(PLAINTEXT_TOO_LARGE)
        );
    }

    #[test]
    fn test_aes_gcm_encrypt_decrypt_roundtrip() {
        let key = [0x42u8; 32];
        let nonce = [0x01u8; AES_GCM_NONCE_SIZE];
        let plaintext = b"Hello, post-quantum world!";

        let ct_with_tag = aes_gcm_encrypt(&key, &nonce, plaintext, &[]).unwrap();
        assert_eq!(ct_with_tag.len(), plaintext.len() + AES_GCM_TAG_SIZE);

        let ct_len = ct_with_tag.len() - AES_GCM_TAG_SIZE;
        let ciphertext = &ct_with_tag[..ct_len];
        let tag = &ct_with_tag[ct_len..];

        let recovered = aes_gcm_decrypt(&key, &nonce, ciphertext, tag, &[]).unwrap();
        assert_eq!(recovered.as_slice(), plaintext);
    }

    #[test]
    fn test_aes_gcm_empty_plaintext() {
        let key = [0xABu8; 32];
        let nonce = [0xCDu8; AES_GCM_NONCE_SIZE];
        let plaintext = b"";

        let ct_with_tag = aes_gcm_encrypt(&key, &nonce, plaintext, &[]).unwrap();
        assert_eq!(ct_with_tag.len(), AES_GCM_TAG_SIZE);

        let ciphertext = &ct_with_tag[..0];
        let tag = &ct_with_tag[..];

        let recovered = aes_gcm_decrypt(&key, &nonce, ciphertext, tag, &[]).unwrap();
        assert!(recovered.is_empty());
    }

    #[test]
    fn test_aes_gcm_tampered_ciphertext_fails() {
        let key = [0x42u8; 32];
        let nonce = [0x01u8; AES_GCM_NONCE_SIZE];
        let plaintext = b"Sensitive data";

        let mut ct_with_tag = aes_gcm_encrypt(&key, &nonce, plaintext, &[]).unwrap();
        ct_with_tag[0] ^= 0xFF;

        let ct_len = ct_with_tag.len() - AES_GCM_TAG_SIZE;
        let ciphertext = &ct_with_tag[..ct_len];
        let tag = &ct_with_tag[ct_len..];

        let result = aes_gcm_decrypt(&key, &nonce, ciphertext, tag, &[]);
        assert!(matches!(result, Err(AegisQError::DecryptionFailed)));
    }

    #[test]
    fn test_aes_gcm_tampered_tag_fails() {
        let key = [0x42u8; 32];
        let nonce = [0x01u8; AES_GCM_NONCE_SIZE];
        let plaintext = b"Sensitive data";

        let mut ct_with_tag = aes_gcm_encrypt(&key, &nonce, plaintext, &[]).unwrap();
        let last = ct_with_tag.len() - 1;
        ct_with_tag[last] ^= 0x01;

        let ct_len = ct_with_tag.len() - AES_GCM_TAG_SIZE;
        let ciphertext = &ct_with_tag[..ct_len];
        let tag = &ct_with_tag[ct_len..];

        let result = aes_gcm_decrypt(&key, &nonce, ciphertext, tag, &[]);
        assert!(matches!(result, Err(AegisQError::DecryptionFailed)));
    }

    #[test]
    fn test_aes_gcm_wrong_key_fails() {
        let key = [0x42u8; 32];
        let wrong_key = [0x43u8; 32];
        let nonce = [0x01u8; AES_GCM_NONCE_SIZE];
        let plaintext = b"Sensitive data";

        let ct_with_tag = aes_gcm_encrypt(&key, &nonce, plaintext, &[]).unwrap();

        let ct_len = ct_with_tag.len() - AES_GCM_TAG_SIZE;
        let ciphertext = &ct_with_tag[..ct_len];
        let tag = &ct_with_tag[ct_len..];

        let result = aes_gcm_decrypt(&wrong_key, &nonce, ciphertext, tag, &[]);
        assert!(matches!(result, Err(AegisQError::DecryptionFailed)));
    }

    #[test]
    fn test_aes_gcm_wrong_nonce_fails() {
        let key = [0x42u8; 32];
        let nonce = [0x01u8; AES_GCM_NONCE_SIZE];
        let wrong_nonce = [0x02u8; AES_GCM_NONCE_SIZE];
        let plaintext = b"Sensitive data";

        let ct_with_tag = aes_gcm_encrypt(&key, &nonce, plaintext, &[]).unwrap();

        let ct_len = ct_with_tag.len() - AES_GCM_TAG_SIZE;
        let ciphertext = &ct_with_tag[..ct_len];
        let tag = &ct_with_tag[ct_len..];

        let result = aes_gcm_decrypt(&key, &wrong_nonce, ciphertext, tag, &[]);
        assert!(matches!(result, Err(AegisQError::DecryptionFailed)));
    }

    #[test]
    fn test_aes_gcm_invalid_key_size() {
        let short_key = [0x42u8; 16]; // AES-128, not AES-256
        let nonce = [0x01u8; AES_GCM_NONCE_SIZE];

        let result = aes_gcm_encrypt(&short_key, &nonce, b"data", &[]);
        assert!(matches!(result, Err(AegisQError::InvalidParameter(_))));
    }

    #[test]
    fn test_aes_gcm_large_payload() {
        let key = [0x42u8; 32];
        let nonce = [0x01u8; AES_GCM_NONCE_SIZE];
        let plaintext = vec![0xABu8; 1_000_000];

        let ct_with_tag = aes_gcm_encrypt(&key, &nonce, &plaintext, &[]).unwrap();
        assert_eq!(ct_with_tag.len(), plaintext.len() + AES_GCM_TAG_SIZE);

        let ct_len = ct_with_tag.len() - AES_GCM_TAG_SIZE;
        let ciphertext = &ct_with_tag[..ct_len];
        let tag = &ct_with_tag[ct_len..];

        let recovered = aes_gcm_decrypt(&key, &nonce, ciphertext, tag, &[]).unwrap();
        assert_eq!(recovered, plaintext);
    }

    #[test]
    fn test_transit_package_overhead_512() {
        assert_eq!(transit_package_overhead(SecurityLevel::MlKem512), 796);
    }

    #[test]
    fn test_transit_package_overhead_768() {
        assert_eq!(transit_package_overhead(SecurityLevel::MlKem768), 1116);
    }

    #[test]
    fn test_transit_package_overhead_1024() {
        assert_eq!(transit_package_overhead(SecurityLevel::MlKem1024), 1596);
    }

    #[test]
    fn test_hybrid_roundtrip_768() {
        let keypair = kem::generate_keypair(SecurityLevel::MlKem768).unwrap();
        let plaintext = b"Post-quantum encryption works!";

        let package = encrypt(&keypair.public_key, plaintext, SecurityLevel::MlKem768).unwrap();

        let expected_size = transit_package_overhead(SecurityLevel::MlKem768) + plaintext.len();
        assert_eq!(package.len(), expected_size);

        let recovered = decrypt(&package, &keypair.secret_key, SecurityLevel::MlKem768).unwrap();
        assert_eq!(recovered.as_slice(), plaintext);
    }

    #[test]
    fn test_hybrid_roundtrip_512() {
        let keypair = kem::generate_keypair(SecurityLevel::MlKem512).unwrap();
        let plaintext = b"ML-KEM-512 test";

        let package = encrypt(&keypair.public_key, plaintext, SecurityLevel::MlKem512).unwrap();
        let expected_size = transit_package_overhead(SecurityLevel::MlKem512) + plaintext.len();
        assert_eq!(package.len(), expected_size);

        let recovered = decrypt(&package, &keypair.secret_key, SecurityLevel::MlKem512).unwrap();
        assert_eq!(recovered.as_slice(), plaintext);
    }

    #[test]
    fn test_hybrid_roundtrip_1024() {
        let keypair = kem::generate_keypair(SecurityLevel::MlKem1024).unwrap();
        let plaintext = b"ML-KEM-1024 highest security";

        let package = encrypt(&keypair.public_key, plaintext, SecurityLevel::MlKem1024).unwrap();
        let expected_size = transit_package_overhead(SecurityLevel::MlKem1024) + plaintext.len();
        assert_eq!(package.len(), expected_size);

        let recovered = decrypt(&package, &keypair.secret_key, SecurityLevel::MlKem1024).unwrap();
        assert_eq!(recovered.as_slice(), plaintext);
    }

    #[test]
    fn test_hybrid_empty_plaintext() {
        let keypair = kem::generate_keypair(SecurityLevel::MlKem768).unwrap();
        let plaintext = b"";

        let package = encrypt(&keypair.public_key, plaintext, SecurityLevel::MlKem768).unwrap();
        let expected_size = transit_package_overhead(SecurityLevel::MlKem768);
        assert_eq!(package.len(), expected_size);

        let recovered = decrypt(&package, &keypair.secret_key, SecurityLevel::MlKem768).unwrap();
        assert!(recovered.is_empty());
    }

    #[test]
    fn test_hybrid_large_payload() {
        let keypair = kem::generate_keypair(SecurityLevel::MlKem768).unwrap();
        let plaintext = vec![0x42u8; 100_000];

        let package = encrypt(&keypair.public_key, &plaintext, SecurityLevel::MlKem768).unwrap();
        let expected_size = transit_package_overhead(SecurityLevel::MlKem768) + plaintext.len();
        assert_eq!(package.len(), expected_size);

        let recovered = decrypt(&package, &keypair.secret_key, SecurityLevel::MlKem768).unwrap();
        assert_eq!(recovered, plaintext);
    }

    #[test]
    fn test_hybrid_tampered_capsule_fails() {
        let keypair = kem::generate_keypair(SecurityLevel::MlKem768).unwrap();
        let plaintext = b"Tamper test";

        let mut package = encrypt(&keypair.public_key, plaintext, SecurityLevel::MlKem768).unwrap();
        package[0] ^= 0xFF;

        // ML-KEM implicit rejection gives a wrong shared_secret,
        // so AES-GCM tag check fails → DecryptionFailed
        let result = decrypt(&package, &keypair.secret_key, SecurityLevel::MlKem768);
        assert!(matches!(result, Err(AegisQError::DecryptionFailed)));
    }

    #[test]
    fn test_hybrid_tampered_nonce_fails() {
        let keypair = kem::generate_keypair(SecurityLevel::MlKem768).unwrap();
        let plaintext = b"Nonce tamper test";

        let mut package = encrypt(&keypair.public_key, plaintext, SecurityLevel::MlKem768).unwrap();
        let nonce_offset = SecurityLevel::MlKem768.capsule_size();
        package[nonce_offset] ^= 0xFF;

        let result = decrypt(&package, &keypair.secret_key, SecurityLevel::MlKem768);
        assert!(matches!(result, Err(AegisQError::DecryptionFailed)));
    }

    #[test]
    fn test_hybrid_tampered_tag_fails() {
        let keypair = kem::generate_keypair(SecurityLevel::MlKem768).unwrap();
        let plaintext = b"Tag tamper test";

        let mut package = encrypt(&keypair.public_key, plaintext, SecurityLevel::MlKem768).unwrap();
        let tag_offset = SecurityLevel::MlKem768.capsule_size() + AES_GCM_NONCE_SIZE;
        package[tag_offset] ^= 0xFF;

        let result = decrypt(&package, &keypair.secret_key, SecurityLevel::MlKem768);
        assert!(matches!(result, Err(AegisQError::DecryptionFailed)));
    }

    #[test]
    fn test_hybrid_tampered_ciphertext_fails() {
        let keypair = kem::generate_keypair(SecurityLevel::MlKem768).unwrap();
        let plaintext = b"Ciphertext tamper test";

        let mut package = encrypt(&keypair.public_key, plaintext, SecurityLevel::MlKem768).unwrap();
        let last = package.len() - 1;
        package[last] ^= 0xFF;

        let result = decrypt(&package, &keypair.secret_key, SecurityLevel::MlKem768);
        assert!(matches!(result, Err(AegisQError::DecryptionFailed)));
    }

    #[test]
    fn test_hybrid_wrong_secret_key_fails() {
        let keypair_alice = kem::generate_keypair(SecurityLevel::MlKem768).unwrap();
        let keypair_bob = kem::generate_keypair(SecurityLevel::MlKem768).unwrap();
        let plaintext = b"Wrong key test";

        let package = encrypt(
            &keypair_alice.public_key,
            plaintext,
            SecurityLevel::MlKem768,
        )
        .unwrap();

        let result = decrypt(&package, &keypair_bob.secret_key, SecurityLevel::MlKem768);
        assert!(matches!(result, Err(AegisQError::DecryptionFailed)));
    }

    #[test]
    fn test_hybrid_package_too_small() {
        let keypair = kem::generate_keypair(SecurityLevel::MlKem768).unwrap();

        let small_package = vec![0u8; 100];
        let result = decrypt(&small_package, &keypair.secret_key, SecurityLevel::MlKem768);
        assert!(matches!(result, Err(AegisQError::InvalidParameter(_))));
    }

    #[test]
    fn test_hybrid_wrong_level_fails() {
        let keypair = kem::generate_keypair(SecurityLevel::MlKem768).unwrap();
        let plaintext = b"Level mismatch test";

        let package = encrypt(&keypair.public_key, plaintext, SecurityLevel::MlKem768).unwrap();

        // Try to decrypt with wrong security level — parsing will be off,
        // leading to either InvalidParameter (wrong sk size) or DecryptionFailed
        let result = decrypt(&package, &keypair.secret_key, SecurityLevel::MlKem512);
        assert!(result.is_err());
    }

    #[test]
    fn test_hybrid_each_encrypt_produces_different_package() {
        let keypair = kem::generate_keypair(SecurityLevel::MlKem768).unwrap();
        let plaintext = b"Same plaintext, different packages";

        let package1 = encrypt(&keypair.public_key, plaintext, SecurityLevel::MlKem768).unwrap();
        let package2 = encrypt(&keypair.public_key, plaintext, SecurityLevel::MlKem768).unwrap();

        assert_ne!(package1, package2);

        let pt1 = decrypt(&package1, &keypair.secret_key, SecurityLevel::MlKem768).unwrap();
        let pt2 = decrypt(&package2, &keypair.secret_key, SecurityLevel::MlKem768).unwrap();
        assert_eq!(pt1.as_slice(), plaintext);
        assert_eq!(pt2.as_slice(), plaintext);
    }

    #[test]
    fn test_hybrid_transit_package_structure() {
        let keypair = kem::generate_keypair(SecurityLevel::MlKem768).unwrap();
        let plaintext = b"Structure verification";

        let package = encrypt(&keypair.public_key, plaintext, SecurityLevel::MlKem768).unwrap();

        // Verify structure: [ capsule(1088) | nonce(12) | tag(16) | ciphertext(22) ]
        let capsule_size = SecurityLevel::MlKem768.capsule_size();
        assert_eq!(package.len(), capsule_size + 12 + 16 + plaintext.len());

        let capsule = &package[..capsule_size];
        assert!(capsule.iter().any(|&b| b != 0));

        let nonce = &package[capsule_size..capsule_size + 12];
        // Probability of all-zero nonce from OsRng is 2^-96, effectively impossible
        assert!(nonce.iter().any(|&b| b != 0));
    }

    /// Whoever receives a signed package can encrypt its content again for someone else.
    #[test]
    fn a_signature_is_not_valid_for_another_recipient() {
        let level = SecurityLevel::MlKem512;
        let [first, second] = [(); 2].map(|()| crate::kem::generate_keypair(level).unwrap());
        let sender = SigningKey::generate(crate::SignatureLevel::MlDsa44).unwrap();
        let verifying = sender.verifying_key();
        let package = encrypt_signed(&first.public_key, b"I owe you 10", level, &sender).unwrap();

        let signed = open(&package, &first.secret_key, SIGNED_PACKAGE, level).unwrap();
        for (keys, expected) in [
            (&first, Ok(b"I owe you 10".to_vec())),
            (&second, Err(AegisQError::InvalidSignature)),
        ] {
            let forwarded = seal(&keys.public_key, &signed, SIGNED_PACKAGE, level).unwrap();
            let result = decrypt_verified(&forwarded, &keys.secret_key, level, verifying);
            assert_eq!(result, expected);
        }
        // Too short to hold a signature.
        let short = seal(&first.public_key, b"short", SIGNED_PACKAGE, level).unwrap();
        assert_eq!(
            decrypt_verified(&short, &first.secret_key, level, verifying),
            Err(AegisQError::InvalidSignature)
        );
    }
}
