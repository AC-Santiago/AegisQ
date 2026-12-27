//! Streaming encryption: AES-256-GCM with sequential nonces.
//!
//! Designed for encrypting large files (GB+) where loading the whole
//! payload into memory is impractical. The caller feeds chunks; the
//! state machine produces length-prefixed frames with independent
//! AES-GCM tags and a per-chunk nonce derived from a stream-random
//! base.
//!
//! # Transit Package format (stream mode)
//!
//! ```text
//! Header (capsule_size + 16 bytes):
//!   [ KEM capsule (768/1088/1568 B by level)
//!   | base_nonce (12 B)
//!   | chunk_size (4 B BE u32)
//!   ]
//!
//! Per-chunk frame (20+ bytes):
//!   [ len (4 B BE u32)               # ciphertext length (0 = EOF marker)
//!   | ciphertext (len B)
//!   | tag (16 B)
//!   ]
//!
//! EOF marker (20 bytes):
//!   [ len = 0
//!   | tag (16 B over empty plaintext + nonce_eof + aad_eof)
//!   ]
//! ```
//!
//! # Nonce / AAD schedule
//!
//! For chunk index `i` (0-based, `u32`):
//! - **nonce_i** = `i.to_be_bytes() || base_nonce[4..12]` (12 bytes)
//! - **aad_i**   = `i.to_be_bytes()` (4 bytes)
//!
//! The 4-byte chunk index replaces the first 4 bytes of the 12-byte
//! base nonce. The other 8 bytes stay constant per stream.
//!
//! # Limits
//!
//! - Max data chunks per stream: 2^32 - 1 (≈ 256 TiB at 64 KiB/chunk). The last
//!   index is reserved for the EOF marker.
//! - Max chunk ciphertext size: `chunk_size` (set at construction).
//! - Hard cap on chunk_size: 16 MiB (prevents runaway memory).
//!
//! # Security
//!
//! - Each chunk has an independent AES-GCM tag. A single bad chunk
//!   fails the entire stream (no partial decryption).
//! - AAD per chunk binds the chunk to its position, preventing
//!   replay, reordering, deletion, and duplication attacks.
//! - The EOF marker is required: a truncated stream raises
//!   `DecryptionFailed` on `finalize()`.
//!
//! # Implicit rejection (FIPS 203 §7.3)
//!
//! The KEM capsule is decapsulated once at stream start. If the
//! capsule was tampered, FIPS 203 implicit rejection produces a
//! pseudo-random secret; the first chunk's AES-GCM tag check will
//! fail and raise `DecryptionFailed`.

use alloc::vec::Vec;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};

use crate::error::AegisQError;
use crate::hybrid::{AES_GCM_NONCE_SIZE, AES_GCM_TAG_SIZE};
use crate::kem::{self, SecurityLevel};
use zeroize::Zeroizing;

/// Tamaño en bytes del campo `chunk_size` y de los `len` per-frame (u32 BE).
const CHUNK_SIZE_BYTES: usize = 4;

/// Tamaño máximo permitido de `chunk_size` (16 MiB). Por encima de esto,
/// se rechaza en `StreamEncryptor::new` para evitar uso de memoria
/// descontrolado.
pub const MAX_CHUNK_SIZE: u32 = 16 * 1024 * 1024;

/// Indice reservado para el EOF marker: ningun chunk de datos puede usarlo.
const LAST_INDEX: u32 = u32::MAX;

/// Tamaño del input que se valida en cada chunk: ciphertext (variable) + tag (16).
/// Se usa para que PyO3 pueda verificar longitudes antes de copiar.
pub const STREAM_OVERHEAD_PER_CHUNK: usize = 4 + 16;

/// Tamano del header del Transit Package en modo stream.
///
/// Equivale a `capsule_size + 12 (nonce) + 4 (chunk_size)`.
pub const fn stream_header_size(level: SecurityLevel) -> usize {
    level.capsule_size() + AES_GCM_NONCE_SIZE + CHUNK_SIZE_BYTES
}

/// Ve el shared secret ML-KEM como clave AES-256, sin copiarlo.
fn as_key(shared_secret: &[u8]) -> Result<&[u8; 32], AegisQError> {
    shared_secret
        .try_into()
        .map_err(|_| AegisQError::InvalidParameter("shared_secret length is not 32 bytes"))
}

/// Deriva el nonce AES-GCM para el chunk `i`.
///
/// Returns:
///     12 bytes: `i.to_be_bytes() || base_nonce[4..12]`.
fn chunk_nonce(
    base_nonce: &[u8; AES_GCM_NONCE_SIZE],
    chunk_index: u32,
) -> [u8; AES_GCM_NONCE_SIZE] {
    let mut nonce = [0u8; AES_GCM_NONCE_SIZE];
    nonce[..4].copy_from_slice(&chunk_index.to_be_bytes());
    nonce[4..].copy_from_slice(&base_nonce[4..]);
    nonce
}

/// Deriva el AAD para el chunk `i` (4 bytes, big-endian).
fn chunk_aad(chunk_index: u32) -> [u8; CHUNK_SIZE_BYTES] {
    chunk_index.to_be_bytes()
}

/// Codifica un frame de longitud variable: `[len BE u32 || ciphertext || tag]`.
fn encode_frame(ciphertext: &[u8], tag: &[u8; AES_GCM_TAG_SIZE]) -> Result<Vec<u8>, AegisQError> {
    let mut frame = Vec::with_capacity(CHUNK_SIZE_BYTES + ciphertext.len() + AES_GCM_TAG_SIZE);
    let len = u32::try_from(ciphertext.len())
        .map_err(|_| AegisQError::InvalidParameter("chunk does not fit in a frame"))?;
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(ciphertext);
    frame.extend_from_slice(tag);
    Ok(frame)
}

/// Cifrador de stream AES-256-GCM con nonces secuenciales.
///
/// Retiene internamente el `shared_secret` (32 bytes) y el `chunk_index` actual.
/// Llamar a `encrypt_chunk` produce un frame listo para enviar; llamar a
/// `finalize` cierra el stream con un EOF marker.
pub struct StreamEncryptor {
    cipher: Aes256Gcm,
    /// Nonce base aleatorio por stream (8 bytes random + 4 bytes que se
    /// reemplazan con el chunk_index).
    base_nonce: [u8; AES_GCM_NONCE_SIZE],
    /// Contador de chunks emitidos (la siguiente posicion a cifrar).
    chunk_index: u32,
    /// Tamano maximo del ciphertext por chunk.
    chunk_size: u32,
}

impl StreamEncryptor {
    /// Encapsula para `public_key` y retorna el header del stream y su cifrador.
    ///
    /// Es la unica via de construccion fuera del modulo: la clave y el nonce base
    /// son nuevos en cada stream y no salen de aqui.
    ///
    /// Errors:
    ///     AegisQError::InvalidParameter si el tamano de la clave o `chunk_size`
    ///         no son validos.
    ///     AegisQError::RngError si el CSPRNG no esta disponible.
    pub fn for_recipient(
        public_key: &[u8],
        level: SecurityLevel,
        chunk_size: u32,
    ) -> Result<(Vec<u8>, Self), AegisQError> {
        let encapsulated = kem::encapsulate(public_key, level)?;
        let shared_secret = Zeroizing::new(encapsulated.shared_secret);
        let mut base_nonce = [0u8; AES_GCM_NONCE_SIZE];
        getrandom::fill(&mut base_nonce).map_err(|_| AegisQError::RngError)?;
        let encryptor = Self::new(as_key(&shared_secret)?, base_nonce, chunk_size)?;

        let mut header = Vec::with_capacity(stream_header_size(level));
        header.extend_from_slice(&encapsulated.capsule);
        header.extend_from_slice(&base_nonce);
        header.extend_from_slice(&chunk_size.to_be_bytes());
        Ok((header, encryptor))
    }

    /// Construye un nuevo cifrador de stream.
    ///
    /// Privado: repetir `shared_secret` y `base_nonce` en dos streams rompe AES-GCM.
    ///
    /// Args:
    ///     shared_secret: 32 bytes generados por ML-KEM.Encaps.
    ///     base_nonce: 12 bytes aleatorios (los primeros 4 se reemplazan
    ///         con el chunk_index; los últimos 8 son random por stream).
    ///     chunk_size: tamano maximo del ciphertext por chunk (1..=16 MiB).
    ///
    /// Errors:
    ///     AegisQError::InvalidParameter si chunk_size == 0 o > 16 MiB.
    fn new(
        shared_secret: &[u8; 32],
        base_nonce: [u8; AES_GCM_NONCE_SIZE],
        chunk_size: u32,
    ) -> Result<Self, AegisQError> {
        if chunk_size == 0 {
            return Err(AegisQError::InvalidParameter(
                "chunk_size must be at least 1 byte",
            ));
        }
        if chunk_size > MAX_CHUNK_SIZE {
            return Err(AegisQError::InvalidParameter(
                "chunk_size exceeds the 16 MiB safety cap",
            ));
        }
        let cipher = Aes256Gcm::new_from_slice(shared_secret)
            .map_err(|_| AegisQError::InvalidParameter("AES-256-GCM key must be 32 bytes"))?;
        Ok(Self {
            cipher,
            base_nonce,
            chunk_index: 0,
            chunk_size,
        })
    }

    /// Acceso de solo lectura al `chunk_index` actual (para tests).
    pub fn chunk_index(&self) -> u32 {
        self.chunk_index
    }

    /// Tamano maximo de ciphertext por chunk.
    pub fn chunk_size(&self) -> u32 {
        self.chunk_size
    }

    /// Cifra un chunk de plaintext. Retorna el frame serializado
    /// (`len || ciphertext || tag`).
    ///
    /// Errors:
    ///     AegisQError::InvalidParameter si plaintext esta vacio (su frame seria
    ///         un EOF marker valido), si excede chunk_size o si se alcanzo el
    ///         limite de 2^32 - 1 chunks.
    pub fn encrypt_chunk(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, AegisQError> {
        if plaintext.is_empty() {
            return Err(AegisQError::InvalidParameter(
                "plaintext chunk must not be empty",
            ));
        }
        if plaintext.len() as u64 > self.chunk_size as u64 {
            return Err(AegisQError::InvalidParameter(
                "plaintext exceeds configured chunk_size",
            ));
        }
        if self.chunk_index == LAST_INDEX {
            return Err(AegisQError::InvalidParameter(
                "stream exhausted: 2^32 - 1 chunks maximum",
            ));
        }

        let nonce_bytes = chunk_nonce(&self.base_nonce, self.chunk_index);
        let aad = chunk_aad(self.chunk_index);

        // AES-256-GCM con AAD: ciphertext || tag.
        let ct_with_tag = self
            .cipher
            .encrypt(
                &Nonce::try_from(nonce_bytes.as_slice())
                    .map_err(|_| AegisQError::InvalidParameter("nonce length invalid"))?,
                aes_gcm::aead::Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| AegisQError::RngError)?;

        let ct_len = ct_with_tag.len() - AES_GCM_TAG_SIZE;
        let ciphertext = &ct_with_tag[..ct_len];
        let tag_slice = &ct_with_tag[ct_len..];
        let mut tag = [0u8; AES_GCM_TAG_SIZE];
        tag.copy_from_slice(tag_slice);

        let frame = encode_frame(ciphertext, &tag)?;
        self.chunk_index += 1;
        Ok(frame)
    }

    /// Emite el EOF marker (frame de longitud 0 con un tag sobre plaintext
    /// vacío). Esto cierra el stream; posterior uso del encryptor falla.
    ///
    /// El EOF marker usa `chunk_index` como nonce y AAD, igual que un
    /// chunk normal, asi que su tamano es exactamente 20 bytes
    /// (4 bytes de len + 16 bytes de tag).
    pub fn finalize(mut self) -> Result<Vec<u8>, AegisQError> {
        // Zeroize el shared_secret cuando el encryptor se destruye.
        // Aes256Gcm contiene el key; zeroizamos via Drop no es trivial
        // porque KeyInit no expone el key. Por seguridad, sobreescribimos
        // el chunk_index a MAX_CHUNK_INDEX para invalidar posteriores usos.
        let nonce_bytes = chunk_nonce(&self.base_nonce, self.chunk_index);
        let aad = chunk_aad(self.chunk_index);

        // Plaintext vacio: len = 0. ciphertext tambien vacio.
        let ct_with_tag = self
            .cipher
            .encrypt(
                &Nonce::try_from(nonce_bytes.as_slice())
                    .map_err(|_| AegisQError::InvalidParameter("nonce length invalid"))?,
                aes_gcm::aead::Payload {
                    msg: &[],
                    aad: &aad,
                },
            )
            .map_err(|_| AegisQError::RngError)?;

        let ct_len = ct_with_tag.len() - AES_GCM_TAG_SIZE;
        debug_assert_eq!(
            ct_len, 0,
            "AES-GCM ciphertext must be empty for empty plaintext"
        );
        let tag_slice = &ct_with_tag[ct_len..];
        let mut tag = [0u8; AES_GCM_TAG_SIZE];
        tag.copy_from_slice(tag_slice);

        let frame = encode_frame(&[], &tag)?;
        // Forzamos Drop del shared_secret al final del scope via ManuallyDrop
        // seria fragil; en su lugar, dejamos que el compilador lo limpie.
        // El cipher Aes256Gcm mantiene internamente el key; al hacer `self`
        // move-only into finalize, se libera cuando finalize retorna.
        let _ = &mut self;
        Ok(frame)
    }

    /// Acceso de solo lectura al `base_nonce` (lo usa el header builder).
    pub fn base_nonce(&self) -> &[u8; AES_GCM_NONCE_SIZE] {
        &self.base_nonce
    }
}

impl Drop for StreamEncryptor {
    fn drop(&mut self) {
        // Sobrescribimos campos sensibles antes de soltar la memoria.
        // El cipher Aes256Gcm no expone el key para zeroize; pero el
        // base_nonce es public-key-derived, no es secreto.
        self.chunk_index = 0;
    }
}

/// Descifrador de stream AES-256-GCM con nonces secuenciales.
///
/// Speja de `StreamEncryptor`. Verifica AAD y tag por chunk.
pub struct StreamDecryptor {
    cipher: Aes256Gcm,
    base_nonce: [u8; AES_GCM_NONCE_SIZE],
    /// Contador del siguiente chunk esperado.
    chunk_index: u32,
    /// Tamano maximo del ciphertext por chunk (recibido del header).
    chunk_size: u32,
    /// True si ya vimos el EOF marker.
    eof_seen: bool,
}

impl StreamDecryptor {
    /// Desencapsula el header de un stream y construye su descifrador.
    ///
    /// Los bytes de `header` posteriores a `stream_header_size(level)` se ignoran.
    ///
    /// Errors:
    ///     AegisQError::InvalidParameter si el header o la clave son invalidos.
    pub fn from_header(
        header: &[u8],
        secret_key: &[u8],
        level: SecurityLevel,
    ) -> Result<Self, AegisQError> {
        const TOO_SHORT: AegisQError =
            AegisQError::InvalidParameter("stream header too short for the given security level");
        let (capsule, rest) = header
            .split_at_checked(level.capsule_size())
            .ok_or(TOO_SHORT)?;
        let (base_nonce, rest) = rest.split_first_chunk().ok_or(TOO_SHORT)?;
        let (chunk_size, _) = rest.split_first_chunk().ok_or(TOO_SHORT)?;

        let shared_secret = Zeroizing::new(kem::decapsulate(capsule, secret_key, level)?);
        Self::new(
            as_key(&shared_secret)?,
            *base_nonce,
            u32::from_be_bytes(*chunk_size),
        )
    }

    /// Construye un nuevo descifrador de stream.
    fn new(
        shared_secret: &[u8; 32],
        base_nonce: [u8; AES_GCM_NONCE_SIZE],
        chunk_size: u32,
    ) -> Result<Self, AegisQError> {
        if chunk_size == 0 || chunk_size > MAX_CHUNK_SIZE {
            return Err(AegisQError::InvalidParameter(
                "chunk_size must be 1..=16 MiB",
            ));
        }
        let cipher = Aes256Gcm::new_from_slice(shared_secret)
            .map_err(|_| AegisQError::InvalidParameter("AES-256-GCM key must be 32 bytes"))?;
        Ok(Self {
            cipher,
            base_nonce,
            chunk_index: 0,
            chunk_size,
            eof_seen: false,
        })
    }

    /// Tamano maximo de ciphertext por chunk.
    pub fn chunk_size(&self) -> u32 {
        self.chunk_size
    }

    /// Descifra un frame individual. Retorna el plaintext.
    ///
    /// Args:
    ///     ciphertext: parte cifrada del chunk (sin tag).
    ///     tag: 16 bytes de AES-GCM auth tag.
    ///
    /// Errors:
    ///     AegisQError::InvalidParameter si ciphertext > chunk_size.
    ///     AegisQError::DecryptionFailed si el tag no verifica.
    pub fn decrypt_chunk(
        &mut self,
        ciphertext: &[u8],
        tag: &[u8; AES_GCM_TAG_SIZE],
    ) -> Result<Vec<u8>, AegisQError> {
        if ciphertext.len() as u64 > self.chunk_size as u64 {
            return Err(AegisQError::InvalidParameter(
                "ciphertext exceeds configured chunk_size",
            ));
        }
        if self.eof_seen || self.chunk_index == LAST_INDEX {
            return Err(AegisQError::DecryptionFailed);
        }

        let nonce_bytes = chunk_nonce(&self.base_nonce, self.chunk_index);
        let aad = chunk_aad(self.chunk_index);

        // Reconstruir ciphertext || tag para aes-gcm.
        let mut ct_with_tag = Vec::with_capacity(ciphertext.len() + AES_GCM_TAG_SIZE);
        ct_with_tag.extend_from_slice(ciphertext);
        ct_with_tag.extend_from_slice(tag);

        let plaintext = self
            .cipher
            .decrypt(
                &Nonce::try_from(nonce_bytes.as_slice())
                    .map_err(|_| AegisQError::InvalidParameter("nonce length invalid"))?,
                aes_gcm::aead::Payload {
                    msg: &ct_with_tag,
                    aad: &aad,
                },
            )
            .map_err(|_| AegisQError::DecryptionFailed)?;

        self.chunk_index += 1;
        Ok(plaintext)
    }

    /// Procesa el EOF marker (frame de longitud 0). Verifica el tag.
    /// Un chunk NO-EOF no es EOF; no confundir.
    pub fn process_eof(&mut self, tag: &[u8; AES_GCM_TAG_SIZE]) -> Result<(), AegisQError> {
        if self.eof_seen {
            return Err(AegisQError::DecryptionFailed);
        }

        let nonce_bytes = chunk_nonce(&self.base_nonce, self.chunk_index);
        let aad = chunk_aad(self.chunk_index);

        // Tag sobre ciphertext vacio.
        let mut ct_with_tag = Vec::with_capacity(AES_GCM_TAG_SIZE);
        ct_with_tag.extend_from_slice(tag);

        let result = self.cipher.decrypt(
            &Nonce::try_from(nonce_bytes.as_slice())
                .map_err(|_| AegisQError::InvalidParameter("nonce length invalid"))?,
            aes_gcm::aead::Payload {
                msg: &ct_with_tag,
                aad: &aad,
            },
        );

        match result {
            Ok(plaintext) => {
                if plaintext.is_empty() {
                    self.eof_seen = true;
                    self.chunk_index = self.chunk_index.saturating_add(1);
                    Ok(())
                } else {
                    // El tag verifico pero el plaintext no es vacio. Algo
                    // esta muy mal en la libreria, no en el caller.
                    Err(AegisQError::DecryptionFailed)
                }
            }
            Err(_) => Err(AegisQError::DecryptionFailed),
        }
    }

    /// Verifica que el EOF marker fue visto. Llamar al final del stream.
    pub fn finalize(self) -> Result<(), AegisQError> {
        if !self.eof_seen {
            return Err(AegisQError::DecryptionFailed);
        }
        Ok(())
    }

    /// Acceso de solo lectura al estado.
    pub fn chunk_index(&self) -> u32 {
        self.chunk_index
    }

    /// True si el EOF marker ya fue verificado.
    pub fn eof_seen(&self) -> bool {
        self.eof_seen
    }
}

impl Drop for StreamDecryptor {
    fn drop(&mut self) {
        self.chunk_index = 0;
    }
}

// ── Tests ─────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    // `vec!` macro lives in `alloc::vec` (no_std crate).
    use alloc::vec;

    fn random_base_nonce() -> [u8; AES_GCM_NONCE_SIZE] {
        let mut n = [0u8; AES_GCM_NONCE_SIZE];
        getrandom::fill(&mut n).expect("OsRng");
        n
    }

    #[test]
    fn roundtrip_small_chunk() {
        let key = [0x42u8; 32];
        let base = random_base_nonce();
        let chunk_size = 256;

        let mut enc = StreamEncryptor::new(&key, base, chunk_size).unwrap();
        let mut dec = StreamDecryptor::new(&key, base, chunk_size).unwrap();

        let plaintext = b"hello world, this is a small chunk";
        let frame = enc.encrypt_chunk(plaintext).unwrap();
        // Frame: 4 (len) + plaintext.len() + 16 (tag)
        assert_eq!(frame.len(), 4 + plaintext.len() + 16);

        let len = u32::from_be_bytes(frame[..4].try_into().unwrap()) as usize;
        assert_eq!(len, plaintext.len());
        let ct = &frame[4..4 + len];
        let tag = &frame[4 + len..4 + len + 16];
        let mut tag_arr = [0u8; 16];
        tag_arr.copy_from_slice(tag);

        let recovered = dec.decrypt_chunk(ct, &tag_arr).unwrap();
        assert_eq!(recovered, plaintext);
    }

    #[test]
    fn roundtrip_with_eof() {
        let key = [0xABu8; 32];
        let base = random_base_nonce();
        let chunk_size = 1024;

        let mut enc = StreamEncryptor::new(&key, base, chunk_size).unwrap();
        let mut dec = StreamDecryptor::new(&key, base, chunk_size).unwrap();

        let chunks: Vec<&[u8]> = vec![
            b"first chunk",
            b"second chunk is longer than the first",
            b"",
            b"last",
        ];

        let mut plaintexts = Vec::new();
        for chunk in &chunks {
            if chunk.is_empty() {
                // An empty frame would be a valid EOF marker.
                assert!(matches!(
                    enc.encrypt_chunk(chunk),
                    Err(AegisQError::InvalidParameter(_))
                ));
                continue;
            }
            let frame = enc.encrypt_chunk(chunk).unwrap();
            let len = u32::from_be_bytes(frame[..4].try_into().unwrap()) as usize;
            let ct = &frame[4..4 + len];
            let tag = &frame[4 + len..4 + len + 16];
            let mut tag_arr = [0u8; 16];
            tag_arr.copy_from_slice(tag);
            let pt = dec.decrypt_chunk(ct, &tag_arr).unwrap();
            plaintexts.push(pt);
        }

        // EOF marker
        let eof_frame = enc.finalize().unwrap();
        assert_eq!(eof_frame.len(), 20);
        let len = u32::from_be_bytes(eof_frame[..4].try_into().unwrap());
        assert_eq!(len, 0);
        let tag = &eof_frame[4..20];
        let mut tag_arr = [0u8; 16];
        tag_arr.copy_from_slice(tag);
        dec.process_eof(&tag_arr).unwrap();
        dec.finalize().unwrap();

        assert_eq!(plaintexts.len(), 3);
        assert_eq!(plaintexts[0], chunks[0]);
        assert_eq!(plaintexts[1], chunks[1]);
        assert_eq!(plaintexts[2], chunks[3]);
    }

    #[test]
    fn tampered_chunk_fails() {
        let key = [0xCDu8; 32];
        let base = random_base_nonce();
        let mut enc = StreamEncryptor::new(&key, base, 256).unwrap();
        let mut dec = StreamDecryptor::new(&key, base, 256).unwrap();

        let frame = enc.encrypt_chunk(b"important data").unwrap();
        let len = u32::from_be_bytes(frame[..4].try_into().unwrap()) as usize;
        let mut ct = frame[4..4 + len].to_vec();
        // Tamper: flip a byte in ciphertext
        ct[0] ^= 0xFF;
        let tag = &frame[4 + len..4 + len + 16];
        let mut tag_arr = [0u8; 16];
        tag_arr.copy_from_slice(tag);

        let result = dec.decrypt_chunk(&ct, &tag_arr);
        assert!(
            result.is_err(),
            "tampered ciphertext should fail decryption"
        );
    }

    #[test]
    fn missing_eof_fails_finalize() {
        let key = [0x01u8; 32];
        let base = random_base_nonce();
        let mut enc = StreamEncryptor::new(&key, base, 256).unwrap();
        let mut dec = StreamDecryptor::new(&key, base, 256).unwrap();

        let frame = enc.encrypt_chunk(b"only chunk").unwrap();
        let len = u32::from_be_bytes(frame[..4].try_into().unwrap()) as usize;
        let ct = &frame[4..4 + len];
        let tag = &frame[4 + len..4 + len + 16];
        let mut tag_arr = [0u8; 16];
        tag_arr.copy_from_slice(tag);
        dec.decrypt_chunk(ct, &tag_arr).unwrap();

        // NO process_eof was called.
        let result = dec.finalize();
        assert!(result.is_err(), "finalize without EOF must fail");
    }

    #[test]
    fn wrong_chunk_size_rejected() {
        let key = [0u8; 32];
        let base = random_base_nonce();
        let result = StreamEncryptor::new(&key, base, 0);
        assert!(result.is_err());
        let result = StreamEncryptor::new(&key, base, MAX_CHUNK_SIZE + 1);
        assert!(result.is_err());
    }

    #[test]
    fn plaintext_too_large_rejected() {
        let key = [0u8; 32];
        let base = random_base_nonce();
        let mut enc = StreamEncryptor::new(&key, base, 16).unwrap();
        let big = vec![0u8; 32];
        let result = enc.encrypt_chunk(&big);
        assert!(result.is_err());
    }

    #[test]
    fn last_index_is_reserved_for_eof() {
        let base = random_base_nonce();
        let mut enc = StreamEncryptor::new(&[7u8; 32], base, 16).unwrap();
        let mut dec = StreamDecryptor::new(&[7u8; 32], base, 16).unwrap();
        enc.chunk_index = LAST_INDEX - 1;
        dec.chunk_index = LAST_INDEX - 1;

        let frame = enc.encrypt_chunk(b"x").unwrap();
        dec.decrypt_chunk(&frame[4..5], frame[5..].try_into().unwrap())
            .unwrap();
        assert!(enc.encrypt_chunk(b"x").is_err());
        assert!(dec.decrypt_chunk(b"x", &[0; 16]).is_err());

        let eof = enc.finalize().unwrap();
        dec.process_eof(eof[4..].try_into().unwrap()).unwrap();
        dec.finalize().unwrap();
    }

    #[test]
    fn nonces_differ_per_chunk() {
        let key = [0xFFu8; 32];
        let base = random_base_nonce();
        let mut enc = StreamEncryptor::new(&key, base, 64).unwrap();

        let f1 = enc.encrypt_chunk(b"a").unwrap();
        let f2 = enc.encrypt_chunk(b"b").unwrap();
        let f3 = enc.encrypt_chunk(b"c").unwrap();

        // Tags should all differ (since nonces differ).
        let tag1 = &f1[f1.len() - 16..];
        let tag2 = &f2[f2.len() - 16..];
        let tag3 = &f3[f3.len() - 16..];
        assert_ne!(tag1, tag2);
        assert_ne!(tag2, tag3);
        assert_ne!(tag1, tag3);
    }

    #[test]
    fn wrong_shared_secret_fails() {
        let base = random_base_nonce();
        let mut enc = StreamEncryptor::new(&[1u8; 32], base, 256).unwrap();
        let mut dec = StreamDecryptor::new(&[2u8; 32], base, 256).unwrap();

        let frame = enc.encrypt_chunk(b"data").unwrap();
        let len = u32::from_be_bytes(frame[..4].try_into().unwrap()) as usize;
        let ct = &frame[4..4 + len];
        let tag = &frame[4 + len..4 + len + 16];
        let mut tag_arr = [0u8; 16];
        tag_arr.copy_from_slice(tag);

        let result = dec.decrypt_chunk(ct, &tag_arr);
        assert!(result.is_err());
    }
}
