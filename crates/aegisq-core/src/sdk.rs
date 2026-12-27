//! Public API: typed keys and streaming that own every nonce, salt and shared secret.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use zeroize::Zeroizing;

use crate::error::AegisQError;
use crate::hybrid;
use crate::kem::{self, SecurityLevel};
use crate::key_wrap;
use crate::mlkem::params::Q;
use crate::pem;
use crate::stream::{self as frames, STREAM_OVERHEAD_PER_CHUNK, stream_header_size};

/// Plaintext bytes per frame. Same default as the Python package.
const CHUNK_SIZE: usize = 64 * 1024;

/// Size of the matrix seed that ends every encoded public key.
const RHO_SIZE: usize = 32;

/// ML-KEM public key, used to encrypt.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey {
    bytes: Vec<u8>,
    level: SecurityLevel,
}

impl PublicKey {
    /// Reads a raw FIPS 203 encapsulation key. Its length determines the level.
    ///
    /// # Errors
    /// [`AegisQError::InvalidParameter`] if the length matches no level or a
    /// coefficient is out of range (FIPS 203 §7.2, modulus check).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, AegisQError> {
        let level = SecurityLevel::all()
            .iter()
            .copied()
            .find(|level| level.public_key_size() == bytes.len())
            .ok_or(AegisQError::InvalidParameter(
                "public key size does not match any security level",
            ))?;
        // Two 12-bit coefficients every 3 bytes.
        let reduced = bytes[..bytes.len() - RHO_SIZE].chunks_exact(3).all(|b| {
            let (b0, b1, b2) = (u16::from(b[0]), u16::from(b[1]), u16::from(b[2]));
            (b0 | (b1 & 0x0f) << 8) < Q && (b1 >> 4 | b2 << 4) < Q
        });
        if !reduced {
            return Err(AegisQError::InvalidParameter(
                "public key has a coefficient out of range",
            ));
        }
        Ok(Self {
            bytes: bytes.to_vec(),
            level,
        })
    }

    /// Raw FIPS 203 encapsulation key.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Reads a key written by [`to_pem`](Self::to_pem) or by the Python package.
    ///
    /// # Errors
    /// [`AegisQError::KeySerializationError`] if the text is not a public key PEM,
    /// or the errors of [`from_bytes`](Self::from_bytes).
    pub fn from_pem(text: &str) -> Result<Self, AegisQError> {
        Self::from_bytes(&pem::decode(pem::PUBLIC_KEY, text)?)
    }

    /// Text form of the key. PEM-like, not DER/ASN.1.
    pub fn to_pem(&self) -> String {
        pem::encode(pem::PUBLIC_KEY, &self.bytes)
    }

    /// Security level of the key.
    pub fn level(&self) -> SecurityLevel {
        self.level
    }

    /// Encrypts `plaintext`, held whole in memory, for the owner of this key.
    ///
    /// # Errors
    /// [`AegisQError::RngError`] if the system has no secure randomness.
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>, AegisQError> {
        hybrid::encrypt(&self.bytes, plaintext, self.level)
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicKey")
            .field("level", &self.level)
            .field("fingerprint", &kem::public_key_fingerprint(&self.bytes))
            .finish()
    }
}

/// ML-KEM secret key, used to decrypt. Contains its public key.
///
/// Its buffer is erased on drop. It has no `Clone`, and `Debug` omits the key.
/// Copies made by the ML-KEM and AES computations are not all erased.
pub struct SecretKey {
    bytes: Zeroizing<Vec<u8>>,
    level: SecurityLevel,
}

impl SecretKey {
    /// Generates a new key.
    ///
    /// # Errors
    /// [`AegisQError::RngError`] if the system has no secure randomness.
    pub fn generate(level: SecurityLevel) -> Result<Self, AegisQError> {
        let pair = kem::generate_keypair(level)?;
        Ok(Self {
            bytes: Zeroizing::new(pair.secret_key),
            level,
        })
    }

    /// Public key to hand to senders.
    pub fn public_key(&self) -> PublicKey {
        // FIPS 203 Alg. 16: dk = dk_pke || ek || H(ek) || z, and ek = t_hat || rho,
        // where dk_pke and t_hat have the same size.
        let size = self.level.public_key_size();
        let start = size - RHO_SIZE;
        PublicKey {
            bytes: self.bytes[start..start + size].to_vec(),
            level: self.level,
        }
    }

    /// Security level of the key.
    pub fn level(&self) -> SecurityLevel {
        self.level
    }

    /// Decrypts a package made by [`PublicKey::encrypt`].
    ///
    /// # Errors
    /// - [`AegisQError::InvalidParameter`] if the package is too short.
    /// - [`AegisQError::DecryptionFailed`] if it was altered or is for another key.
    pub fn decrypt(&self, package: &[u8]) -> Result<Vec<u8>, AegisQError> {
        hybrid::decrypt(package, &self.bytes, self.level)
    }

    /// Encrypts the key with `password` for storage.
    ///
    /// The format derives the key with HKDF, which does not slow down guessing.
    /// Use a long random password, not one a person would remember.
    ///
    /// # Errors
    /// - [`AegisQError::InvalidParameter`] if `password` is empty.
    /// - [`AegisQError::RngError`] if the system has no secure randomness.
    pub fn to_encrypted_pem(&self, password: &[u8]) -> Result<String, AegisQError> {
        if password.is_empty() {
            return Err(AegisQError::InvalidParameter("password must not be empty"));
        }
        let blob = key_wrap::wrap_secret_key(&self.bytes, password, self.level)?;
        Ok(pem::encode(pem::ENCRYPTED_SECRET_KEY, &blob))
    }

    /// Reads a key written by [`to_encrypted_pem`](Self::to_encrypted_pem) or by
    /// the Python package.
    ///
    /// # Errors
    /// - [`AegisQError::KeySerializationError`] if the text is not an encrypted key.
    /// - [`AegisQError::DecryptionFailed`] if the password is wrong or the key was altered.
    pub fn from_encrypted_pem(text: &str, password: &[u8]) -> Result<Self, AegisQError> {
        let blob = pem::decode(pem::ENCRYPTED_SECRET_KEY, text)?;
        let (bytes, level) = key_wrap::unwrap_secret_key(&blob, password)?;
        Ok(Self { bytes, level })
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretKey")
            .field("level", &self.level)
            .finish_non_exhaustive()
    }
}

/// Encrypts data of any size, piece by piece.
///
/// The encrypted stream is every output of [`update`](Self::update) followed by
/// the output of [`finalize`](Self::finalize), in order. Without the latter the
/// receiver rejects the stream as truncated.
pub struct StreamEncryptor {
    frames: frames::StreamEncryptor,
    /// Header not handed out yet.
    header: Vec<u8>,
    /// Plaintext of the next frame.
    pending: Zeroizing<Vec<u8>>,
}

impl StreamEncryptor {
    /// Starts a stream for the owner of `recipient`.
    ///
    /// # Errors
    /// [`AegisQError::RngError`] if the system has no secure randomness.
    pub fn new(recipient: &PublicKey) -> Result<Self, AegisQError> {
        let (header, frames) = frames::StreamEncryptor::for_recipient(
            &recipient.bytes,
            recipient.level,
            CHUNK_SIZE as u32,
        )?;
        Ok(Self {
            frames,
            header,
            pending: Zeroizing::new(Vec::with_capacity(CHUNK_SIZE)),
        })
    }

    /// Adds plaintext, in pieces of any size, and returns the bytes ready to send.
    ///
    /// # Errors
    /// [`AegisQError::InvalidParameter`] if the stream exceeds 2^32 - 1 frames of 64 KiB.
    #[must_use = "the returned bytes are part of the encrypted stream"]
    pub fn update(&mut self, mut plaintext: &[u8]) -> Result<Vec<u8>, AegisQError> {
        let mut out = core::mem::take(&mut self.header);
        while !plaintext.is_empty() {
            let room = CHUNK_SIZE - self.pending.len();
            let (head, tail) = plaintext.split_at(room.min(plaintext.len()));
            self.pending.extend_from_slice(head);
            plaintext = tail;
            if self.pending.len() == CHUNK_SIZE {
                out.extend_from_slice(&self.frames.encrypt_chunk(&self.pending)?);
                self.pending.clear();
            }
        }
        Ok(out)
    }

    /// Ends the stream and returns its last bytes.
    ///
    /// # Errors
    /// The errors of [`update`](Self::update).
    #[must_use = "without these bytes the receiver rejects the stream"]
    pub fn finalize(mut self) -> Result<Vec<u8>, AegisQError> {
        let mut out = core::mem::take(&mut self.header);
        if !self.pending.is_empty() {
            out.extend_from_slice(&self.frames.encrypt_chunk(&self.pending)?);
        }
        out.extend_from_slice(&self.frames.finalize()?);
        Ok(out)
    }
}

/// Decrypts a stream made by [`StreamEncryptor`] or by the Python package.
///
/// [`update`](Self::update) returns authenticated plaintext, but only
/// [`finalize`](Self::finalize) proves that the stream is complete. Do not act on
/// the data before that: write it to a temporary file, for example.
pub struct StreamDecryptor<'k> {
    key: &'k SecretKey,
    /// `None` until the whole header arrives.
    frames: Option<frames::StreamDecryptor>,
    /// Received bytes that do not complete a header or a frame yet.
    pending: Vec<u8>,
    failed: bool,
}

impl<'k> StreamDecryptor<'k> {
    /// Starts decrypting a stream addressed to `key`.
    pub fn new(key: &'k SecretKey) -> Self {
        Self {
            key,
            frames: None,
            pending: Vec::new(),
            failed: false,
        }
    }

    /// Adds received bytes, in pieces of any size, and returns the plaintext of
    /// the frames they complete.
    ///
    /// Buffers up to one frame, whose size the sender chooses, 16 MiB at most.
    ///
    /// # Errors
    /// - [`AegisQError::InvalidParameter`] if the header is malformed.
    /// - [`AegisQError::DecryptionFailed`] if the stream was altered, is for another
    ///   key or has bytes after its end, and on every call after an error.
    #[must_use = "the returned bytes are part of the plaintext"]
    pub fn update(&mut self, data: &[u8]) -> Result<Vec<u8>, AegisQError> {
        if self.failed {
            return Err(AegisQError::DecryptionFailed);
        }
        self.pending.extend_from_slice(data);
        let result = self.decrypt_pending();
        self.failed = result.is_err();
        result
    }

    fn decrypt_pending(&mut self) -> Result<Vec<u8>, AegisQError> {
        let mut out = Vec::new();
        let mut rest = self.pending.as_slice();

        let frames = match &mut self.frames {
            Some(frames) => frames,
            None => {
                let Some((header, tail)) =
                    rest.split_at_checked(stream_header_size(self.key.level))
                else {
                    return Ok(out);
                };
                rest = tail;
                self.frames.insert(frames::StreamDecryptor::from_header(
                    header,
                    &self.key.bytes,
                    self.key.level,
                )?)
            }
        };

        while let Some((len, body)) = rest.split_first_chunk::<4>() {
            let len = u32::from_be_bytes(*len);
            if frames.eof_seen() || len > frames.chunk_size() {
                return Err(AegisQError::DecryptionFailed);
            }
            let len = len as usize;
            let Some((ciphertext, tail)) = body.split_at_checked(len) else {
                break;
            };
            let Some((tag, _)) = tail.split_first_chunk() else {
                break;
            };
            if len == 0 {
                frames.process_eof(tag)?;
            } else {
                out.extend_from_slice(&frames.decrypt_chunk(ciphertext, tag)?);
            }
            rest = &rest[len + STREAM_OVERHEAD_PER_CHUNK..];
        }
        if frames.eof_seen() && !rest.is_empty() {
            return Err(AegisQError::DecryptionFailed);
        }

        let consumed = self.pending.len() - rest.len();
        self.pending.drain(..consumed);
        Ok(out)
    }

    /// Checks that the stream arrived complete.
    ///
    /// # Errors
    /// [`AegisQError::DecryptionFailed`] if the stream was truncated or a previous
    /// call failed.
    #[must_use = "a truncated stream is only detected here"]
    pub fn finalize(self) -> Result<(), AegisQError> {
        match self.frames {
            Some(frames) if !self.failed => frames.finalize(),
            _ => Err(AegisQError::DecryptionFailed),
        }
    }
}
