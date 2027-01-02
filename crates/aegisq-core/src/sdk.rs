//! Public API: typed keys and streaming that own every nonce, salt and shared secret.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use zeroize::Zeroizing;

use crate::error::AegisQError;
use crate::hybrid;
use crate::kem::{self, SecurityLevel};
use crate::key_wrap;
use crate::pem;
use crate::signature::{SigningKey, VerifyingKey};
use crate::stream::{
    self as frames, MAX_CHUNK_SIZE, STREAM_OVERHEAD_PER_CHUNK, stream_header_size,
};

/// Plaintext bytes per frame. Same default as the Python package.
const CHUNK_SIZE: usize = 64 * 1024;

const NOT_A_STREAM: AegisQError =
    AegisQError::InvalidParameter("the data does not look like an AegisQ stream");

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
        kem::validate_public_key(bytes, level)?;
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

    /// Short identifier of the key: 16 hexadecimal digits, the same ones that Python shows.
    ///
    /// It tells your own keys apart. **It does not prove whose key it is**: 64 bits are too
    /// few to stop someone who looks for another key with the same fingerprint. To check a
    /// key that you received, compare the whole key over a channel that you trust.
    pub fn fingerprint(&self) -> String {
        kem::public_key_fingerprint(&self.bytes)
    }

    /// Encrypts `plaintext`, held whole in memory, for the owner of this key.
    ///
    /// # Errors
    /// - [`AegisQError::InvalidParameter`] if `plaintext` is larger than 2^36 - 32 bytes,
    ///   the AES-GCM limit.
    /// - [`AegisQError::RngError`] if the system has no secure randomness.
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>, AegisQError> {
        hybrid::encrypt(&self.bytes, plaintext, self.level)
    }

    /// Signs `plaintext` with the key of the sender and encrypts both for the owner of this
    /// key, who opens it with [`SecretKey::decrypt_verified`].
    ///
    /// Only the recipient sees the signature, and it is valid only for that recipient. It
    /// does not detect a package sent again: put a date or a number in the message.
    /// [`SecretKey::decrypt`] and versions up to 1.11 cannot open it.
    ///
    /// # Errors
    /// The errors of [`encrypt`](Self::encrypt).
    pub fn encrypt_signed(
        &self,
        plaintext: &[u8],
        sender: &SigningKey,
    ) -> Result<Vec<u8>, AegisQError> {
        hybrid::encrypt_signed(&self.bytes, plaintext, self.level, sender)
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicKey")
            .field("level", &self.level)
            .field("fingerprint", &self.fingerprint())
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
            bytes: pair.secret_key,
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

    /// Decrypts a package made by [`PublicKey::encrypt_signed`] and checks that the owner of
    /// `sender` signed it for this key.
    ///
    /// # Errors
    /// - The errors of [`decrypt`](Self::decrypt). A package without a signature gives
    ///   [`AegisQError::DecryptionFailed`].
    /// - [`AegisQError::InvalidSignature`] if someone else signed it. The plaintext is not
    ///   returned.
    pub fn decrypt_verified(
        &self,
        package: &[u8],
        sender: &VerifyingKey,
    ) -> Result<Vec<u8>, AegisQError> {
        hybrid::decrypt_verified(package, &self.bytes, self.level, sender)
    }

    /// Encrypts the key with `password` for storage.
    ///
    /// The key is derived with Argon2id, which needs 64 MiB of memory and makes each guess
    /// slow. A weak password is still weak: use a long random one. Versions up to 1.8
    /// cannot read this format.
    ///
    /// # Errors
    /// - [`AegisQError::InvalidParameter`] if `password` is empty.
    /// - [`AegisQError::RngError`] if the system has no secure randomness.
    /// - [`AegisQError::OutOfMemory`] if there is not enough memory for Argon2id.
    pub fn to_encrypted_pem(&self, password: &[u8]) -> Result<String, AegisQError> {
        let blob = key_wrap::wrap_secret_key(&self.bytes, password, self.level)?;
        Ok(pem::encode(pem::ENCRYPTED_SECRET_KEY, &blob))
    }

    /// Reads a key written by [`to_encrypted_pem`](Self::to_encrypted_pem) or by
    /// the Python package, of this version or an older one. A key saved by 1.9 or later
    /// needs as much memory and time as saving it.
    ///
    /// # Errors
    /// - [`AegisQError::KeySerializationError`] if the text is not an encrypted key.
    /// - [`AegisQError::DecryptionFailed`] if the password is wrong or the text was altered.
    /// - [`AegisQError::InvalidParameter`] if the key was already damaged when it was
    ///   saved. Only damage to its public part or the hash of that part is detected.
    /// - [`AegisQError::OutOfMemory`] if there is not enough memory for Argon2id.
    pub fn from_encrypted_pem(text: &str, password: &[u8]) -> Result<Self, AegisQError> {
        let blob = pem::decode(pem::ENCRYPTED_SECRET_KEY, text)?;
        let (bytes, level) = key_wrap::unwrap_secret_key(&blob, password)?;
        Ok(Self { bytes, level })
    }

    /// Security level that an encrypted key declares, without its password.
    ///
    /// **It is not authenticated**: anyone who can write the text can change it. Only
    /// [`from_encrypted_pem`](Self::from_encrypted_pem) proves that the key is intact.
    ///
    /// # Errors
    /// [`AegisQError::KeySerializationError`] if the text is not an encrypted key or its
    /// size does not match the level.
    pub fn encrypted_pem_level(text: &str) -> Result<SecurityLevel, AegisQError> {
        key_wrap::wrapped_level(&pem::decode(pem::ENCRYPTED_SECRET_KEY, text)?)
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

/// What a [`StreamInspector`] read from the structure of a stream. **Not authenticated.**
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct StreamInfo {
    /// Security level of the key that decrypts the stream.
    pub level: SecurityLevel,
    /// Plaintext bytes in the frames that arrived whole.
    pub plaintext_len: u64,
    /// Whether the data finishes with the end of the stream.
    pub complete: bool,
}

/// Recognizes a stream and reads its level without a key.
///
/// A stream has no signature: it is recognized because its frame lengths fit together.
/// **Nothing is authenticated.** Anyone can make data that looks like a stream, and other
/// data can look like one by chance, though rarely. Use the result to inform a person or
/// to choose a key; only [`StreamDecryptor`] proves that the content is intact.
///
/// It reads all the data but does not store it.
#[derive(Debug, Clone)]
pub struct StreamInspector {
    candidates: Vec<Candidate>,
}

/// The data read as a stream of one level.
#[derive(Debug, Clone)]
struct Candidate {
    level: SecurityLevel,
    /// Bytes to ignore before the next length.
    skip: u64,
    word: [u8; 4],
    word_len: usize,
    /// Limit of each frame. 0 until it is read.
    chunk_size: u32,
    /// Plaintext of the frame that `skip` is crossing.
    current: u32,
    plaintext_len: u64,
    last: bool,
}

impl Candidate {
    fn new(level: SecurityLevel) -> Self {
        Self {
            level,
            skip: (stream_header_size(level) - 4) as u64,
            word: [0; 4],
            word_len: 0,
            chunk_size: 0,
            current: 0,
            plaintext_len: 0,
            last: false,
        }
    }

    /// Returns whether the data can still be a stream of this level.
    fn update(&mut self, mut data: &[u8]) -> bool {
        loop {
            let skipped = usize::try_from(self.skip).map_or(data.len(), |n| n.min(data.len()));
            data = &data[skipped..];
            self.skip -= skipped as u64;
            if self.skip > 0 {
                return true;
            }
            self.plaintext_len += u64::from(core::mem::take(&mut self.current));
            if self.last || data.is_empty() {
                return data.is_empty();
            }

            let (head, tail) = data.split_at(data.len().min(4 - self.word_len));
            self.word[self.word_len..self.word_len + head.len()].copy_from_slice(head);
            self.word_len += head.len();
            data = tail;
            if self.word_len < 4 {
                return true;
            }
            self.word_len = 0;
            let value = u32::from_be_bytes(self.word);
            if self.chunk_size == 0 {
                if value == 0 || value > MAX_CHUNK_SIZE {
                    return false;
                }
                self.chunk_size = value;
            } else {
                if value > self.chunk_size {
                    return false;
                }
                self.current = value;
                self.last = value == 0;
                self.skip = u64::from(value) + (STREAM_OVERHEAD_PER_CHUNK - 4) as u64;
            }
        }
    }

    fn info(&self) -> StreamInfo {
        StreamInfo {
            level: self.level,
            plaintext_len: self.plaintext_len,
            complete: self.last && self.skip == 0,
        }
    }
}

impl StreamInspector {
    /// Starts inspecting data from its first byte.
    pub fn new() -> Self {
        Self {
            candidates: SecurityLevel::all()
                .iter()
                .map(|&level| Candidate::new(level))
                .collect(),
        }
    }

    /// Adds data, in pieces of any size.
    ///
    /// # Errors
    /// [`AegisQError::InvalidParameter`] as soon as the data cannot be a stream, and on
    /// every call after that. There is no need to read the rest.
    pub fn update(&mut self, data: &[u8]) -> Result<(), AegisQError> {
        self.candidates.retain_mut(|c| c.update(data));
        if self.candidates.is_empty() {
            return Err(NOT_A_STREAM);
        }
        Ok(())
    }

    /// Ends the data and returns what it looks like.
    ///
    /// # Errors
    /// [`AegisQError::InvalidParameter`] if it does not look like a stream, or if it was
    /// cut before the end of its first frame, which is too little to recognize it.
    pub fn finalize(self) -> Result<StreamInfo, AegisQError> {
        let found = || self.candidates.iter().map(Candidate::info);
        found()
            .find(|info| info.complete)
            .or_else(|| found().find(|info| info.plaintext_len > 0))
            .ok_or(NOT_A_STREAM)
    }
}

impl Default for StreamInspector {
    fn default() -> Self {
        Self::new()
    }
}
