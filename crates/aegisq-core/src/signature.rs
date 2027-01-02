//! ML-DSA signatures (FIPS 204): the public API. Design in `docs/adr/0005-sender-signature.md`.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use zeroize::Zeroizing;

use crate::error::AegisQError;
use crate::kem::public_key_fingerprint;
use crate::key_wrap;
use crate::mldsa::params::{ML_DSA_44, ML_DSA_65, ML_DSA_87, Params, SEED_SIZE};
use crate::mldsa::{self, MessageHash, hash_public_key, public_key_hash_of};
use crate::pem;
use crate::stack::on_clean_stack;

/// Parameter set of ML-DSA. They are not those of [`SecurityLevel`](crate::SecurityLevel): a
/// signing key cannot decrypt, and an ML-KEM key cannot sign.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SignatureLevel {
    /// ML-DSA-44, NIST category 2: public key of 1312 bytes, signature of 2420.
    MlDsa44,
    /// ML-DSA-65, NIST category 3: public key of 1952 bytes, signature of 3309. Default.
    #[default]
    MlDsa65,
    /// ML-DSA-87, NIST category 5: public key of 2592 bytes, signature of 4627.
    MlDsa87,
}

impl SignatureLevel {
    /// Returns the supported parameter sets in ascending order, without allocating.
    pub const fn all() -> &'static [Self] {
        &[Self::MlDsa44, Self::MlDsa65, Self::MlDsa87]
    }

    /// FIPS 204 name: `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87`. It will not change, so it can
    /// be stored or compared. The text of `Debug` can.
    pub const fn name(&self) -> &'static str {
        match self {
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
        }
    }

    /// Size of the public key in bytes.
    pub const fn verifying_key_size(&self) -> usize {
        self.params().public_key_size()
    }

    /// Size of a signature in bytes.
    pub const fn signature_size(&self) -> usize {
        self.params().signature_size()
    }

    const fn params(&self) -> &'static Params {
        match self {
            Self::MlDsa44 => &ML_DSA_44,
            Self::MlDsa65 => &ML_DSA_65,
            Self::MlDsa87 => &ML_DSA_87,
        }
    }
}

/// ML-DSA public key, used to check signatures.
///
/// A valid signature proves that the owner of this key signed. **It does not prove who that
/// is**: get the key over a channel that you trust.
#[derive(Clone, PartialEq, Eq)]
pub struct VerifyingKey {
    bytes: Vec<u8>,
    level: SignatureLevel,
}

impl VerifyingKey {
    /// Reads a raw FIPS 204 public key. Its length determines the level.
    ///
    /// # Errors
    /// [`AegisQError::InvalidParameter`] if the length matches no level.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, AegisQError> {
        let level = SignatureLevel::all()
            .iter()
            .copied()
            .find(|level| level.verifying_key_size() == bytes.len())
            .ok_or(AegisQError::InvalidParameter(
                "verifying key size does not match any signature level",
            ))?;
        Ok(Self {
            bytes: bytes.to_vec(),
            level,
        })
    }

    /// Raw FIPS 204 public key.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Reads a key written by [`to_pem`](Self::to_pem) or by the Python package.
    ///
    /// # Errors
    /// [`AegisQError::KeySerializationError`] if the text is not a verifying key PEM, or the
    /// errors of [`from_bytes`](Self::from_bytes).
    pub fn from_pem(text: &str) -> Result<Self, AegisQError> {
        Self::from_bytes(&pem::decode(pem::VERIFYING_KEY, text)?)
    }

    /// Text form of the key. PEM-like, not DER/ASN.1.
    pub fn to_pem(&self) -> String {
        pem::encode(pem::VERIFYING_KEY, &self.bytes)
    }

    /// Level of the key.
    pub fn level(&self) -> SignatureLevel {
        self.level
    }

    /// Short identifier of the key: 16 hexadecimal digits, the same ones that Python shows.
    ///
    /// It tells keys that you already trust apart. **It does not prove whose key it is**: 64
    /// bits are too few to stop someone who looks for another key with the same fingerprint.
    pub fn fingerprint(&self) -> String {
        public_key_fingerprint(&self.bytes)
    }

    /// Checks that the owner of this key signed `message` with this `context`.
    ///
    /// It does not detect an old message sent again: put a date or a number in the message.
    ///
    /// # Errors
    /// - [`AegisQError::InvalidSignature`] if the signature, the message, the context or the
    ///   key is not the right one.
    /// - [`AegisQError::InvalidParameter`] if `context` is longer than 255 bytes.
    pub fn verify(
        &self,
        message: &[u8],
        signature: &[u8],
        context: &[u8],
    ) -> Result<(), AegisQError> {
        self.verify_parts(&[message], signature, context)
    }

    /// `verify` for a message in several pieces.
    pub(crate) fn verify_parts(
        &self,
        message: &[&[u8]],
        signature: &[u8],
        context: &[u8],
    ) -> Result<(), AegisQError> {
        let mut verifier = StreamVerifier::new(self, context)?;
        message.iter().for_each(|piece| verifier.update(piece));
        verifier.verify(signature)
    }
}

impl fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifyingKey")
            .field("level", &self.level)
            .field("fingerprint", &self.fingerprint())
            .finish()
    }
}

/// ML-DSA secret key, used to sign.
///
/// Its buffers are erased on drop. It has no `Clone`, and `Debug` omits the key.
pub struct SigningKey {
    /// What is stored: the rest comes from it, FIPS 204 §3.6.3.
    seed: Zeroizing<Vec<u8>>,
    secret: Zeroizing<Vec<u8>>,
    verifying_key: VerifyingKey,
}

impl SigningKey {
    /// Generates a new key.
    ///
    /// # Errors
    /// [`AegisQError::RngError`] if the system has no secure randomness.
    pub fn generate(level: SignatureLevel) -> Result<Self, AegisQError> {
        let mut seed = Zeroizing::new(alloc::vec![0; SEED_SIZE]);
        getrandom::fill(&mut seed).map_err(|_| AegisQError::RngError)?;
        Self::from_seed(seed, level)
    }

    fn from_seed(seed: Zeroizing<Vec<u8>>, level: SignatureLevel) -> Result<Self, AegisQError> {
        on_clean_stack(|| {
            let bytes = seed.first_chunk().filter(|_| seed.len() == SEED_SIZE);
            let bytes = bytes.ok_or(AegisQError::InvalidParameter(
                "signing key seed must be 32 bytes",
            ))?;
            let (public, secret) = mldsa::keygen(bytes, level.params());
            Ok((public, secret))
        })
        .map(|(bytes, secret)| Self {
            seed,
            secret,
            verifying_key: VerifyingKey { bytes, level },
        })
    }

    /// Public key to hand to those who check the signatures.
    pub fn verifying_key(&self) -> &VerifyingKey {
        &self.verifying_key
    }

    /// Level of the key.
    pub fn level(&self) -> SignatureLevel {
        self.verifying_key.level
    }

    /// Signs `message`. The signature goes separately: the message is not in it.
    ///
    /// `context` says what the signature is for, such as `b"my-app/invoice"`, so that it is
    /// not valid anywhere else. It may be empty, up to 255 bytes, and it is not secret. Do not
    /// let others choose it: contexts that start with `aegisq-` are used by this library.
    ///
    /// Each signature uses new randomness: signing the same twice gives different signatures.
    ///
    /// # Errors
    /// - [`AegisQError::InvalidParameter`] if `context` is longer than 255 bytes.
    /// - [`AegisQError::RngError`] if the system has no secure randomness.
    pub fn sign(&self, message: &[u8], context: &[u8]) -> Result<Vec<u8>, AegisQError> {
        on_clean_stack(|| self.sign_parts(&[message], context))
    }

    /// `sign` for a message in several pieces. It does not clear the stack.
    pub(crate) fn sign_parts(
        &self,
        message: &[&[u8]],
        context: &[u8],
    ) -> Result<Vec<u8>, AegisQError> {
        let mut signer = StreamSigner::new(self, context)?;
        message.iter().for_each(|piece| signer.update(piece));
        self.sign_hash(signer.hash)
    }

    fn sign_hash(&self, hash: MessageHash) -> Result<Vec<u8>, AegisQError> {
        let mut randomness = Zeroizing::new([0; 32]);
        getrandom::fill(&mut *randomness).map_err(|_| AegisQError::RngError)?;
        let params = self.level().params();
        mldsa::sign(&self.secret, &hash.finalize(), &randomness, params)
    }

    /// Encrypts the key with `password` for storage, like
    /// [`SecretKey::to_encrypted_pem`](crate::SecretKey::to_encrypted_pem).
    ///
    /// # Errors
    /// - [`AegisQError::InvalidParameter`] if `password` is empty.
    /// - [`AegisQError::RngError`] if the system has no secure randomness.
    /// - [`AegisQError::OutOfMemory`] if there is not enough memory for Argon2id.
    pub fn to_encrypted_pem(&self, password: &[u8]) -> Result<String, AegisQError> {
        let blob = key_wrap::wrap_signing_seed(&self.seed, password, self.level())?;
        Ok(pem::encode(pem::ENCRYPTED_SIGNING_KEY, &blob))
    }

    /// Reads a key written by [`to_encrypted_pem`](Self::to_encrypted_pem) or by the Python
    /// package. It needs as much memory and time as saving it.
    ///
    /// # Errors
    /// - [`AegisQError::KeySerializationError`] if the text is not an encrypted signing key.
    /// - [`AegisQError::DecryptionFailed`] if the password is wrong or the text was altered.
    /// - [`AegisQError::OutOfMemory`] if there is not enough memory for Argon2id.
    pub fn from_encrypted_pem(text: &str, password: &[u8]) -> Result<Self, AegisQError> {
        let blob = pem::decode(pem::ENCRYPTED_SIGNING_KEY, text)?;
        let (seed, level) = key_wrap::unwrap_signing_seed(&blob, password)?;
        Self::from_seed(seed, level)
    }
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey")
            .field("verifying_key", &self.verifying_key)
            .finish_non_exhaustive()
    }
}

/// Signs data that does not fit in memory, piece by piece.
///
/// The signature is like the ones of [`SigningKey::sign`]: [`VerifyingKey::verify`] and
/// [`StreamVerifier`] accept both, however the data was cut.
pub struct StreamSigner<'k> {
    key: &'k SigningKey,
    hash: MessageHash,
}

impl<'k> StreamSigner<'k> {
    /// Starts a signature with `key`. `context` is that of [`SigningKey::sign`].
    ///
    /// # Errors
    /// [`AegisQError::InvalidParameter`] if `context` is longer than 255 bytes.
    pub fn new(key: &'k SigningKey, context: &[u8]) -> Result<Self, AegisQError> {
        let hash = MessageHash::with_context(public_key_hash_of(&key.secret), context)?;
        Ok(Self { key, hash })
    }

    /// Adds the next piece of the data, of any size.
    pub fn update(&mut self, piece: &[u8]) {
        self.hash.update(piece);
    }

    /// Signs all the pieces together.
    ///
    /// # Errors
    /// [`AegisQError::RngError`] if the system has no secure randomness.
    pub fn sign(self) -> Result<Vec<u8>, AegisQError> {
        on_clean_stack(|| self.key.sign_hash(self.hash))
    }
}

/// Checks a signature of data that does not fit in memory, piece by piece. It accepts the
/// signatures of [`StreamSigner`] and of [`SigningKey::sign`].
///
/// Only [`verify`](Self::verify) says whether the data is the signed one. **Do not act on any
/// piece before that.**
pub struct StreamVerifier<'k> {
    key: &'k VerifyingKey,
    hash: MessageHash,
}

impl<'k> StreamVerifier<'k> {
    /// Starts to check data signed by the owner of `key` with this `context`.
    ///
    /// # Errors
    /// [`AegisQError::InvalidParameter`] if `context` is longer than 255 bytes.
    pub fn new(key: &'k VerifyingKey, context: &[u8]) -> Result<Self, AegisQError> {
        let hash = MessageHash::with_context(&*hash_public_key(&key.bytes), context)?;
        Ok(Self { key, hash })
    }

    /// Adds the next piece of the data, of any size.
    pub fn update(&mut self, piece: &[u8]) {
        self.hash.update(piece);
    }

    /// Checks that `signature` is that of all the pieces together.
    ///
    /// # Errors
    /// [`AegisQError::InvalidSignature`] if the signature, the data, the context or the key is
    /// not the right one.
    pub fn verify(self, signature: &[u8]) -> Result<(), AegisQError> {
        let (key, mu) = (self.key, self.hash.finalize());
        if mldsa::verify(&key.bytes, &mu, signature, key.level.params()) {
            Ok(())
        } else {
            Err(AegisQError::InvalidSignature)
        }
    }
}
