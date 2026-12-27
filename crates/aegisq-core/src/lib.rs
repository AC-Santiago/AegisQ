//! Post-quantum hybrid encryption: ML-KEM (FIPS 203) + AES-256-GCM.
//!
//! ```
//! use aegisq_core::{SecretKey, SecurityLevel};
//!
//! # fn main() -> Result<(), aegisq_core::AegisQError> {
//! let secret_key = SecretKey::generate(SecurityLevel::default())?;
//! let package = secret_key.public_key().encrypt(b"hello")?;
//! assert_eq!(secret_key.decrypt(&package)?, b"hello");
//! # Ok(())
//! # }
//! ```
//!
//! Keys carry their [`SecurityLevel`], and nonces, salts and shared secrets never
//! leave the crate. Use [`StreamEncryptor`] and [`StreamDecryptor`] for data that
//! does not fit in memory. Packages and key files are the ones the Python package
//! `aegisq-pqc` reads and writes.
//!
//! Encryption does not authenticate the sender: anyone with the public key can
//! produce a valid package. Beta software, without an independent audit.
//!
//! # `no_std`
//!
//! The crate is `no_std` and needs `alloc`. Randomness comes from `getrandom`; a
//! target without an operating system must provide its own `getrandom` backend.
//!
//! # `hazmat` feature
//!
//! Off by default. Exposes the building blocks used by the Python bridge, the
//! test vectors and the benchmarks. It is outside the compatibility promise.

#![no_std]
#![warn(missing_docs)]
// Without `hazmat` the building blocks only it exposes look unused.
#![cfg_attr(not(feature = "hazmat"), allow(dead_code))]

extern crate alloc;

mod error;
mod hybrid;
mod kdf;
mod kem;
mod key_wrap;
mod mlkem;
mod pem;
mod sdk;
mod stream;

pub use error::AegisQError;
pub use kem::SecurityLevel;
pub use sdk::{PublicKey, SecretKey, StreamDecryptor, StreamEncryptor};

/// Building blocks that are easy to misuse. No compatibility promise.
#[cfg(feature = "hazmat")]
#[allow(missing_docs)]
pub mod hazmat {
    pub mod hybrid {
        pub use crate::hybrid::*;
    }
    pub mod kem {
        pub use crate::kem::*;
    }
    pub mod key_wrap {
        pub use crate::key_wrap::*;
    }
    pub mod mlkem {
        pub use crate::mlkem::{math, params};
    }
    pub mod pem {
        pub use crate::pem::*;
    }
    pub mod stream {
        pub use crate::stream::*;
    }
}
