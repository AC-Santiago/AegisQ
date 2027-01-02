#![doc = include_str!("../README.md")]
//!
//! ## The `hazmat` feature
//!
//! Off by default, and not for applications. It exposes the building blocks used by
//! the Python bridge, the test vectors and the benchmarks, which are easy to misuse.
//! It is outside the compatibility promise.

#![no_std]
#![warn(missing_docs)]
// Without `hazmat` the building blocks only it exposes look unused.
#![cfg_attr(not(feature = "hazmat"), allow(dead_code))]

extern crate alloc;

mod ct;
mod error;
mod hybrid;
mod kdf;
mod kem;
mod key_wrap;
mod mldsa;
mod mlkem;
mod pem;
mod sdk;
mod signature;
mod stack;
mod stream;

pub use error::AegisQError;
pub use kem::SecurityLevel;
pub use sdk::{
    PublicKey, SecretKey, StreamDecryptor, StreamEncryptor, StreamInfo, StreamInspector,
};
pub use signature::{SignatureLevel, SigningKey, StreamSigner, StreamVerifier, VerifyingKey};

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
    pub mod mldsa {
        pub use crate::mldsa::*;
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
