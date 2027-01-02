//! PEM-like text envelope for AegisQ keys (Base64 STANDARD, 64 columns). Not DER/ASN.1.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use base64::{Engine as _, engine::general_purpose::STANDARD};

use crate::error::AegisQError;

/// Label of a public key.
pub const PUBLIC_KEY: &str = "ML-KEM PUBLIC KEY";
/// Label of a secret key encrypted by `key_wrap`.
pub const ENCRYPTED_SECRET_KEY: &str = "ENCRYPTED ML-KEM PRIVATE KEY";
/// Label of an ML-DSA public key.
pub const VERIFYING_KEY: &str = "ML-DSA PUBLIC KEY";
/// Label of the seed of an ML-DSA key encrypted by `key_wrap`.
pub const ENCRYPTED_SIGNING_KEY: &str = "ENCRYPTED ML-DSA PRIVATE KEY";

const LINE_WIDTH: usize = 64;

/// Wraps `bytes` between the BEGIN/END markers of `label`.
pub fn encode(label: &str, bytes: &[u8]) -> String {
    let mut pem = format!("-----BEGIN {label}-----\n");
    for (i, ch) in STANDARD.encode(bytes).chars().enumerate() {
        if i > 0 && i % LINE_WIDTH == 0 {
            pem.push('\n');
        }
        pem.push(ch);
    }
    pem.push_str(&format!("\n-----END {label}-----\n"));
    pem
}

/// Returns the bytes between the BEGIN/END markers of `label`.
///
/// # Errors
/// `AegisQError::KeySerializationError` if a marker is missing or the body is not Base64.
pub fn decode(label: &str, pem: &str) -> Result<Vec<u8>, AegisQError> {
    let (_, rest) = pem
        .split_once(&format!("-----BEGIN {label}-----"))
        .ok_or(AegisQError::KeySerializationError("PEM header not found"))?;
    let (body, _) = rest
        .split_once(&format!("-----END {label}-----"))
        .ok_or(AegisQError::KeySerializationError("PEM footer not found"))?;
    let body: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    STANDARD
        .decode(body)
        .map_err(|_| AegisQError::KeySerializationError("PEM body is not valid Base64 STANDARD"))
}
