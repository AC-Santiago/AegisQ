//! Capa FFI entre Rust y Python: convierte tipos y maneja el GIL, sin logica criptografica.

// PyO3's #[pyfunction] macro expansion triggers false positives for
// clippy::useless_conversion on the generated error conversion code.
#![allow(clippy::useless_conversion)]

use pyo3::prelude::*;

mod error;
mod hybrid_bindings;
mod kem_bindings;
mod key_io_bindings;
mod signature_bindings;
mod stream_bindings;
mod types;

/// Modulo Python `_aegisq_core`.
#[pymodule]
fn _aegisq_core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    error::register_exceptions(m)?;

    m.add_class::<types::SecurityLevel>()?;
    m.add_class::<types::KeyPair>()?;

    m.add_function(wrap_pyfunction!(kem_bindings::generate_keypair, m)?)?;
    m.add_function(wrap_pyfunction!(kem_bindings::encapsulate, m)?)?;
    m.add_function(wrap_pyfunction!(kem_bindings::decapsulate, m)?)?;

    m.add_function(wrap_pyfunction!(kem_bindings::serialize_public_key, m)?)?;
    m.add_function(wrap_pyfunction!(kem_bindings::deserialize_public_key, m)?)?;

    #[cfg(feature = "test-vectors")]
    {
        m.add_function(wrap_pyfunction!(
            kem_bindings::generate_keypair_deterministic,
            m
        )?)?;
        m.add_function(wrap_pyfunction!(
            kem_bindings::encapsulate_deterministic,
            m
        )?)?;
    }

    m.add_function(wrap_pyfunction!(hybrid_bindings::encrypt_hybrid, m)?)?;
    m.add_function(wrap_pyfunction!(hybrid_bindings::decrypt_hybrid, m)?)?;

    m.add_function(wrap_pyfunction!(key_io_bindings::load_public_key_pem, m)?)?;
    m.add_function(wrap_pyfunction!(key_io_bindings::load_public_key_json, m)?)?;
    m.add_function(wrap_pyfunction!(key_io_bindings::load_secret_key_raw, m)?)?;
    m.add_function(wrap_pyfunction!(key_io_bindings::load_secret_key_pem, m)?)?;
    m.add_function(wrap_pyfunction!(
        key_io_bindings::change_secret_key_password_pem,
        m
    )?)?;

    m.add_class::<signature_bindings::SignatureLevel>()?;
    m.add_class::<signature_bindings::SigningKey>()?;
    m.add_class::<signature_bindings::VerifyingKey>()?;
    m.add_function(wrap_pyfunction!(signature_bindings::encrypt_signed, m)?)?;
    m.add_function(wrap_pyfunction!(signature_bindings::decrypt_verified, m)?)?;

    m.add_class::<stream_bindings::StreamEncryptorHandle>()?;
    m.add_class::<stream_bindings::StreamDecryptorHandle>()?;
    m.add_function(wrap_pyfunction!(stream_bindings::stream_encryptor_new, m)?)?;
    m.add_function(wrap_pyfunction!(
        stream_bindings::stream_decryptor_from_header,
        m
    )?)?;

    Ok(())
}
