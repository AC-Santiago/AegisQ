use pyo3::create_exception;
use pyo3::exceptions::{PyException, PyMemoryError};
use pyo3::prelude::*;

create_exception!(
    aegisq,
    AegisQError,
    PyException,
    "Base exception for all AegisQ errors."
);
create_exception!(
    aegisq,
    DecapsulationError,
    AegisQError,
    "ML-KEM structural decapsulation error."
);
create_exception!(
    aegisq,
    DecryptionError,
    AegisQError,
    "AES-GCM authentication tag verification failed."
);
create_exception!(
    aegisq,
    InvalidParameterError,
    AegisQError,
    "Invalid parameter (buffer size, security level)."
);
create_exception!(
    aegisq,
    RngError,
    AegisQError,
    "CSPRNG not available from the operating system."
);
create_exception!(
    aegisq,
    KeySerializationError,
    AegisQError,
    "Invalid key serialization format (PEM header, JSON, magic bytes, truncated blob)."
);
create_exception!(
    aegisq,
    SignatureError,
    AegisQError,
    "ML-DSA signature verification failed."
);

pub fn register_exceptions(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("AegisQError", m.py().get_type::<AegisQError>())?;
    m.add(
        "DecapsulationError",
        m.py().get_type::<DecapsulationError>(),
    )?;
    m.add("DecryptionError", m.py().get_type::<DecryptionError>())?;
    m.add(
        "InvalidParameterError",
        m.py().get_type::<InvalidParameterError>(),
    )?;
    m.add("RngError", m.py().get_type::<RngError>())?;
    m.add(
        "KeySerializationError",
        m.py().get_type::<KeySerializationError>(),
    )?;
    m.add("SignatureError", m.py().get_type::<SignatureError>())?;
    Ok(())
}

/// Funcion y no `impl From`: ni `AegisQError` ni `PyErr` son tipos de este crate (orphan rule).
pub fn core_error_to_pyerr(err: aegisq::AegisQError) -> PyErr {
    match err {
        aegisq::AegisQError::InvalidParameter(msg) => {
            InvalidParameterError::new_err(msg.to_string())
        }
        aegisq::AegisQError::RngError => RngError::new_err("CSPRNG not available"),
        aegisq::AegisQError::DecapsulationError(msg) => {
            DecapsulationError::new_err(msg.to_string())
        }
        aegisq::AegisQError::DecryptionFailed => {
            DecryptionError::new_err("AES-GCM authentication tag verification failed")
        }
        aegisq::AegisQError::Base64DecodeError(msg) => {
            AegisQError::new_err(format!("base64 decode error: {}", msg))
        }
        aegisq::AegisQError::KeySerializationError(msg) => {
            KeySerializationError::new_err(msg.to_string())
        }
        aegisq::AegisQError::InvalidSignature => SignatureError::new_err(err.to_string()),
        aegisq::AegisQError::OutOfMemory => PyMemoryError::new_err(err.to_string()),
        // El enum es `non_exhaustive`: una variante nueva sigue siendo AegisQError.
        other => AegisQError::new_err(other.to_string()),
    }
}
