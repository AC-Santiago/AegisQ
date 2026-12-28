use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyTuple};

use aegisq::hazmat::kem::{KeyPair as CoreKeyPair, SecurityLevel as CoreSecurityLevel};
use aegisq::hazmat::{key_wrap, pem};

use crate::error::core_error_to_pyerr;

/// Nivel de seguridad ML-KEM.
#[pyclass(eq, eq_int, from_py_object)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityLevel {
    /// ML-KEM-512 — NIST Level 1
    #[pyo3(name = "ML_KEM_512")]
    MlKem512 = 512,

    /// ML-KEM-768 — NIST Level 3 (default)
    #[pyo3(name = "ML_KEM_768")]
    MlKem768 = 768,

    /// ML-KEM-1024 — NIST Level 5
    #[pyo3(name = "ML_KEM_1024")]
    MlKem1024 = 1024,
}

impl From<SecurityLevel> for aegisq::hazmat::kem::SecurityLevel {
    fn from(level: SecurityLevel) -> Self {
        match level {
            SecurityLevel::MlKem512 => aegisq::hazmat::kem::SecurityLevel::MlKem512,
            SecurityLevel::MlKem768 => aegisq::hazmat::kem::SecurityLevel::MlKem768,
            SecurityLevel::MlKem1024 => aegisq::hazmat::kem::SecurityLevel::MlKem1024,
        }
    }
}

impl From<CoreSecurityLevel> for SecurityLevel {
    fn from(level: CoreSecurityLevel) -> Self {
        match level {
            CoreSecurityLevel::MlKem512 => Self::MlKem512,
            CoreSecurityLevel::MlKem768 => Self::MlKem768,
            CoreSecurityLevel::MlKem1024 => Self::MlKem1024,
        }
    }
}

#[pymethods]
impl SecurityLevel {
    /// Returns supported parameter sets as an immutable tuple, in ascending order.
    #[staticmethod]
    fn all(py: Python<'_>) -> PyResult<Bound<'_, PyTuple>> {
        let levels = CoreSecurityLevel::all().iter().copied().map(Self::from);
        PyTuple::new(py, levels)
    }
}

/// Par de claves ML-KEM.
///
/// Contiene la clave publica y la clave secreta como `bytes` de Python.
/// El tipo del core limpia la clave secreta al soltarse. Las copias `bytes` que
/// entrega a Python no se pueden limpiar.
#[pyclass]
pub struct KeyPair {
    inner: CoreKeyPair,
}

#[pymethods]
impl KeyPair {
    /// Clave publica como bytes.
    #[getter]
    fn public_key<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.inner.public_key)
    }

    /// Clave secreta como bytes.
    #[getter]
    fn secret_key<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.inner.secret_key)
    }

    /// Nivel de seguridad con el que se genero el par.
    #[getter]
    fn level(&self) -> SecurityLevel {
        self.inner.level.into()
    }

    fn __repr__(&self) -> String {
        // Nunca muestra bytes de las claves: solo el nivel y el fingerprint publico.
        let fp = aegisq::hazmat::kem::public_key_fingerprint(&self.inner.public_key);
        alloc::format!("KeyPair(level={:?}, fp={})", self.level(), fp)
    }

    /// Serializa la clave publica a Base64 URL-safe sin padding.
    ///
    /// Returns:
    ///     str: La clave publica en formato Base64 URL-safe sin padding `=`.
    fn public_key_b64(&self) -> String {
        aegisq::hazmat::kem::public_key_to_b64(&self.inner.public_key)
    }

    /// Exporta la clave publica en formato PEM-like ML-KEM.
    ///
    /// Formato::
    ///
    ///     -----BEGIN ML-KEM PUBLIC KEY-----
    ///     <Base64 STANDARD, lineas de 64 chars>
    ///     -----END ML-KEM PUBLIC KEY-----
    ///
    /// No es DER/ASN.1. Es un formato propietario legible inspirado en PEM.
    ///
    /// Returns:
    ///     str: La clave publica en formato PEM.
    fn public_key_pem(&self) -> String {
        pem::encode(pem::PUBLIC_KEY, &self.inner.public_key)
    }

    /// Exporta la clave publica en formato JSON.
    ///
    /// JSON con campos: algorithm ("ML-KEM"), level ("ML_KEM_512/768/1024"),
    /// public_key (Base64 URL-safe sin padding).
    ///
    /// Returns:
    ///     str: La clave publica serializada como JSON.
    fn public_key_json(&self) -> String {
        let level_name = match self.level() {
            SecurityLevel::MlKem512 => "ML_KEM_512",
            SecurityLevel::MlKem768 => "ML_KEM_768",
            SecurityLevel::MlKem1024 => "ML_KEM_1024",
        };
        let pk_b64 = aegisq::hazmat::kem::public_key_to_b64(&self.inner.public_key);
        alloc::format!(
            "{{\"algorithm\":\"ML-KEM\",\"level\":\"{}\",\"public_key\":\"{}\"}}",
            level_name,
            pk_b64
        )
    }

    /// Exporta la clave secreta cifrada como blob binario opaco.
    ///
    /// Se cifra con AES-256-GCM usando una clave derivada de `password` con Argon2id,
    /// que necesita 64 MiB. Las versiones hasta 1.8 no leen este formato.
    ///
    /// Libera el GIL mientras deriva la clave y cifra.
    ///
    /// Args:
    ///     password (bytes): Contrasena para derivar la clave de cifrado.
    ///
    /// Returns:
    ///     bytes: Blob binario opaco listo para persistir.
    ///
    /// Raises:
    ///     RngError: Si el CSPRNG no esta disponible.
    ///     InvalidParameterError: Si `password` esta vacia o la llave secreta tiene tamano
    ///         incorrecto.
    ///     MemoryError: Si no hay memoria para Argon2id.
    fn export_secret_key_raw<'py>(
        &self,
        py: Python<'py>,
        password: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        let blob = py
            .detach(|| self.wrap_secret_key_blob(password))
            .map_err(core_error_to_pyerr)?;
        Ok(PyBytes::new(py, &blob))
    }

    /// Exporta la clave secreta cifrada en formato PEM-like ENCRYPTED.
    ///
    /// Formato::
    ///
    ///     -----BEGIN ENCRYPTED ML-KEM PRIVATE KEY-----
    ///     <Base64 STANDARD del blob cifrado>
    ///     -----END ENCRYPTED ML-KEM PRIVATE KEY-----
    ///
    /// Args:
    ///     password (bytes): Contrasena para cifrar.
    ///
    /// Returns:
    ///     str: La clave privada cifrada como PEM.
    ///
    /// Raises:
    ///     Los mismos errores que `export_secret_key_raw`.
    fn export_secret_key_pem<'py>(&self, py: Python<'py>, password: &[u8]) -> PyResult<String> {
        let blob = py
            .detach(|| self.wrap_secret_key_blob(password))
            .map_err(core_error_to_pyerr)?;
        Ok(pem::encode(pem::ENCRYPTED_SECRET_KEY, &blob))
    }
}

extern crate alloc;

impl KeyPair {
    pub fn new(inner: CoreKeyPair) -> Self {
        Self { inner }
    }

    /// No toca el GIL: el caller debe usar `py.detach(...)`.
    fn wrap_secret_key_blob(
        &self,
        password: &[u8],
    ) -> Result<alloc::vec::Vec<u8>, aegisq::AegisQError> {
        key_wrap::wrap_secret_key(&self.inner.secret_key, password, self.inner.level)
    }
}
