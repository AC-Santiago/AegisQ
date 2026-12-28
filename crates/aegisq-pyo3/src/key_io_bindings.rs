use pyo3::prelude::*;
use pyo3::types::PyBytes;

use crate::error::core_error_to_pyerr;
use crate::types::SecurityLevel;
use aegisq::hazmat::kem::{self, SecurityLevel as CoreSecurityLevel};
use aegisq::hazmat::{key_wrap, pem as core_pem};

/// Carga una llave publica desde formato PEM-like ML-KEM.
///
/// Args:
///     pem (str): String PEM con el header `-----BEGIN ML-KEM PUBLIC KEY-----`.
///     level (SecurityLevel): Nivel de seguridad esperado.
///
/// Returns:
///     bytes: La llave publica lista para pasar a `AegisCipher.encrypt()`.
///
/// Raises:
///     KeySerializationError: Si el PEM no tiene header/footer o el Base64 es invalido.
///     InvalidParameterError: Si la llave no es valida para el nivel.
#[pyfunction]
#[pyo3(signature = (pem, level=SecurityLevel::MlKem768))]
pub fn load_public_key_pem<'py>(
    py: Python<'py>,
    pem: &str,
    level: SecurityLevel,
) -> PyResult<Bound<'py, PyBytes>> {
    let core_level: CoreSecurityLevel = level.into();

    let bytes = core_pem::decode(core_pem::PUBLIC_KEY, pem).map_err(core_error_to_pyerr)?;

    kem::validate_public_key(&bytes, core_level).map_err(core_error_to_pyerr)?;

    Ok(PyBytes::new(py, &bytes))
}

/// Carga una llave publica desde JSON.
///
/// El JSON debe tener los campos:
///   - "algorithm": "ML-KEM"
///   - "level": uno de "ML_KEM_512", "ML_KEM_768", "ML_KEM_1024"
///   - "public_key": Base64 URL-safe sin padding
///
/// Returns:
///     tuple[bytes, SecurityLevel]: (llave_publica, nivel)
///
/// Raises:
///     KeySerializationError: Si el JSON es invalido o le faltan campos.
///     InvalidParameterError: Si la llave no es valida para el nivel declarado.
#[pyfunction]
pub fn load_public_key_json<'py>(
    py: Python<'py>,
    json: &str,
) -> PyResult<(Bound<'py, PyBytes>, SecurityLevel)> {
    // Parsing manual para no depender de serde.
    let algorithm = extract_json_string(json, "algorithm").map_err(core_error_to_pyerr)?;
    let level_str = extract_json_string(json, "level").map_err(core_error_to_pyerr)?;
    let public_key_b64 = extract_json_string(json, "public_key").map_err(core_error_to_pyerr)?;

    if algorithm != "ML-KEM" {
        return Err(core_error_to_pyerr(
            aegisq::AegisQError::KeySerializationError("unsupported algorithm (expected 'ML-KEM')"),
        ));
    }

    let core_level = match level_str.as_str() {
        "ML_KEM_512" => CoreSecurityLevel::MlKem512,
        "ML_KEM_768" => CoreSecurityLevel::MlKem768,
        "ML_KEM_1024" => CoreSecurityLevel::MlKem1024,
        _ => {
            return Err(core_error_to_pyerr(
                aegisq::AegisQError::KeySerializationError(
                    "unsupported level in JSON (expected ML_KEM_512/768/1024)",
                ),
            ));
        }
    };

    let bytes =
        kem::public_key_from_b64(&public_key_b64, core_level).map_err(core_error_to_pyerr)?;

    Ok((PyBytes::new(py, &bytes), core_level.into()))
}

/// Solo admite `"key":"value"` sin espacios ni escapes.
fn extract_json_string(
    json: &str,
    key: &str,
) -> Result<alloc::string::String, aegisq::AegisQError> {
    let needle = alloc::format!("\"{}\":", key);
    let key_pos = json
        .find(&needle)
        .ok_or(aegisq::AegisQError::KeySerializationError(
            "missing JSON field",
        ))?;
    let after_key = key_pos + needle.len();
    let rest = &json[after_key..];
    let rest = rest.trim_start();

    let rest = rest
        .strip_prefix('"')
        .ok_or(aegisq::AegisQError::KeySerializationError(
            "JSON field value is not a string",
        ))?;
    let end = rest
        .find('"')
        .ok_or(aegisq::AegisQError::KeySerializationError(
            "unterminated JSON string value",
        ))?;
    Ok(alloc::string::String::from(&rest[..end]))
}

extern crate alloc;

/// Descifra y retorna la llave secreta desde un blob binario.
///
/// Args:
///     blob (bytes): Blob producido por `KeyPair.export_secret_key_raw`.
///     password (bytes): Contrasena usada al cifrar.
///
/// Returns:
///     tuple[bytes, SecurityLevel]: (secret_key, nivel)
///
/// Raises:
///     DecryptionError: Si la contrasena es incorrecta o el blob esta corrupto.
///     KeySerializationError: Si magic/version son invalidos o el blob esta truncado.
///     InvalidParameterError: Si la llave ya estaba danada al guardarla.
///     MemoryError: Si no hay memoria para Argon2id.
#[pyfunction]
pub fn load_secret_key_raw<'py>(
    py: Python<'py>,
    blob: &[u8],
    password: &[u8],
) -> PyResult<(Bound<'py, PyBytes>, SecurityLevel)> {
    let result = py.detach(|| key_wrap::unwrap_secret_key(blob, password));
    match result {
        Ok((sk, core_level)) => Ok((PyBytes::new(py, &sk), core_level.into())),
        Err(e) => Err(core_error_to_pyerr(e)),
    }
}

/// Descifra y retorna la llave secreta desde un PEM-like ENCRYPTED.
///
/// Args:
///     pem (str): String PEM con header `-----BEGIN ENCRYPTED ML-KEM PRIVATE KEY-----`.
///     password (bytes): Contrasena usada al cifrar.
///
/// Returns:
///     tuple[bytes, SecurityLevel]: (secret_key, nivel)
///
/// Raises:
///     DecryptionError: Si la contrasena es incorrecta o el blob esta corrupto.
///     KeySerializationError: Si el PEM/Base64/magic son invalidos.
///     InvalidParameterError: Si la llave ya estaba danada al guardarla.
///     MemoryError: Si no hay memoria para Argon2id.
#[pyfunction]
pub fn load_secret_key_pem<'py>(
    py: Python<'py>,
    pem: &str,
    password: &[u8],
) -> PyResult<(Bound<'py, PyBytes>, SecurityLevel)> {
    let blob =
        core_pem::decode(core_pem::ENCRYPTED_SECRET_KEY, pem).map_err(core_error_to_pyerr)?;

    let result = py.detach(|| key_wrap::unwrap_secret_key(&blob, password));
    match result {
        Ok((sk, core_level)) => Ok((PyBytes::new(py, &sk), core_level.into())),
        Err(e) => Err(core_error_to_pyerr(e)),
    }
}

/// Cifra de nuevo una llave secreta con otra contrasena, siempre en el formato actual.
///
/// La llave descifrada no sale de Rust. Antes de devolver el PEM comprueba que se abre
/// con la contrasena nueva.
///
/// Args:
///     pem (str): String PEM con header `-----BEGIN ENCRYPTED ML-KEM PRIVATE KEY-----`.
///     password (bytes): Contrasena actual.
///     new_password (bytes): Contrasena nueva.
///
/// Returns:
///     str: La llave cifrada con la contrasena nueva, como PEM.
///
/// Raises:
///     DecryptionError: Si la contrasena es incorrecta o el blob esta corrupto.
///     KeySerializationError: Si el PEM/Base64/magic son invalidos.
///     InvalidParameterError: Si `new_password` esta vacia o la llave ya estaba danada al
///         guardarla.
///     RngError: Si el CSPRNG no esta disponible.
///     MemoryError: Si no hay memoria para Argon2id.
#[pyfunction]
pub fn change_secret_key_password_pem(
    py: Python<'_>,
    pem: &str,
    password: &[u8],
    new_password: &[u8],
) -> PyResult<String> {
    py.detach(|| {
        let blob = core_pem::decode(core_pem::ENCRYPTED_SECRET_KEY, pem)?;
        let (sk, level) = key_wrap::unwrap_secret_key(&blob, password)?;
        let new_blob = key_wrap::wrap_secret_key(&sk, new_password, level)?;
        key_wrap::unwrap_secret_key(&new_blob, new_password)?;
        Ok(core_pem::encode(core_pem::ENCRYPTED_SECRET_KEY, &new_blob))
    })
    .map_err(core_error_to_pyerr)
}
