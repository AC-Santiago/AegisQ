use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyTuple};

use aegisq::hazmat::hybrid;
use aegisq::{SignatureLevel as CoreLevel, StreamSigner, StreamVerifier};

use crate::error::core_error_to_pyerr;
use crate::types::SecurityLevel;

/// Nivel de una firma ML-DSA (FIPS 204).
#[pyclass(eq, eq_int, frozen, hash, from_py_object)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignatureLevel {
    /// ML-DSA-44, categoria 2 del NIST.
    #[pyo3(name = "ML_DSA_44")]
    MlDsa44 = 44,

    /// ML-DSA-65, categoria 3 del NIST. Por defecto.
    #[pyo3(name = "ML_DSA_65")]
    MlDsa65 = 65,

    /// ML-DSA-87, categoria 5 del NIST.
    #[pyo3(name = "ML_DSA_87")]
    MlDsa87 = 87,
}

impl From<SignatureLevel> for CoreLevel {
    fn from(level: SignatureLevel) -> Self {
        match level {
            SignatureLevel::MlDsa44 => Self::MlDsa44,
            SignatureLevel::MlDsa65 => Self::MlDsa65,
            SignatureLevel::MlDsa87 => Self::MlDsa87,
        }
    }
}

impl From<CoreLevel> for SignatureLevel {
    fn from(level: CoreLevel) -> Self {
        match level {
            CoreLevel::MlDsa44 => Self::MlDsa44,
            CoreLevel::MlDsa65 => Self::MlDsa65,
            CoreLevel::MlDsa87 => Self::MlDsa87,
        }
    }
}

#[pymethods]
impl SignatureLevel {
    /// Returns supported parameter sets as an immutable tuple, in ascending order.
    #[staticmethod]
    fn all(py: Python<'_>) -> PyResult<Bound<'_, PyTuple>> {
        PyTuple::new(py, CoreLevel::all().iter().copied().map(Self::from))
    }
}

/// Clave publica ML-DSA: comprueba firmas.
///
/// Una firma valida prueba que firmo el dueno de esta clave. No prueba quien es: la clave
/// debe llegar por un canal de confianza.
#[pyclass(eq, frozen, hash)]
#[derive(PartialEq, Eq)]
pub struct VerifyingKey(aegisq::VerifyingKey);

impl std::hash::Hash for VerifyingKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.as_bytes().hash(state);
    }
}

#[pymethods]
impl VerifyingKey {
    /// Lee una clave publica de FIPS 204. Su tamano decide el nivel.
    ///
    /// Raises:
    ///     InvalidParameterError: Si el tamano no es el de ningun nivel.
    #[staticmethod]
    fn from_bytes(data: &[u8]) -> PyResult<Self> {
        let key = aegisq::VerifyingKey::from_bytes(data);
        key.map(Self).map_err(core_error_to_pyerr)
    }

    /// Lee una clave de `to_pem`, de Python o de Rust.
    ///
    /// Raises:
    ///     KeySerializationError: Si el texto no es una clave publica ML-DSA.
    ///     InvalidParameterError: Si el tamano no es el de ningun nivel.
    #[staticmethod]
    fn from_pem(pem: &str) -> PyResult<Self> {
        let key = aegisq::VerifyingKey::from_pem(pem);
        key.map(Self).map_err(core_error_to_pyerr)
    }

    /// Clave publica de FIPS 204 como bytes.
    fn to_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, self.0.as_bytes())
    }

    /// Clave como texto. Parecido a PEM, pero no es DER/ASN.1.
    fn to_pem(&self) -> String {
        self.0.to_pem()
    }

    /// Nivel de la clave.
    #[getter]
    fn level(&self) -> SignatureLevel {
        self.0.level().into()
    }

    /// Identificador corto: 16 digitos hexadecimales. Distingue claves en las que ya se
    /// confia; no prueba de quien es una clave.
    #[getter]
    fn fingerprint(&self) -> String {
        self.0.fingerprint()
    }

    /// Comprueba que el dueno de esta clave firmo `message` con este `context`.
    ///
    /// No detecta un mensaje antiguo enviado otra vez: pon una fecha o un numero en el mensaje.
    ///
    /// Returns:
    ///     None. Si la firma no es valida, siempre lanza una excepcion.
    ///
    /// Raises:
    ///     SignatureError: Si la firma, el mensaje, el contexto o la clave no corresponden.
    ///     InvalidParameterError: Si `context` tiene mas de 255 bytes.
    #[pyo3(signature = (message, signature, context=b"".as_slice()), text_signature = "($self, message, signature, context=b'')")]
    fn verify(
        &self,
        py: Python<'_>,
        message: &[u8],
        signature: &[u8],
        context: &[u8],
    ) -> PyResult<()> {
        py.detach(|| self.0.verify(message, signature, context))
            .map_err(core_error_to_pyerr)
    }

    /// Como `verify`, para datos que no caben en memoria.
    ///
    /// No uses ningun trozo antes de que termine: solo entonces se sabe si son los firmados.
    ///
    /// Args:
    ///     chunks: Iterable de `bytes`, en orden. Da igual por donde se corten los datos.
    ///     signature: Firma de `sign` o de `sign_stream`.
    ///     context: El que se uso al firmar.
    ///
    /// Raises:
    ///     SignatureError: Si la firma, los datos, el contexto o la clave no corresponden.
    ///     InvalidParameterError: Si `context` tiene mas de 255 bytes.
    #[pyo3(signature = (chunks, signature, context=b"".as_slice()), text_signature = "($self, chunks, signature, context=b'')")]
    fn verify_stream(
        &self,
        py: Python<'_>,
        chunks: &Bound<'_, PyAny>,
        signature: &[u8],
        context: &[u8],
    ) -> PyResult<()> {
        let mut verifier = StreamVerifier::new(&self.0, context).map_err(core_error_to_pyerr)?;
        for chunk in chunks.try_iter()? {
            let chunk = chunk?;
            let chunk: &[u8] = chunk.extract()?;
            py.detach(|| verifier.update(chunk));
        }
        py.detach(|| verifier.verify(signature))
            .map_err(core_error_to_pyerr)
    }

    fn __repr__(&self) -> String {
        let (level, fingerprint) = (self.0.level().name(), self.0.fingerprint());
        format!("VerifyingKey(level={level}, fp={fingerprint})")
    }
}

/// Clave secreta ML-DSA: firma.
///
/// La clave no pasa a Python. Solo se guarda cifrada con una contrasena.
#[pyclass(frozen)]
pub struct SigningKey(aegisq::SigningKey);

#[pymethods]
impl SigningKey {
    /// Genera una clave nueva.
    ///
    /// Raises:
    ///     RngError: Si el CSPRNG del OS no esta disponible.
    #[staticmethod]
    #[pyo3(signature = (level=SignatureLevel::MlDsa65))]
    fn generate(py: Python<'_>, level: SignatureLevel) -> PyResult<Self> {
        py.detach(|| aegisq::SigningKey::generate(level.into()))
            .map(Self)
            .map_err(core_error_to_pyerr)
    }

    /// Lee una clave de `to_encrypted_pem`, de Python o de Rust.
    ///
    /// Raises:
    ///     DecryptionError: Si la contrasena es incorrecta o el texto fue alterado.
    ///     KeySerializationError: Si el texto no es una clave de firma cifrada.
    ///     MemoryError: Si no hay memoria para Argon2id (64 MiB).
    #[staticmethod]
    fn from_encrypted_pem(py: Python<'_>, pem: &str, password: &[u8]) -> PyResult<Self> {
        py.detach(|| aegisq::SigningKey::from_encrypted_pem(pem, password))
            .map(Self)
            .map_err(core_error_to_pyerr)
    }

    /// Cifra la clave con `password`, como las claves ML-KEM.
    ///
    /// Raises:
    ///     InvalidParameterError: Si `password` esta vacia.
    ///     RngError: Si el CSPRNG del OS no esta disponible.
    ///     MemoryError: Si no hay memoria para Argon2id (64 MiB).
    fn to_encrypted_pem(&self, py: Python<'_>, password: &[u8]) -> PyResult<String> {
        py.detach(|| self.0.to_encrypted_pem(password))
            .map_err(core_error_to_pyerr)
    }

    /// Clave publica para quien comprueba las firmas.
    #[getter]
    fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey(self.0.verifying_key().clone())
    }

    /// Nivel de la clave.
    #[getter]
    fn level(&self) -> SignatureLevel {
        self.0.level().into()
    }

    /// Firma `message`. La firma va aparte: no contiene el mensaje.
    ///
    /// Cada firma usa azar nuevo: firmar dos veces lo mismo da firmas distintas.
    ///
    /// Args:
    ///     message: Datos a firmar.
    ///     context: Para que es la firma, como `b"mi-app/factura"`. Asi no vale en otro sitio.
    ///         Hasta 255 bytes, y no es secreto. No dejes que lo elija otra persona: los que
    ///         empiezan por `aegisq-` los usa esta libreria.
    ///
    /// Raises:
    ///     InvalidParameterError: Si `context` tiene mas de 255 bytes.
    ///     RngError: Si el CSPRNG del OS no esta disponible.
    #[pyo3(signature = (message, context=b"".as_slice()), text_signature = "($self, message, context=b'')")]
    fn sign<'py>(
        &self,
        py: Python<'py>,
        message: &[u8],
        context: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        let signature = py
            .detach(|| self.0.sign(message, context))
            .map_err(core_error_to_pyerr)?;
        Ok(PyBytes::new(py, &signature))
    }

    /// Como `sign`, para datos que no caben en memoria. `verify` y `verify_stream` aceptan
    /// las firmas de los dos.
    ///
    /// Args:
    ///     chunks: Iterable de `bytes`, en orden. Da igual por donde se corten los datos.
    ///     context: El de `sign`.
    ///
    /// Raises:
    ///     InvalidParameterError: Si `context` tiene mas de 255 bytes.
    ///     RngError: Si el CSPRNG del OS no esta disponible.
    #[pyo3(signature = (chunks, context=b"".as_slice()), text_signature = "($self, chunks, context=b'')")]
    fn sign_stream<'py>(
        &self,
        py: Python<'py>,
        chunks: &Bound<'py, PyAny>,
        context: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        let mut signer = StreamSigner::new(&self.0, context).map_err(core_error_to_pyerr)?;
        for chunk in chunks.try_iter()? {
            let chunk = chunk?;
            let chunk: &[u8] = chunk.extract()?;
            py.detach(|| signer.update(chunk));
        }
        let signature = py.detach(|| signer.sign()).map_err(core_error_to_pyerr)?;
        Ok(PyBytes::new(py, &signature))
    }

    fn __repr__(&self) -> String {
        let key = self.0.verifying_key();
        let (level, fingerprint) = (key.level().name(), key.fingerprint());
        format!("SigningKey(level={level}, fp={fingerprint})")
    }
}

/// Firma y cifra. Ver `AegisCipher.encrypt_signed`.
#[pyfunction]
pub fn encrypt_signed<'py>(
    py: Python<'py>,
    recipient_public_key: &[u8],
    plaintext: &[u8],
    level: SecurityLevel,
    signing_key: &SigningKey,
) -> PyResult<Bound<'py, PyBytes>> {
    let package = py
        .detach(|| {
            hybrid::encrypt_signed(
                recipient_public_key,
                plaintext,
                level.into(),
                &signing_key.0,
            )
        })
        .map_err(core_error_to_pyerr)?;
    Ok(PyBytes::new(py, &package))
}

/// Descifra y comprueba el remitente. Ver `AegisCipher.decrypt_verified`.
#[pyfunction]
pub fn decrypt_verified<'py>(
    py: Python<'py>,
    encrypted_package: &[u8],
    secret_key: &[u8],
    level: SecurityLevel,
    verifying_key: &VerifyingKey,
) -> PyResult<Bound<'py, PyBytes>> {
    let plaintext = py
        .detach(|| {
            hybrid::decrypt_verified(
                encrypted_package,
                secret_key,
                level.into(),
                &verifying_key.0,
            )
        })
        .map_err(core_error_to_pyerr)?;
    Ok(PyBytes::new(py, &plaintext))
}
