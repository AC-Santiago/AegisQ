"""Type stubs para el modulo nativo ``aegisq._aegisq_core``."""

from collections.abc import Iterable

class AegisQError(Exception):
    """Base exception for all AegisQ errors."""

    ...

class DecapsulationError(AegisQError):
    """ML-KEM structural decapsulation error."""

    ...

class DecryptionError(AegisQError):
    """AES-GCM authentication tag verification failed."""

    ...

class InvalidParameterError(AegisQError):
    """Invalid parameter (buffer size, security level)."""

    ...

class KeySerializationError(AegisQError):
    """Invalid key serialization format (PEM header, JSON, magic bytes)."""

    ...

class RngError(AegisQError):
    """CSPRNG not available from the operating system."""

    ...

class SignatureError(AegisQError):
    """ML-DSA signature verification failed."""

    ...

class SecurityLevel:
    """Nivel de seguridad ML-KEM."""

    ML_KEM_512: SecurityLevel
    ML_KEM_768: SecurityLevel
    ML_KEM_1024: SecurityLevel

    @staticmethod
    def all() -> tuple[SecurityLevel, ...]:
        """Return the supported parameter sets in ascending order."""
        ...

class KeyPair:
    """Par de claves ML-KEM."""

    @property
    def public_key(self) -> bytes:
        """Clave publica como bytes."""
        ...

    @property
    def secret_key(self) -> bytes:
        """Clave secreta como bytes."""
        ...

    @property
    def level(self) -> SecurityLevel:
        """Nivel de seguridad con el que se genero."""
        ...

    def public_key_b64(self) -> str:
        """Retorna la clave publica como Base64 URL-safe sin padding."""
        ...

    def public_key_pem(self) -> str:
        """Retorna la clave publica en formato PEM-like ML-KEM."""
        ...

    def public_key_json(self) -> str:
        """Retorna la clave publica en formato JSON."""
        ...

    def export_secret_key_raw(self, password: bytes) -> bytes:
        """Retorna la clave secreta cifrada como blob binario opaco.

        Usa AES-256-GCM con clave derivada de ``password`` con Argon2id, que
        necesita 64 MiB. Las versiones hasta 1.8 no leen este formato.
        Libera el GIL mientras deriva la clave y cifra.

        Raises:
            InvalidParameterError: Si ``password`` esta vacia.
            RngError: Si el CSPRNG del OS no esta disponible.
            MemoryError: Si no hay memoria para Argon2id.
        """
        ...

    def export_secret_key_pem(self, password: bytes) -> str:
        """Como ``export_secret_key_raw``, en formato PEM-like ENCRYPTED."""
        ...

class SignatureLevel:
    """Nivel de una firma ML-DSA."""

    ML_DSA_44: SignatureLevel
    ML_DSA_65: SignatureLevel
    ML_DSA_87: SignatureLevel

    @staticmethod
    def all() -> tuple[SignatureLevel, ...]:
        """Return the supported parameter sets in ascending order."""
        ...

class VerifyingKey:
    """Clave publica ML-DSA: comprueba firmas."""

    @staticmethod
    def from_bytes(data: bytes) -> VerifyingKey:
        """Lee una clave publica de FIPS 204. Su tamano decide el nivel.

        Raises:
            InvalidParameterError: Si el tamano no es el de ningun nivel.
        """
        ...

    @staticmethod
    def from_pem(pem: str) -> VerifyingKey:
        """Lee una clave de ``to_pem``.

        Raises:
            KeySerializationError: Si el texto no es una clave publica ML-DSA.
            InvalidParameterError: Si el tamano no es el de ningun nivel.
        """
        ...

    def to_bytes(self) -> bytes:
        """Clave publica de FIPS 204 como bytes."""
        ...

    def to_pem(self) -> str:
        """Clave como texto. Parecido a PEM, pero no es DER/ASN.1."""
        ...

    @property
    def level(self) -> SignatureLevel:
        """Nivel de la clave."""
        ...

    @property
    def fingerprint(self) -> str:
        """Identificador corto. No prueba de quien es la clave."""
        ...

    def verify(self, message: bytes, signature: bytes, context: bytes = b"") -> None:
        """Comprueba que el dueno de esta clave firmo ``message`` con ``context``.

        Raises:
            SignatureError: Si la firma, el mensaje, el contexto o la clave no
                corresponden.
            InvalidParameterError: Si ``context`` tiene mas de 255 bytes.
        """
        ...

    def verify_stream(
        self, chunks: Iterable[bytes], signature: bytes, context: bytes = b""
    ) -> None:
        """Como ``verify``, para datos que no caben en memoria.

        No uses ningun trozo antes de que termine.

        Raises:
            SignatureError: Si la firma, los datos, el contexto o la clave no
                corresponden.
            InvalidParameterError: Si ``context`` tiene mas de 255 bytes.
        """
        ...

    def __hash__(self) -> int: ...

class SigningKey:
    """Clave secreta ML-DSA: firma. No pasa a Python."""

    @staticmethod
    def generate(
        level: SignatureLevel = SignatureLevel.ML_DSA_65,
    ) -> SigningKey:
        """Genera una clave nueva.

        Raises:
            RngError: Si el CSPRNG del OS no esta disponible.
        """
        ...

    @staticmethod
    def from_encrypted_pem(pem: str, password: bytes) -> SigningKey:
        """Lee una clave de ``to_encrypted_pem``.

        Raises:
            DecryptionError: Si la contrasena es incorrecta o el texto fue alterado.
            KeySerializationError: Si el texto no es una clave de firma cifrada.
            MemoryError: Si no hay memoria para Argon2id.
        """
        ...

    def to_encrypted_pem(self, password: bytes) -> str:
        """Cifra la clave con ``password``, como las claves ML-KEM.

        Raises:
            InvalidParameterError: Si ``password`` esta vacia.
            RngError: Si el CSPRNG del OS no esta disponible.
            MemoryError: Si no hay memoria para Argon2id.
        """
        ...

    @property
    def verifying_key(self) -> VerifyingKey:
        """Clave publica para quien comprueba las firmas."""
        ...

    @property
    def level(self) -> SignatureLevel:
        """Nivel de la clave."""
        ...

    def sign_stream(self, chunks: Iterable[bytes], context: bytes = b"") -> bytes:
        """Como ``sign``, para datos que no caben en memoria.

        ``verify`` y ``verify_stream`` aceptan las firmas de los dos.

        Raises:
            InvalidParameterError: Si ``context`` tiene mas de 255 bytes.
            RngError: Si el CSPRNG del OS no esta disponible.
        """
        ...

    def sign(self, message: bytes, context: bytes = b"") -> bytes:
        """Firma ``message``. La firma va aparte: no contiene el mensaje.

        Raises:
            InvalidParameterError: Si ``context`` tiene mas de 255 bytes.
            RngError: Si el CSPRNG del OS no esta disponible.
        """
        ...

def encrypt_signed(
    recipient_public_key: bytes,
    plaintext: bytes,
    level: SecurityLevel,
    signing_key: SigningKey,
) -> bytes:
    """Firma y cifra. Ver ``AegisCipher.encrypt_signed``."""
    ...

def decrypt_verified(
    encrypted_package: bytes,
    secret_key: bytes,
    level: SecurityLevel,
    verifying_key: VerifyingKey,
) -> bytes:
    """Descifra y comprueba el remitente. Ver ``AegisCipher.decrypt_verified``."""
    ...

def generate_keypair(
    level: SecurityLevel = SecurityLevel.ML_KEM_768,
) -> KeyPair:
    """Genera un par de claves ML-KEM."""
    ...

def encapsulate(
    public_key: bytes,
    level: SecurityLevel = SecurityLevel.ML_KEM_768,
) -> tuple[bytes, bytes]:
    """Encapsula un shared secret. Retorna (capsule, shared_secret)."""
    ...

def decapsulate(
    capsule: bytes,
    secret_key: bytes,
    level: SecurityLevel = SecurityLevel.ML_KEM_768,
) -> bytes:
    """Desencapsula el shared secret."""
    ...

def serialize_public_key(public_key: bytes) -> str:
    """Serializa una llave publica ML-KEM a Base64 URL-safe sin padding."""
    ...

def deserialize_public_key(
    b64: str,
    level: SecurityLevel = SecurityLevel.ML_KEM_768,
) -> bytes:
    """Deserializa una llave publica desde Base64 URL-safe. Valida el tamano."""
    ...

def encrypt_hybrid(
    recipient_public_key: bytes,
    plaintext: bytes,
    level: SecurityLevel = SecurityLevel.ML_KEM_768,
) -> bytes:
    """Cifra con esquema hibrido ML-KEM + AES-256-GCM."""
    ...

def decrypt_hybrid(
    encrypted_package: bytes,
    secret_key: bytes,
    level: SecurityLevel = SecurityLevel.ML_KEM_768,
) -> bytes:
    """Descifra un Transit Package."""
    ...

def load_public_key_pem(
    pem: str,
    level: SecurityLevel = SecurityLevel.ML_KEM_768,
) -> bytes:
    """Carga una llave publica desde formato PEM-like ML-KEM.

    Raises:
        KeySerializationError: Si el PEM no tiene header/footer o Base64 invalido.
        InvalidParameterError: Si el tamano no coincide con el nivel.
    """
    ...

def load_public_key_json(json: str) -> tuple[bytes, SecurityLevel]:
    """Carga una llave publica desde JSON.

    El JSON debe tener los campos ``algorithm``, ``level`` y ``public_key``.

    Returns:
        Tupla ``(public_key_bytes, level)``.

    Raises:
        KeySerializationError: Si el JSON esta malformado o le faltan campos.
        InvalidParameterError: Si el tamano no coincide con el nivel declarado.
    """
    ...

def load_secret_key_raw(
    blob: bytes,
    password: bytes,
) -> tuple[bytes, SecurityLevel]:
    """Descifra y retorna la llave secreta desde un blob binario.

    Raises:
        DecryptionError: Si la contrasena es incorrecta o el blob esta corrupto.
        KeySerializationError: Si magic/version son invalidos o el blob esta truncado.
        InvalidParameterError: Si la llave ya estaba danada al guardarla.
        MemoryError: Si no hay memoria para Argon2id.
    """
    ...

def load_secret_key_pem(
    pem: str,
    password: bytes,
) -> tuple[bytes, SecurityLevel]:
    """Descifra y retorna la llave secreta desde un PEM-like ENCRYPTED.

    Raises:
        DecryptionError: Si la contrasena es incorrecta o el blob esta corrupto.
        KeySerializationError: Si el PEM/Base64/magic son invalidos.
        InvalidParameterError: Si la llave ya estaba danada al guardarla.
        MemoryError: Si no hay memoria para Argon2id.
    """
    ...

def change_secret_key_password_pem(
    pem: str,
    password: bytes,
    new_password: bytes,
) -> str:
    """Cifra de nuevo una llave secreta PEM con otra contrasena.

    La llave descifrada no pasa a Python. Comprueba que el resultado se abre con
    ``new_password``.

    Raises:
        DecryptionError: Si la contrasena es incorrecta o el blob esta corrupto.
        KeySerializationError: Si el PEM/Base64/magic son invalidos.
        InvalidParameterError: Si ``new_password`` esta vacia o la llave ya estaba
            danada al guardarla.
        RngError: Si el CSPRNG del OS no esta disponible.
        MemoryError: Si no hay memoria para Argon2id.
    """
    ...
