"""AegisQ — Motor de criptografia post-cuantica.

Implementa una arquitectura hibrida KEM-DEM que combina:
- ML-KEM (FIPS 203) para encapsulacion de claves resistente a computadoras cuanticas
- AES-256-GCM para cifrado autenticado del payload

Uso basico::

    from aegisq import AegisCipher, SecurityLevel

    cipher = AegisCipher(level=SecurityLevel.ML_KEM_768)
    keypair = cipher.generate_keypair()

    package = cipher.encrypt(
        plaintext=b"Datos secretos",
        recipient_public_key=keypair.public_key,
    )

    plaintext = cipher.decrypt(
        encrypted_package=package,
        secret_key=keypair.secret_key,
    )
"""

from aegisq._aegisq_core import KeyPair, SecurityLevel
from aegisq.cipher import AegisCipher
from aegisq.exceptions import (
    AegisQError,
    DecapsulationError,
    DecryptionError,
    InvalidParameterError,
    KeySerializationError,
    RngError,
    SessionExpiredError,
)
from aegisq.kem import MlKem
from aegisq.keys import (
    change_secret_key_password,
    load_public_key,
    load_secret_key,
    public_key_to_json,
    public_key_to_pem,
    save_public_key,
    save_secret_key,
    secret_key_to_pem,
)
from aegisq.session import EphemeralSession

__all__ = [
    "AegisCipher",
    "EphemeralSession",
    "KeyPair",
    "MlKem",
    "SecurityLevel",
    "AegisQError",
    "DecapsulationError",
    "DecryptionError",
    "InvalidParameterError",
    "KeySerializationError",
    "RngError",
    "SessionExpiredError",
    "change_secret_key_password",
    "load_public_key",
    "load_secret_key",
    "public_key_to_json",
    "public_key_to_pem",
    "save_public_key",
    "save_secret_key",
    "secret_key_to_pem",
]

from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _version

try:
    __version__ = _version("aegisq-pqc")
except (
    PackageNotFoundError
):  # paquete no instalado (ej: desarrollo local con maturin develop)
    __version__ = "unknown"
