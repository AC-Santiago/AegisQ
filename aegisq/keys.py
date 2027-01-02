"""Utilidades de serializacion y persistencia de llaves ML-KEM y ML-DSA.

Provee helpers de alto nivel para exportar/importar llaves desde/hacia
disco, variables de entorno y bytes en memoria.

La llave privada **nunca** se exporta en texto plano: se cifra con
AES-256-GCM usando una clave derivada de una contrasena con Argon2id. Abrir o
guardar una llave tarda decimas de segundo y usa 64 MiB: un servidor debe
abrirla una vez al arrancar, no en cada peticion.

Formatos soportados:

* **Llave publica** — PEM-like ``-----BEGIN ML-KEM PUBLIC KEY-----`` (default)
  o JSON con campos ``algorithm``/``level``/``public_key``.
* **Llave privada** — PEM-like ``-----BEGIN ENCRYPTED ML-KEM PRIVATE KEY-----``
  con blob binario cifrado (Base64 STANDARD en el cuerpo).

Ejemplo basico::

    from aegisq import AegisCipher, SecurityLevel
    from aegisq.keys import save_public_key, load_public_key, save_secret_key, load_secret_key

    cipher = AegisCipher()
    keypair = cipher.generate_keypair()

    # Guardar en disco
    save_public_key(keypair, "recipient.pem")
    save_secret_key(keypair, "private.key", password=b"s3cr3t")

    # Cargar desde disco
    pub_key = load_public_key("recipient.pem", level=SecurityLevel.ML_KEM_768)
    sec_key = load_secret_key("private.key", password=b"s3cr3t")

    # Usar
    package = cipher.encrypt(b"datos secretos", pub_key)
    plaintext = cipher.decrypt(package, sec_key)
"""

from __future__ import annotations

import contextlib
import errno
import os
import stat
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING

from aegisq._aegisq_core import (
    KeyPair,
    SecurityLevel,
    SigningKey,
    VerifyingKey,
    change_secret_key_password_pem,
    load_public_key_json,
    load_public_key_pem,
    load_secret_key_pem,
)

if TYPE_CHECKING:
    pass

__all__ = [
    "save_public_key",
    "load_public_key",
    "save_secret_key",
    "load_secret_key",
    "change_secret_key_password",
    "save_signing_key",
    "load_signing_key",
    "save_verifying_key",
    "load_verifying_key",
    "public_key_to_pem",
    "public_key_to_json",
    "secret_key_to_pem",
]


def save_public_key(
    keypair: KeyPair,
    path: str | Path,
    *,
    fmt: str = "pem",
) -> None:
    """Guarda la llave publica en disco.

    Args:
        keypair: El ``KeyPair`` del cual exportar la llave publica.
        path: Ruta del archivo destino. Se recomienda extension ``.pem``
              para PEM o ``.json`` para JSON.
        fmt: Formato de salida. ``"pem"`` (default) o ``"json"``.

    Raises:
        ValueError: Si ``fmt`` no es ``"pem"`` ni ``"json"``.
        OSError: Si no se puede escribir el archivo.
    """
    if fmt == "pem":
        content = keypair.public_key_pem()
    elif fmt == "json":
        content = keypair.public_key_json()
    else:
        raise ValueError(f"fmt must be 'pem' or 'json', got {fmt!r}")
    Path(path).write_text(content, encoding="utf-8")


def load_public_key(
    path: str | Path,
    *,
    level: SecurityLevel | None = None,
) -> bytes:
    """Carga una llave publica desde disco.

    Detecta automaticamente el formato (PEM o JSON) por la primera linea
    del archivo. Si es JSON, el nivel se extrae del campo ``"level"`` y
    el parametro ``level`` es ignorado.

    Args:
        path: Ruta del archivo.
        level: Nivel de seguridad ML-KEM esperado. **Obligatorio** para
               archivos PEM (no se puede inferir del contenido). Para
               JSON se ignora y se usa el campo ``"level"``.

    Returns:
        bytes: La llave publica lista para pasar a ``AegisCipher.encrypt()``.

    Raises:
        ValueError: Si el formato del archivo no es reconocible o si
                    ``level`` no se proporciono para un PEM.
        KeySerializationError: Si el PEM/JSON esta malformado.
        InvalidParameterError: Si el tamano no coincide con el nivel o hay un
            coeficiente fuera de rango.
        OSError: Si no se puede leer el archivo.
    """
    text = Path(path).read_text(encoding="utf-8")
    first_line = next(
        (ln for ln in text.splitlines() if ln.strip()),
        "",
    )
    if first_line.startswith("-----BEGIN ML-KEM PUBLIC KEY-----"):
        if level is None:
            raise ValueError(
                "level es obligatorio para cargar archivos PEM "
                "(no se puede inferir del contenido)"
            )
        return load_public_key_pem(text, level)
    if first_line.startswith("{"):
        pk_bytes, _ = load_public_key_json(text)
        return pk_bytes
    raise ValueError(
        f"Formato de archivo no reconocible: primera linea = {first_line!r}"
    )


def _make_owner_only(fd: int, owner: int) -> None:
    try:
        os.fchmod(fd, 0o600)
    except OSError as error:
        # FAT y exFAT no guardan permisos: rechazan el cambio incluso al dueno.
        unsupported = error.errno in (errno.EPERM, errno.ENOTSUP, errno.EOPNOTSUPP)
        if not unsupported or owner != os.geteuid():
            raise


def _open_owner_only(path: str, flags: int) -> int:
    # Sin O_TRUNC: si no se pueden corregir los permisos, la llave anterior sigue intacta.
    is_new = not os.path.exists(path)
    fd = os.open(path, flags & ~os.O_TRUNC, 0o600)
    try:
        info = os.fstat(fd)
        if stat.S_ISREG(info.st_mode):
            if stat.S_IMODE(info.st_mode) != 0o600:
                _make_owner_only(fd, info.st_uid)
            os.ftruncate(fd, 0)
    except BaseException:
        if is_new and os.fstat(fd).st_size == 0:
            os.unlink(os.path.realpath(path))
        os.close(fd)
        raise
    return fd


def _real_file(path: Path) -> Path:
    # realpath sigue enlaces de otro usuario que el sistema prohibe abrir en carpetas
    # como /tmp, e inventa un nombre si /dev/fd/N ya no tiene. samefile no se deja.
    if not os.path.islink(path):
        return path
    target = Path(os.path.realpath(path))
    if not os.path.samefile(path, target):
        raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), str(path))
    return target


def _replace_file(target: Path, content: str) -> None:
    # mkstemp lo crea con 0600. En la misma carpeta, os.replace es atomico.
    fd, temporary = tempfile.mkstemp(prefix=".aegisq-", dir=target.parent)
    try:
        with open(fd, "w", encoding="utf-8") as file:
            if os.name == "posix" and os.path.exists(target):
                info = os.stat(target)
                if info.st_uid != os.geteuid():
                    # Si no, root dejaria al dueno sin acceso a su llave.
                    os.fchown(fd, info.st_uid, info.st_gid)
            file.write(content)
            file.flush()
            os.fsync(fd)
        if Path(temporary).read_text(encoding="utf-8") != content:
            raise OSError(errno.EIO, "the new key file was not written correctly")
        os.replace(temporary, target)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(temporary)
        raise


# La carpeta o la unidad no dejan sustituir, o el archivo esta montado aparte.
# Falta de espacio no esta aqui: escribir encima perderia la llave anterior.
_CANNOT_REPLACE = (
    errno.EACCES,
    errno.EPERM,
    errno.EROFS,
    errno.EBUSY,
    errno.ENOENT,
    errno.ENOTDIR,
    errno.ENAMETOOLONG,
    errno.EINVAL,
    errno.ENOSYS,
    errno.ENOTSUP,
    errno.EXDEV,
)


def save_secret_key(
    keypair: KeyPair,
    path: str | Path,
    *,
    password: bytes,
) -> None:
    """Cifra y guarda la llave privada en disco en formato PEM ENCRYPTED.

    La llave **NUNCA** se escribe en texto plano: se cifra con
    AES-256-GCM y una clave derivada de ``password`` con Argon2id. Las versiones
    hasta 1.8 no abren las llaves guardadas desde 1.9.

    Si el archivo ya existe, lo sustituye sin avisar. Desde 1.9.1, la llave nueva se
    escribe al lado, se comprueba y ocupa su lugar de una vez: si algo falla, la
    anterior queda como estaba. Si no se puede sustituir, porque la carpeta no deja
    crear archivos, esta montado aparte o en Windows otro programa lo tiene abierto,
    escribe encima: un corte o un disco lleno en ese momento puede perder la anterior.

    Desde 1.8, en Linux y macOS solo su dueno puede leerlo y escribirlo
    (``0600``). En unidades sin permisos, como FAT o exFAT, decide como esta
    montada la unidad. En Windows los permisos son los de la carpeta.

    Args:
        keypair: El ``KeyPair`` del cual exportar la llave privada.
        path: Ruta del archivo destino. Se recomienda extension ``.key``.
        password: Contrasena para derivar la clave de cifrado. No puede estar vacia.

    Raises:
        InvalidParameterError: Si ``password`` esta vacia. Hasta 1.9 se aceptaba.
        RngError: Si el CSPRNG del OS no esta disponible.
        MemoryError: Si no hay memoria para Argon2id (64 MiB).
        OSError: Si no se puede escribir el archivo o corregir sus permisos.
    """
    _write_secret(Path(path), keypair.export_secret_key_pem(password))


def _write_secret(path: Path, content: str) -> None:
    # Sustituir no pide permiso de escritura sobre el archivo: uno de solo lectura
    # se rechaza abajo. Un dispositivo no se sustituye. Uno vacio no tiene llave que
    # perder, y quien ya lo abrio (NamedTemporaryFile) espera leer ahi la nueva.
    replaceable = (
        os.path.isfile(path) and os.path.getsize(path) > 0 and os.access(path, os.W_OK)
    )
    if replaceable or not os.path.lexists(path):
        try:
            _replace_file(_real_file(path), content)
            return
        except OSError as error:
            if error.errno not in _CANNOT_REPLACE:
                raise
    opener = _open_owner_only if os.name == "posix" else None
    with open(path, "w", encoding="utf-8", opener=opener) as file:
        file.write(content)


def load_secret_key(
    path: str | Path,
    *,
    password: bytes,
) -> bytes:
    """Descifra y carga la llave privada desde disco.

    Abre las llaves de esta version y de todas las anteriores.

    Args:
        path: Ruta del archivo PEM ENCRYPTED.
        password: Contrasena usada al guardar.

    Returns:
        bytes: La llave secreta lista para pasar a
               ``MlKem.decapsulate()`` o ``AegisCipher.decrypt()``.

    Raises:
        DecryptionError: Si la contrasena es incorrecta o el archivo esta corrupto.
        KeySerializationError: Si el PEM/Base64/magic son invalidos.
        InvalidParameterError: Si la llave ya estaba danada al guardarla. Solo se
            detectan danos en su parte publica o en el hash de esta.
        MemoryError: Si no hay memoria para Argon2id.
        OSError: Si no se puede leer el archivo.
    """
    text = Path(path).read_text(encoding="utf-8")
    sk_bytes, _ = load_secret_key_pem(text, password)
    return sk_bytes


def change_secret_key_password(
    path: str | Path,
    *,
    password: bytes,
    new_password: bytes,
) -> None:
    """Cambia la contrasena de una llave privada guardada en disco.

    Tambien pasa al formato actual una llave guardada con 1.8 o antes; para
    conservar la contrasena, usa la misma en los dos argumentos. La llave es la
    misma: las copias que ya existan del archivo se siguen abriendo con la
    contrasena anterior. La llave descifrada no pasa a Python.

    El archivo nuevo se escribe al lado, se comprueba y sustituye al anterior de
    una vez. Si algo falla, el anterior queda como estaba. En Linux y macOS, solo
    su dueno puede leerlo y escribirlo (``0600``). Si ``path`` es un enlace
    simbolico, se sustituye el archivo al que apunta.

    Args:
        path: Ruta del archivo PEM ENCRYPTED.
        password: Contrasena actual.
        new_password: Contrasena nueva. No puede estar vacia.

    Raises:
        DecryptionError: Si la contrasena es incorrecta o el archivo esta corrupto.
        KeySerializationError: Si el PEM/Base64/magic son invalidos.
        InvalidParameterError: Si ``new_password`` esta vacia o la llave ya estaba
            danada al guardarla.
        RngError: Si el CSPRNG del OS no esta disponible.
        MemoryError: Si no hay memoria para Argon2id (64 MiB).
        OSError: Si no se puede leer o sustituir el archivo.
    """
    target = _real_file(Path(path))
    content = change_secret_key_password_pem(
        target.read_text(encoding="utf-8"), password, new_password
    )
    _replace_file(target, content)


def save_signing_key(
    signing_key: SigningKey,
    path: str | Path,
    *,
    password: bytes,
) -> None:
    """Cifra y guarda una llave de firma en disco.

    Se cifra, se escribe y sustituye a la anterior como en ``save_secret_key``.

    Args:
        signing_key: La llave que se guarda.
        path: Ruta del archivo destino.
        password: Contrasena para derivar la clave de cifrado. No puede estar vacia.

    Raises:
        InvalidParameterError: Si ``password`` esta vacia.
        RngError: Si el CSPRNG del OS no esta disponible.
        MemoryError: Si no hay memoria para Argon2id (64 MiB).
        OSError: Si no se puede escribir el archivo o corregir sus permisos.
    """
    _write_secret(Path(path), signing_key.to_encrypted_pem(password))


def load_signing_key(path: str | Path, *, password: bytes) -> SigningKey:
    """Descifra y carga una llave de firma desde disco.

    Args:
        path: Ruta del archivo.
        password: Contrasena usada al guardar.

    Returns:
        SigningKey: La llave lista para firmar.

    Raises:
        DecryptionError: Si la contrasena es incorrecta o el archivo esta corrupto.
        KeySerializationError: Si el archivo no es una llave de firma.
        MemoryError: Si no hay memoria para Argon2id.
        OSError: Si no se puede leer el archivo.
    """
    text = Path(path).read_text(encoding="utf-8")
    return SigningKey.from_encrypted_pem(text, password)


def save_verifying_key(verifying_key: VerifyingKey, path: str | Path) -> None:
    """Guarda en disco la llave publica que comprueba firmas.

    Args:
        verifying_key: La llave que se guarda.
        path: Ruta del archivo destino. Si ya existe, se sustituye.

    Raises:
        OSError: Si no se puede escribir el archivo.
    """
    Path(path).write_text(verifying_key.to_pem(), encoding="utf-8")


def load_verifying_key(path: str | Path) -> VerifyingKey:
    """Carga desde disco una llave publica que comprueba firmas.

    Args:
        path: Ruta del archivo.

    Returns:
        VerifyingKey: La llave, con el nivel que corresponde a su tamano.

    Raises:
        KeySerializationError: Si el archivo no es una llave publica ML-DSA.
        InvalidParameterError: Si el tamano no es el de ningun nivel.
        OSError: Si no se puede leer el archivo.
    """
    return VerifyingKey.from_pem(Path(path).read_text(encoding="utf-8"))


def public_key_to_pem(keypair: KeyPair) -> str:
    """Convierte la llave publica de un ``KeyPair`` a formato PEM-like ML-KEM.

    Equivalente a ``keypair.public_key_pem()``, expuesto aqui para
    conveniencia de import.
    """
    return keypair.public_key_pem()


def public_key_to_json(keypair: KeyPair) -> str:
    """Convierte la llave publica de un ``KeyPair`` a formato JSON.

    Equivalente a ``keypair.public_key_json()``, expuesto aqui para
    conveniencia de import.
    """
    return keypair.public_key_json()


def secret_key_to_pem(keypair: KeyPair, *, password: bytes) -> str:
    """Exporta la llave privada cifrada como string PEM ENCRYPTED.

    Equivalente a ``keypair.export_secret_key_pem(password)``, expuesto
    aqui para conveniencia de import.
    """
    return keypair.export_secret_key_pem(password)
