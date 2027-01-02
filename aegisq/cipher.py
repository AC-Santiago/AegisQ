"""Clase AegisCipher — API de alto nivel para cifrado hibrido post-cuantico.

Esta es la clase principal que los usuarios finales deben usar.
Abstrae todo el flujo KEM-DEM (ML-KEM + AES-256-GCM) en una interfaz
simple de ``encrypt()`` / ``decrypt()``.

Ejemplo::

    from aegisq import AegisCipher, SecurityLevel

    # Receptor genera su keypair
    cipher_bob = AegisCipher(level=SecurityLevel.ML_KEM_768)
    keypair = cipher_bob.generate_keypair()

    # Emisor cifra con la clave publica del receptor
    cipher_alice = AegisCipher(level=SecurityLevel.ML_KEM_768)
    package = cipher_alice.encrypt(
        plaintext=b"Datos secretos",
        recipient_public_key=keypair.public_key,
    )

    # Receptor descifra
    plaintext = cipher_bob.decrypt(
        encrypted_package=package,
        secret_key=keypair.secret_key,
    )

Streaming para archivos grandes::

    with open("video.mp4", "rb") as f:
        src = iter(lambda: f.read(65536), b"")
        with open("video.aegisq", "wb") as out:
            for ct_chunk in cipher.encrypt_stream(pk, src):
                out.write(ct_chunk)

Como **context manager**::

    with AegisCipher(level=SecurityLevel.ML_KEM_768) as cipher:
        kp = cipher.generate_keypair()
        pkg = cipher.encrypt(b"hola", kp.public_key)

Rust zeroiza sus buffers con secretos al liberarlos y limpia la pila despues de cada
operacion. Las copias ``bytes`` que recibe Python no se pueden limpiar.
"""

from __future__ import annotations

import asyncio
import struct
from collections.abc import Iterable, Iterator
from typing import Self

from aegisq._aegisq_core import (
    KeyPair,
    SecurityLevel,
    SigningKey,
    VerifyingKey,
    decrypt_hybrid,
    encrypt_hybrid,
    generate_keypair,
    stream_decryptor_from_header,
    stream_encryptor_new,
)
from aegisq._aegisq_core import decrypt_verified as _decrypt_verified
from aegisq._aegisq_core import encrypt_signed as _encrypt_signed
from aegisq.exceptions import DecryptionError, InvalidParameterError

# Repite los tamanos del core para no exponer su implementacion. No es un dict porque
# SecurityLevel (PyO3) no es hashable.


def _capsule_size(level: SecurityLevel) -> int:
    if level == SecurityLevel.ML_KEM_512:
        return 768
    if level == SecurityLevel.ML_KEM_768:
        return 1088
    if level == SecurityLevel.ML_KEM_1024:
        return 1568
    raise ValueError(f"unknown SecurityLevel: {level!r}")


def _stream_chunk_size_dec(dec: object) -> int:
    return int(dec.chunk_size())


def _frame_iter(
    iterator: Iterator[bytes],
    buffer: bytearray,
    header_size: int,
    chunk_size: int,
) -> Iterator[tuple[int, bytes, bytes]]:
    """Termina cuando el iterador se agota; el caller comprueba el EOF marker (length == 0)."""
    while True:
        while len(buffer) < 4:
            try:
                buffer.extend(next(iterator))
            except StopIteration:
                return

        length = struct.unpack(">I", bytes(buffer[:4]))[0]
        if length > chunk_size:
            raise DecryptionError(
                f"frame length {length} exceeds chunk_size {chunk_size}"
            )
        needed = 4 + length + 16
        while len(buffer) < needed:
            try:
                buffer.extend(next(iterator))
            except StopIteration as err:
                raise DecryptionError(
                    f"frame truncated: expected {needed} bytes, got {len(buffer)}"
                ) from err

        frame = bytes(buffer[:needed])
        del buffer[:needed]

        ciphertext = frame[4 : 4 + length]
        tag = frame[4 + length : 4 + length + 16]
        yield (length, ciphertext, tag)


class AegisCipher:
    """Motor de cifrado hibrido post-cuantico (ML-KEM + AES-256-GCM).

    Args:
        level: Nivel de seguridad ML-KEM. Por defecto ``SecurityLevel.ML_KEM_768``.

    Como **context manager**, el ``with`` solo marca la sesion como activa: no borra
    claves ni cierra el objeto.
    """

    def __init__(self, level: SecurityLevel = SecurityLevel.ML_KEM_768) -> None:
        self._level = level
        self._entered: bool = False

    @property
    def level(self) -> SecurityLevel:
        """Nivel de seguridad configurado."""
        return self._level

    def generate_keypair(self) -> KeyPair:
        """Genera un par de claves ML-KEM para este nivel de seguridad.

        Returns:
            KeyPair con ``public_key`` y ``secret_key`` como ``bytes``.

        Raises:
            RngError: Si el CSPRNG del sistema operativo no esta disponible.
        """
        return generate_keypair(self._level)

    def encrypt(
        self,
        plaintext: bytes,
        recipient_public_key: bytes,
    ) -> bytes:
        """Cifra datos usando el esquema hibrido ML-KEM + AES-256-GCM.

        Flujo interno:
            1. ML-KEM.Encaps genera capsule + shared_secret
            2. AES-256-GCM cifra plaintext con shared_secret como clave
            3. Ensambla el Transit Package

        Args:
            plaintext: Datos a cifrar. Pueden estar vacios.
            recipient_public_key: Clave publica ML-KEM del receptor.

        Returns:
            Transit Package como ``bytes``:
            ``[ML-KEM Capsule | AES Nonce (12B) | Auth Tag (16B) | Ciphertext]``

        Raises:
            InvalidParameterError: Si la clave publica tiene tamano incorrecto
                o un coeficiente fuera de rango, o si ``plaintext`` supera los
                2^36 - 32 bytes.
            RngError: Si el CSPRNG del OS no esta disponible.
        """
        return bytes(encrypt_hybrid(recipient_public_key, plaintext, self._level))

    def decrypt(
        self,
        encrypted_package: bytes,
        secret_key: bytes,
    ) -> bytes:
        """Descifra un Transit Package usando la clave secreta.

        Args:
            encrypted_package: Transit Package completo recibido.
            secret_key: Clave secreta ML-KEM propia.

        Returns:
            Plaintext original como ``bytes``.

        Raises:
            DecryptionError: Si el Auth Tag de AES-GCM es invalido
                (payload manipulado o clave incorrecta).
            InvalidParameterError: Si el paquete tiene tamano incorrecto o la
                clave secreta no es valida o esta danada.
        """
        return bytes(decrypt_hybrid(encrypted_package, secret_key, self._level))

    def encrypt_signed(
        self,
        plaintext: bytes,
        recipient_public_key: bytes,
        signing_key: SigningKey,
    ) -> bytes:
        """Firma los datos y cifra la firma con ellos.

        Solo el receptor ve la firma, y solo vale para el. Se abre con
        ``decrypt_verified``; ``decrypt`` y las versiones hasta 1.11 no lo abren. No
        detecta un paquete enviado otra vez: pon una fecha o un numero en el mensaje.

        Args:
            plaintext: Datos a cifrar. Pueden estar vacios.
            recipient_public_key: Clave publica ML-KEM del receptor.
            signing_key: Clave de firma del remitente.

        Returns:
            Transit Package como ``bytes``, con el tamano de una firma de mas.

        Raises:
            InvalidParameterError: Los mismos casos que ``encrypt``.
            RngError: Si el CSPRNG del OS no esta disponible.
        """
        return _encrypt_signed(
            recipient_public_key, plaintext, self._level, signing_key
        )

    def decrypt_verified(
        self,
        encrypted_package: bytes,
        secret_key: bytes,
        verifying_key: VerifyingKey,
    ) -> bytes:
        """Descifra un paquete de ``encrypt_signed`` y comprueba quien lo envio.

        Args:
            encrypted_package: Transit Package completo recibido.
            secret_key: Clave secreta ML-KEM propia.
            verifying_key: Clave publica del remitente esperado, recibida por un canal
                de confianza.

        Returns:
            Plaintext original como ``bytes``.

        Raises:
            SignatureError: Si no lo firmo el dueno de ``verifying_key`` para esta clave.
            DecryptionError: Si el paquete fue alterado, es para otra clave o no esta
                firmado.
            InvalidParameterError: Los mismos casos que ``decrypt``.
        """
        return _decrypt_verified(
            encrypted_package, secret_key, self._level, verifying_key
        )

    def encrypt_stream(
        self,
        recipient_public_key: bytes,
        plaintext_chunks: Iterable[bytes],
        chunk_size: int = 65536,
    ) -> Iterator[bytes]:
        """Cifra un iterable de plaintext chunks, yieldando ciphertext chunks.

        Formato del Transit Package (modo stream):

        * Header: ``[KEM capsule | base_nonce (12B) | chunk_size (4B BE u32)]``
        * Cada frame: ``[len (4B BE u32) | ciphertext (len B) | tag (16B)]``
        * EOF marker: ``[len = 0 | tag (16B sobre plaintext vacio)]``

        El nonce AES-GCM del chunk ``i`` deriva de
        ``i.to_be_bytes() || base_nonce[4..12]``. El AAD es
        ``i.to_be_bytes()`` (4 bytes).

        Args:
            recipient_public_key: clave publica ML-KEM del receptor.
            plaintext_chunks: iterable que produce plaintext chunks. El
                caller controla el chunking (recomendado: 64 KiB). Los
                chunks vacios se omiten.
            chunk_size: tamano maximo del ciphertext por chunk (1..=16 MiB).
                Default 64 KiB.

        Yields:
            Iterador de bytes. La primera chunk yielded es el header; las
            siguientes son frames; la ultima es el EOF marker.

        Ejemplo::

            with open("video.mp4", "rb") as f:
                src = iter(lambda: f.read(65536), b"")
                with open("video.aegisq", "wb") as out:
                    for ct in cipher.encrypt_stream(pk, src):
                        out.write(ct)

        Raises:
            InvalidParameterError: Si un plaintext chunk excede ``chunk_size``
                o si la clave publica no es valida.
            RngError: Si el CSPRNG del OS no esta disponible.
        """
        if chunk_size < 1 or chunk_size > 16 * 1024 * 1024:
            raise InvalidParameterError(
                f"chunk_size must be 1..=16 MiB, got {chunk_size}"
            )

        header, enc = stream_encryptor_new(
            recipient_public_key, chunk_size, self._level
        )
        yield bytes(header)

        for chunk in plaintext_chunks:
            # Un frame de longitud 0 es el EOF marker: cifrar un chunk vacio
            # cortaria el stream y se perderia el resto al descifrar.
            if isinstance(chunk, bytes) and not chunk:
                continue
            yield bytes(enc.encrypt_chunk(chunk))

        yield bytes(enc.finalize())

    def decrypt_stream(
        self,
        secret_key: bytes,
        ciphertext_chunks: Iterable[bytes],
    ) -> Iterator[bytes]:
        """Descifra un iterable de ciphertext chunks, yieldando plaintext.

        El primer chunk del iterable debe ser el header
        ``[capsule | base_nonce | chunk_size]``. Los siguientes son
        frames ``[len | ciphertext | tag]``. El EOF marker (len=0)
        debe estar presente al final; su ausencia levanta
        ``DecryptionError``.

        No se pide ningun bloque despues del EOF marker. Los datos sobrantes
        se detectan solo si llegaron en el mismo bloque que el final. Si el
        corte entre bloques cae justo en el final, la iteracion termina sin
        error y el resto queda sin leer. Para exigir que un archivo contenga
        un solo stream, comprueba al terminar que ``file.read(1)`` este vacio.

        Args:
            secret_key: clave secreta ML-KEM del receptor.
            ciphertext_chunks: iterable que produce ciphertext chunks.
                El caller controla el chunking (puede leer bloques
                arbitrarios; la API reensambla los frames).

        Yields:
            Iterador de plaintext chunks.

        Raises:
            DecryptionError: Si un tag AES-GCM no verifica, si el EOF
                marker falta o es invalido, o si hay datos despues de el
                en el mismo bloque.
            InvalidParameterError: Si el header esta malformado o la
                clave secreta no es valida o esta danada.
        """
        iterator = iter(ciphertext_chunks)

        try:
            first = next(iterator)
        except StopIteration as err:
            raise DecryptionError("empty stream") from err

        # El primer bloque recibido puede ser mas corto que el header.
        level_capsule = _capsule_size(self._level)
        header_size = level_capsule + 12 + 4
        buffer = bytearray(first)
        while len(buffer) < header_size:
            try:
                buffer.extend(next(iterator))
            except StopIteration as err:
                raise DecryptionError(
                    "stream header truncated: expected "
                    f"{header_size} bytes, got {len(buffer)}"
                ) from err

        header_bytes = bytes(buffer[:header_size])
        leftover = bytes(buffer[header_size:])

        dec = stream_decryptor_from_header(header_bytes, secret_key, self._level)

        chunk_size = _stream_chunk_size_dec(dec)
        eof_seen = False

        frame_buffer = bytearray(leftover)
        frames = _frame_iter(iterator, frame_buffer, header_size, chunk_size)

        for frame in frames:
            length, ciphertext, tag = frame
            if length == 0:
                dec.process_eof(tag)
                eof_seen = True
                break
            yield bytes(dec.decrypt_chunk(ciphertext, tag))

        if not eof_seen:
            raise DecryptionError("stream ended without EOF marker")
        # Solo se mira lo ya leido: pedir otro bloque consumiria el siguiente
        # stream del iterador o esperaria en una conexion abierta.
        if frame_buffer:
            raise DecryptionError("data after the end of the stream")

    def __repr__(self) -> str:
        state = "active" if self._entered else "inactive"
        return f"AegisCipher(level={self._level!r}, {state})"

    def __enter__(self) -> Self:
        """Marca la sesion como activa y devuelve ``self``."""
        self._entered = True
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> bool:
        """Marca la sesion como inactiva. No suprime excepciones."""
        self._entered = False
        return False

    async def encrypt_async(
        self,
        plaintext: bytes,
        recipient_public_key: bytes,
    ) -> bytes:
        """Cifra datos de forma asincrona usando el esquema hibrido.

        Se ejecuta en un ThreadPoolExecutor, sin bloquear el event loop.

        Args:
            plaintext: Datos a cifrar. Pueden estar vacios.
            recipient_public_key: Clave publica ML-KEM del receptor.

        Returns:
            Transit Package como ``bytes``:
            ``[ML-KEM Capsule | AES Nonce (12B) | Auth Tag (16B) | Ciphertext]``

        Raises:
            InvalidParameterError: Si la clave publica tiene tamano incorrecto
                o un coeficiente fuera de rango, o si ``plaintext`` supera los
                2^36 - 32 bytes.
            RngError: Si el CSPRNG del OS no esta disponible.
        """
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(
            None,
            self.encrypt,
            plaintext,
            recipient_public_key,
        )

    async def decrypt_async(
        self,
        encrypted_package: bytes,
        secret_key: bytes,
    ) -> bytes:
        """Descifra un Transit Package de forma asincrona.

        Se ejecuta en un ThreadPoolExecutor, sin bloquear el event loop.

        Args:
            encrypted_package: Transit Package completo recibido.
            secret_key: Clave secreta ML-KEM propia.

        Returns:
            Plaintext original como ``bytes``.

        Raises:
            DecryptionError: Si el Auth Tag de AES-GCM es invalido
                (payload manipulado o clave incorrecta).
            InvalidParameterError: Si el paquete tiene tamano incorrecto o la
                clave secreta no es valida o esta danada.
        """
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(
            None,
            self.decrypt,
            encrypted_package,
            secret_key,
        )
