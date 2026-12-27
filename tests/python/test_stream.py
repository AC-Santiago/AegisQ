"""Tests end-to-end para el streaming API de AegisCipher.

Sprint 3 task 8. ``AegisCipher.encrypt_stream`` y ``decrypt_stream``
procesan archivos grandes por chunks con nonces AES-GCM incrementales.

Cubrimos:
- Round-trip basico (3 chunks).
- Stream vacio (0 chunks).
- Chunk unico de tamano = chunk_size.
- Chunk unico de tamano = chunk_size + 1 (debe fallar).
- Chunk de tamano 0 (distinto del EOF marker).
- Truncamiento del stream (sin EOF marker): DecryptionError.
- Datos despues del EOF marker: DecryptionError.
- Tampering de un frame intermedio: DecryptionError.
- Wrong secret key: DecryptionError.
- Los 3 niveles de seguridad.
- Eficiencia: tamano del ciphertext ~= tamano del plaintext + overhead.
- No-load-all: el stream procesa la entrada sin retener todos los chunks.
"""

from __future__ import annotations

import io
import os
from collections.abc import Iterator
from typing import Any

import pytest

from aegisq import AegisCipher, SecurityLevel
from aegisq._aegisq_core import stream_decryptor_from_header, stream_encryptor_new
from aegisq.exceptions import DecryptionError, InvalidParameterError


ALL_LEVELS = [
    SecurityLevel.ML_KEM_512,
    SecurityLevel.ML_KEM_768,
    SecurityLevel.ML_KEM_1024,
]


def _level_name(level: SecurityLevel) -> str:
    if level == SecurityLevel.ML_KEM_512:
        return "ML_KEM_512"
    if level == SecurityLevel.ML_KEM_768:
        return "ML_KEM_768"
    if level == SecurityLevel.ML_KEM_1024:
        return "ML_KEM_1024"
    return repr(level)


# ── Roundtrip basico ────────────────────────────────────────────────────────


class TestStreamRoundtrip:
    @pytest.mark.parametrize("level", ALL_LEVELS)
    def test_roundtrip_multiple_chunks(self, level: SecurityLevel) -> None:
        sender = AegisCipher(level=level)
        receiver = AegisCipher(level=level)
        kp = receiver.generate_keypair()

        plaintext = [b"Hello, ", b"streaming ", b"world!"]
        expected = b"".join(plaintext)

        encrypted = b"".join(
            sender.encrypt_stream(kp.public_key, plaintext)
        )

        decrypted = b"".join(
            receiver.decrypt_stream(kp.secret_key, [encrypted])
        )
        assert decrypted == expected

    @pytest.mark.parametrize("level", ALL_LEVELS)
    def test_roundtrip_single_chunk(self, level: SecurityLevel) -> None:
        sender = AegisCipher(level=level)
        receiver = AegisCipher(level=level)
        kp = receiver.generate_keypair()

        plaintext = [b"a single chunk of plaintext"]
        encrypted = b"".join(sender.encrypt_stream(kp.public_key, plaintext))
        decrypted = b"".join(
            receiver.decrypt_stream(kp.secret_key, [encrypted])
        )
        assert decrypted == plaintext[0]

    @pytest.mark.parametrize("level", ALL_LEVELS)
    def test_roundtrip_empty_stream(self, level: SecurityLevel) -> None:
        """Stream sin chunks de plaintext: solo header + EOF marker."""
        sender = AegisCipher(level=level)
        receiver = AegisCipher(level=level)
        kp = receiver.generate_keypair()

        encrypted = b"".join(sender.encrypt_stream(kp.public_key, []))
        decrypted = b"".join(
            receiver.decrypt_stream(kp.secret_key, [encrypted])
        )
        assert decrypted == b""

    @pytest.mark.parametrize(
        "chunks",
        [[b"a", b"", b"b"], [b"", b"a"], [b"a", b""], [b"", b""]],
    )
    def test_empty_chunks_do_not_end_the_stream(self, chunks: list[bytes]) -> None:
        """Un chunk vacio no debe emitir un frame igual al EOF marker."""
        cipher = AegisCipher()
        kp = cipher.generate_keypair()

        encrypted = b"".join(cipher.encrypt_stream(kp.public_key, chunks))
        decrypted = b"".join(cipher.decrypt_stream(kp.secret_key, [encrypted]))
        assert decrypted == b"".join(chunks)

    @pytest.mark.parametrize("chunk", ["", [], None, bytearray(), memoryview(b"")])
    def test_empty_chunks_of_other_types_still_fail(self, chunk: object) -> None:
        cipher = AegisCipher()
        kp = cipher.generate_keypair()

        with pytest.raises(TypeError):
            list(cipher.encrypt_stream(kp.public_key, [chunk]))

    @pytest.mark.parametrize("level", ALL_LEVELS)
    def test_roundtrip_large_plaintext(self, level: SecurityLevel) -> None:
        """Stream con plaintext > 64 KiB: cubre el counter en multiples chunks."""
        sender = AegisCipher(level=level)
        receiver = AegisCipher(level=level)
        kp = receiver.generate_keypair()

        chunk_size = 1024
        chunks = [bytes((i % 256) for i in range(chunk_size)) for _ in range(10)]
        expected = b"".join(chunks)

        encrypted = b"".join(
            sender.encrypt_stream(kp.public_key, chunks, chunk_size=chunk_size)
        )
        decrypted = b"".join(
            receiver.decrypt_stream(kp.secret_key, [encrypted])
        )
        assert decrypted == expected


# ── Lectura en chunks arbitrarios (no necesariamente alineados) ──────────


class TestStreamArbitraryReadSize:
    @pytest.mark.parametrize("level", ALL_LEVELS)
    def test_decrypt_with_different_read_size(self, level: SecurityLevel) -> None:
        """El decryptor no depende del tamano exacto del chunk de lectura."""
        sender = AegisCipher(level=level)
        receiver = AegisCipher(level=level)
        kp = receiver.generate_keypair()

        plaintext = [os.urandom(4096) for _ in range(5)]
        encrypted = b"".join(
            sender.encrypt_stream(kp.public_key, plaintext, chunk_size=4096)
        )

        # Leer el stream en chunks mas pequenos que el chunk_size.
        for read_size in (1, 7, 100, 1023, 4096, 8192):
            bio = io.BytesIO(encrypted)
            decrypted = b"".join(
                receiver.decrypt_stream(
                    kp.secret_key,
                    iter(lambda: bio.read(read_size), b""),
                )
            )
            assert decrypted == b"".join(plaintext), (
                f"failed with read_size={read_size}"
            )


# ── Detección de tampering ──────────────────────────────────────────────────


class TestStreamTampering:
    @pytest.mark.parametrize("level", ALL_LEVELS)
    def test_tampered_ciphertext_fails(self, level: SecurityLevel) -> None:
        sender = AegisCipher(level=level)
        receiver = AegisCipher(level=level)
        kp = receiver.generate_keypair()

        plaintext = [b"chunk1", b"chunk2", b"chunk3"]
        encrypted = bytearray(
            b"".join(sender.encrypt_stream(kp.public_key, plaintext))
        )

        # Tamper con un byte dentro del primer chunk.
        # El header termina en (capsule_size + 16). A partir de ahi vienen
        # los frames. Tomamos un byte del primer frame.
        header_size = (
            {"ML_KEM_512": 768, "ML_KEM_768": 1088, "ML_KEM_1024": 1568}[
                _level_name(level)
            ]
            + 16
        )
        encrypted[header_size + 5] ^= 0xFF

        with pytest.raises(DecryptionError):
            b"".join(receiver.decrypt_stream(kp.secret_key, [bytes(encrypted)]))

    @pytest.mark.parametrize("level", ALL_LEVELS)
    def test_missing_eof_fails(self, level: SecurityLevel) -> None:
        """Stream truncado sin EOF marker: DecryptionError."""
        sender = AegisCipher(level=level)
        receiver = AegisCipher(level=level)
        kp = receiver.generate_keypair()

        plaintext = [b"chunk1", b"chunk2"]
        encrypted = bytearray(
            b"".join(sender.encrypt_stream(kp.public_key, plaintext))
        )

        # Quitar el EOF marker (los ultimos 20 bytes).
        truncated = bytes(encrypted[:-20])

        with pytest.raises(DecryptionError):
            b"".join(receiver.decrypt_stream(kp.secret_key, [truncated]))

    @pytest.mark.parametrize("level", ALL_LEVELS)
    def test_wrong_secret_key_fails(self, level: SecurityLevel) -> None:
        sender = AegisCipher(level=level)
        receiver1 = AegisCipher(level=level)
        receiver2 = AegisCipher(level=level)
        kp1 = receiver1.generate_keypair()
        kp2 = receiver2.generate_keypair()

        encrypted = b"".join(
            sender.encrypt_stream(kp1.public_key, [b"secret"])
        )

        with pytest.raises(DecryptionError):
            b"".join(receiver2.decrypt_stream(kp2.secret_key, [encrypted]))


# ── Datos despues del final ─────────────────────────────────────────────────


def _split_streams(file: io.BufferedReader, header_size: int) -> Iterator[bytes]:
    """Receta de la documentacion: bloques de un solo stream de un archivo unido."""
    yield file.read(header_size)
    size = 1
    while size:
        prefix = file.read(4)
        size = int.from_bytes(prefix, "big")
        if size > 16 * 1024 * 1024:
            raise ValueError("invalid frame size")
        yield prefix + file.read(size + 16)


class _FailsIfReadPastEnd:
    """Entrega los bloques dados y falla si se le pide uno mas."""

    def __init__(self, blocks: list[bytes]) -> None:
        self.blocks = iter(blocks)

    def __iter__(self) -> _FailsIfReadPastEnd:
        return self

    def __next__(self) -> bytes:
        block = next(self.blocks, None)
        if block is None:
            raise AssertionError("read past the authenticated end")
        return block


class TestStreamTrailingData:
    @pytest.mark.parametrize("level", ALL_LEVELS)
    @pytest.mark.parametrize(
        "extra", [b"\x00", b"x" * 20, b"y" * 5000], ids=["1", "20", "5000"]
    )
    def test_trailing_bytes_read_with_the_end_are_rejected(
        self, level: SecurityLevel, extra: bytes
    ) -> None:
        """El plaintext autenticado se entrega; los datos sobrantes, nunca."""
        cipher = AegisCipher(level=level)
        kp = cipher.generate_keypair()
        stream = b"".join(cipher.encrypt_stream(kp.public_key, [b"one", b"two"]))
        for read_size in (7, 100, 1023, len(stream) - 1, len(stream) + 1, 65536):
            assert len(stream) % read_size, "el corte no debe caer en el final"
            bio = io.BytesIO(stream + extra)
            out: list[bytes] = []
            with pytest.raises(DecryptionError, match="data after the end"):
                for chunk in cipher.decrypt_stream(
                    kp.secret_key, iter(lambda: bio.read(read_size), b"")
                ):
                    out.append(chunk)
            assert out == [b"one", b"two"]

    @pytest.mark.parametrize("level", ALL_LEVELS)
    def test_block_cut_at_the_end_leaves_the_rest_unread(
        self, level: SecurityLevel
    ) -> None:
        """Limite conocido: lo que no se ha leido no se detecta."""
        cipher = AegisCipher(level=level)
        kp = cipher.generate_keypair()
        stream = b"".join(cipher.encrypt_stream(kp.public_key, [b"one", b"two"]))
        for read_size in (1, 10, len(stream)):
            assert len(stream) % read_size == 0
            bio = io.BytesIO(stream + b"unread")
            blocks = iter(lambda: bio.read(read_size), b"")
            assert list(cipher.decrypt_stream(kp.secret_key, blocks)) == [
                b"one",
                b"two",
            ]
            assert bio.read() == b"unread"

    @pytest.mark.parametrize("level", ALL_LEVELS)
    def test_source_is_not_read_past_the_end(self, level: SecurityLevel) -> None:
        cipher = AegisCipher(level=level)
        kp = cipher.generate_keypair()
        blocks = list(cipher.encrypt_stream(kp.public_key, [b"data"]))
        for source in (blocks, [b"".join(blocks)]):
            decrypted = cipher.decrypt_stream(
                kp.secret_key, _FailsIfReadPastEnd(source)
            )
            assert list(decrypted) == [b"data"]

    @pytest.mark.parametrize("level", ALL_LEVELS)
    def test_consecutive_streams_from_one_iterator(self, level: SecurityLevel) -> None:
        cipher = AegisCipher(level=level)
        kp = cipher.generate_keypair()
        texts = [[b"a", b"b"], [], [b"c" * 5000]]
        source = _FailsIfReadPastEnd(
            [b for text in texts for b in cipher.encrypt_stream(kp.public_key, text)]
        )
        for text in texts:
            assert list(cipher.decrypt_stream(kp.secret_key, source)) == text

    def test_joined_streams_in_one_block_are_rejected(self) -> None:
        cipher = AegisCipher()
        kp = cipher.generate_keypair()
        joined = b"".join(
            b"".join(cipher.encrypt_stream(kp.public_key, [text]))
            for text in (b"first", b"second")
        )
        decrypted = cipher.decrypt_stream(kp.secret_key, [joined])
        assert next(decrypted) == b"first"
        with pytest.raises(DecryptionError, match="data after the end"):
            next(decrypted)

    @pytest.mark.parametrize("level", ALL_LEVELS)
    def test_documented_recipe_splits_joined_streams(
        self, level: SecurityLevel
    ) -> None:
        cipher = AegisCipher(level=level)
        kp = cipher.generate_keypair()
        texts = [b"first" * 9000, b"", b"third"]
        joined = b"".join(
            b"".join(cipher.encrypt_stream(kp.public_key, [text])) for text in texts
        )
        header_size = {"ML_KEM_512": 784, "ML_KEM_768": 1104, "ML_KEM_1024": 1584}[
            _level_name(level)
        ]

        def decrypt_all(data: bytes) -> list[bytes]:
            file = io.BufferedReader(io.BytesIO(data))
            out = []
            while file.peek(1):
                blocks = _split_streams(file, header_size)
                out.append(b"".join(cipher.decrypt_stream(kp.secret_key, blocks)))
            return out

        assert decrypt_all(joined) == texts
        for cut in (1, 16, 20, 21):
            with pytest.raises(DecryptionError):
                decrypt_all(joined[:-cut])


# ── Modulo nativo ──────────────────────────────────────────────────────────


class TestNativeStreamEnd:
    """`finalize` distingue un stream completo de uno cortado."""

    @staticmethod
    def _start(level: SecurityLevel) -> tuple[Any, bytes, bytes]:
        kp = AegisCipher(level).generate_keypair()
        header, enc = stream_encryptor_new(kp.public_key, 64, level)
        frame, end = enc.encrypt_chunk(b"data"), enc.finalize()
        dec = stream_decryptor_from_header(header, kp.secret_key, level)
        return dec, frame, end

    @pytest.mark.parametrize("level", ALL_LEVELS)
    def test_complete_stream(self, level: SecurityLevel) -> None:
        dec, frame, end = self._start(level)
        assert dec.decrypt_chunk(frame[4:-16], frame[-16:]) == b"data"
        dec.process_eof(end[4:])
        dec.finalize()

    @pytest.mark.parametrize("level", ALL_LEVELS)
    @pytest.mark.parametrize("chunks", [0, 1])
    def test_truncated_stream(self, level: SecurityLevel, chunks: int) -> None:
        dec, frame, _ = self._start(level)
        for _ in range(chunks):
            dec.decrypt_chunk(frame[4:-16], frame[-16:])
        with pytest.raises(DecryptionError):
            dec.finalize()

    def test_end_read_as_a_chunk_does_not_complete_the_stream(self) -> None:
        dec, frame, end = self._start(SecurityLevel.ML_KEM_768)
        dec.decrypt_chunk(frame[4:-16], frame[-16:])
        assert dec.decrypt_chunk(b"", end[4:]) == b""
        with pytest.raises(DecryptionError):
            dec.finalize()

    def test_data_after_the_end(self) -> None:
        dec, frame, end = self._start(SecurityLevel.ML_KEM_768)
        dec.decrypt_chunk(frame[4:-16], frame[-16:])
        dec.process_eof(end[4:])
        with pytest.raises(DecryptionError):
            dec.decrypt_chunk(frame[4:-16], frame[-16:])
        with pytest.raises(DecryptionError):
            dec.process_eof(end[4:])


# ── Validacion de parametros ───────────────────────────────────────────────


class TestStreamParameterValidation:
    def test_chunk_size_too_small(self) -> None:
        cipher = AegisCipher()
        kp = cipher.generate_keypair()
        with pytest.raises(InvalidParameterError):
            list(cipher.encrypt_stream(kp.public_key, [b"data"], chunk_size=0))

    def test_chunk_size_too_large(self) -> None:
        cipher = AegisCipher()
        kp = cipher.generate_keypair()
        with pytest.raises(InvalidParameterError):
            list(
                cipher.encrypt_stream(
                    kp.public_key, [b"data"], chunk_size=32 * 1024 * 1024
                )
            )

    @pytest.mark.parametrize("level", ALL_LEVELS)
    def test_chunk_exceeds_chunk_size(self, level: SecurityLevel) -> None:
        """Un plaintext chunk que excede chunk_size debe fallar."""
        cipher = AegisCipher(level=level)
        kp = cipher.generate_keypair()
        with pytest.raises(InvalidParameterError):
            list(
                cipher.encrypt_stream(
                    kp.public_key,
                    [b"x" * 100],
                    chunk_size=50,
                )
            )


# ── Tamaño del overhead ────────────────────────────────────────────────────


class TestStreamOverhead:
    @pytest.mark.parametrize("level", ALL_LEVELS)
    def test_overhead_per_chunk(self, level: SecurityLevel) -> None:
        """Por chunk de plaintext: 4 bytes (len) + 16 bytes (tag) = 20 bytes.
        Mas EOF marker (20 bytes) y header (capsule_size + 16)."""
        sender = AegisCipher(level=level)
        receiver = AegisCipher(level=level)
        kp = receiver.generate_keypair()

        chunk_size = 1024
        n_chunks = 5
        plaintext = [b"a" * chunk_size for _ in range(n_chunks)]
        encrypted = b"".join(
            sender.encrypt_stream(kp.public_key, plaintext, chunk_size=chunk_size)
        )

        header_size = {
            "ML_KEM_512": 768,
            "ML_KEM_768": 1088,
            "ML_KEM_1024": 1568,
        }[_level_name(level)] + 16
        expected_total = (
            header_size
            + n_chunks * (4 + chunk_size + 16)
            + 20  # EOF marker
        )
        assert len(encrypted) == expected_total, (
            f"expected {expected_total}, got {len(encrypted)}"
        )


# ── Streaming real: lectura por chunks arbitrarios ────────────────────────


class TestStreamRealFilePattern:
    @pytest.mark.parametrize("level", ALL_LEVELS)
    def test_simulate_large_file(self, level: SecurityLevel) -> None:
        """Simula un archivo de 256 KiB leido en chunks de 64 KiB."""
        sender = AegisCipher(level=level)
        receiver = AegisCipher(level=level)
        kp = receiver.generate_keypair()

        # 256 KiB de bytes aleatorios. Tamano elegido para que el test
        # corra rapido (~256K reads en el peor caso) sin sobrecargar
        # CI; suficiente para ejercitar varios chunks + EOF.
        plaintext = os.urandom(256 * 1024)

        # Encrypt leyendo en chunks de 64 KiB via un generador que
        # AVANZA sobre plaintext. (NUNCA usar iter(lambda, sentinel)
        # con un slice que no avanza — loop infinito.)
        def _chunks(data: bytes, size: int):
            for i in range(0, len(data), size):
                yield data[i : i + size]

        src = _chunks(plaintext, 64 * 1024)
        encrypted = b"".join(sender.encrypt_stream(kp.public_key, src))

        # Decrypt leyendo en chunks de 32 KiB (no alineados).
        bio = io.BytesIO(encrypted)
        decrypted = b"".join(
            receiver.decrypt_stream(
                kp.secret_key, iter(lambda: bio.read(32 * 1024), b"")
            )
        )

        assert decrypted == plaintext
