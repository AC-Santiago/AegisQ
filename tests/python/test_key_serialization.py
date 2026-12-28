import subprocess
import sys
from pathlib import Path

import pytest

from aegisq import (
    AegisCipher,
    KeySerializationError,
    SecurityLevel,
)
from aegisq._aegisq_core import load_secret_key_raw
from aegisq.exceptions import DecryptionError, InvalidParameterError
from aegisq.keys import (
    load_public_key,
    load_secret_key,
    save_public_key,
    save_secret_key,
    secret_key_to_pem,
)

PEM_PUBLIC_HEADER = "-----BEGIN ML-KEM PUBLIC KEY-----"
PEM_PUBLIC_FOOTER = "-----END ML-KEM PUBLIC KEY-----"
PEM_ENCRYPTED_HEADER = "-----BEGIN ENCRYPTED ML-KEM PRIVATE KEY-----"
PEM_ENCRYPTED_FOOTER = "-----END ENCRYPTED ML-KEM PRIVATE KEY-----"
BLOB_MAGIC = b"AQPK"


def _fresh_keypair(level: SecurityLevel):
    cipher = AegisCipher(level=level)
    return cipher.generate_keypair()


def _level_name(level: SecurityLevel) -> str:
    """SecurityLevel (PyO3) no tiene ``.name`` ni acepta ``int()``."""
    if level == SecurityLevel.ML_KEM_512:
        return "ML_KEM_512"
    if level == SecurityLevel.ML_KEM_768:
        return "ML_KEM_768"
    if level == SecurityLevel.ML_KEM_1024:
        return "ML_KEM_1024"
    raise ValueError(f"Unknown SecurityLevel: {level!r}")


class TestPublicKeyPEM:
    @pytest.mark.parametrize(
        "level",
        [
            SecurityLevel.ML_KEM_512,
            SecurityLevel.ML_KEM_768,
            SecurityLevel.ML_KEM_1024,
        ],
    )
    def test_public_key_pem_roundtrip(self, level: SecurityLevel) -> None:
        keypair = _fresh_keypair(level)
        pem = keypair.public_key_pem()

        from aegisq._aegisq_core import load_public_key_pem

        recovered = load_public_key_pem(pem, level)

        assert recovered == keypair.public_key, (
            "PEM roundtrip debe recuperar exactamente los bytes de la pk original"
        )

    def test_public_key_pem_header_footer_format(self) -> None:
        keypair = _fresh_keypair(SecurityLevel.ML_KEM_768)
        pem = keypair.public_key_pem()

        assert pem.startswith(PEM_PUBLIC_HEADER), (
            f"PEM debe empezar con header propietario, got: {pem[:50]!r}"
        )
        assert PEM_PUBLIC_FOOTER in pem, (
            f"PEM debe contener footer propietario, got: ...{pem[-50:]!r}"
        )

    def test_public_key_pem_line_length_64(self) -> None:
        keypair = _fresh_keypair(SecurityLevel.ML_KEM_768)
        pem = keypair.public_key_pem()

        lines = pem.strip().split("\n")
        body_lines = lines[1:-1]
        assert len(body_lines) > 0, "PEM debe tener al menos una linea de body"

        # Solo la ultima linea puede ser mas corta.
        for i, line in enumerate(body_lines[:-1]):
            assert len(line) == 64, (
                f"Linea intermedia #{i} debe tener exactamente 64 chars, "
                f"got {len(line)}: {line!r}"
            )
        last_line = body_lines[-1]
        assert 1 <= len(last_line) <= 64, (
            f"Ultima linea debe tener entre 1 y 64 chars, got {len(last_line)}: {last_line!r}"
        )


class TestPublicKeyJSON:
    def test_public_key_json_roundtrip(self) -> None:
        import json

        keypair = _fresh_keypair(SecurityLevel.ML_KEM_768)
        js_str = keypair.public_key_json()

        parsed = json.loads(js_str)
        assert parsed["algorithm"] == "ML-KEM"
        assert parsed["level"] == "ML_KEM_768"
        assert "public_key" in parsed

        from aegisq._aegisq_core import load_public_key_json

        recovered_pk, recovered_level = load_public_key_json(js_str)
        assert recovered_pk == keypair.public_key
        assert recovered_level == SecurityLevel.ML_KEM_768

    def test_public_key_json_contains_level_field(self) -> None:
        import json

        for level in [
            SecurityLevel.ML_KEM_512,
            SecurityLevel.ML_KEM_768,
            SecurityLevel.ML_KEM_1024,
        ]:
            keypair = _fresh_keypair(level)
            parsed = json.loads(keypair.public_key_json())

            expected_name = _level_name(level)
            assert parsed["level"] == expected_name, (
                f"JSON debe contener level={expected_name!r}, got {parsed['level']!r}"
            )


class TestSecretKeyWrapUnwrap:
    def test_secret_key_wrap_unwrap_roundtrip(self) -> None:
        keypair = _fresh_keypair(SecurityLevel.ML_KEM_768)
        password = b"correct-horse-battery-staple"

        blob = keypair.export_secret_key_raw(password)
        assert isinstance(blob, bytes)
        assert len(blob) > 0

        recovered_sk, recovered_level = load_secret_key_raw(blob, password)
        assert recovered_sk == keypair.secret_key
        assert recovered_level == SecurityLevel.ML_KEM_768

    def test_secret_key_wrong_password_raises_decryption_error(self) -> None:
        keypair = _fresh_keypair(SecurityLevel.ML_KEM_768)
        blob = keypair.export_secret_key_raw(b"correct-password")

        with pytest.raises(DecryptionError):
            load_secret_key_raw(blob, b"WRONG-password")

    def test_empty_password_is_rejected(self, tmp_path: Path) -> None:
        keypair = _fresh_keypair(SecurityLevel.ML_KEM_512)
        path = tmp_path / "private.key"
        for save in (
            lambda: keypair.export_secret_key_raw(b""),
            lambda: keypair.export_secret_key_pem(b""),
            lambda: secret_key_to_pem(keypair, password=b""),
            lambda: save_secret_key(keypair, path, password=b""),
        ):
            with pytest.raises(InvalidParameterError, match="must not be empty"):
                save()
        assert not path.exists()

        path.write_text("previous key")
        with pytest.raises(InvalidParameterError):
            save_secret_key(keypair, path, password=b"")
        assert path.read_text() == "previous key"

    def test_secret_key_pem_header_footer_format(self) -> None:
        keypair = _fresh_keypair(SecurityLevel.ML_KEM_768)
        pem = keypair.export_secret_key_pem(b"pwd")

        assert pem.startswith(PEM_ENCRYPTED_HEADER)
        assert PEM_ENCRYPTED_FOOTER in pem

    def test_secret_key_blob_magic_bytes(self) -> None:
        keypair = _fresh_keypair(SecurityLevel.ML_KEM_768)
        blob = keypair.export_secret_key_raw(b"pwd")

        assert blob[:4] == BLOB_MAGIC, (
            f"Blob debe empezar con magic {BLOB_MAGIC!r}, got {blob[:4]!r}"
        )
        # Version = 2 (byte 4), level_id = 1 para ML_KEM_768 (byte 5)
        assert blob[4] == 2, f"Version debe ser 2, got {blob[4]}"
        assert blob[5] == 1, f"level_id para ML_KEM_768 debe ser 1, got {blob[5]}"

    def test_export_secret_key_never_exposes_raw_in_pem(self) -> None:
        """Los bytes de la clave secreta no deben aparecer en el PEM cifrado."""
        keypair = _fresh_keypair(SecurityLevel.ML_KEM_768)

        # Se busca un trozo real de la clave, tal cual, en el PEM.
        sample = bytes(keypair.secret_key[100:132])

        pem = keypair.export_secret_key_pem(b"pwd")

        assert sample not in pem.encode("utf-8"), (
            "BUG DE SEGURIDAD: bytes de secret_key aparecen literalmente "
            "en el PEM cifrado. El cifrado AES-GCM no esta funcionando."
        )


class TestFileIO:
    def test_save_and_load_public_key_file_pem(
        self, tmp_path: pytest.TempPathFactory
    ) -> None:
        pem_path = tmp_path / "recipient.pem"  # type: ignore[operator]
        keypair = _fresh_keypair(SecurityLevel.ML_KEM_768)

        save_public_key(keypair, pem_path)
        assert pem_path.exists()
        assert pem_path.stat().st_size > 0

        recovered = load_public_key(pem_path, level=SecurityLevel.ML_KEM_768)
        assert recovered == keypair.public_key

    def test_save_and_load_public_key_file_json(
        self, tmp_path: pytest.TempPathFactory
    ) -> None:
        json_path = tmp_path / "recipient.json"  # type: ignore[operator]
        keypair = _fresh_keypair(SecurityLevel.ML_KEM_768)

        save_public_key(keypair, json_path, fmt="json")
        assert json_path.exists()

        # Para JSON el level se extrae del archivo, no se pasa.
        recovered = load_public_key(json_path)
        assert recovered == keypair.public_key

    def test_save_and_load_secret_key_file(
        self, tmp_path: pytest.TempPathFactory
    ) -> None:
        sk_path = tmp_path / "private.key"  # type: ignore[operator]
        keypair = _fresh_keypair(SecurityLevel.ML_KEM_768)
        password = b"strong-password-123"

        save_secret_key(keypair, sk_path, password=password)
        assert sk_path.exists()
        assert sk_path.stat().st_size > 0

        recovered = load_secret_key(sk_path, password=password)
        assert recovered == keypair.secret_key

    def test_load_secret_key_wrong_password(
        self, tmp_path: pytest.TempPathFactory
    ) -> None:
        sk_path = tmp_path / "private.key"  # type: ignore[operator]
        keypair = _fresh_keypair(SecurityLevel.ML_KEM_768)

        save_secret_key(keypair, sk_path, password=b"correct")
        with pytest.raises(DecryptionError):
            load_secret_key(sk_path, password=b"WRONG")

    def test_load_public_key_autodetect_format(
        self, tmp_path: pytest.TempPathFactory
    ) -> None:
        keypair = _fresh_keypair(SecurityLevel.ML_KEM_768)

        pem_path = tmp_path / "k.pem"  # type: ignore[operator]
        save_public_key(keypair, pem_path)
        assert load_public_key(pem_path, level=SecurityLevel.ML_KEM_768) == (
            keypair.public_key
        )

        json_path = tmp_path / "k.json"  # type: ignore[operator]
        save_public_key(keypair, json_path, fmt="json")
        assert load_public_key(json_path) == keypair.public_key


class TestErrorHandling:
    def test_key_serialization_error_on_invalid_pem(self) -> None:
        from aegisq._aegisq_core import load_public_key_pem

        with pytest.raises(KeySerializationError):
            load_public_key_pem("esto no es un PEM valido", SecurityLevel.ML_KEM_768)

        broken = f"{PEM_PUBLIC_HEADER}\nQUJDREVG\n"
        with pytest.raises(KeySerializationError):
            load_public_key_pem(broken, SecurityLevel.ML_KEM_768)

        broken_b64 = f"{PEM_PUBLIC_HEADER}\n!!! no es base64 !!!\n{PEM_PUBLIC_FOOTER}\n"
        with pytest.raises(KeySerializationError):
            load_public_key_pem(broken_b64, SecurityLevel.ML_KEM_768)

    def test_key_serialization_error_on_truncated_blob(self) -> None:
        truncated = b"AQPK" + b"\x01" * 5
        with pytest.raises(KeySerializationError):
            load_secret_key_raw(truncated, b"pwd")

        bad_magic = b"XXXX" + b"\x00" * 100
        with pytest.raises(KeySerializationError):
            load_secret_key_raw(bad_magic, b"pwd")

    @pytest.mark.skipif(sys.platform != "linux", reason="necesita RLIMIT_AS")
    def test_memory_error_when_there_is_no_memory_for_argon2(self) -> None:
        # En otro proceso: el limite de memoria no se puede quitar despues.
        code = """
import resource
from pathlib import Path
from aegisq import MlKem

keypair = MlKem().generate_keypair()
used = int(Path("/proc/self/statm").read_text().split()[0]) * resource.getpagesize()
resource.setrlimit(resource.RLIMIT_AS, (used + 32 * 2**20,) * 2)
try:
    keypair.export_secret_key_raw(b"pwd")
except MemoryError as error:
    print(error)
"""
        run = subprocess.run(
            [sys.executable, "-c", code], capture_output=True, text=True, check=True
        )
        assert run.stdout == "not enough memory to derive a key from the password\n"
