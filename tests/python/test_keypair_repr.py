"""``repr(KeyPair)`` no debe filtrar material de las claves.

Si un test falla es una fuga: hay que arreglarla, no silenciarlo.
"""

from __future__ import annotations

import hashlib
import re

import pytest

from aegisq import AegisCipher, SecurityLevel


ALL_LEVELS = [
    SecurityLevel.ML_KEM_512,
    SecurityLevel.ML_KEM_768,
    SecurityLevel.ML_KEM_1024,
]


def _level_name(level: SecurityLevel) -> tuple[str, ...]:
    """PyO3 usa ``ML_KEM_768`` y el ``Debug`` de Rust ``MlKem768``: se aceptan ambos."""
    if level == SecurityLevel.ML_KEM_512:
        return ("ML_KEM_512", "MlKem512")
    if level == SecurityLevel.ML_KEM_768:
        return ("ML_KEM_768", "MlKem768")
    if level == SecurityLevel.ML_KEM_1024:
        return ("ML_KEM_1024", "MlKem1024")
    return (repr(level),)


def _expected_fingerprint(public_key: bytes) -> str:
    digest = hashlib.sha3_256(public_key).digest()
    return digest[:8].hex()


class TestReprFormat:
    @pytest.mark.parametrize("level", ALL_LEVELS)
    def test_repr_matches_expected_pattern(self, level: SecurityLevel) -> None:
        kp = AegisCipher(level=level).generate_keypair()
        rep = repr(kp)

        assert rep.startswith("KeyPair(level="), rep
        assert rep.endswith(")"), rep
        assert any(name in rep for name in _level_name(level)), (
            f"expected level name {_level_name(level)} in repr: {rep}"
        )
        match = re.search(r"fp=([0-9a-f]{16})", rep)
        assert match is not None, (
            f"expected 16-char hex fingerprint in repr: {rep}"
        )

    @pytest.mark.parametrize("level", ALL_LEVELS)
    def test_fingerprint_matches_sha3_256_first_8_bytes(
        self, level: SecurityLevel
    ) -> None:
        kp = AegisCipher(level=level).generate_keypair()
        rep = repr(kp)

        match = re.search(r"fp=([0-9a-f]{16})", rep)
        assert match is not None
        fp_in_repr = match.group(1)

        expected = _expected_fingerprint(kp.public_key)
        assert fp_in_repr == expected, (
            f"fingerprint in repr ({fp_in_repr}) does not match "
            f"SHA3-256(pk)[:8] ({expected})"
        )


class TestReprDeterminism:
    @pytest.mark.parametrize("level", ALL_LEVELS)
    def test_same_keypair_same_repr(self, level: SecurityLevel) -> None:
        kp = AegisCipher(level=level).generate_keypair()
        first = repr(kp)
        for _ in range(5):
            assert repr(kp) == first

    def test_different_keypairs_different_fingerprints(self) -> None:
        kp_a = AegisCipher(level=SecurityLevel.ML_KEM_768).generate_keypair()
        kp_b = AegisCipher(level=SecurityLevel.ML_KEM_768).generate_keypair()
        # Probabilidad de colision: 2^-64 (8 bytes hex).
        assert repr(kp_a) != repr(kp_b)


class TestReprDoesNotLeak:
    @pytest.mark.parametrize("level", ALL_LEVELS)
    def test_repr_does_not_contain_secret_key_bytes(
        self, level: SecurityLevel
    ) -> None:
        kp = AegisCipher(level=level).generate_keypair()
        rep = repr(kp)

        sk_hex = kp.secret_key.hex()
        # 16 bytes bastan para detectar cualquier inclusion directa.
        leak_prefix = sk_hex[:32]
        assert leak_prefix not in rep, (
            "secret_key bytes leaked into KeyPair.__repr__"
        )

        # Tampoco debe aparecer el tamano de la clave secreta.
        for size in (1632, 2400, 3168):
            assert str(size) not in rep, (
                f"secret_key size {size} leaked into KeyPair.__repr__: {rep}"
            )

    @pytest.mark.parametrize("level", ALL_LEVELS)
    def test_repr_does_not_contain_raw_public_key_bytes(
        self, level: SecurityLevel
    ) -> None:
        kp = AegisCipher(level=level).generate_keypair()
        rep = repr(kp)

        pk_hex = kp.public_key.hex()
        # El fingerprint tiene 16 caracteres: 32 de la clave publica serian una fuga.
        leak_prefix = pk_hex[:32]
        assert leak_prefix not in rep, (
            "public_key raw bytes leaked into KeyPair.__repr__"
        )

        match = re.search(r"fp=([0-9a-f]{16})", rep)
        assert match is not None
        fp_in_repr = match.group(1)
        next_pk_chars = pk_hex[16:32]
        assert next_pk_chars not in rep, (
            "public_key bytes beyond the 8-byte fingerprint leaked"
        )

    @pytest.mark.parametrize("level", ALL_LEVELS)
    def test_repr_does_not_contain_base64_public_key(
        self, level: SecurityLevel
    ) -> None:
        kp = AegisCipher(level=level).generate_keypair()
        rep = repr(kp)

        b64_pk = kp.public_key_b64()
        assert b64_pk[:32] not in rep, (
            "base64 public_key leaked into KeyPair.__repr__"
        )

    @pytest.mark.parametrize("level", ALL_LEVELS)
    def test_repr_does_not_contain_pem_or_json_serialization(
        self, level: SecurityLevel
    ) -> None:
        kp = AegisCipher(level=level).generate_keypair()
        rep = repr(kp)

        pem = kp.public_key_pem()
        json_form = kp.public_key_json()

        assert "BEGIN ML-KEM" not in rep, (
            "PEM header leaked into KeyPair.__repr__"
        )
        assert pem[:32] not in rep, (
            "PEM body leaked into KeyPair.__repr__"
        )
        assert "\"public_key\"" not in rep, (
            "JSON public_key field leaked into KeyPair.__repr__"
        )
        assert json_form[:32] not in rep, (
            "JSON body leaked into KeyPair.__repr__"
        )


class TestReprSize:
    @pytest.mark.parametrize("level", ALL_LEVELS)
    def test_repr_length_is_bounded(self, level: SecurityLevel) -> None:
        kp = AegisCipher(level=level).generate_keypair()
        rep = repr(kp)
        # 'KeyPair(level=ML_KEM_XXX, fp=<16 hex>)' ~ 40 chars como mucho.
        assert len(rep) < 80, (
            f"repr suspiciously long ({len(rep)} chars): {rep}"
        )
