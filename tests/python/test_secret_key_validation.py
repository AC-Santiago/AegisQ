"""Comprobacion de la clave secreta (FIPS 203 §7.3): H(ek) guardado y calculado.

dk = dk_pke (384k) || ek (384k + 32) || H(ek) (32) || z (32)
"""

from __future__ import annotations

import base64
import json
from collections.abc import Callable
from pathlib import Path

import pytest

from aegisq import AegisCipher, MlKem, SecurityLevel
from aegisq._aegisq_core import load_secret_key_raw
from aegisq.exceptions import DecryptionError, InvalidParameterError
from aegisq.keys import load_secret_key

BY_NAME = dict(zip(("512", "768", "1024"), SecurityLevel.all()))
KAT = Path(__file__).parent / "json-files" / "ML-KEM-encapDecap-FIPS203"
# Clave con un bit de H(ek) cambiado antes de cifrarla con la contrasena b"fixture".
DAMAGED_PEM = (
    Path(__file__).parents[2]
    / "crates/aegisq-core/tests/data/damaged-secret-key-512.pem"
)


def _flip(key: bytes, at: int) -> bytes:
    out = bytearray(key)
    out[at] ^= 1
    return bytes(out)


def _offsets(key: bytes) -> dict[str, int]:
    ek = (len(key) - 96) // 2
    end = len(key)
    return {
        "s": 0,
        "ek_first": ek,
        "ek_last": end - 65,
        "h_first": end - 64,
        "h_last": end - 33,
        "z": end - 1,
    }


def _decapsulate(level: SecurityLevel, pk: bytes, sk: bytes) -> object:
    kem = MlKem(level)
    return kem.decapsulate(kem.encapsulate(pk)[0], sk)


def _decrypt(level: SecurityLevel, pk: bytes, sk: bytes) -> object:
    cipher = AegisCipher(level)
    return cipher.decrypt(cipher.encrypt(b"x", pk), sk)


def _decrypt_stream(level: SecurityLevel, pk: bytes, sk: bytes) -> object:
    cipher = AegisCipher(level)
    return list(cipher.decrypt_stream(sk, cipher.encrypt_stream(pk, [b"x"])))


USES = {"decapsulate": _decapsulate, "decrypt": _decrypt, "stream": _decrypt_stream}


@pytest.mark.parametrize("name", BY_NAME)
@pytest.mark.parametrize("use", USES)
@pytest.mark.parametrize("part", ["ek_first", "ek_last", "h_first", "h_last"])
def test_damaged_public_part_is_rejected(use: str, name: str, part: str) -> None:
    level = BY_NAME[name]
    kp = MlKem(level).generate_keypair()
    damaged = _flip(kp.secret_key, _offsets(kp.secret_key)[part])
    call: Callable[..., object] = USES[use]
    call(level, kp.public_key, kp.secret_key)
    with pytest.raises(InvalidParameterError, match="damaged"):
        call(level, kp.public_key, damaged)


@pytest.mark.parametrize("name", BY_NAME)
def test_damage_elsewhere_behaves_as_before(name: str) -> None:
    """La comprobacion no cubre s ni z: no hay error nuevo."""
    level = BY_NAME[name]
    kem, cipher = MlKem(level), AegisCipher(level)
    kp = kem.generate_keypair()
    capsule, secret = kem.encapsulate(kp.public_key)
    at = _offsets(kp.secret_key)

    # Un bit de s puede no cambiar el mensaje; un bloque entero si.
    bad_s = bytes(384) + kp.secret_key[384:]
    assert kem.decapsulate(capsule, bad_s) != secret
    with pytest.raises(DecryptionError):
        cipher.decrypt(cipher.encrypt(b"x", kp.public_key), bad_s)

    # z solo interviene en el rechazo implicito.
    bad_z = _flip(kp.secret_key, at["z"])
    assert kem.decapsulate(capsule, bad_z) == secret
    altered = _flip(capsule, 0)
    assert kem.decapsulate(altered, bad_z) != kem.decapsulate(altered, kp.secret_key)


@pytest.mark.parametrize("name", BY_NAME)
def test_intact_key_of_another_pair_is_not_an_error(name: str) -> None:
    kem = MlKem(BY_NAME[name])
    capsule, secret = kem.encapsulate(kem.generate_keypair().public_key)
    assert kem.decapsulate(capsule, kem.generate_keypair().secret_key) != secret


def _load_pem(password: bytes) -> object:
    return load_secret_key(DAMAGED_PEM, password=password)


def _load_raw(password: bytes) -> object:
    body = "".join(DAMAGED_PEM.read_text().splitlines()[1:-1])
    return load_secret_key_raw(base64.b64decode(body), password)


@pytest.mark.parametrize("load", [_load_pem, _load_raw])
def test_loading_a_damaged_key_is_rejected(load: Callable[[bytes], object]) -> None:
    with pytest.raises(InvalidParameterError, match="damaged"):
        load(b"fixture")


@pytest.mark.parametrize("load", [_load_pem, _load_raw])
def test_wrong_password_hides_the_damage(load: Callable[[bytes], object]) -> None:
    """La comprobacion va despues de autenticar."""
    with pytest.raises(DecryptionError):
        load(b"wrong")


def _nist_cases() -> list:
    data = json.loads((KAT / "internalProjection.json").read_text())
    return [
        pytest.param(group["parameterSet"][7:], test, id=str(test["tcId"]))
        for group in data["testGroups"]
        if group["function"] == "decapsulationKeyCheck"
        for test in group["tests"]
    ]


@pytest.mark.parametrize(("name", "case"), _nist_cases())
def test_nist_decapsulation_key_check(name: str, case: dict) -> None:
    """Las 15 claves invalidas tienen el tamano correcto y H(ek) modificado."""
    level = BY_NAME[name]
    kem, key = MlKem(level), bytes.fromhex(case["dk"])
    capsule = kem.encapsulate(kem.generate_keypair().public_key)[0]
    if case["testPassed"]:
        assert len(kem.decapsulate(capsule, key)) == 32
    else:
        with pytest.raises(InvalidParameterError, match="damaged"):
            kem.decapsulate(capsule, key)
