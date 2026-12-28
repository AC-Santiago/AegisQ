"""Comprobacion de la clave publica (FIPS 203 §7.2): coeficientes menores que q.

Cada via que carga o usa una clave publica debe rechazar un coeficiente fuera de
rango con el mismo error que un tamano incorrecto.
"""

from __future__ import annotations

import base64
import json
from collections.abc import Callable
from pathlib import Path

import pytest

from aegisq import AegisCipher, EphemeralSession, MlKem, SecurityLevel
from aegisq import _aegisq_core as native
from aegisq._aegisq_core import load_public_key_json
from aegisq.exceptions import InvalidParameterError
from aegisq.keys import load_public_key

BY_NAME = dict(zip(("512", "768", "1024"), SecurityLevel.all()))
KAT = Path(__file__).parent / "json-files" / "ML-KEM-encapDecap-FIPS203"


def _with_coefficient(key: bytes, index: int, value: int) -> bytes:
    """Escribe el coeficiente de 12 bits `index` de t_hat (ByteEncode_12)."""
    out = bytearray(key)
    at = index // 2 * 3
    pair = int.from_bytes(out[at : at + 3], "little")
    shift = 12 * (index % 2)
    pair = pair & ~(0xFFF << shift) | value << shift
    out[at : at + 3] = pair.to_bytes(3, "little")
    return bytes(out)


def _pem(key: bytes) -> str:
    body = base64.b64encode(key).decode()
    return (
        f"-----BEGIN ML-KEM PUBLIC KEY-----\n{body}\n-----END ML-KEM PUBLIC KEY-----\n"
    )


def _b64(key: bytes) -> str:
    return base64.urlsafe_b64encode(key).decode().rstrip("=")


def _json(key: bytes, name: str) -> str:
    fields = {"algorithm": "ML-KEM", "level": f"ML_KEM_{name}", "public_key": _b64(key)}
    return json.dumps(fields, separators=(",", ":"))


def _load_pem(key: bytes, name: str, tmp_path: Path) -> bytes:
    path = tmp_path / "key.pem"
    path.write_text(_pem(key))
    return load_public_key(path, level=BY_NAME[name])


ENTRY_POINTS: dict[str, Callable[[bytes, str, Path], object]] = {
    "encrypt": lambda k, n, _: AegisCipher(BY_NAME[n]).encrypt(b"x", k),
    "encrypt_stream": lambda k, n, _: list(
        AegisCipher(BY_NAME[n]).encrypt_stream(k, [b"x"])
    ),
    "session": lambda k, n, _: EphemeralSession(BY_NAME[n]).encrypt(b"x", k),
    "encapsulate": lambda k, n, _: MlKem(BY_NAME[n]).encapsulate(k),
    "encapsulate_deterministic": lambda k, n, _: native.encapsulate_deterministic(
        k, bytes(32), BY_NAME[n]
    ),
    "load_b64": lambda k, n, _: MlKem(BY_NAME[n]).load_public_key_b64(_b64(k)),
    "load_json": lambda k, n, _: load_public_key_json(_json(k, n)),
    "load_pem": _load_pem,
}


@pytest.fixture(scope="module")
def keys() -> dict[str, bytes]:
    return {n: AegisCipher(v).generate_keypair().public_key for n, v in BY_NAME.items()}


@pytest.mark.parametrize("name", BY_NAME)
@pytest.mark.parametrize("entry", ENTRY_POINTS)
def test_coefficient_limit(
    entry: str, name: str, keys: dict[str, bytes], tmp_path: Path
) -> None:
    """Acepta q - 1 y rechaza q y 4095 en el primer y ultimo par de coeficientes."""
    call = ENTRY_POINTS[entry]
    last = (len(keys[name]) - 32) // 3 * 2 - 1
    for index in (0, 1, last - 1, last):
        call(_with_coefficient(keys[name], index, 3328), name, tmp_path)
        for value in (3329, 4095):
            with pytest.raises(InvalidParameterError):
                call(_with_coefficient(keys[name], index, value), name, tmp_path)


@pytest.mark.parametrize("name", BY_NAME)
def test_matrix_seed_is_not_checked(name: str, keys: dict[str, bytes]) -> None:
    """Los ultimos 32 bytes son la semilla rho: cualquier valor es valido."""
    MlKem(BY_NAME[name]).encapsulate(keys[name][:-32] + b"\xff" * 32)


def _nist_cases() -> list:
    data = json.loads((KAT / "internalProjection.json").read_text())
    return [
        pytest.param(group["parameterSet"][7:], test, id=str(test["tcId"]))
        for group in data["testGroups"]
        if group["function"] == "encapsulationKeyCheck"
        for test in group["tests"]
    ]


@pytest.mark.parametrize(("name", "case"), _nist_cases())
def test_nist_encapsulation_key_check(name: str, case: dict) -> None:
    """Vectores ACVP. Las claves invalidas de este corpus tambien fallan por tamano."""
    kem, key = MlKem(BY_NAME[name]), bytes.fromhex(case["ek"])
    if case["testPassed"]:
        kem.encapsulate(key)
    else:
        with pytest.raises(InvalidParameterError):
            kem.encapsulate(key)
