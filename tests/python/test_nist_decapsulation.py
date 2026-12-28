"""Vectores NIST ACVP de desencapsulacion.

Solo usan la API publica: sirven tambien para el paquete publicado, que no lleva las
funciones que necesita ``test_kat_vectors.py``.
"""

import json
from pathlib import Path

import pytest

from aegisq import MlKem, SecurityLevel

VECTORS = Path(__file__).parent / "json-files/ML-KEM-encapDecap-FIPS203"
LEVELS = {
    "ML-KEM-512": SecurityLevel.ML_KEM_512,
    "ML-KEM-768": SecurityLevel.ML_KEM_768,
    "ML-KEM-1024": SecurityLevel.ML_KEM_1024,
}


@pytest.mark.parametrize("name", LEVELS)
# La mitad de los de "decapsulation" son capsules alteradas: se espera J(z || c).
@pytest.mark.parametrize(
    ("function", "count"), [("decapsulation", 10), ("encapsulation", 25)]
)
def test_decapsulation_vectors(function: str, count: int, name: str) -> None:
    text = (VECTORS / "internalProjection.json").read_text(encoding="utf-8")
    (group,) = [
        group
        for group in json.loads(text)["testGroups"]
        if (group["parameterSet"], group["function"]) == (name, function)
    ]
    assert len(group["tests"]) == count
    kem = MlKem(LEVELS[name])
    for case in group["tests"]:
        c, dk, k = (bytes.fromhex(case[field]) for field in ("c", "dk", "k"))
        assert kem.decapsulate(c, dk) == k, f"tcId {case['tcId']}"
