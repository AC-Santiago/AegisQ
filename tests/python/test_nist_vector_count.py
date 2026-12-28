"""Ningun vector del NIST puede faltar: una lista vacia o cortada pasaria sin avisar."""

import json
from pathlib import Path

import pytest

VECTORS = Path(__file__).parent / "json-files"
LEVELS = ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024")
COUNTS = {
    "keyGen": {None: 25},
    "encapDecap": {
        "encapsulation": 25,
        "decapsulation": 10,
        "encapsulationKeyCheck": 10,
        "decapsulationKeyCheck": 10,
    },
}


@pytest.mark.parametrize("corpus", COUNTS)
def test_no_vector_is_missing(corpus: str) -> None:
    path = VECTORS / f"ML-KEM-{corpus}-FIPS203" / "internalProjection.json"
    groups = json.loads(path.read_text(encoding="utf-8"))["testGroups"]
    found = [(g["parameterSet"], g.get("function"), len(g["tests"])) for g in groups]
    expected = [(n, f, c) for n in LEVELS for f, c in COUNTS[corpus].items()]
    assert sorted(found, key=str) == sorted(expected, key=str)
