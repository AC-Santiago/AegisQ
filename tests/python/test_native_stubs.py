"""Keep the published native stub aligned with the public exception hierarchy."""

import ast
from pathlib import Path

import aegisq
from aegisq import AegisQError, InvalidParameterError, exceptions
from aegisq import _aegisq_core as native


def test_invalid_parameter_error_matches_native_stub() -> None:
    assert InvalidParameterError is exceptions.InvalidParameterError
    assert InvalidParameterError is native.InvalidParameterError
    assert InvalidParameterError.__bases__ == (AegisQError,)
    assert not issubclass(InvalidParameterError, ValueError)

    stub = Path(aegisq.__file__).with_name("_aegisq_core.pyi")
    (definition,) = [
        node
        for node in ast.parse(stub.read_text(encoding="utf-8")).body
        if isinstance(node, ast.ClassDef) and node.name == "InvalidParameterError"
    ]
    assert [ast.unparse(base) for base in definition.bases] == [
        base.__name__ for base in InvalidParameterError.__bases__
    ]
