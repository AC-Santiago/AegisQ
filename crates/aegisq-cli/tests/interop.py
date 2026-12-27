"""Files between the command and the Python package of this repository.

Needs both built. From the root: pytest crates/aegisq-cli/tests/interop.py
"""

import json
import os
import subprocess
from pathlib import Path

import pytest

from aegisq import AegisCipher, SecurityLevel
from aegisq.keys import (
    load_public_key,
    load_secret_key,
    save_public_key,
    save_secret_key,
)

CLI = os.environ.get(
    "AEGISQ_CLI", str(Path(__file__).parents[1] / "target" / "debug" / "aegisq")
)
PASSWORD = b"synthetic password"
DATA = os.urandom(700_001)

levels = pytest.mark.parametrize(
    ("number", "level"),
    [(int(str(level).rsplit("_", 1)[-1]), level) for level in SecurityLevel.all()],
)


@pytest.fixture
def folder(tmp_path: Path) -> Path:
    (tmp_path / "pw").write_bytes(PASSWORD + b"\n")
    return tmp_path


def _run(folder: Path, *args: str, code: int = 0) -> dict[str, object]:
    done = subprocess.run(
        [CLI, *args, "--json"], cwd=folder, capture_output=True, timeout=60, check=False
    )
    assert done.returncode == code, done.stderr
    return json.loads(done.stdout) if code == 0 else {}


@levels
def test_python_reads_what_the_command_writes(
    folder: Path, number: int, level: SecurityLevel
) -> None:
    made = _run(
        folder, "keygen", "-o", "k", "--level", str(number), "--password-file", "pw"
    )
    assert made["level"] == number
    (folder / "data").write_bytes(DATA)
    _run(folder, "encrypt", "-r", "k.pub", "data")

    assert load_public_key(folder / "k.pub", level=level)
    secret = load_secret_key(folder / "k.key", password=PASSWORD)
    with (folder / "data.aegisq").open("rb") as file:
        pieces = iter(lambda: file.read(50_000), b"")
        plain = b"".join(AegisCipher(level).decrypt_stream(secret, pieces))
    assert plain == DATA


@levels
@pytest.mark.parametrize("chunk_size", [1000, 65_536, 1 << 20])
def test_the_command_reads_what_python_writes(
    folder: Path, number: int, level: SecurityLevel, chunk_size: int
) -> None:
    cipher = AegisCipher(level)
    pair = cipher.generate_keypair()
    save_public_key(pair, folder / "k.pub")
    save_secret_key(pair, folder / "k.key", password=PASSWORD)
    pieces = (DATA[i : i + chunk_size] for i in range(0, len(DATA), chunk_size))
    stream = cipher.encrypt_stream(pair.public_key, pieces, chunk_size=chunk_size)
    (folder / "data.aegisq").write_bytes(b"".join(stream))

    public = _run(folder, "inspect", "k.pub")
    assert f"fp={public['fingerprint']}" in repr(pair)
    assert _run(folder, "inspect", "k.key")["level"] == number
    shown = _run(folder, "inspect", "data.aegisq")
    assert (shown["level"], shown["plaintext_bytes"], shown["complete"]) == (
        number,
        len(DATA),
        True,
    )
    _run(folder, "decrypt", "-k", "k.key", "--password-file", "pw", "data.aegisq")
    assert (folder / "data").read_bytes() == DATA


def test_packages_of_encrypt_are_not_recognized(folder: Path) -> None:
    cipher = AegisCipher()
    package = cipher.encrypt(DATA, cipher.generate_keypair().public_key)
    (folder / "package").write_bytes(package)
    _run(folder, "inspect", "package", code=4)
