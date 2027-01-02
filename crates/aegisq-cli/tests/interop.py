"""Files between the command and the Python package of this repository.

Needs both built. From the root: pytest crates/aegisq-cli/tests/interop.py
"""

import json
import os
import re
import shlex
import subprocess
from pathlib import Path

import pytest

from aegisq import (
    AegisCipher,
    SecurityLevel,
    SignatureLevel,
    SigningKey,
    load_signing_key,
    load_verifying_key,
    save_signing_key,
    save_verifying_key,
)
from aegisq.keys import (
    load_public_key,
    load_secret_key,
    save_public_key,
    save_secret_key,
)

CLI = os.environ.get(
    "AEGISQ_CLI", str(Path(__file__).parents[1] / "target" / "debug" / "aegisq")
)
SKILL = Path(__file__).parents[1] / "skills" / "aegisq" / "SKILL.md"
PASSWORD = b"synthetic password"
DATA = os.urandom(700_001)
CONTEXT = b"aegisq-file-v1"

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


@pytest.mark.parametrize("level", SignatureLevel.all())
def test_signatures_are_the_same_on_both_sides(
    folder: Path, level: SignatureLevel
) -> None:
    (folder / "data").write_bytes(DATA)
    number = str(level).rsplit("_", 1)[-1]
    keygen = ("keygen", "--sign", "-o", "k", "--level", number)
    _run(folder, *keygen, "--password-file", "pw")
    _run(folder, "sign", "-k", "k.sign.key", "--password-file", "pw", "data")
    signature = (folder / "data.sig").read_bytes()
    load_verifying_key(folder / "k.sign.pub").verify(DATA, signature, context=CONTEXT)
    key = load_signing_key(folder / "k.sign.key", password=PASSWORD)
    (folder / "data.sig").write_bytes(key.sign(DATA, context=CONTEXT))
    _run(folder, "verify", "-s", "k.sign.pub", "data")

    key = SigningKey.generate(level)
    save_signing_key(key, folder / "p.key", password=PASSWORD)
    save_verifying_key(key.verifying_key, folder / "p.pub")
    sign = ("sign", "-k", "p.key", "--password-file", "pw", "--force", "data")
    made = _run(folder, *sign)
    assert made["signer"] == key.verifying_key.fingerprint
    assert _run(folder, "verify", "-s", "p.pub", "data")["signer"] == made["signer"]
    _run(folder, "verify", "-s", "k.sign.pub", "data", code=3)


def test_packages_of_encrypt_are_not_recognized(folder: Path) -> None:
    cipher = AegisCipher()
    package = cipher.encrypt(DATA, cipher.generate_keypair().public_key)
    (folder / "package").write_bytes(package)
    _run(folder, "inspect", "package", code=4)


def _blocks(language: str) -> list[str]:
    text = SKILL.read_text(encoding="utf-8")
    return re.findall(rf"^```{language}\n(.*?)^```", text, re.MULTILINE | re.DOTALL)


def test_the_python_of_the_skill_works(
    folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(folder)
    monkeypatch.setenv("KEY_PASSWORD", PASSWORD.decode())
    (folder / "video.mp4").write_bytes(DATA)
    blocks = _blocks("python")
    assert len(blocks) == 4
    exec("\n".join(blocks), {})  # each one goes on from the one before
    assert (folder / "video-decrypted.mp4").read_bytes() == DATA
    assert not (folder / "video.partial").exists()


def test_the_commands_of_the_skill_work(folder: Path) -> None:
    (folder / "pw").rename(folder / "password.txt")
    (folder / "report.pdf").write_bytes(DATA)
    _run(folder, "keygen", "-o", "alice", "--password-file", "password.txt")
    _run(folder, "keygen", "--sign", "-o", "bob", "--password-file", "password.txt")
    (commands,) = _blocks("bash")
    for command in commands.splitlines():
        name, *args = shlex.split(command)
        assert name == "aegisq"
        _run(folder, *args)
    assert (folder / "report-decrypted.pdf").read_bytes() == DATA
