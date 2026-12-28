import errno
import os
import shutil
import stat
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

from aegisq import (
    DecryptionError,
    InvalidParameterError,
    KeySerializationError,
    SecurityLevel,
    change_secret_key_password,
    load_secret_key,
)
from aegisq._aegisq_core import generate_keypair_deterministic

KEYS = Path(__file__).parents[2] / "crates/aegisq-core/tests/data/keys"
PASSWORD = "contraseña de prueba".encode()
NEW = b"new password"
SECRET_KEY = {
    size: generate_keypair_deterministic(
        bytes(range(32)), bytes(range(32, 64)), level
    ).secret_key
    for size, level in (
        ("512", SecurityLevel.ML_KEM_512),
        ("768", SecurityLevel.ML_KEM_768),
        ("1024", SecurityLevel.ML_KEM_1024),
    )
}
# "AQPK" y la version, en Base64.
V1, V2 = "\nQVFQSwE", "\nQVFQSwI"

posix_only = pytest.mark.skipif(os.name != "posix", reason="permisos y enlaces POSIX")


@pytest.fixture
def key(tmp_path: Path) -> Path:
    """Una llave v1: abrirla no necesita Argon2 y las pruebas tardan menos."""
    return Path(shutil.copyfile(KEYS / "v1-1.8.0-768.key", tmp_path / "ana.key"))


@pytest.mark.parametrize(
    "name", ["v1-1.5.1-512", "v1-1.8.0-768", "v1-1.8.0-1024", "v2-768"]
)
def test_key_of_any_version_gets_the_new_password(tmp_path: Path, name: str) -> None:
    path = tmp_path / "ana.key"
    shutil.copyfile(KEYS / f"{name}.key", path)
    path.chmod(0o644)
    assert (V1 if name.startswith("v1") else V2) in path.read_text()

    change_secret_key_password(path, password=PASSWORD, new_password=NEW)

    assert V2 in path.read_text()
    assert load_secret_key(path, password=NEW) == SECRET_KEY[name.rsplit("-", 1)[1]]
    with pytest.raises(DecryptionError):
        load_secret_key(path, password=PASSWORD)
    assert os.listdir(tmp_path) == ["ana.key"]
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


@pytest.mark.parametrize("version", ["1.8.0", "1.9.1"])
def test_key_with_an_empty_password_opens_and_gets_a_real_one(
    tmp_path: Path, version: str
) -> None:
    path = Path(shutil.copyfile(KEYS / f"empty-{version}.key", tmp_path / "ana.key"))
    assert load_secret_key(path, password=b"") == SECRET_KEY["512"]
    change_secret_key_password(path, password=b"", new_password=NEW)
    assert load_secret_key(path, password=NEW) == SECRET_KEY["512"]


@posix_only
def test_symbolic_link_is_followed(tmp_path: Path, key: Path) -> None:
    folder = tmp_path / "links"
    folder.mkdir()
    link = folder / "link.key"
    link.symlink_to(key)
    change_secret_key_password(str(link), password=PASSWORD, new_password=PASSWORD)
    assert link.is_symlink()
    assert os.listdir(folder) == ["link.key"]
    assert V2 in key.read_text()
    assert load_secret_key(key, password=PASSWORD) == SECRET_KEY["768"]


def _disk_full(_: int) -> None:
    raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))


def _interrupted(*_: object) -> None:
    raise KeyboardInterrupt


def _damaged_write(fd: int) -> None:
    os.write(fd, b"x")


def _not_owner(*_: object) -> None:
    raise PermissionError(errno.EPERM, os.strerror(errno.EPERM))


@pytest.mark.parametrize(
    ("patches", "error"),
    [
        ({"fsync": _disk_full}, OSError),
        ({"fsync": _interrupted}, KeyboardInterrupt),
        ({"replace": _interrupted}, KeyboardInterrupt),
        ({"fsync": _damaged_write}, OSError),
        pytest.param(
            {"geteuid": lambda: -1, "fchown": _not_owner},
            PermissionError,
            marks=posix_only,
        ),
    ],
    ids=["disk-full", "interrupted-write", "interrupted-replace", "damaged", "owner"],
)
def test_failed_write_changes_nothing(
    key: Path,
    monkeypatch: pytest.MonkeyPatch,
    patches: dict[str, Callable[..., object]],
    error: type[BaseException],
) -> None:
    before = key.read_bytes()
    with monkeypatch.context() as patch:
        for name, function in patches.items():
            patch.setattr(os, name, function)
        with pytest.raises(error):
            change_secret_key_password(key, password=PASSWORD, new_password=NEW)
    assert key.read_bytes() == before
    assert os.listdir(key.parent) == [key.name]


def test_rejected_key_or_password_changes_nothing(key: Path) -> None:
    good = key.read_text(encoding="utf-8")
    middle = len(good) // 2
    altered = good[:middle] + ("A" if good[middle] != "A" else "B") + good[middle + 1 :]
    for content, password, new_password, error in (
        (good, b"wrong", NEW, DecryptionError),
        (altered, PASSWORD, NEW, DecryptionError),
        ("not a key", PASSWORD, NEW, KeySerializationError),
        (good, PASSWORD.decode(), NEW, TypeError),
        (good, PASSWORD, "text", TypeError),
        (good, PASSWORD, b"", InvalidParameterError),
    ):
        key.write_text(content, encoding="utf-8")
        with pytest.raises(error):
            change_secret_key_password(
                key,
                password=password,  # type: ignore[arg-type]
                new_password=new_password,  # type: ignore[arg-type]
            )
        assert key.read_text(encoding="utf-8") == content
        assert os.listdir(key.parent) == [key.name]


def test_missing_file(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        change_secret_key_password(
            tmp_path / "ana.key", password=PASSWORD, new_password=NEW
        )
    assert os.listdir(tmp_path) == []


@pytest.mark.skipif(sys.platform != "linux", reason="necesita RLIMIT_AS")
def test_without_memory_nothing_changes(key: Path) -> None:
    # En otro proceso: el limite de memoria no se puede quitar despues.
    code = """
import resource, sys
from pathlib import Path
from aegisq import change_secret_key_password

used = int(Path("/proc/self/statm").read_text().split()[0]) * resource.getpagesize()
resource.setrlimit(resource.RLIMIT_AS, (used + 32 * 2**20,) * 2)
try:
    change_secret_key_password(
        sys.argv[1], password="contraseña de prueba".encode(), new_password=b"new"
    )
except MemoryError:
    print("MemoryError")
"""
    before = key.read_bytes()
    run = subprocess.run(
        [sys.executable, "-c", code, key], capture_output=True, text=True, check=True
    )
    assert run.stdout == "MemoryError\n"
    assert key.read_bytes() == before
    assert os.listdir(key.parent) == [key.name]
