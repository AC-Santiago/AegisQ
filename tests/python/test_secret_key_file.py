import errno
import os
import stat
from collections.abc import Iterator
from pathlib import Path

import pytest

from aegisq import AegisCipher, KeyPair
from aegisq.keys import load_secret_key, save_secret_key

PASSWORD = b"password"

posix_only = pytest.mark.skipif(
    os.name != "posix", reason="Windows hereda los permisos de la carpeta"
)


@pytest.fixture(scope="module")
def keypair() -> KeyPair:
    return AegisCipher().generate_keypair()


@pytest.fixture(params=[0o000, 0o022], ids=["umask-000", "umask-022"])
def umask(request: pytest.FixtureRequest) -> Iterator[None]:
    previous = os.umask(request.param)
    yield
    os.umask(previous)


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def _loads(path: Path, keypair: KeyPair) -> bool:
    return load_secret_key(path, password=PASSWORD) == keypair.secret_key


@posix_only
@pytest.mark.usefixtures("umask")
def test_new_file_is_private_from_its_creation(
    tmp_path: Path, keypair: KeyPair, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(*_: object) -> None:
        pytest.fail("el archivo se creo con otros permisos")

    monkeypatch.setattr(os, "fchmod", fail)
    path = tmp_path / "private.key"
    save_secret_key(keypair, path, password=PASSWORD)
    assert _mode(path) == 0o600
    assert _loads(path, keypair)


@posix_only
@pytest.mark.usefixtures("umask")
def test_existing_file_is_private_before_the_key_is_written(
    tmp_path: Path, keypair: KeyPair, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "private.key"
    old = "x" * 100_000
    path.write_text(old)
    path.chmod(0o644)
    seen = []
    fchmod = os.fchmod

    def spy(fd: int, mode: int) -> None:
        seen.append(path.read_text() == old)
        fchmod(fd, mode)

    monkeypatch.setattr(os, "fchmod", spy)
    save_secret_key(keypair, str(path), password=PASSWORD)
    assert seen == [True]
    assert _mode(path) == 0o600
    assert _loads(path, keypair)
    assert "x" * 100 not in path.read_text()


def _drive_that_rejects_permissions(monkeypatch: pytest.MonkeyPatch, code: int) -> None:
    def fchmod(*_: object) -> None:
        raise OSError(code, os.strerror(code))

    fstat = os.fstat

    def fstat_0755(fd: int) -> os.stat_result:
        info = fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            return info
        return os.stat_result((stat.S_IFREG | 0o755, *info[1:]))

    monkeypatch.setattr(os, "fchmod", fchmod)
    monkeypatch.setattr(os, "fstat", fstat_0755)


@posix_only
@pytest.mark.parametrize("exists", [True, False])
@pytest.mark.parametrize("code", [errno.EPERM, errno.ENOTSUP, errno.EOPNOTSUPP])
def test_own_file_is_written_on_a_drive_without_permissions(
    tmp_path: Path,
    keypair: KeyPair,
    monkeypatch: pytest.MonkeyPatch,
    code: int,
    exists: bool,
) -> None:
    path = tmp_path / "private.key"
    if exists:
        path.write_text("x" * 100_000)
    _drive_that_rejects_permissions(monkeypatch, code)
    save_secret_key(keypair, path, password=PASSWORD)
    assert _loads(path, keypair)
    assert "x" * 100 not in path.read_text()


@posix_only
@pytest.mark.parametrize(
    ("code", "own"),
    [(errno.EPERM, False), (errno.EIO, True)],
    ids=["other-owner", "io-error"],
)
@pytest.mark.parametrize("through_link", [True, False])
def test_failed_correction_changes_nothing(
    tmp_path: Path,
    keypair: KeyPair,
    monkeypatch: pytest.MonkeyPatch,
    code: int,
    own: bool,
    through_link: bool,
) -> None:
    old, new = tmp_path / "old.key", tmp_path / "new.key"
    old.write_text("previous key")
    paths = [old, new]
    if through_link:
        paths = [tmp_path / "old.link", tmp_path / "new.link"]
        paths[0].symlink_to(old)
        paths[1].symlink_to(new)
    _drive_that_rejects_permissions(monkeypatch, code)
    if not own:
        other = os.geteuid() + 1
        monkeypatch.setattr(os, "geteuid", lambda: other)
    for path in paths:
        with pytest.raises(OSError) as error:
            save_secret_key(keypair, path, password=PASSWORD)
        assert error.value.errno == code
    assert old.read_text() == "previous key"
    assert not new.exists()


@posix_only
@pytest.mark.parametrize("exists", [True, False])
def test_symbolic_link_is_followed(
    tmp_path: Path, keypair: KeyPair, exists: bool
) -> None:
    target, link = tmp_path / "target.key", tmp_path / "link.key"
    if exists:
        target.write_text("old")
        target.chmod(0o644)
    link.symlink_to(target)
    save_secret_key(keypair, link, password=PASSWORD)
    assert link.is_symlink()
    assert _mode(target) == 0o600
    assert _loads(target, keypair)


@posix_only
def test_device_is_not_changed(keypair: KeyPair) -> None:
    before = _mode(Path(os.devnull))
    save_secret_key(keypair, os.devnull, password=PASSWORD)
    assert _mode(Path(os.devnull)) == before


@pytest.mark.parametrize("name", ["missing/private.key", "."])
def test_errors_are_the_ones_of_write_text(
    tmp_path: Path, keypair: KeyPair, name: str
) -> None:
    path = tmp_path / name
    with pytest.raises(OSError) as expected:
        path.write_text("x", encoding="utf-8")
    with pytest.raises(OSError) as error:
        save_secret_key(keypair, path, password=PASSWORD)
    assert type(error.value) is type(expected.value)
    assert error.value.args == expected.value.args
    assert error.value.filename == expected.value.filename


def test_content_has_the_same_line_endings_as_write_text(
    tmp_path: Path, keypair: KeyPair
) -> None:
    path, reference = tmp_path / "private.key", tmp_path / "reference"
    save_secret_key(keypair, path, password=PASSWORD)
    reference.write_text(path.read_text(encoding="utf-8"), encoding="utf-8")
    assert path.read_bytes() == reference.read_bytes()
