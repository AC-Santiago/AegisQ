import errno
import os
import stat
import tempfile
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from aegisq import AegisCipher, KeyPair
from aegisq.keys import (
    change_secret_key_password,
    load_secret_key,
    save_secret_key,
)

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


def _refuse(code: int) -> Callable[..., None]:
    def call(*_: object, **__: object) -> None:
        raise OSError(code, os.strerror(code))

    return call


@pytest.fixture
def in_place(monkeypatch: pytest.MonkeyPatch) -> None:
    """La carpeta no deja crear archivos: se escribe sobre el que ya existe."""
    monkeypatch.setattr(tempfile, "mkstemp", _refuse(errno.EACCES))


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
@pytest.mark.usefixtures("umask", "in_place")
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
    fstat = os.fstat

    def fstat_0755(fd: int) -> os.stat_result:
        info = fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            return info
        return os.stat_result((stat.S_IFREG | 0o755, *info[1:]))

    monkeypatch.setattr(os, "fchmod", _refuse(code))
    monkeypatch.setattr(os, "fstat", fstat_0755)


@posix_only
@pytest.mark.usefixtures("in_place")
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
@pytest.mark.usefixtures("in_place")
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


def _interrupted(*_: object) -> None:
    raise KeyboardInterrupt


def _damaged_write(fd: int) -> None:
    os.write(fd, b"x")


@pytest.mark.parametrize(
    ("name", "function", "error"),
    [
        ("fsync", _refuse(errno.ENOSPC), OSError),
        ("fsync", _refuse(errno.EIO), OSError),
        ("fsync", _damaged_write, OSError),
        ("fsync", _interrupted, KeyboardInterrupt),
        ("replace", _interrupted, KeyboardInterrupt),
    ],
    ids=[
        "disk-full",
        "io-error",
        "damaged",
        "interrupted-write",
        "interrupted-replace",
    ],
)
@pytest.mark.parametrize("exists", [True, False])
def test_failed_write_changes_nothing(
    tmp_path: Path,
    keypair: KeyPair,
    monkeypatch: pytest.MonkeyPatch,
    name: str,
    function: Callable[..., None],
    error: type[BaseException],
    exists: bool,
) -> None:
    path = tmp_path / "private.key"
    if exists:
        path.write_text("previous key")
    monkeypatch.setattr(os, name, function)
    with pytest.raises(error):
        save_secret_key(keypair, path, password=PASSWORD)
    if exists:
        assert path.read_text() == "previous key"
    assert os.listdir(tmp_path) == (["private.key"] if exists else [])


def test_temporary_that_cannot_be_deleted_does_not_hide_the_error(
    tmp_path: Path, keypair: KeyPair, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "private.key"
    path.write_text("previous key")
    monkeypatch.setattr(os, "fsync", _refuse(errno.ENOSPC))
    monkeypatch.setattr(os, "unlink", _refuse(errno.EACCES))
    with pytest.raises(OSError) as error:
        save_secret_key(keypair, path, password=PASSWORD)
    assert error.value.errno == errno.ENOSPC
    assert path.read_text() == "previous key"


@posix_only
def test_open_file_without_a_name_is_written(tmp_path: Path, keypair: KeyPair) -> None:
    with tempfile.TemporaryFile(dir=tmp_path) as file:
        save_secret_key(keypair, f"/dev/fd/{file.fileno()}", password=PASSWORD)
        file.seek(0)
        assert file.read().startswith(b"-----BEGIN ENCRYPTED")
    assert os.listdir(tmp_path) == []


def test_key_that_another_program_has_open_can_be_saved(
    tmp_path: Path, keypair: KeyPair
) -> None:
    # Windows no deja sustituir un archivo abierto: se escribe encima.
    path = tmp_path / "private.key"
    path.write_text("previous key")
    with path.open():
        save_secret_key(keypair, path, password=PASSWORD)
    assert _loads(path, keypair)
    assert os.listdir(tmp_path) == ["private.key"]


@posix_only
def test_empty_file_that_is_already_open_gets_the_key(keypair: KeyPair) -> None:
    with tempfile.NamedTemporaryFile() as file:
        save_secret_key(keypair, file.name, password=PASSWORD)
        assert file.read().startswith(b"-----BEGIN ENCRYPTED")


@posix_only
@pytest.mark.parametrize("exists", [True, False])
@pytest.mark.parametrize("save", [True, False], ids=["save", "change"])
def test_link_that_the_system_forbids_is_not_followed(
    tmp_path: Path,
    keypair: KeyPair,
    monkeypatch: pytest.MonkeyPatch,
    exists: bool,
    save: bool,
) -> None:
    # Imita fs.protected_symlinks: un enlace de otro usuario en /tmp.
    target, link = tmp_path / "target", tmp_path / "link.key"
    if exists:
        target.write_text("another file")
    link.symlink_to(target)

    def guard(real: Callable[..., object]) -> Callable[..., object]:
        def call(path: object, *args: object, **options: object) -> object:
            if str(path) == str(link) and options.get("follow_symlinks", True):
                raise PermissionError(errno.EACCES, os.strerror(errno.EACCES))
            return real(path, *args, **options)

        return call

    monkeypatch.setattr(os, "stat", guard(os.stat))
    monkeypatch.setattr(os, "open", guard(os.open))
    with pytest.raises(PermissionError):
        if save:
            save_secret_key(keypair, link, password=PASSWORD)
        else:
            change_secret_key_password(link, password=PASSWORD, new_password=b"new")
    assert target.exists() == exists
    assert not exists or target.read_text() == "another file"


def test_full_disk_is_never_written_in_place(
    tmp_path: Path, keypair: KeyPair, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "private.key"
    path.write_text("previous key")
    monkeypatch.setattr(tempfile, "mkstemp", _refuse(errno.ENOSPC))
    with pytest.raises(OSError) as error:
        save_secret_key(keypair, path, password=PASSWORD)
    assert error.value.errno == errno.ENOSPC
    assert path.read_text() == "previous key"


@pytest.mark.parametrize("code", [errno.EBUSY, errno.EXDEV, errno.ENAMETOOLONG])
def test_file_that_cannot_be_replaced_is_written_in_place(
    tmp_path: Path, keypair: KeyPair, monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    # EBUSY: un archivo montado aparte, como los de un contenedor.
    path = tmp_path / "private.key"
    path.write_text("x" * 100_000)
    monkeypatch.setattr(os, "replace", _refuse(code))
    save_secret_key(keypair, path, password=PASSWORD)
    assert _loads(path, keypair)
    assert os.listdir(tmp_path) == ["private.key"]


@posix_only
@pytest.mark.skipif(
    os.name == "posix" and os.geteuid() == 0, reason="root ignora los permisos"
)
def test_folder_and_file_permissions_still_count(
    tmp_path: Path, keypair: KeyPair
) -> None:
    folder = tmp_path / "keys"
    folder.mkdir()
    path = folder / "private.key"
    path.write_text("previous key")
    path.chmod(0o400)
    with pytest.raises(PermissionError):
        save_secret_key(keypair, path, password=PASSWORD)
    assert path.read_text() == "previous key"

    path.chmod(0o644)
    folder.chmod(0o555)
    try:
        save_secret_key(keypair, path, password=PASSWORD)
    finally:
        folder.chmod(0o755)
    assert _loads(path, keypair)
    assert _mode(path) == 0o600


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
    assert sorted(os.listdir(tmp_path)) == ["link.key", "target.key"]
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
