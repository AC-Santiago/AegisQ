#!/usr/bin/env python3
"""Manage project-local Context7 configuration without running any clients."""

import argparse
import ctypes
import errno
import hashlib
import json
import os
import stat
import sys
import tempfile
from pathlib import Path

MANIFEST = ".agents/toolchain.json"
STATE = ".agents/.toolchain-state.json"
DIRS = (".codex", ".pi")
ALTERNATES = ("opencode.jsonc", ".opencode/opencode.json", ".opencode/opencode.jsonc")
# Policy guard, not an alternative configuration source. Policy changes require review.
CONTEXT7 = {
    "server": "aegisq_context7",
    "url": "https://mcp.context7.com/mcp",
    "tools": ["resolve-library-id", "query-docs"],
}


class Refusal(Exception):
    def __init__(self, name, reason):
        super().__init__(f"REFUSED {name}: {reason}")


def inspect(root, name, directory=False):
    """Check existing path components without following links or reparse points."""
    path = root
    parts = Path(name).parts
    for index, part in enumerate(("", *parts)):
        path /= part
        try:
            info = path.lstat()
        except FileNotFoundError:
            return None
        relative = path.relative_to(root).as_posix()
        if stat.S_ISLNK(info.st_mode) or (
            getattr(info, "st_file_attributes", 0)
            & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
        ):
            raise Refusal(relative, "symlinks and reparse points are not supported")
        if directory or index < len(parts):
            if not stat.S_ISDIR(info.st_mode):
                raise Refusal(relative, "expected a directory")
        elif not stat.S_ISREG(info.st_mode) or info.st_nlink > 1:
            raise Refusal(relative, "expected a regular file with a single link")
    return info


def unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate JSON key")
    return obj


def read_json(root, name, reason):
    info = inspect(root, name)
    if info is None or info.st_size > 8192:
        raise Refusal(name, reason)
    data = (root / name).read_bytes()
    try:
        return data, json.loads(data.decode("utf-8"), object_pairs_hook=unique_object)
    except (ValueError, RecursionError):
        raise Refusal(name, reason) from None


def json_bytes(value):
    return (json.dumps(value, indent=2) + "\n").encode("utf-8")


def render(policy):
    name, url, tools = (policy[key] for key in ("server", "url", "tools"))
    return {
        ".codex/config.toml": (
            f"[mcp_servers.{name}]\nurl = {json.dumps(url)}\n"
            f"enabled_tools = {json.dumps(tools)}\n"
        ).encode(),
        ".pi/mcp.json": json_bytes(
            {
                "mcpServers": {
                    name: {
                        "url": url,
                        "exposure": "hidden",
                        "toolExposure": dict.fromkeys(tools, "direct"),
                    }
                }
            }
        ),
        "opencode.json": json_bytes(
            {
                "mcp": {
                    name: {
                        "type": "remote",
                        "url": url,
                        "oauth": False,
                        "enabled": False,
                    }
                }
            }
        ),
        ".mcp.json": json_bytes({"mcpServers": {name: {"type": "http", "url": url}}}),
    }


def identity(root, name, directory=False):
    # Use stat after link checks for file IDs on Windows as well as POSIX.
    if inspect(root, name, directory) is None:
        return None
    info = (root / name).stat()
    if not info.st_ino:
        raise Refusal(name, "filesystem does not provide stable file IDs")
    key = [info.st_dev, info.st_ino]
    return key if directory else [*key, info.st_mtime_ns]


def ownership(root, outputs):
    if inspect(root, STATE) is None:
        return None
    reason = "invalid ownership receipt"
    _, receipt = read_json(root, STATE, reason)

    def valid_map(value, names, width):
        return (
            isinstance(value, dict)
            and value.keys() <= names
            and all(
                isinstance(key, list)
                and len(key) == width
                and all(type(n) is int for n in key)
                for key in value.values()
            )
        )

    if (
        not isinstance(receipt, dict)
        or not {"files", "dirs"}
        <= receipt.keys()
        <= {"files", "dirs", "stage", "removing", "quarantine", "pending"}
        or not valid_map(receipt["files"], outputs.keys(), 3)
        or receipt["files"].keys() != outputs.keys()
        or not valid_map(receipt["dirs"], set(DIRS), 2)
    ):
        raise Refusal(STATE, reason)
    if "stage" in receipt:
        stage = receipt["stage"]
        if (
            not isinstance(stage, list)
            or len(stage) != 3
            or not isinstance(stage[0], str)
            or Path(stage[0]).parts != (".agents", Path(stage[0]).name)
            or not Path(stage[0]).name.startswith(".toolchain-")
            or any(type(n) is not int for n in stage[1:])
            or identity(root, stage[0], True) not in (None, stage[1:])
        ):
            raise Refusal(STATE, reason)
    if "removing" in receipt and receipt["removing"] is not True:
        raise Refusal(STATE, reason)
    if "quarantine" in receipt:
        item = receipt["quarantine"]
        if (
            not (receipt.get("removing") or "stage" in receipt)
            or not isinstance(item, list)
            or len(item) != 3
            or not isinstance(item[0], str)
            or Path(item[0]).parts != (".agents", Path(item[0]).name)
            or not Path(item[0]).name.startswith(".toolchain-cleanup-")
            or any(type(n) is not int for n in item[1:])
            or identity(root, item[0], True) not in (None, item[1:])
        ):
            raise Refusal(STATE, reason)
    if "pending" in receipt:
        item = receipt["pending"]
        allowed = set(outputs) | set(receipt["dirs"])
        if "stage" in receipt:
            stage = receipt["stage"][0]
            allowed |= {stage, *(f"{stage}/{i}" for i in range(len(outputs)))}
            allowed |= {f"{stage}/{name}" for name in receipt["dirs"]}
        if (
            "quarantine" not in receipt
            or not isinstance(item, list)
            or len(item) != 3
            or not isinstance(item[0], str)
            or item[0] not in allowed
            or type(item[2]) is not bool
            or not isinstance(item[1], list)
            or len(item[1]) != (2 if item[2] else 3)
            or any(type(n) is not int for n in item[1])
        ):
            raise Refusal(STATE, reason)
    return receipt


def stream_identity(stream):
    info = os.fstat(stream.fileno())
    return [info.st_dev, info.st_ino, info.st_mtime_ns]


def atomic_rename():
    """Select an exclusive move; never emulate it by inspecting the target."""
    if sys.platform == "win32":
        # Windows os.rename refuses existing targets, unlike POSIX rename.
        return os.rename
    libc = ctypes.CDLL(None, use_errno=True)
    try:
        if sys.platform == "darwin":
            move = libc.renamex_np
            move.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]

            def invoke(src, dst):
                return move(src, dst, 4)  # RENAME_EXCL
        elif sys.platform.startswith("linux"):
            move = libc.renameat2
            move.argtypes = [
                ctypes.c_int,
                ctypes.c_char_p,
                ctypes.c_int,
                ctypes.c_char_p,
                ctypes.c_uint,
            ]

            def invoke(src, dst):
                return move(-100, src, -100, dst, 1)  # AT_FDCWD, RENAME_NOREPLACE
        else:
            raise Refusal(
                "bootstrap", "atomic no-replace rename unavailable on this platform"
            )
    except AttributeError:
        raise Refusal(
            "bootstrap", "atomic no-replace rename unavailable in libc"
        ) from None
    move.restype = ctypes.c_int

    def exclusive(source, destination):
        if invoke(os.fsencode(source), os.fsencode(destination)):
            code = ctypes.get_errno()
            if code in (errno.ENOSYS, errno.ENOTSUP, errno.EINVAL):
                raise Refusal(
                    "bootstrap",
                    "atomic no-replace operation unavailable; use a supported filesystem",
                )
            raise OSError(code, os.strerror(code), os.fspath(destination))

    return exclusive


def rename_noreplace(source, destination):
    atomic_rename()(source, destination)


def preflight_moves(root):
    """Exercise real file and directory moves before changing any receipt."""
    move = atomic_rename()
    parent = root / ".agents"
    device = parent.stat().st_dev
    for folder in (root, *(root / name for name in DIRS)):
        if (
            inspect(root, folder.relative_to(root).as_posix(), True)
            and folder.stat().st_dev != device
        ):
            raise Refusal("bootstrap", "atomic moves require a single filesystem")
    probe = parent / (".move-probe-" + os.urandom(12).hex())
    os.mkdir(probe, 0o700)
    try:
        for directory in (False, True):
            a, b = probe / "source", probe / "target"
            create = (
                os.mkdir
                if directory
                else lambda p: os.close(os.open(p, os.O_CREAT | os.O_EXCL, 0o600))
            )
            remove = os.rmdir if directory else os.unlink
            try:
                create(a)
                move(a, b)
                create(a)
                try:
                    move(a, b)
                except FileExistsError:
                    continue
                raise Refusal("bootstrap", "filesystem replaced an occupied probe")
            finally:
                for path in (a, b):
                    if path.exists():
                        remove(path)
    finally:
        os.rmdir(probe)


def discard(path, key, directory=False, *, quarantine=None, expected=None):
    """Detach into a private namespace BEFORE the last ownership check.

    Peers must not enter the random 0700 quarantine or retain writable handles
    to its contents. This is accidental-writer isolation, not an adversarial
    same-UID security boundary. Never recursively delete or adopt a residue.
    """
    if key is None or identity(path.parent, path.name, directory) != key:
        return False
    if directory and any(path.iterdir()):
        return False
    if not directory and expected is None:
        raise Refusal(path, "unknown temporary contents; inspect before retry")
    private = quarantine is None
    if private:
        quarantine = Path(
            tempfile.mkdtemp(dir=path.parent, prefix=".bootstrap-quarantine-")
        )
    detached = quarantine / "entry"
    try:
        rename_noreplace(path, detached)
        if (
            identity(quarantine, "entry", directory) != key
            or (directory and any(detached.iterdir()))
            or (
                not directory
                and (
                    detached.stat().st_size != len(expected)
                    or detached.read_bytes() != expected
                )
            )
        ):
            raise Refusal(path, "concurrent change retained; inspect and retry cleanup")
        if directory:
            detached.rmdir()
        else:
            detached.unlink()
        return True
    finally:
        # Restore on validation/ordinary I/O failure, but never overwrite a peer.
        if detached.exists() or detached.is_symlink():
            try:
                rename_noreplace(detached, path)
            except OSError:
                raise Refusal(
                    path, f"cleanup retained data at {detached}; reconcile before retry"
                ) from None
        if private and not any(quarantine.iterdir()):
            quarantine.rmdir()


def recover_cleanup(root, receipt):
    """Restore an interrupted detach before normal drift validation; never adopt."""
    if "pending" not in receipt:
        return
    source, _, _ = receipt["pending"]
    parent = Path(source).parent.as_posix()
    if parent != ".":
        current = identity(root, parent, True)
        if parent in receipt["dirs"] and current != receipt["dirs"][parent]:
            raise Refusal(parent, "managed directory drift")
    detached = root / receipt["quarantine"][0] / "entry"
    if detached.exists() or detached.is_symlink():
        try:
            rename_noreplace(detached, root / source)
        except OSError:
            raise Refusal(
                source, f"cleanup retained data at {detached}; reconcile before retry"
            ) from None
    del receipt["pending"]
    save(root, receipt)


def remove_owned(root, receipt, name, key, directory=False, *, expected=None):
    """Journal isolation before moving anything out of the shared namespace."""
    if "quarantine" not in receipt:
        path = Path(
            tempfile.mkdtemp(dir=root / ".agents", prefix=".toolchain-cleanup-")
        )
        quarantine_key = identity(path.parent, path.name, True)
        receipt["quarantine"] = [path.relative_to(root).as_posix(), *quarantine_key]
        try:
            save(root, receipt)
        except (OSError, Refusal):
            # A save may publish and then raise. Only discard an unjournaled,
            # still-empty directory; otherwise recovery owns the isolation area.
            _, stored = read_json(root, STATE, "invalid ownership receipt")
            if (
                not isinstance(stored, dict)
                or stored.get("quarantine") != receipt["quarantine"]
            ):
                discard_directory(path, quarantine_key)
            raise
    quarantine = root / receipt["quarantine"][0]
    current = identity(quarantine.parent, quarantine.name, True)
    if current is None:
        # A prior interruption may have removed the empty quarantine at completion.
        del receipt["quarantine"]
        return remove_owned(root, receipt, name, key, directory, expected=expected)
    if current != receipt["quarantine"][1:] or any(quarantine.iterdir()):
        raise Refusal(STATE, "cleanup quarantine changed; reconcile before retry")
    receipt["pending"] = [name, key, directory]
    save(root, receipt)
    removed = discard(
        root / name, key, directory, quarantine=quarantine, expected=expected
    )
    del receipt["pending"]
    save(root, receipt)
    return removed


def finish_cleanup(root, receipt):
    if "quarantine" in receipt:
        quarantine = root / receipt["quarantine"][0]
        current = identity(quarantine.parent, quarantine.name, True)
        if current is not None:
            if current != receipt["quarantine"][1:]:
                raise Refusal(
                    STATE, "cleanup quarantine changed; reconcile before retry"
                )
            quarantine.rmdir()
        del receipt["quarantine"]
        save(root, receipt)


def discard_directory(path, key):
    # Private preparation directories are never published by the adapter.
    # Only remove an empty one; keep its hard-link workflow independent of Linux.
    if (
        key is not None
        and identity(path.parent, path.name, True) == key
        and not any(path.iterdir())
    ):
        path.rmdir()


def write_flushed(stream, data):
    remaining = memoryview(data)
    while remaining:
        written = stream.write(remaining)
        if written is None or written <= 0:
            raise OSError("incomplete temporary write")
        remaining = remaining[written:]
    stream.flush()
    os.fsync(stream.fileno())


def save(root, receipt, *, initial=False):
    path = None
    key = expected = None
    data = json_bytes(receipt)
    try:
        with tempfile.NamedTemporaryFile(
            dir=root / ".agents", prefix=".toolchain-", delete=False, buffering=0
        ) as stream:
            path = Path(stream.name)
            try:
                write_flushed(stream, data)
            finally:
                key = stream_identity(stream)
                expected = data[: stream.tell()]
        if initial:
            rename_noreplace(path, root / STATE)
        else:
            path.replace(root / STATE)
    finally:
        if path is not None:
            discard(path, key, expected=expected)


def write_new(path, data):
    key = expected = None
    complete = False
    try:
        with path.open("xb", buffering=0) as stream:
            try:
                write_flushed(stream, data)
            finally:
                key = stream_identity(stream)
                # Use our write offset, not the size or bytes at a shared name.
                expected = data[: stream.tell()]
        complete = True
    finally:
        if not complete:
            discard(path, key, expected=expected)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def manage(root, mode):
    inspect(root, ".agents/tools/bootstrap.py")
    reason = "invalid Context7 declaration"
    raw, policy = read_json(root, MANIFEST, reason)
    if policy != CONTEXT7:
        raise Refusal(MANIFEST, reason)
    outputs = render(policy)
    for name in ALTERNATES:
        if inspect(root, name) is not None:
            raise Refusal(name, "alternate OpenCode configuration exists")
    receipt = ownership(root, outputs)
    if mode in ("apply", "rollback"):
        preflight_moves(root)
    stage = root / receipt["stage"][0] if receipt and "stage" in receipt else None
    removing = receipt is not None and receipt.get("removing", False)
    if receipt and "pending" in receipt:
        if mode in ("preview", "check"):
            raise Refusal(STATE, "incomplete operation; run apply or rollback")
        if mode == "apply" and removing:
            raise Refusal(STATE, "incomplete rollback; run rollback")
        recover_cleanup(root, receipt)
    # Preflight every target, including unpublished staged objects.
    for index, (name, data) in enumerate(outputs.items()):
        info = inspect(root, name)
        if receipt is None:
            if info is not None:
                raise Refusal(name, "not owned by bootstrap")
        else:
            source = (
                name
                if info is not None or stage is None
                else (stage / str(index)).relative_to(root).as_posix()
            )
            info = inspect(root, source)
            if info is None and removing:
                continue
            if (
                info is None
                or info.st_size != len(data)
                or identity(root, source) != receipt["files"][name]
                or (root / source).read_bytes() != data
            ):
                raise Refusal(name, "managed configuration drift")
    if receipt is not None:
        for name, key in receipt["dirs"].items():
            source = (
                name
                if inspect(root, name, True) is not None or stage is None
                else (stage / name).relative_to(root).as_posix()
            )
            actual = identity(root, source, True)
            if actual != key and not (actual is None and removing):
                raise Refusal(name, "managed directory drift")
    if (
        receipt
        and (stage or removing or "quarantine" in receipt)
        and mode in ("preview", "check")
    ):
        raise Refusal(STATE, "incomplete operation; run apply or rollback")
    if removing and mode == "apply":
        raise Refusal(STATE, "incomplete rollback; run rollback")

    lines = [f"MANIFEST {MANIFEST} sha256:{digest(raw)}"]
    if receipt is None and mode == "rollback":
        lines.append("UNCHANGED")
    elif receipt is None and mode == "check":
        lines.extend(f"MISSING {name}" for name in outputs)
    elif receipt is None:
        new_dirs = [
            name for name in DIRS if inspect(root, name, directory=True) is None
        ]
        lines.extend(f"CREATE {name}" for name in outputs)
        lines.extend(f"CREATE {name}/" for name in new_dirs)
        lines.append(f"CREATE {STATE}")
        if mode == "apply":
            stage = Path(tempfile.mkdtemp(dir=root / ".agents", prefix=".toolchain-"))
            stage_key = identity(stage.parent, stage.name, True)
            directories = {}
            files = {}
            try:
                for name in new_dirs:
                    path = stage / name
                    # A failed mkdir cannot establish ownership, even if a
                    # directory now exists at that name.
                    path.mkdir()
                    directories[path] = identity(stage, name, True)
                for index, data in enumerate(outputs.values()):
                    path = stage / str(index)
                    write_new(path, data)
                    files[path] = (identity(stage, str(index)), data)
                relative = stage.relative_to(root).as_posix()
                receipt = {
                    "files": {
                        name: identity(root, f"{relative}/{index}")
                        for index, name in enumerate(outputs)
                    },
                    "dirs": {
                        name: identity(root, f"{relative}/{name}", True)
                        for name in new_dirs
                    },
                    "stage": [relative, *stage_key],
                }
                save(root, receipt, initial=True)
            finally:
                # A replace can publish successfully and then raise. Presence of a
                # receipt is deliberately conservative: leave its recovery data.
                if inspect(root, STATE) is None:
                    for path, (key, data) in files.items():
                        discard(path, key, expected=data)
                    for path, key in directories.items():
                        if key is not None:
                            discard_directory(path, key)
                    discard_directory(stage, stage_key)
    else:
        lines.extend(
            f"OK {name} sha256:{digest(data)}" for name, data in outputs.items()
        )
    if stage and mode == "apply":
        # A still-staged object must win its own no-replace publication.
        # Skipping a newly occupied directory would write into a peer's tree.
        for name, key in receipt["dirs"].items():
            if (stage / name).exists():
                rename_noreplace(stage / name, root / name)
            if identity(root, name, True) != key:
                raise Refusal(name, "managed directory drift")
        for index, (name, data) in enumerate(outputs.items()):
            if (stage / str(index)).exists():
                rename_noreplace(stage / str(index), root / name)
            if (
                identity(root, name) != receipt["files"][name]
                or (root / name).read_bytes() != data
            ):
                raise Refusal(name, "managed configuration drift")
        if inspect(root, receipt["stage"][0], True) is not None:
            if not remove_owned(
                root, receipt, receipt["stage"][0], receipt["stage"][1:], True
            ):
                raise Refusal(stage, "cleanup residue; inspect before retry")
        finish_cleanup(root, receipt)
        del receipt["stage"]
        save(root, receipt)
    if receipt is not None and mode == "rollback":
        lines = lines[:1]
        receipt["removing"] = True
        save(root, receipt)
        for name in outputs:
            if inspect(root, name) is not None:
                if not remove_owned(
                    root, receipt, name, receipt["files"][name], expected=outputs[name]
                ):
                    raise Refusal(name, "managed configuration drift during cleanup")
                lines.append(f"REMOVE {name}")
        for name in receipt["dirs"]:
            path = root / name
            if inspect(root, name, True) is None:
                continue
            if any(path.iterdir()):
                lines.append(f"KEEP {name}/")
            else:
                if not remove_owned(root, receipt, name, receipt["dirs"][name], True):
                    raise Refusal(name, "managed directory drift during cleanup")
                lines.append(f"REMOVE {name}/")
        if stage and inspect(root, receipt["stage"][0], True) is not None:
            for index, name in enumerate(outputs):
                path = stage / str(index)
                if path.exists() and not remove_owned(
                    root,
                    receipt,
                    path.relative_to(root).as_posix(),
                    receipt["files"][name],
                    expected=outputs[name],
                ):
                    raise Refusal(name, "managed configuration drift during cleanup")
            for name, key in receipt["dirs"].items():
                path = stage / name
                if path.exists() and not remove_owned(
                    root, receipt, path.relative_to(root).as_posix(), key, True
                ):
                    raise Refusal(name, "managed directory drift during cleanup")
            if not remove_owned(
                root, receipt, receipt["stage"][0], receipt["stage"][1:], True
            ):
                raise Refusal(stage, "cleanup residue; inspect before retry")
        finish_cleanup(root, receipt)
        if not discard(
            root / STATE, identity(root, STATE), expected=json_bytes(receipt)
        ):
            raise Refusal(STATE, "ownership receipt changed during cleanup")
        lines.append(f"REMOVE {STATE}")
    print("\n".join(lines))
    return int(mode == "check" and receipt is None)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "mode",
        choices=("preview", "apply", "check", "rollback"),
        nargs="?",
        default="preview",
    )
    args = parser.parse_args()
    try:
        return manage(Path(__file__).absolute().parents[2], args.mode)
    except Refusal as exc:
        print(exc, file=sys.stderr)
    except OSError as exc:
        print(
            f"REFUSED bootstrap: filesystem operation failed (errno {exc.errno})",
            file=sys.stderr,
        )
    return 2


if __name__ == "__main__":
    sys.exit(main())
