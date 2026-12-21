#!/usr/bin/env python3
"""Manage project-local Context7 configuration without running any clients."""

import argparse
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
        <= {"files", "dirs", "stage", "removing"}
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
    return receipt


def stream_identity(stream):
    info = os.fstat(stream.fileno())
    return [info.st_dev, info.st_ino, info.st_mtime_ns]


def discard_file(path, key):
    # Never remove a replaced or subsequently modified temporary.
    if key is not None and identity(path.parent, path.name) == key:
        path.unlink()


def discard_directory(path, key):
    if identity(path.parent, path.name, True) == key and not any(path.iterdir()):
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


def save(root, receipt):
    path = None
    key = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=root / ".agents", prefix=".toolchain-", delete=False, buffering=0
        ) as stream:
            path = Path(stream.name)
            try:
                write_flushed(stream, json_bytes(receipt))
            finally:
                key = stream_identity(stream)
        path.replace(root / STATE)
    finally:
        if path is not None:
            discard_file(path, key)


def write_new(path, data):
    key = None
    complete = False
    try:
        with path.open("xb", buffering=0) as stream:
            try:
                write_flushed(stream, data)
            finally:
                key = stream_identity(stream)
        complete = True
    finally:
        if not complete:
            discard_file(path, key)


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
    stage = root / receipt["stage"][0] if receipt and "stage" in receipt else None
    removing = receipt is not None and receipt.get("removing", False)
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
    if receipt and (stage or removing) and mode in ("preview", "check"):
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
                    files[path] = identity(stage, str(index))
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
                save(root, receipt)
            finally:
                # A replace can publish successfully and then raise. Presence of a
                # receipt is deliberately conservative: leave its recovery data.
                if inspect(root, STATE) is None:
                    for path, key in files.items():
                        discard_file(path, key)
                    for path, key in directories.items():
                        if key is not None:
                            discard_directory(path, key)
                    discard_directory(stage, stage_key)
    else:
        lines.extend(
            f"OK {name} sha256:{digest(data)}" for name, data in outputs.items()
        )
    if stage and mode == "apply":
        for name in receipt["dirs"]:
            if inspect(root, name, True) is None and (stage / name).exists():
                (stage / name).rename(root / name)
        for index, name in enumerate(outputs):
            if inspect(root, name) is None and (stage / str(index)).exists():
                (stage / str(index)).rename(root / name)
        if inspect(root, receipt["stage"][0], True) is not None:
            stage.rmdir()
        del receipt["stage"]
        save(root, receipt)
    if receipt is not None and mode == "rollback":
        lines = lines[:1]
        receipt["removing"] = True
        save(root, receipt)
        for name in outputs:
            if inspect(root, name) is not None:
                (root / name).unlink()
                lines.append(f"REMOVE {name}")
        for name in receipt["dirs"]:
            path = root / name
            if inspect(root, name, True) is None:
                continue
            if any(path.iterdir()):
                lines.append(f"KEEP {name}/")
            else:
                path.rmdir()
                lines.append(f"REMOVE {name}/")
        if stage and inspect(root, receipt["stage"][0], True) is not None:
            for index in range(len(outputs)):
                (stage / str(index)).unlink(missing_ok=True)
            for name in receipt["dirs"]:
                if (stage / name).is_dir():
                    (stage / name).rmdir()
            stage.rmdir()
        (root / STATE).unlink()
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
