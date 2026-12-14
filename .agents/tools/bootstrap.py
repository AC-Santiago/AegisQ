#!/usr/bin/env python3
"""Manage project-local Context7 configuration without running any clients."""

import argparse
import hashlib
import json
from pathlib import Path
import stat
import sys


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
            getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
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
        ).encode("utf-8"),
        ".pi/mcp.json": json_bytes({"mcpServers": {name: {
            "url": url, "exposure": "hidden", "toolExposure": dict.fromkeys(tools, "direct"),
        }}}),
        "opencode.json": json_bytes({"mcp": {name: {
            "type": "remote", "url": url, "oauth": False, "enabled": False,
        }}}),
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
        return (isinstance(value, dict) and value.keys() <= names and all(
            isinstance(key, list) and len(key) == width and all(type(n) is int for n in key)
            for key in value.values()
        ))

    if (not isinstance(receipt, dict) or receipt.keys() != {"files", "dirs"}
            or not valid_map(receipt["files"], outputs.keys(), 3)
            or receipt["files"].keys() != outputs.keys()
            or not valid_map(receipt["dirs"], set(DIRS), 2)):
        raise Refusal(STATE, reason)
    return receipt


def write_new(path, data):
    with path.open("xb") as stream:
        stream.write(data)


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
    # Preflight every target before creating or deleting anything.
    for name, data in outputs.items():
        info = inspect(root, name)
        if receipt is None:
            if info is not None:
                raise Refusal(name, "not owned by bootstrap")
        elif (info is None or info.st_size != len(data)
              or identity(root, name) != receipt["files"][name]
              or (root / name).read_bytes() != data):
            raise Refusal(name, "managed configuration drift")
    if receipt is not None:
        for name, key in receipt["dirs"].items():
            if identity(root, name, directory=True) != key:
                raise Refusal(name, "managed directory drift")

    lines = [f"MANIFEST {MANIFEST} sha256:{digest(raw)}"]
    if receipt is None and mode == "rollback":
        lines.append("UNCHANGED")
    elif receipt is None and mode == "check":
        lines.extend(f"MISSING {name}" for name in outputs)
    elif receipt is None:
        new_dirs = [name for name in DIRS if inspect(root, name, directory=True) is None]
        lines.extend(f"CREATE {name}" for name in outputs)
        lines.extend(f"CREATE {name}/" for name in new_dirs)
        lines.append(f"CREATE {STATE}")
        if mode == "apply":
            dirs = {}
            for name in new_dirs:
                (root / name).mkdir()
                dirs[name] = identity(root, name, directory=True)
            files = {}
            for name, data in outputs.items():
                write_new(root / name, data)
                files[name] = identity(root, name)
            write_new(root / STATE, json_bytes({"files": files, "dirs": dirs}))
    elif mode == "rollback":
        for name in outputs:
            (root / name).unlink()
            lines.append(f"REMOVE {name}")
        for name in receipt["dirs"]:
            path = root / name
            if any(path.iterdir()):
                lines.append(f"KEEP {name}/")
            else:
                path.rmdir()
                lines.append(f"REMOVE {name}/")
        (root / STATE).unlink()
        lines.append(f"REMOVE {STATE}")
    else:
        lines.extend(f"OK {name} sha256:{digest(data)}" for name, data in outputs.items())
    print("\n".join(lines))
    return int(mode == "check" and receipt is None)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("preview", "apply", "check", "rollback"),
                        nargs="?", default="preview")
    args = parser.parse_args()
    try:
        return manage(Path(__file__).absolute().parents[2], args.mode)
    except Refusal as exc:
        print(exc, file=sys.stderr)
    except OSError as exc:
        print(f"REFUSED bootstrap: filesystem operation failed (errno {exc.errno})", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
