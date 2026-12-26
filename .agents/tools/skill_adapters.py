#!/usr/bin/env python3
"""Opt-in project-local Claude skill pointers; native clients need no adapter."""

import argparse
import os
import sys
import tempfile
from pathlib import Path

from bootstrap import Refusal, digest, discard_directory, identity, inspect, write_new
from check_policy import ID, frontmatter


def pointers(root):
    """Render only metadata and canonical paths, never skill bodies/attachments."""
    base = ".agents/skills"
    if inspect(root, base, directory=True) is None:
        raise Refusal(base, "canonical skills missing")
    outputs = {}
    for folder in sorted((root / base).iterdir()):
        relative = folder.relative_to(root).as_posix()
        inspect(root, relative, directory=folder.is_dir())
        if not folder.is_dir():
            continue  # The canonical index is not a skill.
        name = folder.name
        if len(name) > 64 or not ID.fullmatch(name):
            raise Refusal(relative, "invalid skill ID")
        source = f"{relative}/SKILL.md"
        if inspect(root, source) is None:
            raise Refusal(source, "canonical skill missing")
        doc = (root / source).read_text(encoding="utf-8")
        error = frontmatter(name, doc)
        if error:
            raise Refusal(source, error)
        description = next(
            line
            for line in doc.split("\n---\n", 1)[0].splitlines()
            if line.startswith("description:")
        )
        outputs[f".claude/skills/{name}/SKILL.md"] = (
            f"---\nname: {name}\n{description}\n---\n\n"
            "<!-- Generated pointer; edit only the canonical skill. -->\n"
            f"Read `{source}` from the project root before acting.\n"
            f"Resolve all relative references from `{relative}/`, not this view.\n"
        ).encode()
    if not outputs:
        raise Refusal(base, "canonical skills missing")
    return outputs


def publish(root, path, data):
    """Publish complete bytes exclusively; never recursively delete staging."""
    stage = Path(tempfile.mkdtemp(dir=root / ".agents", prefix=".skill-adapters-"))
    directory = identity(stage.parent, stage.name, True)
    staged = stage / "SKILL.md"
    try:
        write_new(staged, data)
        original = staged.lstat()
        try:
            os.link(staged, path)
        finally:
            # Release our private name, not the contents of the shared inode.
            # Edits through the published link must survive, including an edit
            # followed by restoration of the original bytes. mtime is not name
            # ownership. Never unlink a replacement or the published view.
            current = staged.lstat()
            if not os.path.samestat(original, current):
                raise Refusal(
                    staged.relative_to(root).as_posix(),
                    "temporary pointer replaced; reconcile staging before retry",
                )
            staged.unlink()
    finally:
        discard_directory(stage, directory)
    name = path.relative_to(root).as_posix()
    info = inspect(root, name)
    if info is None or info.st_size != len(data) or path.read_bytes() != data:
        raise Refusal(name, "collision or pointer drift")


def manage(root, mode):
    outputs = pointers(root)
    # Preflight the entire reserved view before publishing any file. No merging,
    # overwriting, ownership receipt, deletion, or HOME/profile inspection.
    if inspect(root, ".claude/skills", directory=True) is not None:
        expected = {Path(name).parent.name for name in outputs}
        for folder in sorted((root / ".claude/skills").iterdir()):
            relative = folder.relative_to(root).as_posix()
            inspect(root, relative, directory=True)
            if folder.name not in expected:
                raise Refusal(relative, "unexpected view entry")
            for child in sorted(folder.iterdir()):
                if child.name != "SKILL.md":
                    raise Refusal(
                        child.relative_to(root).as_posix(), "unexpected view entry"
                    )
    missing = []
    lines = []
    for name, data in outputs.items():
        info = inspect(root, name)
        if info is None:
            missing.append(name)
            lines.append(f"{'MISSING' if mode == 'check' else 'CREATE'} {name}")
        elif info.st_size != len(data) or (root / name).read_bytes() != data:
            raise Refusal(name, "collision or pointer drift")
        else:
            lines.append(f"OK {name} sha256:{digest(data)}")
    if mode == "apply":
        for name in missing:
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            inspect(root, path.parent.relative_to(root).as_posix(), directory=True)
            publish(root, path, outputs[name])
    print("\n".join(lines))
    return int(mode == "check" and bool(missing))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "mode", choices=("preview", "apply", "check"), nargs="?", default="preview"
    )
    parser.add_argument(
        "--claude", action="store_true", help="opt in to .claude/skills pointer views"
    )
    args = parser.parse_args()
    if not args.claude:
        print("NATIVE: no adapters requested")
        return 0
    try:
        return manage(Path(__file__).absolute().parents[2], args.mode)
    except Refusal as exc:
        print(exc, file=sys.stderr)
    except UnicodeError:
        print("REFUSED canonical skills: invalid UTF-8", file=sys.stderr)
    except OSError as exc:
        print(
            f"REFUSED skill adapters: filesystem operation failed (errno {exc.errno})",
            file=sys.stderr,
        )
    return 2


if __name__ == "__main__":
    sys.exit(main())
