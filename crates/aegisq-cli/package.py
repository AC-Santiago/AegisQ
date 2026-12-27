"""Package a built `aegisq` for download, and try the package.

python package.py TARGET OUT_DIR
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
LICENSE_FILE = re.compile(
    r"(licen[sc]e|copying|copyright|notice|unlicense)", re.IGNORECASE
)


def run(*command, **options):
    return subprocess.run(
        command, check=True, capture_output=True, text=True, **options
    ).stdout


def license_texts(folder):
    files = sorted(
        f for f in folder.iterdir() if f.is_file() and LICENSE_FILE.match(f.name)
    )
    text = "\n".join(f.read_text(encoding="utf-8") for f in files)
    if not text.strip():
        raise SystemExit(f"no license text in {folder}")
    return text


def third_party(target):
    """The licenses of what is linked into the binary ask to be distributed with it."""
    metadata = json.loads(
        run(
            "cargo",
            "metadata",
            "--locked",
            "--format-version=1",
            "--filter-platform",
            target,
            cwd=HERE,
        )
    )
    packages = {p["id"]: p for p in metadata["packages"]}
    nodes = {n["id"]: n for n in metadata["resolve"]["nodes"]}
    root = metadata["resolve"]["root"]
    linked, pending = set(), [root]
    while pending:
        node = pending.pop()
        if node not in linked:
            linked.add(node)
            pending += [
                d["pkg"]
                for d in nodes[node]["deps"]
                if any(k["kind"] is None for k in d["dep_kinds"])
            ]
    sections = []
    for package in sorted((packages[i] for i in linked), key=lambda p: p["name"]):
        if package["source"]:  # AegisQ itself has none: its license goes in LICENSE.
            sections.append(
                (
                    f"{package['name']} {package['version']} ({package['license']})",
                    license_texts(Path(package["manifest_path"]).parent),
                )
            )
    return "\n".join(
        f"{'=' * 80}\n{title}\n{'=' * 80}\n{text}" for title, text in sections
    )


def try_package(archive, version):
    with tempfile.TemporaryDirectory() as directory:
        shutil.unpack_archive(archive, directory)
        (folder,) = Path(directory).iterdir()
        command = folder / ("aegisq.exe" if os.name == "nt" else "aegisq")
        assert version in run(command, "--version")
        (folder / "password").write_text("only for this test")
        (folder / "data").write_bytes(bytes(range(256)) * 1000)
        run(command, "keygen", "-o", "ana", "--password-file", "password", cwd=folder)
        run(command, "encrypt", "-r", "ana.pub", "data", cwd=folder)
        run(
            command,
            "decrypt",
            "-k",
            "ana.key",
            "--password-file",
            "password",
            "-o",
            "back",
            "data.aegisq",
            cwd=folder,
        )
        assert (folder / "back").read_bytes() == (folder / "data").read_bytes()


def main():
    target, out = sys.argv[1], Path(sys.argv[2]).resolve()
    version = re.search(
        r'^version = "(.+)"$', (HERE / "Cargo.toml").read_text(), re.MULTILINE
    )[1]
    name = f"aegisq-{version}-{target}"
    binary = "aegisq.exe" if "windows" in target else "aegisq"
    built = Path(
        os.environ.get("CARGO_TARGET_DIR", HERE / "target"), target, "release", binary
    )
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as directory:
        notices = Path(directory, "THIRD-PARTY-LICENSES.txt")
        notices.write_text(third_party(target), encoding="utf-8")
        rust = Path(directory, "RUST-LIBRARY-LICENSES.html")
        sysroot = run("rustc", "--print", "sysroot", cwd=HERE).strip()
        shutil.copyfile(Path(sysroot, "share/doc/rust/COPYRIGHT-library.html"), rust)
        files = [built, HERE / "README.md", HERE / "LICENSE", notices, rust]
        if "windows" in target:
            archive = out / f"{name}.zip"
            with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as package:
                for file in files:
                    package.write(file, f"{name}/{file.name}")
        else:
            archive = out / f"{name}.tar.gz"
            with tarfile.open(archive, "w:gz") as package:
                for file in files:
                    package.add(file, f"{name}/{file.name}")
    try_package(archive, version)
    print(archive.name, archive.stat().st_size)


if __name__ == "__main__":
    main()
