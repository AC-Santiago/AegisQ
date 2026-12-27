#!/usr/bin/env python3
"""Stable release gate (stdlib only).

validate installs one exact artifact on its native host and writes its manifest
ONLY after installed-package checks pass. verify checks all six manifests and
all upload bytes without building anything. Successful evidence may come from
an earlier positive attempt of the same run, never a future attempt or other run.
See --help for required provenance.

Manifests are evidence, not signatures: authenticity depends on GitHub's
same-run artifact service, trusted tagged workflow/actions and hosted runners.
No independent host/build attestation is claimed here.
"""
import argparse
from email.parser import BytesParser
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import venv
import xml.etree.ElementTree as ET
import zipfile


PLATFORMS = {
    "linux-x86_64": r"manylinux_(?:\d+_\d+|2014)_x86_64",
    "linux-aarch64": r"manylinux_(?:\d+_\d+|2014)_aarch64",
    "windows-x86_64": r"win_amd64",
    "macos-x86_64": r"macosx_\d+_\d+_x86_64",
    "macos-aarch64": r"macosx_\d+_\d+_arm64",
}
TARGETS = {*PLATFORMS, "sdist"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def file_hash(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def inventory(folder):
    paths = list(folder.iterdir())
    require(all(p.is_file() and not p.is_symlink() for p in paths),
            f"non-regular entry in {folder}")
    return {p.name: p for p in paths}


def filename_ok(name, target, version):
    if target == "sdist":
        return name == f"aegisq_pqc-{version}.tar.gz"
    prefix = f"aegisq_pqc-{version}-cp311-abi3-"
    if not name.startswith(prefix) or not name.endswith(".whl"):
        return False
    return all(re.fullmatch(PLATFORMS[target], tag)
               for tag in name[len(prefix):-4].split("."))


def provenance(args):
    return {"schema": 1, "version": args.version, "sha": args.sha,
            "run_id": args.run_id, "run_attempt": args.run_attempt}


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f"duplicate manifest key: {key}")
        result[key] = value
    return result


def verify(args):
    require(re.fullmatch(r"[1-9][0-9]*", args.run_attempt), "invalid verification attempt")
    files = inventory(args.dist)
    manifests = inventory(args.manifests)
    require(set(manifests) == {f"{target}.json" for target in TARGETS},
            "expected exactly six validation manifests")
    validated = {}
    for target in sorted(TARGETS):
        data = json.loads(manifests[f"{target}.json"].read_text(), object_pairs_hook=unique_object)
        require(isinstance(data, dict), "invalid manifest object")
        require(set(data) == {*provenance(args), "target", "files"}, "invalid manifest schema")
        require(all(data[k] == v for k, v in provenance(args).items() if k != "run_attempt"),
                f"wrong validation provenance: {target}")
        attempt = data["run_attempt"]
        require(isinstance(attempt, str) and re.fullmatch(r"[1-9][0-9]*", attempt)
                and int(attempt) <= int(args.run_attempt), f"wrong validation attempt: {target}")
        require(data["target"] == target, "wrong validation target")
        entries = data["files"]
        require(isinstance(entries, dict) and len(entries) == 1,
                "expected exactly one validated file per target")
        name, digest = next(iter(entries.items()))
        require(filename_ok(name, target, args.version), f"wrong distribution: {name}")
        require(isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest),
                f"invalid SHA-256: {name}")
        require(name not in validated, f"duplicate distribution: {name}")
        validated[name] = digest
    require(set(files) == set(validated), "upload inventory differs from validated matrix")
    for name, digest in validated.items():
        require(file_hash(files[name]) == digest, f"SHA-256 mismatch: {name}")
    print("Verified 6 release artifacts.")


def metadata_ok(raw, version):
    metadata = BytesParser().parsebytes(raw)
    require(metadata.get("Name", "").replace("_", "-").lower() == "aegisq-pqc",
            "wrong distribution metadata name")
    require(metadata.get("Version") == version, "wrong distribution metadata version")


def wheel_content(path, version):
    with zipfile.ZipFile(path) as wheel:
        names = wheel.namelist()
        require(len(names) == len(set(names)), "duplicate wheel members")
        metadata = [n for n in names if n.endswith(".dist-info/METADATA")]
        require(len(metadata) == 1, "expected one wheel METADATA")
        metadata_ok(wheel.read(metadata[0]), version)
        require({"aegisq/__init__.py", "aegisq/py.typed", "aegisq/_aegisq_core.pyi"}
                <= set(names), "missing public package or type information")
        require(any(n.startswith("aegisq/_aegisq_core") and n.endswith((".so", ".pyd"))
                    for n in names), "missing native extension")


def native_host(target):
    system = {"Linux": "linux", "Windows": "windows", "Darwin": "macos"}.get(platform.system())
    machine = platform.machine().lower()
    arch = {"amd64": "x86_64", "arm64": "aarch64"}.get(machine, machine)
    expected = "linux-x86_64" if target == "sdist" else target
    require(f"{system}-{arch}" == expected, f"non-native validation host for {target}")


def validate(args):
    native_host(args.target)
    files = inventory(args.dist)
    require(len(files) == 1, "expected exactly one input artifact")
    name, artifact = next(iter(files.items()))
    require(filename_ok(name, args.target, args.version), "unexpected artifact filename")
    artifact = artifact.resolve()
    digest = file_hash(artifact)
    require(args.regression.is_file(), "missing F0-008 installed-package regression")
    require(not args.manifest.exists(), "refusing to overwrite validation evidence")
    if args.target == "sdist":
        with tarfile.open(artifact, "r:gz") as archive:
            members = archive.getmembers()
            require(all(not m.issym() and not m.islnk() and
                        not Path(m.name).is_absolute() and ".." not in Path(m.name).parts
                        for m in members), "unsafe sdist member")
            metadata = [m for m in members if m.name.count("/") == 1
                        and m.name.endswith("/PKG-INFO") and m.isfile()]
            require(len(metadata) == 1, "expected one sdist PKG-INFO")
            metadata_ok(archive.extractfile(metadata[0]).read(), args.version)
    else:
        wheel_content(artifact, args.version)
    with tempfile.TemporaryDirectory(prefix="aegisq-release-") as directory:
        scratch = Path(directory)
        venv.EnvBuilder(with_pip=True).create(scratch / "venv")
        python = scratch / "venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        env = os.environ.copy()
        for key in ("PYTHONPATH", "PYTHONHOME", "PYTEST_ADDOPTS", "PYTEST_PLUGINS"):
            env.pop(key, None)
        env["PYTHONNOUSERSITE"] = "1"
        env["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
        env["PIP_NO_CACHE_DIR"] = "1"

        def run(*command):
            subprocess.run([str(python), *map(str, command)], cwd=scratch,
                           env=env, check=True)

        # The sdist build is diagnostic only, never an upload replacement.
        install = artifact
        if args.target == "sdist":
            built = scratch / "built"
            run("-m", "pip", "wheel", "--no-deps", "--wheel-dir", built, artifact)
            wheels = list(built.glob("*.whl"))
            require(len(wheels) == 1, "sdist did not build exactly one wheel")
            install = wheels[0]
            wheel_content(install, args.version)
        run("-m", "pip", "install", "--no-deps", install)
        run("-m", "pip", "install", "pytest")
        # -I and scratch cwd prevent checkout imports, even with runner PYTHONPATH.
        run("-I", "-c", "\n".join([
            "import importlib.metadata, pathlib, sys, aegisq",
            "import aegisq._aegisq_core as native",
            f"assert importlib.metadata.version('aegisq-pqc') == {args.version!r}",
            f"assert aegisq.__version__ == {args.version!r}",
            "assert pathlib.Path(aegisq.__file__).is_relative_to(sys.prefix)",
            "assert pathlib.Path(native.__file__).is_relative_to(sys.prefix)",
            "cipher = aegisq.AegisCipher()",
            "keys = cipher.generate_keypair()",
            "message = b'release smoke test'",
            "assert cipher.decrypt(cipher.encrypt(message, keys.public_key), keys.secret_key) == message",
        ]))
        shutil.copyfile(args.regression, scratch / "test_native_stubs.py")
        report = scratch / "regression.xml"
        run("-I", "-m", "pytest", "-q", "--noconftest", "--confcutdir", scratch,
            "--rootdir", scratch, "--import-mode=importlib", "-p", "no:cacheprovider",
            "--junitxml", report, "test_native_stubs.py")
        cases = ET.parse(report).findall(".//testcase")
        require(cases and all(not list(case) for case in cases),
                "F0-008 regression must execute without skips, xfails, or failures")
    require(file_hash(artifact) == digest, "artifact changed during validation")
    data = {**provenance(args), "target": args.target, "files": {name: digest}}
    args.manifest.parent.mkdir(parents=True, exist_ok=True)
    with args.manifest.open("x") as stream:
        json.dump(data, stream, indent=2, sort_keys=True)
        stream.write("\n")
    print(f"Validated {name}: {digest}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("validate", "verify"):
        sub = commands.add_parser(command)
        sub.add_argument("--dist", type=Path, required=True)
        sub.add_argument("--version", required=True, help="stable tag version without v")
        sub.add_argument("--sha", required=True, help="github.sha from this tagged run")
        sub.add_argument("--run-id", required=True)
        sub.add_argument("--run-attempt", required=True)
        if command == "validate":
            sub.add_argument("--target", choices=sorted(TARGETS), required=True)
            sub.add_argument("--manifest", type=Path, required=True)
            sub.add_argument("--regression", type=Path, required=True,
                             help="standalone installed-package test_native_stubs.py")
        else:
            sub.add_argument("--manifests", type=Path, required=True)
    args = parser.parse_args()
    try:
        require(re.fullmatch(r"\d+\.\d+\.\d+", args.version), "not a stable version")
        require(re.fullmatch(r"[0-9a-f]{40}", args.sha), "invalid commit SHA")
        require(args.run_id.isdecimal() and args.run_attempt.isdecimal(), "invalid run identity")
        (validate if args.command == "validate" else verify)(args)
    except (ValueError, OSError, KeyError, TypeError, tarfile.TarError,
            zipfile.BadZipFile, ET.ParseError, subprocess.CalledProcessError) as error:
        print(f"release artifact gate: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
