import ast
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import platform
import shutil
import shlex
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock
import zipfile

import yaml


SCRIPT = Path(__file__).with_name("verify-release-artifacts.py")
VERSION = "1.5.1"
FILES = {
    "linux-x86_64": "aegisq_pqc-1.5.1-cp311-abi3-manylinux_2_17_x86_64.manylinux2014_x86_64.whl",
    "linux-aarch64": "aegisq_pqc-1.5.1-cp311-abi3-manylinux_2_17_aarch64.manylinux2014_aarch64.whl",
    "windows-x86_64": "aegisq_pqc-1.5.1-cp311-abi3-win_amd64.whl",
    "macos-x86_64": "aegisq_pqc-1.5.1-cp311-abi3-macosx_10_12_x86_64.whl",
    "macos-aarch64": "aegisq_pqc-1.5.1-cp311-abi3-macosx_11_0_arm64.whl",
    "sdist": "aegisq_pqc-1.5.1.tar.gz",
}


class GateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.dist = self.root / "dist"
        self.manifests = self.root / "manifests"
        self.dist.mkdir()
        self.manifests.mkdir()
        for target, name in FILES.items():
            data = name.encode()
            (self.dist / name).write_bytes(data)
            manifest = {
                "schema": 1, "version": VERSION, "sha": "a" * 40,
                "run_id": "123", "run_attempt": "1", "target": target,
                "files": {name: hashlib.sha256(data).hexdigest()},
            }
            self.manifest_path(target).write_text(json.dumps(manifest))

    def manifest_path(self, target):
        return self.manifests / f"{target}.json"

    def change_manifest(self, manifest_target, **changes):
        path = self.manifest_path(manifest_target)
        data = json.loads(path.read_text())
        data.update(changes)
        path.write_text(json.dumps(data))

    def run_gate(self, success, attempt="1", error=None):
        before = {p: p.read_bytes() for folder in (self.dist, self.manifests)
                  for p in folder.iterdir() if p.is_file()}
        result = subprocess.run([
            sys.executable, str(SCRIPT), "verify", "--dist", str(self.dist),
            "--manifests", str(self.manifests), "--version", VERSION,
            "--sha", "a" * 40, "--run-id", "123", "--run-attempt", attempt,
        ], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0 if success else 1, result.stderr)
        self.assertEqual(result.stdout, "Verified 6 release artifacts.\n" if success else "")
        if success:
            self.assertEqual(result.stderr, "")
        else:
            self.assertTrue(result.stderr.startswith("release artifact gate: "), result.stderr)
        if error:
            self.assertEqual(result.stderr, f"release artifact gate: {error}\n")
        self.assertEqual(before, {p: p.read_bytes() for p in before})

    def test_complete_validated_matrix(self):
        self.run_gate(True)

    def test_same_run_partial_retry(self):
        self.change_manifest("sdist", run_attempt="2")
        self.run_gate(True, attempt="2")
        (self.dist / FILES["sdist"]).write_bytes(b"changed")
        self.run_gate(False, attempt="2", error=f"SHA-256 mismatch: {FILES['sdist']}")

    def test_retry_rejects_invalid_or_unrelated_evidence(self):
        for value in ("0", "-1", "3", "bad", "1.0", 1, True, None):
            with self.subTest(attempt=value):
                self.change_manifest("sdist", run_attempt=value)
                self.run_gate(False, attempt="2", error="wrong validation attempt: sdist")
        self.change_manifest("sdist", run_attempt="1", run_id="124")
        self.run_gate(False, attempt="2", error="wrong validation provenance: sdist")
        self.change_manifest("sdist", run_id="123")
        self.run_gate(False, attempt="0", error="invalid verification attempt")

    def test_missing_file(self):
        (self.dist / FILES["sdist"]).rename(self.root / "withheld")
        self.run_gate(False)

    def test_altered_bytes(self):
        (self.dist / FILES["linux-x86_64"]).write_bytes(b"changed")
        self.run_gate(False)

    def test_missing_hash(self):
        self.change_manifest("sdist", files={})
        self.run_gate(False)

    def test_altered_hash(self):
        self.change_manifest("sdist", files={FILES["sdist"]: "0" * 64})
        self.run_gate(False)

    def test_missing_manifest(self):
        self.manifest_path("sdist").rename(self.root / "withheld")
        self.run_gate(False)

    def test_extra_distribution(self):
        (self.dist / "extra.whl").write_bytes(b"extra")
        self.run_gate(False)

    def test_extra_manifest(self):
        (self.manifests / "extra.json").write_text(self.manifest_path("sdist").read_text())
        self.run_gate(False)

    def test_wrong_provenance(self):
        for field, value in (("run_id", "124"), ("run_attempt", "2"),
                             ("sha", "b" * 40), ("version", "1.5.2")):
            with self.subTest(field=field):
                original = self.manifest_path("sdist").read_text()
                self.change_manifest("sdist", **{field: value})
                self.run_gate(False)
                self.manifest_path("sdist").write_text(original)

    def test_schema_type_is_exact(self):
        for value in (True, 1.0, "1", 2):
            with self.subTest(schema=value):
                self.change_manifest("sdist", schema=value)
                self.run_gate(False, error="wrong validation provenance: sdist")

    def test_missing_substituted_or_duplicated_target(self):
        name, other = FILES["linux-x86_64"], FILES["sdist"]
        original = self.manifest_path("linux-x86_64").read_text()
        self.change_manifest("linux-x86_64", files={other: hashlib.sha256(other.encode()).hexdigest()})
        self.run_gate(False, error=f"wrong distribution: {other}")
        self.manifest_path("linux-x86_64").write_text(original)
        (self.dist / name).rename(self.root / "withheld")
        self.run_gate(False, error="upload inventory differs from validated matrix")
        (self.dist / name.replace("1.5.1", "1.5.2", 1)).write_bytes(name.encode())
        self.run_gate(False, error="upload inventory differs from validated matrix")

    def test_wrong_platform_or_abi(self):
        original = self.manifest_path("linux-x86_64").read_text()
        name = FILES["linux-x86_64"]
        for wrong in (name.replace("cp311", "cp312"),
                      name.replace("manylinux_2_17_x86_64", "linux_x86_64"),
                      name.replace("manylinux_2_17_x86_64", "manylinux_2_34_x86_64"),
                      FILES["linux-aarch64"]):
            with self.subTest(name=wrong):
                self.change_manifest("linux-x86_64", files={wrong: "0" * 64})
                self.run_gate(False)
                self.manifest_path("linux-x86_64").write_text(original)

    def test_duplicate_target(self):
        self.change_manifest("sdist", target="linux-x86_64")
        self.run_gate(False)

    def test_invalid_json(self):
        self.manifest_path("sdist").write_text("{")
        self.run_gate(False)

    def test_duplicate_json_key(self):
        path = self.manifest_path("sdist")
        path.write_text(path.read_text().replace('{', '{"run_id": "123",', 1))
        self.run_gate(False)

    def test_dist_subdirectory_rejected(self):
        (self.dist / "unexpected").mkdir()
        self.run_gate(False)

    def test_validate_rejects_invalid_content_without_evidence(self):
        system = {"Linux": "linux", "Darwin": "macos", "Windows": "windows"}.get(platform.system())
        machine = platform.machine().lower()
        arch = {"amd64": "x86_64", "arm64": "aarch64"}.get(machine, machine)
        target = f"{system}-{arch}"
        if target not in FILES:
            self.skipTest("unsupported local native host")
        source = self.root / "input"
        source.mkdir()
        wheel = source / FILES[target]
        regression = self.root / "test_native_stubs.py"
        regression.write_text("def test_unused(): assert False\n")
        evidence = self.root / "evidence.json"
        for case in ("name", "version", "stub", "native", "test build"):
            with self.subTest(case=case):
                with zipfile.ZipFile(wheel, "w") as archive:
                    archive.writestr("aegisq_pqc-1.5.1.dist-info/METADATA",
                                     f"Name: {'wrong' if case == 'name' else 'aegisq-pqc'}\n"
                                     f"Version: {'1.5.2' if case == 'version' else VERSION}\n")
                    archive.writestr("aegisq/__init__.py", "")
                    archive.writestr("aegisq/py.typed", "")
                    if case != "stub":
                        archive.writestr("aegisq/_aegisq_core.pyi", "")
                    if case != "native":
                        archive.writestr("aegisq/_aegisq_core.abi3.so",
                                         "encapsulate_deterministic" if case == "test build" else "")
                before = wheel.read_bytes()
                result = subprocess.run([
                    sys.executable, str(SCRIPT), "validate", "--dist", str(source),
                    "--target", target, "--version", VERSION, "--sha", "a" * 40,
                    "--run-id", "123", "--run-attempt", "1",
                    "--regression", str(regression), "--manifest", str(evidence),
                ], capture_output=True, text=True)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(result.stdout, "")
                messages = {"name": "wrong distribution metadata name",
                            "version": "wrong distribution metadata version",
                            "stub": "missing public package or type information",
                            "native": "missing native extension",
                            "test build": "test-only functions in the native extension"}
                self.assertEqual(result.stderr, f"release artifact gate: {messages[case]}\n")
                self.assertFalse(evidence.exists())
                self.assertEqual(wheel.read_bytes(), before)


def load_gate():
    spec = importlib.util.spec_from_file_location("release_gate", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class PublishedRcTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.gate = load_gate()
        self.final = self.build("final", VERSION, VERSION)
        self.publish(self.build("rc", "1.5.1rc2", "1.5.1-rc2"))

    def build(self, folder, version, cargo, source=b"code\n", dependency="0.2.0"):
        dist = self.root / folder
        dist.mkdir(exist_ok=True)
        metadata = f"Name: aegisq-pqc\nVersion: {version}\n".encode()
        for target, name in FILES.items():
            path = dist / name.replace(VERSION, version, 1)
            if target == "sdist":
                with tarfile.open(path, "w:gz") as archive:
                    for member, data in {
                        "PKG-INFO": metadata, "aegisq/cipher.py": source,
                        "Cargo.lock": f'version = "{cargo}"\ndep = "{dependency}"\n'.encode(),
                    }.items():
                        info = tarfile.TarInfo(f"aegisq_pqc-{version}/{member}")
                        info.size = len(data)
                        archive.addfile(info, io.BytesIO(data))
            else:
                with zipfile.ZipFile(path, "w") as archive:
                    archive.writestr("aegisq/cipher.py", source)
                    archive.writestr("aegisq/_aegisq_core.abi3.so", version)
                    archive.writestr(f"aegisq_pqc-{version}.dist-info/METADATA", metadata)
                    archive.writestr(f"aegisq_pqc-{version}.dist-info/RECORD", version)
        return dist

    def publish(self, *dists):
        self.index, self.served = {}, {}
        for path in (p for dist in dists for p in dist.iterdir()):
            self.served[path.name] = path.read_bytes()
            self.index[path.name] = {
                "filename": path.name, "url": path.name, "yanked": False,
                "hashes": {"sha256": hashlib.sha256(path.read_bytes()).hexdigest()}}

    def fetch(self, url, accept="*/*"):
        if url.startswith("https://"):
            self.assertEqual((url, accept), ("https://test.pypi.org/simple/aegisq-pqc/",
                                             "application/vnd.pypi.simple.v1+json"))
            return json.dumps({"files": list(self.index.values())}).encode()
        return self.served[url]

    def check(self, error=None, version=VERSION, fetch=None, rc="1.5.1rc2"):
        stderr = io.StringIO()
        with (mock.patch.object(self.gate, "fetch", fetch or self.fetch),
              mock.patch.object(sys, "argv", ["gate", "verify-rc", "--dist", str(self.final),
                                              "--version", version, "--rc", rc]),
              contextlib.redirect_stderr(stderr), contextlib.redirect_stdout(io.StringIO())):
            code = self.gate.main()
        self.assertEqual((code, stderr.getvalue()),
                         (1, f"release artifact gate: {error}\n") if error else (0, ""))

    def test_version_only_difference_passes(self):
        self.check()

    def test_unreachable_index_fails_closed(self):
        def missing(url, accept="*/*"):
            raise OSError("HTTP Error 404: Not Found")
        self.check("HTTP Error 404: Not Found", fetch=missing)

    def test_unpublished_or_foreign_rc_is_rejected(self):
        for foreign in ("1.5.0rc1", "1.5.10rc1", "11.5.1rc1", "1.5.1rc0", "1.5.1"):
            with self.subTest(published=foreign):
                self.publish(self.build(foreign, foreign, foreign))
                self.check("no published RC for 1.5.1")
        self.check("not a final version", version="1.5.1rc2")

    def test_only_the_highest_rc_counts(self):
        good = self.build("good", "1.5.1rc2", "1.5.1-rc2")
        stale = self.build("stale", "1.5.1rc1", "1.5.1-rc1", source=b"old\n")
        self.publish(good, stale)
        self.check()
        # rc10 is above rc2 numerically, though not alphabetically.
        self.publish(good, self.build("newer", "1.5.1rc10", "1.5.1-rc10", source=b"new\n"))
        self.check("content differs from 1.5.1rc10: aegisq/cipher.py", rc="1.5.1rc10")
        self.check("highest RC tag is 1.5.1rc2, but TestPyPI has 1.5.1rc10")
        # A partially published higher RC blocks instead of falling back to rc2.
        self.index = {n: e for n, e in self.index.items()
                      if "rc10" not in n or n.endswith(".tar.gz")}
        self.check("published RC inventory differs from the final matrix", rc="1.5.1rc10")

    def test_rc_tag_that_was_never_published_is_rejected(self):
        self.check("highest RC tag is 1.5.1rc3, but TestPyPI has 1.5.1rc2", rc="1.5.1rc3")

    def test_incomplete_or_extra_rc_inventory_is_rejected(self):
        error = "published RC inventory differs from the final matrix"
        name, entry = self.index.popitem()
        self.check(error)
        self.index[name] = entry
        extra = "aegisq_pqc-1.5.1rc2-cp311-abi3-win32.whl"
        self.index[extra] = {**entry, "filename": extra}
        self.check(error)

    def test_yanked_or_altered_rc_file_is_rejected(self):
        name = "aegisq_pqc-1.5.1rc2.tar.gz"
        self.index[name]["yanked"] = True
        self.check(f"yanked RC file: {name}")
        self.index[name]["yanked"] = False
        self.served[name] += b"x"
        self.check(f"published RC SHA-256 mismatch: {name}")

    def test_functional_change_since_rc_is_rejected(self):
        self.publish(self.build("rc", "1.5.1rc2", "1.5.1-rc2", source=b"other\n"))
        self.check("content differs from 1.5.1rc2: aegisq/cipher.py")

    def test_dependency_change_since_rc_is_rejected(self):
        self.publish(self.build("rc", "1.5.1rc2", "1.5.1-rc.2", dependency="0.3.0"))
        self.check("content differs from 1.5.1rc2: aegisq_pqc-1.5.1/Cargo.lock")

    def test_other_rc_number_is_not_treated_as_a_version_difference(self):
        self.publish(self.build("rc", "1.5.1rc2", "1.5.1-rc20"))
        self.check("content differs from 1.5.1rc2: aegisq_pqc-1.5.1/Cargo.lock")


class CommandTests(unittest.TestCase):
    def test_tools_come_from_uv_lock(self):
        gate = load_gate()
        lock = gate.LOCK.read_text()
        self.assertEqual(gate.LOCK, SCRIPT.parents[2] / "uv.lock")
        for pin in gate.locked("maturin", *gate.PYTEST):
            name, version = pin.split("==")
            self.assertIn(f'name = "{name}"\nversion = "{version}"\n', lock)
        # Installed with --no-deps, so the list must be pytest's whole closure.
        packages = {p["name"]: p for p in gate.tomllib.loads(lock)["package"]}
        self.assertEqual(set(gate.PYTEST), {"pytest"} | {
            d["name"] for n in gate.PYTEST for d in packages[n].get("dependencies", ())})

    def test_hung_command_fails_closed(self):
        gate = load_gate()
        stderr = io.StringIO()
        with (mock.patch.object(gate, "verify",
                                side_effect=subprocess.TimeoutExpired("pip", 1)),
              mock.patch.object(sys, "argv", ["gate", "verify", "--dist", ".", "--manifests", ".",
                                              "--version", VERSION, "--sha", "a" * 40,
                                              "--run-id", "1", "--run-attempt", "1"]),
              contextlib.redirect_stderr(stderr)):
            self.assertEqual(gate.main(), 1)
        self.assertIn("timed out", stderr.getvalue())


PUBLISHERS = ("publish-testpypi", "publish", "github-release")


class WorkflowTests(unittest.TestCase):
    def workflow(self, name="release"):
        return yaml.load(SCRIPT.parents[1].joinpath(f"workflows/{name}.yml").read_text(),
                         Loader=yaml.BaseLoader)

    def workflow_jobs(self):
        return self.workflow()["jobs"]

    def test_verifier_prepared_without_artifact_or_dependency_execution(self):
        jobs = self.workflow_jobs()
        prepare = jobs["check-branch"]
        for field in ("permissions", "environment", "secrets"):
            self.assertNotIn(field, prepare)
        steps = prepare["steps"]
        self.assertEqual([s.get("uses") for s in steps],
                         ["actions/checkout@v6", None, "actions/upload-artifact@v7"])
        self.assertEqual(steps[0]["with"]["persist-credentials"], "false")
        self.assertEqual(steps[2]["with"]["name"], "release-verifier")
        self.assertEqual(steps[2]["with"]["path"], ".github/scripts/verify-release-artifacts.py")
        uploads = [s.get("with", {}).get("name", "") for s in jobs["validate"]["steps"]]
        self.assertFalse(any(n.startswith("release-verifier") for n in uploads))
        self.assertIn("validated-${{ matrix.target }}", uploads)

    def test_every_consumer_repeats_the_same_verification(self):
        jobs = self.workflow_jobs()
        gate = jobs["verify-bundle"]["steps"][:4]
        self.assertEqual(gate[0]["with"], {"name": "release-verifier",
                                           "path": "${{ runner.temp }}/verifier"})
        self.assertEqual(gate[2]["with"], {"pattern": "validated-*", "merge-multiple": "true",
                                           "path": "release"})
        self.assertIn('"$RUNNER_TEMP/verifier/verify-release-artifacts.py" verify ', gate[3]["run"])
        self.assertIn('test -s "$GITHUB_WORKSPACE/release/release-notes.md"', gate[3]["run"])
        self.assertNotIn("continue-on-error", gate[3])
        for name in PUBLISHERS:
            # Exactly one step, the upload, may follow the verification.
            self.assertEqual(jobs[name]["steps"][:-1], gate, name)
            self.assertIn("uses", jobs[name]["steps"][-1])

    def upload(self, store, name, files, overwrite):
        """upload-artifact v7: names are unique per run unless overwrite deletes first."""
        if name in store and not overwrite:
            raise FileExistsError(name)
        store[name] = files

    def run_attempt(self, store, attempt, jobs, only=None):
        def step(job, prefix):
            return next(s["with"] for s in jobs[job]["steps"]
                        if s.get("uses", "").startswith("actions/upload-artifact")
                        and s["with"]["name"].startswith(prefix))
        prepare = step("check-branch", "release-verifier")
        validate = step("validate", "validated-")
        builds = [step(j, "wheels-") for j in
                  ("build-linux", "build-windows", "build-macos", "build-sdist")]
        if only is None:
            self.upload(store, prepare["name"], {}, prepare.get("overwrite") == "true")
            for row in jobs["validate"]["strategy"]["matrix"]["include"]:
                producer = next(b for b in builds if b["name"].split("${{")[0] in row["artifact"])
                self.upload(store, row["artifact"],
                            {FILES[row["target"]]: f"{row['target']} build {attempt}".encode()},
                            producer.get("overwrite") == "true")
        for row in jobs["validate"]["strategy"]["matrix"]["include"]:
            if only is not None and row["target"] not in only:
                continue
            ((name, data),) = store[row["artifact"]].items()
            manifest = {"schema": 1, "version": VERSION, "sha": "a" * 40, "run_id": "123",
                        "run_attempt": str(attempt), "target": row["target"],
                        "files": {name: hashlib.sha256(data).hexdigest()}}
            self.upload(store, validate["name"].replace("${{ matrix.target }}", row["target"]),
                        {f"dist/{name}": data,
                         f"manifests/{row['target']}.json": json.dumps(manifest).encode()},
                        validate.get("overwrite") == "true")

    def gate_store(self, store, attempt):
        with tempfile.TemporaryDirectory() as directory:
            for name, files in store.items():
                if name.startswith("validated-"):
                    for path, data in files.items():
                        target = Path(directory) / path
                        target.parent.mkdir(exist_ok=True)
                        target.write_bytes(data)
            return subprocess.run([
                sys.executable, str(SCRIPT), "verify", "--dist", f"{directory}/dist",
                "--manifests", f"{directory}/manifests", "--version", VERSION,
                "--sha", "a" * 40, "--run-id", "123", "--run-attempt", str(attempt),
            ], capture_output=True, text=True)

    def test_full_and_partial_reruns(self):
        jobs = self.workflow_jobs()
        store = {}
        self.run_attempt(store, 1, jobs)
        self.assertEqual(self.gate_store(store, 1).returncode, 0)
        first = dict(store)
        # Publisher-only rerun: everything comes from attempt 1.
        self.assertEqual(self.gate_store(store, 2).returncode, 0)
        # Failed-job rerun: one target is revalidated, the others are reused.
        self.run_attempt(store, 2, jobs, only={"macos-aarch64"})
        self.assertEqual(self.gate_store(store, 2).returncode, 0)
        self.assertEqual(store["validated-sdist"], first["validated-sdist"])
        # All-jobs rerun: every artifact is replaced.
        self.run_attempt(store, 3, jobs)
        self.assertEqual(self.gate_store(store, 3).returncode, 0)
        for name, files in store.items():
            if files:
                self.assertNotEqual(files, first[name], name)
        # Bytes of one attempt with the manifest of another never pass.
        mixed = dict(store)
        mixed["validated-sdist"] = {
            f"dist/{FILES['sdist']}": first["validated-sdist"][f"dist/{FILES['sdist']}"],
            "manifests/sdist.json": store["validated-sdist"]["manifests/sdist.json"]}
        result = self.gate_store(mixed, 3)
        self.assertEqual(result.stderr,
                         f"release artifact gate: SHA-256 mismatch: {FILES['sdist']}\n")

    def test_every_upload_can_be_repeated(self):
        uploads = [s["with"] for job in self.workflow_jobs().values() for s in job["steps"]
                   if s.get("uses", "").startswith("actions/upload-artifact")]
        self.assertEqual(len(uploads), 6)
        for upload in uploads:
            self.assertEqual(upload.get("overwrite"), "true", upload["name"])
            self.assertEqual(upload["if-no-files-found"], "error")

    def step(self, job, step_id):
        return next(s for s in self.workflow_jobs()[job]["steps"] if s.get("id") == step_id)

    def run_step(self, step_id, repo, ref, event="push", step=None):
        """Branches stand in for tags: none is created."""
        bash, git = shutil.which("bash"), shutil.which("git")
        output = repo.parent / "output"
        output.write_text("")
        shim = repo.parent / "bin"
        shim.mkdir(exist_ok=True)
        (shim / "git").write_text(
            f'#!{bash}\nif [ "$1" = tag ]; then exec {git} for-each-ref '
            f'--format="%(refname:short)" "refs/heads/$3"; fi\nexec {git} "$@"\n')
        (shim / "git").chmod(0o755)
        result = subprocess.run(
            [bash, "-e", "-c", (step or self.step("check-branch", step_id))["run"]], cwd=repo, text=True,
            capture_output=True, env={**os.environ, "PATH": f"{shim}:{os.environ['PATH']}",
                                      "GITHUB_REF_NAME": ref, "GITHUB_EVENT_NAME": event,
                                      "GITHUB_OUTPUT": str(output)})
        return result, dict(line.split("=", 1) for line in output.read_text().splitlines())

    @contextlib.contextmanager
    def repository(self):
        if os.name == "nt" or not shutil.which("bash") or not shutil.which("git"):
            self.skipTest("bash and git required")
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory) / "repo"
            repo.mkdir()

            def git(*args):
                return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@invalid",
                                       "-c", "commit.gpgsign=false", *args], cwd=repo, check=True,
                                      capture_output=True, text=True).stdout.strip()
            git("init", "-q", "-b", "work")
            (repo / "uv.lock").write_text('[[package]]\nname = "maturin"\nversion = "1.2.3"\n')
            (repo / ".github/workflows").mkdir(parents=True)
            (repo / ".github/workflows/release.yml").write_text("env:\n  RUST_VERSION: '1.90.0'\n")
            git("add", ".")
            commits = {}
            # As after a squash release: main holds old commits that develop lacks.
            for name in ("base", "develop-old", "develop"):
                git("commit", "-q", "--allow-empty", "-m", name)
                commits[name] = git("rev-parse", "HEAD")
            git("checkout", "-q", "-b", "squash", commits["base"])
            for name in ("main-old", "main"):
                git("commit", "-q", "--allow-empty", "-m", name)
                commits[name] = git("rev-parse", "HEAD")
            for name in ("main", "develop"):
                git("update-ref", f"refs/remotes/origin/{name}", commits[name])
            yield repo, git, lambda name, commit: git("branch", "-f", name, commits[commit])

    def test_final_needs_the_tools_of_its_highest_rc(self):
        with self.repository() as (repo, git, ref):
            ref("v1.6.0", "main")
            self.assertIn("no hay ninguno", self.run_step("get-branch", repo, "v1.6.0")[0].stdout)
            ref("v1.6.0rc2", "develop")
            self.assertEqual(self.run_step("get-branch", repo, "v1.6.0")[1]["rc"], "1.6.0rc2")
            for file, old, new in ((".github/workflows/release.yml", "1.90.0", "1.91.0"),
                                   ("uv.lock", "1.2.3", "1.2.4")):
                with self.subTest(file=file):
                    git("checkout", "-q", "-B", "v1.6.0rc10", "v1.6.0rc2")
                    path = repo / file
                    path.write_text(path.read_text().replace(old, new))
                    git("commit", "-q", "-a", "-m", "other tools")
                    git("checkout", "-q", "squash")
                    result, output = self.run_step("get-branch", repo, "v1.6.0")
                    self.assertEqual((result.returncode, output), (1, {}))
                    self.assertIn("v1.6.0rc10", result.stdout)

    def test_tag_must_be_the_tip_of_its_own_branch(self):
        with self.repository() as (repo, _, ref):
            ref("v1.6.0rc2", "develop")
            for name, branch in (("v1.6.0", "main"), ("v1.6.0rc2", "develop"),
                                 ("v2.10.3rc12", "develop")):
                for commit in ("base", "develop-old", "main-old", "main", "develop"):
                    with self.subTest(name=name, commit=commit):
                        ref(name, commit)
                        result, output = self.run_step("get-branch", repo, name)
                        if commit == branch:
                            self.assertEqual(result.returncode, 0, result.stderr)
                            rc = {"rc": "1.6.0rc2"} if branch == "main" else {}
                            self.assertEqual(output, {"branch": branch, "version": name[1:],
                                                      "maturin": "1.2.3", **rc})
                        else:
                            self.assertEqual(result.returncode, 1)
                            self.assertIn(f"no es la punta de {branch}", result.stdout)
                            self.assertEqual(output, {})

    def test_shared_tip_uses_the_branch_of_the_tag_kind(self):
        with self.repository() as (repo, git, ref):
            git("update-ref", "refs/remotes/origin/main", "refs/remotes/origin/develop")
            for name, branch in (("v1.6.0rc2", "develop"), ("v1.6.0", "main")):
                ref(name, "develop")
                self.assertEqual(self.run_step("get-branch", repo, name)[1]["branch"], branch)

    def test_malformed_tags_and_unlocked_maturin_are_rejected(self):
        with self.repository() as (repo, _, ref):
            for name in ("v1.6", "v1.6.0rc0", "v1.6.0-rc1", "v1.6.0rc", "v1.6.0.post1", "v1.6.0rc1x"):
                with self.subTest(name=name):
                    ref(name, "develop")
                    result, output = self.run_step("get-branch", repo, name)
                    self.assertEqual((result.returncode, output), (1, {}))
            ref("v1.6.0", "main")
            (repo / "uv.lock").write_text("")
            self.assertEqual(self.run_step("get-branch", repo, "v1.6.0")[0].returncode, 1)

    def test_pull_request_validates_but_cannot_publish(self):
        jobs = self.workflow_jobs()
        with self.repository() as (repo, _, _):
            for declared in ("1.5.1", "1.5.1rc1", "1.5.1-rc1", "1.5.1-rc.1"):
                (repo / "pyproject.toml").write_text(
                    f'[project]\nversion = "{declared}"\ndescription = "x"\n')
                result, output = self.run_step("get-branch", repo, "7/merge", "pull_request")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(output, {"version": "1.5.1" if declared == "1.5.1" else "1.5.1rc1",
                                          "branch": "", "maturin": "1.2.3"})
        privileged = {name for name, job in jobs.items() if "permissions" in job or "environment" in job}
        self.assertEqual(privileged, set(PUBLISHERS))
        for name in PUBLISHERS:
            # A top-level && chain: the tag clause alone keeps the job skipped.
            self.assertEqual(jobs[name]["if"].split("&&")[0].strip(),
                             "startsWith(github.ref, 'refs/tags/')")
            self.assertIn("needs.check-branch.outputs.branch ==", jobs[name]["if"])
            self.assertNotIn("always()", jobs[name]["if"])
        text = SCRIPT.parents[1].joinpath("workflows/release.yml").read_text()
        self.assertNotIn("pull_request_target", text)
        self.assertNotIn("secrets.", text)
        for name in set(jobs) - set(PUBLISHERS):
            self.assertNotIn("if", jobs[name], "rehearsals and releases run the same gate")

    def test_publish_verifies_container_workspace_input(self):
        for job in ("publish", "publish-testpypi"):
            with self.subTest(job=job):
                self.check_container_workspace_input(self.workflow_jobs()[job]["steps"])

    def check_container_workspace_input(self, steps):
        download = next(s for s in steps if "pattern" in s.get("with", {}))
        self.assertEqual(download["with"]["path"], "release")
        arguments = shlex.split(steps[-2]["run"].replace("\\\n", ""))
        verified = arguments[arguments.index("--dist") + 1]
        manifests = arguments[arguments.index("--manifests") + 1]
        self.assertEqual(verified, "$GITHUB_WORKSPACE/release/dist")
        self.assertEqual(manifests, "$GITHUB_WORKSPACE/release/manifests")
        container_input = steps[-1]["with"]["packages-dir"]
        self.assertFalse(Path(container_input).is_absolute())
        workspace = Path("/github/workspace")
        self.assertEqual(Path(verified.replace("$GITHUB_WORKSPACE", str(workspace))),
                         workspace / container_input)

    def test_release_notes_validated_before_pypi(self):
        jobs = self.workflow_jobs()
        self.assertIn("validate", jobs["verify-bundle"]["needs"])
        steps = jobs["validate"]["steps"]
        notes = next((i for i, step in enumerate(steps) if step.get("id") == "changelog"), None)
        self.assertIsNotNone(notes, "notes must be validated before the PyPI job can run")
        upload = next(i for i, step in enumerate(steps)
                      if step.get("with", {}).get("name", "").startswith("validated-"))
        self.assertLess(notes, upload)
        self.assertEqual(steps[notes]["if"], "matrix.target == 'sdist'")
        self.assertNotIn("continue-on-error", steps[notes])
        release = jobs["github-release"]["steps"][-1]["with"]
        self.assertEqual(release["body_path"], "release/release-notes.md")
        self.assertNotIn("body", release)

    def test_actual_changelog_extraction(self):
        bash = shutil.which("bash")
        if not bash:
            self.skipTest("bash unavailable")
        step = next(s for s in self.workflow_jobs()["validate"]["steps"]
                    if s.get("id") == "changelog")
        first = "\n### Fixed\nLiteral 1.5.1 notes.\nEOF\nAEGISQ_RELEASE_NOTES\n\n"
        last = "\nLast release notes retained at end of file.\n"
        changelog = ("# Changelog\n\n## [1.5.1] - 2026-12-20\n" + first
                     + "## [1.5.0] - 2026-12-19\n" + last)
        for version, body in (("1.5.1", first), ("1.5.0", last),
                              ("1.5.1rc3", first), ("2.0.0rc1", None), ("3.0.0", None),
                              ("9.9.9", None), ("1x5x1", None), ("2.0.0", None)):
            with self.subTest(version=version), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                source = root / "CHANGELOG.md"
                contents = changelog + ("\n## [2.0.0]\n \t\n" if version.startswith("2.0.0") else "")
                source.write_text(contents)
                output = root / "release" / "release-notes.md"
                output.parent.mkdir()
                env = {**os.environ, "RELEASE_VERSION": version, "RUNNER_TEMP": str(root)}
                result = subprocess.run([bash, "-e", "-o", "pipefail", "-c", step["run"]],
                                        cwd=root, env=env, text=True, capture_output=True)
                self.assertEqual(result.returncode, 0 if body is not None else 1, result.stderr)
                self.assertEqual(result.stdout, "")
                if body is None:
                    self.assertEqual(result.stderr,
                                     f"::error::Missing or blank CHANGELOG entry for "
                                     f"{version.partition('rc')[0]}\n")
                    self.assertFalse(output.exists())
                else:
                    self.assertEqual(result.stderr, "")
                    self.assertEqual(output.read_text(), body.rstrip("\n") + "\n")
                self.assertEqual(source.read_text(), contents)

    def test_rc_may_use_unreleased_notes_but_a_final_may_not(self):
        step = self.step("validate", "changelog")
        for version, unreleased, passes in (("1.6.0rc2", "- Pending\n", True),
                                            ("1.6.0", "- Pending\n", False),
                                            ("1.6.0rc2", "\n---\n", False)):
            with self.subTest(version=version, notes=unreleased), \
                    tempfile.TemporaryDirectory() as directory:
                Path(directory, "release").mkdir()
                Path(directory, "CHANGELOG.md").write_text(
                    f"## [Unreleased]\n{unreleased}\n## [1.5.0]\n- Old\n")
                result = subprocess.run(
                    ["bash", "-e", "-o", "pipefail", "-c", step["run"]], cwd=directory,
                    env={**os.environ, "RELEASE_VERSION": version, "RUNNER_TEMP": directory},
                    capture_output=True, text=True)
                self.assertEqual(result.returncode == 0, passes, result.stderr)
                notes = Path(directory, "release/release-notes.md")
                self.assertEqual(notes.read_text() if passes else notes.exists(),
                                 "- Pending\n" if passes else False)

    def test_python_syntax_without_cache_writes(self):
        for path in (SCRIPT, Path(__file__)):
            ast.parse(path.read_text(), filename=str(path))

    def test_workflow_structure(self):
        workflow = self.workflow()
        self.assertEqual(workflow["on"], {
            "push": {"tags": ["v*"]},
            "pull_request": {"branches": ["main", "develop"],
                             "paths": [".github/workflows/release.yml", ".github/scripts/**"]},
        })
        self.assertEqual(workflow["permissions"], {"contents": "read"})
        jobs = workflow["jobs"]
        gate = jobs["validate"]
        self.assertEqual(set(gate["needs"]),
                         {"check-branch", "build-linux", "build-windows", "build-macos", "build-sdist"})
        self.assertNotIn("environment", gate)
        self.assertNotIn("secrets", gate)
        self.assertNotIn("permissions", gate)
        matrix = gate["strategy"]["matrix"]["include"]
        self.assertEqual({row["target"] for row in matrix}, set(FILES))
        self.assertEqual(len(matrix), 6)
        self.assertEqual({row["target"]: row["os"] for row in matrix}, {
            "linux-x86_64": "ubuntu-24.04", "linux-aarch64": "ubuntu-24.04-arm",
            "windows-x86_64": "windows-2025", "macos-x86_64": "macos-15-intel",
            "macos-aarch64": "macos-15", "sdist": "ubuntu-24.04",
        })
        self.assertEqual(jobs["verify-bundle"]["needs"], ["check-branch", "validate"])
        compare = jobs["verify-bundle"]["steps"][-1]
        self.assertIn(" verify-rc ", compare["run"])
        self.assertEqual(compare["if"], "needs.check-branch.outputs.branch == 'main'")
        self.assertEqual(compare["env"]["RELEASE_RC"], "${{ needs.check-branch.outputs.rc }}")
        self.assertNotIn("continue-on-error", compare)
        for name, job in jobs.items():
            self.assertIn("timeout-minutes", job, name)
        for name, environment, branch, target in (
                ("publish-testpypi", "testpypi", "develop",
                 {"repository-url": "https://test.pypi.org/legacy/", "packages-dir": "release/dist/"}),
                ("publish", "pypi", "main", {"packages-dir": "release/dist/"})):
            self.assertEqual(jobs[name]["needs"], ["check-branch", "verify-bundle"])
            self.assertEqual(jobs[name]["environment"], environment)
            self.assertEqual(jobs[name]["permissions"], {"id-token": "write"})
            self.assertEqual(jobs[name]["steps"][-1]["with"], target)
            self.assertIn(f"outputs.branch == '{branch}'", jobs[name]["if"])
        self.assertIn("&& contains(github.ref, 'rc')", " ".join(jobs["publish-testpypi"]["if"].split()))
        self.assertIn("&& !contains(github.ref, 'rc')", " ".join(jobs["publish"]["if"].split()))
        self.assertEqual(jobs["github-release"]["needs"], ["check-branch", "publish"])
        self.assertEqual(jobs["github-release"]["if"], jobs["publish"]["if"])
        self.assertEqual(jobs["github-release"]["steps"][-1]["with"]["files"], "release/dist/*")
        bash = shutil.which("bash")
        if bash:
            for job in jobs.values():
                for step in job["steps"]:
                    if "run" in step:
                        result = subprocess.run([bash, "-n"], input=step["run"],
                                                text=True, capture_output=True)
                        self.assertEqual(result.returncode, 0, result.stderr)

    def test_third_party_actions_and_maturin_are_pinned(self):
        jobs = self.workflow_jobs()
        for job in jobs.values():
            for step in job["steps"]:
                if not step.get("uses", "actions/").startswith("actions/"):
                    self.assertRegex(step["uses"], r"@[0-9a-f]{40}$")
        builds = [s["with"] for job in jobs.values() for s in job["steps"]
                  if s.get("uses", "").startswith("PyO3/maturin-action@")]
        self.assertEqual(len(builds), 4)
        for build in builds:
            self.assertEqual(build["maturin-version"], "v${{ needs.check-branch.outputs.maturin }}")
        # The sdist compiles nothing.
        self.assertEqual([b.get("rust-toolchain") for b in builds if b.get("command") != "sdist"],
                         ["${{ env.RUST_VERSION }}"] * 3)
        self.assertRegex(self.workflow("release")["env"]["RUST_VERSION"], r"^\d+\.\d+\.\d+$")
        install = self.workflow("secret-branches")["jobs"]["memcheck"]["steps"][1]["run"]
        self.assertIn("RUST_VERSION", install)
        self.assertNotIn("stable", install)

    def test_cli_downloads_need_a_tag_a_build_and_no_other_permissions(self):
        workflow = self.workflow("cli-release")
        jobs, publish = workflow["jobs"], workflow["jobs"]["publish"]
        self.assertEqual(workflow["permissions"], {"contents": "read"})
        self.assertEqual([n for n, job in jobs.items() if "permissions" in job], ["publish"])
        self.assertEqual(publish["if"], "startsWith(github.ref, 'refs/tags/cli-v')")
        self.assertEqual((jobs["build"]["needs"], publish["needs"]), ("check", "build"))
        self.assertIn("releases/tags/", publish["steps"][0]["run"])
        for step in (s for job in jobs.values() for s in job["steps"]):
            if not step.get("uses", "actions/").startswith("actions/"):
                self.assertRegex(step["uses"], r"@[0-9a-f]{40}$")

    def test_cli_tag_must_match_the_version_main_and_a_released_core(self):
        check = self.workflow("cli-release")["jobs"]["check"]["steps"][-1]
        with self.repository() as (repo, git, _):
            core = repo / "crates/aegisq-core"
            (core / "src").mkdir(parents=True)
            (repo / "crates/aegisq-cli").mkdir()
            (core / "Cargo.toml").write_text('version = "1.9.0"\n')
            (core / "src/lib.rs").write_text("released\n")

            def commit(version):
                (repo / "crates/aegisq-cli/Cargo.toml").write_text(f'version = "{version}"\n')
                git("add", ".")
                git("commit", "-q", "--allow-empty", "-m", version)
                git("update-ref", "refs/remotes/origin/main", "HEAD")

            def run(tag):
                result, _ = self.run_step(None, repo, tag, step=check)
                return result.returncode, result.stdout
            commit("0.2.0")
            self.assertIn("Release the SDK first", run("cli-v0.2.0")[1])
            git("branch", "v1.9.0")
            self.assertEqual(run("cli-v0.2.0"), (0, ""))
            self.assertIn("does not match version 0.2.0", run("cli-v0.2.1")[1])
            git("update-ref", "refs/remotes/origin/main", "HEAD~1")
            self.assertIn("is not the tip of main", run("cli-v0.2.0")[1])
            (core / "src/lib.rs").write_text("not released\n")
            commit("0.2.0")
            self.assertIn("Release the SDK first", run("cli-v0.2.0")[1])
            commit("0.2.0-dev")
            self.assertEqual(run("cli-v0.2.0-dev")[0], 1)

    def test_required_ci_job_runs_these_tests(self):
        jobs = self.workflow("ci")["jobs"]
        self.assertEqual([jobs[j]["name"] for j in ("test-rust", "test-python")],
                         ["Rust (${{ matrix.os }})", "Python (${{ matrix.os }})"])
        step = next(s for s in jobs["test-python"]["steps"] if Path(__file__).name in s.get("run", ""))
        self.assertNotIn("continue-on-error", step)


if __name__ == "__main__":
    unittest.main()
