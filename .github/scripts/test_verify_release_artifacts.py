"""Deterministic CLI tests; no builds, installs, network, or release operations."""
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
        for case in ("name", "version", "stub", "native"):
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
                        archive.writestr("aegisq/_aegisq_core.abi3.so", "")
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
                            "native": "missing native extension"}
                self.assertEqual(result.stderr, f"release artifact gate: {messages[case]}\n")
                self.assertFalse(evidence.exists())
                self.assertEqual(wheel.read_bytes(), before)


def load_gate():
    spec = importlib.util.spec_from_file_location("release_gate", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class PublishedRcTests(unittest.TestCase):
    """verify-rc against an in-memory TestPyPI."""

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

    def publish(self, dist):
        self.index = {p.name: {"filename": p.name, "url": p.name, "yanked": False,
                               "digests": {"sha256": hashlib.sha256(p.read_bytes()).hexdigest()}}
                      for p in dist.iterdir()}
        self.served = {p.name: p.read_bytes() for p in dist.iterdir()}

    def fetch(self, url):
        if url.startswith("https://"):
            self.assertEqual(url, "https://test.pypi.org/pypi/aegisq-pqc/1.5.1rc2/json")
            return json.dumps({"urls": list(self.index.values())}).encode()
        return self.served[url]

    def check(self, error=None, rc="1.5.1rc2", fetch=None):
        stderr = io.StringIO()
        with (mock.patch.object(self.gate, "fetch", fetch or self.fetch),
              mock.patch.object(sys, "argv", ["gate", "verify-rc", "--dist", str(self.final),
                                              "--version", VERSION, "--rc-version", rc]),
              contextlib.redirect_stderr(stderr), contextlib.redirect_stdout(io.StringIO())):
            code = self.gate.main()
        self.assertEqual((code, stderr.getvalue()),
                         (1, f"release artifact gate: {error}\n") if error else (0, ""))

    def test_version_only_difference_passes(self):
        self.check()

    def test_unpublished_rc_is_rejected_even_if_its_tag_exists(self):
        def missing(url):
            raise OSError("HTTP Error 404: Not Found")
        self.check("HTTP Error 404: Not Found", fetch=missing)

    def test_foreign_rc_is_rejected(self):
        for rc in ("1.5.0rc1", "1.5.1", "1.5.1rc0", "1.5.10rc1", ""):
            with self.subTest(rc=rc):
                self.check("RC does not belong to this version", rc=rc)

    def test_incomplete_or_extra_rc_inventory_is_rejected(self):
        error = "published RC inventory differs from the final matrix"
        name, entry = self.index.popitem()
        self.check(error)
        self.index[name] = entry
        self.index["extra.whl"] = {**entry, "filename": "extra.whl"}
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
    def test_test_dependencies_are_the_locked_versions(self):
        lock = SCRIPT.parents[2].joinpath("uv.lock").read_text()
        for pin in load_gate().PYTEST:
            name, version = pin.split("==")
            self.assertIn(f'name = "{name}"\nversion = "{version}"\n', lock)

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


class WorkflowTests(unittest.TestCase):
    def workflow_jobs(self):
        try:
            import yaml
        except ImportError:
            self.skipTest("PyYAML unavailable; workflow syntax needs external validation")
        return yaml.load(SCRIPT.parents[1].joinpath("workflows/release.yml").read_text(),
                         Loader=yaml.BaseLoader)["jobs"]

    def test_verifier_prepared_without_artifact_or_dependency_execution(self):
        jobs = self.workflow_jobs()
        prepare = jobs["prepare-verifier"]
        for field in ("permissions", "environment", "secrets"):
            self.assertNotIn(field, prepare)
        steps = prepare["steps"]
        self.assertEqual([s["uses"] for s in steps],
                         ["actions/checkout@v6", "actions/upload-artifact@v7"])
        self.assertEqual(steps[0]["with"]["persist-credentials"], "false")
        self.assertEqual(steps[1]["with"]["name"], "release-verifier")
        self.assertEqual(steps[1]["with"]["path"], ".github/scripts/verify-release-artifacts.py")
        self.assertIn("prepare-verifier", jobs["publish"]["needs"])
        download = jobs["publish"]["steps"][0]["with"]
        self.assertEqual(download["name"], "release-verifier")
        self.assertEqual(download["path"], "${{ runner.temp }}/verifier")
        uploads = [s.get("with", {}).get("name", "")
                   for s in jobs["validate-stable"]["steps"]]
        self.assertFalse(any(n.startswith("release-verifier") for n in uploads))
        self.assertIn("validated-${{ matrix.target }}", uploads)

    def upload(self, store, name, files, overwrite):
        """upload-artifact v7: names are unique per run unless overwrite deletes first."""
        if name in store and not overwrite:
            raise FileExistsError(name)
        store[name] = files

    def run_attempt(self, store, attempt, jobs, only=None):
        """Replay the workflow's real artifact names and overwrite flags."""
        def step(job, prefix):
            return next(s["with"] for s in jobs[job]["steps"]
                        if s.get("uses", "").startswith("actions/upload-artifact")
                        and s["with"]["name"].startswith(prefix))
        prepare = step("prepare-verifier", "release-verifier")
        validate = step("validate-stable", "validated-")
        builds = [step(j, "wheels-") for j in
                  ("build-linux", "build-windows", "build-macos", "build-sdist")]
        if only is None:
            self.upload(store, prepare["name"], {}, prepare.get("overwrite") == "true")
            for row in jobs["validate-stable"]["strategy"]["matrix"]["include"]:
                producer = next(b for b in builds if b["name"].split("${{")[0] in row["artifact"])
                self.upload(store, row["artifact"],
                            {FILES[row["target"]]: f"{row['target']} build {attempt}".encode()},
                            producer.get("overwrite") == "true")
        for row in jobs["validate-stable"]["strategy"]["matrix"]["include"]:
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

    def run_step(self, step_id, repo, ref, event="push"):
        """Run a real check-branch step. Branches stand in for tags: none is created."""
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
            [bash, "-e", "-c", self.step("check-branch", step_id)["run"]], cwd=repo, text=True,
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
            commits = {}
            for name in ("base", "rc", "tip"):
                git("commit", "-q", "--allow-empty", "-m", name)
                commits[name] = git("rev-parse", "HEAD")
            for name in ("main", "develop"):
                git("checkout", "-q", "-b", name, commits["base"])
                git("commit", "-q", "--allow-empty", "-m", name)
                commits[name] = git("rev-parse", "HEAD")
                git("update-ref", f"refs/remotes/origin/{name}", commits[name])
            git("update-ref", "refs/remotes/origin/maintenance/1.5.x", commits["tip"])
            yield repo, commits, lambda name, commit: git("branch", "-f", name, commits[commit])

    def test_maintenance_route_requires_branch_tip(self):
        with self.repository() as (repo, _, ref):
            for name in ("v1.5.1", "v1.5.1rc1", "v1.5.1rc12"):
                ref(name, "tip")
                result, output = self.run_step("get-branch", repo, name)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(output, {"branch": "maintenance/1.5.x", "validate": "true",
                                          "version": name[1:]})
                for commit in ("rc", "main", "develop"):
                    with self.subTest(name=name, commit=commit):
                        ref(name, commit)
                        result, output = self.run_step("get-branch", repo, name)
                        self.assertEqual(result.returncode, 1)
                        self.assertIn("no es la punta", result.stdout)
                        self.assertEqual(output, {})

    def test_other_versions_keep_their_routes(self):
        with self.repository() as (repo, _, ref):
            for name, commit, branch, validate in (
                    ("v1.6.0", "main", "main", "true"), ("v1.6.0rc1", "develop", "develop", "false"),
                    ("v1.6.0rc1", "main", "main", "false"), ("v1.6.0", "develop", "develop", "false"),
                    ("v1.5.2", "tip", "", "false"), ("v1.5.2rc1", "tip", "", "false"),
                    ("v1.5.10", "tip", "", "false"), ("v1.5.1rc0", "tip", "", "false")):
                with self.subTest(name=name, commit=commit):
                    ref(name, commit)
                    result, output = self.run_step("get-branch", repo, name)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(output, {"branch": branch, "validate": validate,
                                              "version": name[1:]})

    def test_final_selects_latest_rc_of_its_own_history(self):
        with self.repository() as (repo, _, ref):
            ref("v1.5.1", "tip")
            result, output = self.run_step("maintenance-rc", repo, "v1.5.1")
            self.assertEqual((result.returncode, output), (1, {}))
            for name in ("v1.5.1rc2", "v1.5.1rc10"):
                ref(name, "rc")
            result, output = self.run_step("maintenance-rc", repo, "v1.5.1")
            self.assertEqual((result.returncode, output), (0, {"version": "1.5.1rc10"}))
            ref("v1.5.1rc11", "develop")
            result, output = self.run_step("maintenance-rc", repo, "v1.5.1")
            self.assertEqual((result.returncode, output), (1, {}))

    def test_pull_request_validates_but_cannot_publish(self):
        jobs = self.workflow_jobs()
        with self.repository() as (repo, _, _):
            for declared in ("1.5.1", "1.5.1rc1", "1.5.1-rc1", "1.5.1-rc.1"):
                (repo / "pyproject.toml").write_text(
                    f'[project]\nversion = "{declared}"\ndescription = "x"\n')
                result, output = self.run_step("get-branch", repo, "7/merge", "pull_request")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(output, {"version": "1.5.1" if declared == "1.5.1" else "1.5.1rc1",
                                          "validate": "true"})
        publishers = {"publish-testpypi", "publish-testpypi-maintenance", "publish", "github-release"}
        privileged = {name for name, job in jobs.items() if "permissions" in job or "environment" in job}
        self.assertEqual(privileged, publishers)
        for name in publishers:
            # A top-level && chain: the tag clause alone keeps the job skipped.
            self.assertEqual(jobs[name]["if"].split("&&")[0].strip(),
                             "startsWith(github.ref, 'refs/tags/')")
            self.assertIn("needs.check-branch.outputs.branch ==", jobs[name]["if"])
            self.assertNotIn("always()", jobs[name]["if"])
        text = SCRIPT.parents[1].joinpath("workflows/release.yml").read_text()
        self.assertNotIn("pull_request_target", text)
        self.assertNotIn("secrets.", text)
        for name in ("prepare-verifier", "validate-stable", "verify-bundle"):
            self.assertEqual(jobs[name]["if"], "needs.check-branch.outputs.validate == 'true'")

    def test_publish_verifies_container_workspace_input(self):
        for job in ("publish", "publish-testpypi-maintenance"):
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
        self.assertIn("validate-stable", jobs["publish"]["needs"])
        steps = jobs["validate-stable"]["steps"]
        notes = next((i for i, step in enumerate(steps) if step.get("id") == "changelog"), None)
        self.assertIsNotNone(notes, "notes must be validated before the PyPI job can run")
        upload = next(i for i, step in enumerate(steps)
                      if step.get("with", {}).get("name", "").startswith("validated-"))
        self.assertLess(notes, upload)
        self.assertEqual(steps[notes]["if"], "matrix.target == 'sdist'")
        self.assertNotIn("continue-on-error", steps[notes])
        release = jobs["github-release"]["steps"][-1]["with"]
        self.assertEqual(release["body_path"], "${{ runner.temp }}/release/release-notes.md")
        self.assertNotIn("body", release)
        for job in ("publish", "publish-testpypi-maintenance"):
            self.assertIn('test -s "$GITHUB_WORKSPACE/release/release-notes.md"',
                          jobs[job]["steps"][-2]["run"])

    def test_actual_changelog_extraction(self):
        bash = shutil.which("bash")
        if not bash:
            self.skipTest("bash unavailable")
        step = next(s for s in self.workflow_jobs()["validate-stable"]["steps"]
                    if s.get("id") == "changelog")
        first = "\n### Fixed\nLiteral 1.5.1 notes.\nEOF\nAEGISQ_RELEASE_NOTES\n\n"
        last = "\nLast release notes retained at end of file.\n"
        changelog = ("# Changelog\n\n## [1.5.1] - 2026-12-20\n" + first
                     + "## [1.5.0] - 2026-12-19\n" + last)
        for version, body in (("1.5.1", first), ("1.5.0", last),
                              ("1.5.1rc3", first), ("2.0.0rc1", None),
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

    def test_python_syntax_without_cache_writes(self):
        for path in (SCRIPT, Path(__file__)):
            ast.parse(path.read_text(), filename=str(path))

    def test_workflow_structure(self):
        try:
            import yaml
        except ImportError:
            self.skipTest("PyYAML unavailable; workflow syntax needs external validation")
        workflow = yaml.load(SCRIPT.parents[1].joinpath("workflows/release.yml").read_text(),
                             Loader=yaml.BaseLoader)
        self.assertEqual(workflow["on"], {
            "push": {"tags": ["v*"]},
            "pull_request": {"branches": ["maintenance/1.5.x"],
                             "paths": [".github/workflows/release.yml", ".github/scripts/**"]},
        })
        self.assertEqual(workflow["permissions"], {"contents": "read"})
        jobs = workflow["jobs"]
        gate = jobs["validate-stable"]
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
        for job in ("publish", "publish-testpypi-maintenance"):
            self.assertEqual(jobs[job]["needs"], ["check-branch", "prepare-verifier",
                                                  "validate-stable", "verify-bundle"])
        bundle = jobs["verify-bundle"]["steps"]
        self.assertIn(" verify ", bundle[-2]["run"])
        self.assertIn(" verify-rc ", bundle[-1]["run"])
        self.assertEqual("".join(bundle[-1]["if"].split()),
                         "needs.check-branch.outputs.branch=='maintenance/1.5.x'&&"
                         "!contains(github.ref,'rc')")
        for name, job in jobs.items():
            if name != "publish-testpypi":  # develop route left untouched
                self.assertIn("timeout-minutes", job, name)
        for job in ("publish", "publish-testpypi-maintenance", "github-release"):
            steps = jobs[job]["steps"]
            download = next(s for s in steps if "pattern" in s.get("with", {}))
            self.assertEqual(download["with"]["pattern"], "validated-*")
            self.assertNotIn("run-id", download["with"])
            self.assertNotIn("github-token", download["with"])
            self.assertIn("verify-release-artifacts.py", steps[-2]["run"])
            self.assertIn("--manifests", steps[-2]["run"])
            self.assertNotIn("continue-on-error", steps[-2])
        maintenance = jobs["publish-testpypi-maintenance"]
        self.assertEqual(maintenance["environment"], "testpypi")
        self.assertEqual(maintenance["permissions"], {"id-token": "write"})
        self.assertEqual(maintenance["steps"][-1]["with"], {
            "repository-url": "https://test.pypi.org/legacy/", "packages-dir": "release/dist/"})
        self.assertEqual(jobs["publish"]["environment"], "pypi")
        self.assertEqual(jobs["publish"]["permissions"], {"id-token": "write"})
        self.assertEqual(jobs["publish"]["steps"][-1]["with"]["packages-dir"],
                         "release/dist/")
        self.assertEqual(jobs["github-release"]["steps"][-1]["with"]["files"],
                         "${{ runner.temp }}/release/dist/*")
        # develop RC artifacts continue down their original, independent route.
        rc = jobs["publish-testpypi"]
        self.assertNotIn("validate-stable", rc["needs"])
        self.assertEqual(rc["steps"][0]["with"]["pattern"], "wheels-*")
        bash = shutil.which("bash")
        if bash:
            for job in jobs.values():
                for step in job["steps"]:
                    if "run" in step:
                        result = subprocess.run([bash, "-n"], input=step["run"],
                                                text=True, capture_output=True)
                        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
