"""Deterministic CLI tests; no builds, installs, network, or release operations."""
import ast
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import shlex
import subprocess
import sys
import tempfile
import unittest
import zipfile


SCRIPT = Path(__file__).with_name("verify-release-artifacts.py")
VERSION = "1.5.1"
FILES = {
    "linux-x86_64": "aegisq_pqc-1.5.1-cp311-abi3-manylinux_2_17_x86_64.whl",
    "linux-aarch64": "aegisq_pqc-1.5.1-cp311-abi3-manylinux_2_17_aarch64.whl",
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

    def test_wrong_platform_or_abi(self):
        original = self.manifest_path("linux-x86_64").read_text()
        name = FILES["linux-x86_64"]
        for wrong in (name.replace("cp311", "cp312"),
                      name.replace("manylinux_2_17_x86_64", "linux_x86_64"),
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
        for job in jobs.values():
            for step in job["steps"]:
                self.assertNotIn("overwrite", step.get("with", {}))

    def test_publish_verifies_container_workspace_input(self):
        steps = self.workflow_jobs()["publish"]["steps"]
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
        verify = jobs["publish"]["steps"][-2]
        self.assertIn('test -s "$GITHUB_WORKSPACE/release/release-notes.md"', verify["run"])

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
                              ("9.9.9", None), ("1x5x1", None), ("2.0.0", None)):
            with self.subTest(version=version), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                source = root / "CHANGELOG.md"
                contents = changelog + ("\n## [2.0.0]\n \t\n" if version == "2.0.0" else "")
                source.write_text(contents)
                output = root / "release" / "release-notes.md"
                output.parent.mkdir()
                env = {**os.environ, "GITHUB_REF_NAME": f"v{version}", "RUNNER_TEMP": str(root)}
                result = subprocess.run([bash, "-e", "-o", "pipefail", "-c", step["run"]],
                                        cwd=root, env=env, text=True, capture_output=True)
                self.assertEqual(result.returncode, 0 if body is not None else 1, result.stderr)
                self.assertEqual(result.stdout, "")
                if body is None:
                    self.assertEqual(result.stderr,
                                     f"::error::Missing or blank CHANGELOG entry for {version}\n")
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
        self.assertEqual(workflow["on"], {"push": {"tags": ["v*"]}})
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
        self.assertEqual(jobs["publish"]["needs"],
                         ["check-branch", "prepare-verifier", "validate-stable"])
        for job in ("publish", "github-release"):
            steps = jobs[job]["steps"]
            download = next(s for s in steps if "pattern" in s.get("with", {}))
            self.assertEqual(download["with"]["pattern"], "validated-*")
            self.assertNotIn("run-id", download["with"])
            self.assertNotIn("github-token", download["with"])
            self.assertIn("verify-release-artifacts.py", steps[-2]["run"])
            self.assertIn("--manifests", steps[-2]["run"])
            self.assertNotIn("continue-on-error", steps[-2])
        self.assertEqual(jobs["publish"]["environment"], "pypi")
        self.assertEqual(jobs["publish"]["permissions"], {"id-token": "write"})
        self.assertEqual(jobs["publish"]["steps"][-1]["with"]["packages-dir"],
                         "release/dist/")
        self.assertEqual(jobs["github-release"]["steps"][-1]["with"]["files"],
                         "${{ runner.temp }}/release/dist/*")
        # RC artifacts continue down their original, independent route.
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
