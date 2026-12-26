"""Public CLI checks in disposable synthetic projects, never client invocation."""

import hashlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).absolute().parents[2]


class SkillAdapters(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="aegisq-skill-adapters-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        tools = self.root / ".agents/tools"
        tools.mkdir(parents=True)
        for name in ("skill_adapters.py", "bootstrap.py", "check_policy.py"):
            shutil.copyfile(ROOT / ".agents/tools" / name, tools / name)
        self.source = self.root / ".agents/skills/demo/SKILL.md"
        self.source.parent.mkdir(parents=True)
        self.source.write_text(
            "---\nname: demo\ndescription: Synthetic test skill\n---\n"
            "BODY SENTINEL: read [reference](reference.md).\n",
            encoding="utf-8",
        )
        self.source.with_name("reference.md").write_text(
            "REFERENCE SENTINEL\n", encoding="utf-8"
        )
        self.view = self.root / ".claude/skills/demo/SKILL.md"

    def run_cli(self, *args):
        return subprocess.run(
            [
                sys.executable,
                "-B",
                str(self.root / ".agents/tools/skill_adapters.py"),
                *args,
            ],
            cwd=self.root,
            capture_output=True,
            text=True,
            timeout=10,
        )

    def run_injected(self, injection):
        script = (
            "import sys\nfrom pathlib import Path\nfrom unittest.mock import patch\n"
            f"sys.path.insert(0, {str(self.root / '.agents/tools')!r})\n"
            "import skill_adapters as adapter\n"
            'sys.argv = [adapter.__file__, "apply", "--claude"]\n' + injection
        )
        return subprocess.run(
            [sys.executable, "-B", "-c", script],
            cwd=self.root,
            capture_output=True,
            text=True,
            timeout=10,
        )

    def prepare_multiple(self):
        self.assertEqual(self.run_cli("apply", "--claude").returncode, 0)
        for name in ("aaa", "zzz"):
            source = self.root / f".agents/skills/{name}/SKILL.md"
            source.parent.mkdir()
            source.write_text(
                f"---\nname: {name}\ndescription: Synthetic {name}\n---\nBODY\n"
            )
        unrelated = self.root / ".claude/notes.txt"
        unrelated.write_text("unrelated content\n")
        return self.view.read_bytes(), self.view.stat().st_mtime_ns

    def assert_recovery(self, previous):
        data, modified = previous
        self.assertEqual(self.view.read_bytes(), data)
        self.assertEqual(self.view.stat().st_mtime_ns, modified)
        self.assertEqual(
            (self.root / ".claude/notes.txt").read_text(), "unrelated content\n"
        )
        # Every pointer exposed by the failed operation must already be complete.
        for name in ("aaa", "zzz"):
            pointer = self.root / f".claude/skills/{name}/SKILL.md"
            if pointer.exists():
                self.assertIn(
                    f"Resolve all relative references from `.agents/skills/{name}/`, not this view.\n",
                    pointer.read_text(),
                )
        self.assertEqual(list((self.root / ".agents").glob(".skill-adapters-*")), [])
        self.assertEqual(self.run_cli("apply", "--claude").returncode, 0)
        after = self.snapshot()
        self.assertEqual(self.run_cli("check", "--claude").returncode, 0)
        self.assertEqual(self.run_cli("apply", "--claude").returncode, 0)
        self.assertEqual(self.snapshot(), after)

    def test_partial_write_is_not_published_and_retry_recovers(self):
        previous = self.prepare_multiple()
        result = self.run_injected(
            "import bootstrap\n"
            "original = bootstrap.write_flushed\n"
            "calls = 0\n"
            "def fail(stream, data):\n"
            "    global calls\n"
            "    calls += 1\n"
            "    if calls == 2:\n"
            "        stream.write(data[:17])\n"
            '        raise OSError(5, "synthetic write failure")\n'
            "    return original(stream, data)\n"
            'with patch.object(bootstrap, "write_flushed", fail):\n'
            "    sys.exit(adapter.main())\n"
        )
        self.assert_result(
            result,
            2,
            "",
            "REFUSED skill adapters: filesystem operation failed (errno 5)\n",
        )
        self.assert_recovery(previous)

    def test_intermediate_creation_failure_is_retryable(self):
        previous = self.prepare_multiple()
        result = self.run_injected(
            "original = Path.mkdir\n"
            "def fail(path, *args, **kwargs):\n"
            '    if path.as_posix().endswith("/skills/zzz"):\n'
            '        raise OSError(5, "synthetic creation failure")\n'
            "    return original(path, *args, **kwargs)\n"
            'with patch.object(Path, "mkdir", fail):\n'
            "    sys.exit(adapter.main())\n"
        )
        self.assert_result(
            result,
            2,
            "",
            "REFUSED skill adapters: filesystem operation failed (errno 5)\n",
        )
        self.assert_recovery(previous)

    def test_intermediate_publication_failure_keeps_complete_pointers(self):
        previous = self.prepare_multiple()
        result = self.run_injected(
            "original = adapter.os.link\n"
            "def fail(source, target):\n"
            '    if target.parent.name == "zzz":\n'
            '        raise OSError(5, "synthetic publication failure")\n'
            "    return original(source, target)\n"
            'with patch.object(adapter.os, "link", fail):\n'
            "    sys.exit(adapter.main())\n"
        )
        self.assert_result(
            result,
            2,
            "",
            "REFUSED skill adapters: filesystem operation failed (errno 5)\n",
        )
        self.assertTrue((self.root / ".claude/skills/aaa/SKILL.md").exists())
        self.assertFalse((self.root / ".claude/skills/zzz/SKILL.md").exists())
        self.assert_recovery(previous)

    def test_failure_preserves_concurrent_edits_to_published_pointer(self):
        self.prepare_multiple()
        result = self.run_injected(
            "original = adapter.os.link\n"
            "def fail(source, target):\n"
            '    if target.parent.name == "zzz":\n'
            '        target.parents[1].joinpath("aaa/SKILL.md").write_text("concurrent edit\\n")\n'
            '        raise OSError(5, "synthetic publication failure")\n'
            "    return original(source, target)\n"
            'with patch.object(adapter.os, "link", fail):\n'
            "    sys.exit(adapter.main())\n"
        )
        self.assert_result(
            result,
            2,
            "",
            "REFUSED skill adapters: filesystem operation failed (errno 5)\n",
        )
        self.assertEqual(
            (self.root / ".claude/skills/aaa/SKILL.md").read_text(), "concurrent edit\n"
        )
        before = self.snapshot()
        self.assert_result(
            self.run_cli("apply", "--claude"),
            2,
            "",
            "REFUSED .claude/skills/aaa/SKILL.md: collision or pointer drift\n",
        )
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(list((self.root / ".agents").glob(".skill-adapters-*")), [])

    def test_published_edit_restore_releases_only_private_link(self):
        result = self.run_injected(
            "original = adapter.os.link\n"
            "def race(source, target):\n"
            "    original(source, target)\n"
            "    info = target.stat()\n"
            "    data = target.read_bytes()\n"
            '    target.write_bytes(b"concurrent edit\\n")\n'
            "    target.write_bytes(data)\n"
            "    adapter.os.utime(target, ns=(info.st_atime_ns, info.st_mtime_ns + 1000000000))\n"
            'with patch.object(adapter.os, "link", race):\n'
            "    sys.exit(adapter.main())\n"
        )
        self.assert_result(result, 0, "CREATE .claude/skills/demo/SKILL.md\n")
        self.assertEqual(self.view.stat().st_nlink, 1)
        self.assertEqual(list((self.root / ".agents").glob(".skill-adapters-*")), [])
        before = self.snapshot()
        modified = self.view.stat().st_mtime_ns
        ok = f"OK .claude/skills/demo/SKILL.md sha256:{hashlib.sha256(self.view.read_bytes()).hexdigest()}\n"
        for mode in ("apply", "apply", "check", "preview"):
            self.assert_result(self.run_cli(mode, "--claude"), 0, ok)
            self.assertEqual(self.view.stat().st_nlink, 1)
            self.assertEqual(self.view.stat().st_mtime_ns, modified)
            self.assertEqual(self.snapshot(), before)

    def test_published_edit_survives_cleanup_and_refuses_success(self):
        result = self.run_injected(
            "original = adapter.os.link\n"
            "def race(source, target):\n"
            "    original(source, target)\n"
            "    info = target.stat()\n"
            '    target.write_bytes(b"concurrent edit\\n")\n'
            "    adapter.os.utime(target, ns=(info.st_atime_ns, info.st_mtime_ns + 1000000000))\n"
            'with patch.object(adapter.os, "link", race):\n'
            "    sys.exit(adapter.main())\n"
        )
        error = "REFUSED .claude/skills/demo/SKILL.md: collision or pointer drift\n"
        self.assert_result(result, 2, "", error)
        self.assertEqual(self.view.read_bytes(), b"concurrent edit\n")
        self.assertEqual(self.view.stat().st_nlink, 1)
        self.assertEqual(list((self.root / ".agents").glob(".skill-adapters-*")), [])
        before = self.snapshot()
        modified = self.view.stat().st_mtime_ns
        for mode in ("apply", "check", "preview"):
            self.assert_result(self.run_cli(mode, "--claude"), 2, "", error)
            self.assertEqual(self.snapshot(), before)
            self.assertEqual(self.view.stat().st_mtime_ns, modified)
            self.assertEqual(self.view.stat().st_nlink, 1)

    def test_private_link_cleanup_failure_is_not_success(self):
        result = self.run_injected(
            "original = Path.unlink\n"
            "def fail(path, *args, **kwargs):\n"
            '    if path.parent.name.startswith(".skill-adapters-"):\n'
            '        raise OSError(5, "synthetic cleanup failure")\n'
            "    return original(path, *args, **kwargs)\n"
            'with patch.object(Path, "unlink", fail):\n'
            "    sys.exit(adapter.main())\n"
        )
        self.assert_result(
            result,
            2,
            "",
            "REFUSED skill adapters: filesystem operation failed (errno 5)\n",
        )
        self.assertEqual(self.view.stat().st_nlink, 2)
        staged = list((self.root / ".agents").glob(".skill-adapters-*/SKILL.md"))
        self.assertEqual(len(staged), 1)
        self.assertEqual(staged[0].read_bytes(), self.view.read_bytes())
        before = self.snapshot()
        for mode in ("apply", "check", "preview"):
            self.assert_result(
                self.run_cli(mode, "--claude"),
                2,
                "",
                "REFUSED .claude/skills/demo/SKILL.md: expected a regular file with a single link\n",
            )
            self.assertEqual(self.snapshot(), before)
            self.assertEqual(self.view.stat().st_nlink, 2)

    def test_replaced_private_pointer_is_preserved_and_reported(self):
        result = self.run_injected(
            "original = adapter.os.link\n"
            "def race(source, target):\n"
            "    original(source, target)\n"
            "    source.unlink()\n"
            '    source.write_bytes(b"unrelated staging edit\\n")\n'
            'with patch.object(adapter.os, "link", race):\n'
            "    sys.exit(adapter.main())\n"
        )
        stages = list((self.root / ".agents").glob(".skill-adapters-*"))
        self.assertEqual(len(stages), 1)
        relative = stages[0].relative_to(self.root).as_posix()
        self.assert_result(
            result,
            2,
            "",
            f"REFUSED {relative}/SKILL.md: temporary pointer replaced; reconcile staging before retry\n",
        )
        self.assertEqual(
            (stages[0] / "SKILL.md").read_bytes(), b"unrelated staging edit\n"
        )
        self.assertEqual(self.view.stat().st_nlink, 1)
        before = self.snapshot()
        ok = f"OK .claude/skills/demo/SKILL.md sha256:{hashlib.sha256(self.view.read_bytes()).hexdigest()}\n"
        self.assert_result(self.run_cli("apply", "--claude"), 0, ok)
        self.assertEqual(self.snapshot(), before)

    def test_failed_publication_keeps_unrelated_staging_entries(self):
        result = self.run_injected(
            "def fail(source, target):\n"
            '    (source.parent / "other").write_bytes(b"concurrent")\n'
            '    raise OSError(5, "synthetic publication failure")\n'
            'with patch.object(adapter.os, "link", fail):\n'
            "    sys.exit(adapter.main())\n"
        )
        self.assert_result(
            result,
            2,
            "",
            "REFUSED skill adapters: filesystem operation failed (errno 5)\n",
        )
        self.assertFalse(self.view.exists())
        files = list((self.root / ".agents").glob(".skill-adapters-*/*"))
        self.assertEqual(
            [(p.name, p.read_bytes()) for p in files], [("other", b"concurrent")]
        )
        self.assert_result(
            self.run_cli("apply", "--claude"),
            0,
            "CREATE .claude/skills/demo/SKILL.md\n",
        )
        self.assertEqual(files[0].read_bytes(), b"concurrent")

    def test_concurrent_destination_is_not_overwritten_or_removed(self):
        previous = self.prepare_multiple()
        result = self.run_injected(
            "original = adapter.write_new\n"
            "def race(path, data):\n"
            "    original(path, data)\n"
            '    if b"name: zzz\\n" in data:\n'
            '        target = Path(adapter.__file__).parents[2] / ".claude/skills/zzz/SKILL.md"\n'
            "        target.parent.mkdir(parents=True, exist_ok=True)\n"
            '        target.write_text("concurrent content\\n")\n'
            'with patch.object(adapter, "write_new", race):\n'
            "    sys.exit(adapter.main())\n"
        )
        self.assert_result(
            result,
            2,
            "",
            "REFUSED skill adapters: filesystem operation failed (errno 17)\n",
        )
        concurrent = self.root / ".claude/skills/zzz/SKILL.md"
        self.assertEqual(concurrent.read_text(), "concurrent content\n")
        self.assertEqual(
            (self.view.read_bytes(), self.view.stat().st_mtime_ns), previous
        )
        before = self.snapshot()
        self.assert_result(
            self.run_cli("apply", "--claude"),
            2,
            "",
            "REFUSED .claude/skills/zzz/SKILL.md: collision or pointer drift\n",
        )
        self.assertEqual(self.snapshot(), before)

    def snapshot(self):
        return {
            p.relative_to(self.root).as_posix(): p.read_bytes()
            for p in self.root.rglob("*")
            if p.is_file() and not p.is_symlink()
        }

    def assert_result(self, result, code, out, err=""):
        self.assertEqual(
            (result.returncode, result.stdout, result.stderr), (code, out, err)
        )

    def test_native_default_writes_nothing(self):
        before = self.snapshot()
        for args in ((), ("apply",), ("check",)):
            self.assert_result(
                self.run_cli(*args), 0, "NATIVE: no adapters requested\n"
            )
        self.assertEqual(self.snapshot(), before)
        self.assertFalse((self.root / ".claude").exists())

    def test_preview_and_missing_check_are_read_only(self):
        before = self.snapshot()
        self.assert_result(
            self.run_cli("--claude"), 0, "CREATE .claude/skills/demo/SKILL.md\n"
        )
        self.assert_result(
            self.run_cli("check", "--claude"),
            1,
            "MISSING .claude/skills/demo/SKILL.md\n",
        )
        self.assertEqual(self.snapshot(), before)

    def test_apply_pointer_check_and_idempotence(self):
        before = self.snapshot()
        self.assert_result(
            self.run_cli("apply", "--claude"),
            0,
            "CREATE .claude/skills/demo/SKILL.md\n",
        )
        pointer = self.view.read_text(encoding="utf-8")
        self.assertEqual(
            pointer,
            "---\nname: demo\ndescription: Synthetic test skill\n---\n\n"
            "<!-- Generated pointer; edit only the canonical skill. -->\n"
            "Read `.agents/skills/demo/SKILL.md` from the project root before acting.\n"
            "Resolve all relative references from `.agents/skills/demo/`, not this view.\n",
        )
        self.assertNotIn("BODY SENTINEL", pointer)
        self.assertNotIn("REFERENCE SENTINEL", pointer)
        ok = f"OK .claude/skills/demo/SKILL.md sha256:{hashlib.sha256(self.view.read_bytes()).hexdigest()}\n"
        after = self.snapshot()
        identity = self.view.stat().st_mtime_ns
        for mode in ("apply", "check", "preview"):
            self.assert_result(self.run_cli(mode, "--claude"), 0, ok)
        self.assertEqual(self.view.stat().st_mtime_ns, identity)
        self.assertEqual(self.snapshot(), after)
        self.assertEqual(
            {k: v for k, v in after.items() if not k.startswith(".claude/")}, before
        )
        self.assertEqual(
            (self.root / ".agents/skills/demo/reference.md").read_text(),
            "REFERENCE SENTINEL\n",
        )
        # Body changes stay canonical; pointers require no stale body regeneration.
        self.source.write_text(
            self.source.read_text().replace("BODY SENTINEL", "NEW BODY")
        )
        self.assert_result(self.run_cli("check", "--claude"), 0, ok)
        self.assertEqual(self.view.stat().st_mtime_ns, identity)

    def test_collision_preflight_does_not_publish_other_skill(self):
        other = self.root / ".agents/skills/aaa/SKILL.md"
        other.parent.mkdir()
        other.write_text(
            "---\nname: aaa\ndescription: Another synthetic skill\n---\nBODY\n"
        )
        self.view.parent.mkdir(parents=True)
        self.view.write_text("user content\n")
        before = self.snapshot()
        self.assert_result(
            self.run_cli("apply", "--claude"),
            2,
            "",
            "REFUSED .claude/skills/demo/SKILL.md: collision or pointer drift\n",
        )
        self.assertEqual(self.snapshot(), before)
        self.assertFalse((self.root / ".claude/skills/aaa").exists())

    def test_generated_drift_is_not_overwritten(self):
        self.assertEqual(self.run_cli("apply", "--claude").returncode, 0)
        self.view.write_text("edited pointer\n")
        before = self.snapshot()
        for mode in ("preview", "check", "apply"):
            self.assert_result(
                self.run_cli(mode, "--claude"),
                2,
                "",
                "REFUSED .claude/skills/demo/SKILL.md: collision or pointer drift\n",
            )
        self.assertEqual(self.snapshot(), before)

    def test_invalid_source_is_rejected_without_writes(self):
        self.source.write_text(
            "---\nname: wrong\ndescription: Synthetic test skill\n---\nBODY\n"
        )
        before = self.snapshot()
        self.assert_result(
            self.run_cli("apply", "--claude"),
            2,
            "",
            "REFUSED .agents/skills/demo/SKILL.md: name no coincide con demo\n",
        )
        self.assertEqual(self.snapshot(), before)
        self.assertFalse((self.root / ".claude").exists())

    def test_links_are_rejected_without_following(self):
        # Synthetic target inside test scratch; no HOME or external file is read.
        target = self.root / "outside"
        target.mkdir()
        try:
            (self.root / ".claude").symlink_to(target, target_is_directory=True)
        except OSError as exc:
            self.skipTest(f"symlink creation unavailable: {exc}")
        before = self.snapshot()
        self.assert_result(
            self.run_cli("apply", "--claude"),
            2,
            "",
            "REFUSED .claude: symlinks and reparse points are not supported\n",
        )
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(list(target.iterdir()), [])

    def test_unexpected_view_is_rejected(self):
        unknown = self.root / ".claude/skills/unknown"
        unknown.mkdir(parents=True)
        before = self.snapshot()
        self.assert_result(
            self.run_cli("apply", "--claude"),
            2,
            "",
            "REFUSED .claude/skills/unknown: unexpected view entry\n",
        )
        self.assertEqual(self.snapshot(), before)
        self.assertFalse(self.view.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
