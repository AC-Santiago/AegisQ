"""Exercise the bootstrap CLI in disposable, synthetic projects."""

import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest


AGENTS = Path(__file__).resolve().parents[1]
DECLARATION = ".agents/toolchain.json"
SCRIPT = ".agents/tools/bootstrap.py"
STATE = ".agents/.toolchain-state.json"
CONFIGS = (".codex/config.toml", ".pi/mcp.json", "opencode.json", ".mcp.json")
SERVER = "aegisq_context7"
URL = "https://mcp.context7.com/mcp"
TOOLS = ["resolve-library-id", "query-docs"]


class BootstrapTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve() / "project"
        self.put(SCRIPT, (AGENTS / "tools/bootstrap.py").read_bytes())
        self.put(DECLARATION, (AGENTS / "toolchain.json").read_bytes())

    def put(self, name, data):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def snapshot(self):
        return {str(p.relative_to(self.root)): (
            ("link", str(p.readlink())) if p.is_symlink() else
            ("file", p.read_bytes()) if p.is_file() else ("dir",)
        ) for p in self.root.rglob("*")}

    def cli(self, *args):
        return subprocess.run([sys.executable, "-B", str(self.root / SCRIPT), *args],
                              cwd=self.root / ".agents", capture_output=True,
                              text=True, check=False)

    def expect(self, args, code, out="", err=""):
        result = self.cli(*args)
        self.assertEqual((result.returncode, result.stdout, result.stderr), (code, out, err))

    def refuse(self, name, reason, modes=("preview", "check", "apply", "rollback")):
        before = self.snapshot()
        for mode in modes:
            with self.subTest(mode=mode):
                self.expect((mode,), 2, err=f"REFUSED {name}: {reason}\n")
                self.assertEqual(self.snapshot(), before)

    def report(self, status, suffix=""):
        return self.hash_line("MANIFEST", DECLARATION) + "".join(
            status + " " + name + "\n" for name in CONFIGS
        ) + suffix

    def hash_line(self, status, name):
        digest = hashlib.sha256((self.root / name).read_bytes()).hexdigest()
        return f"{status} {name} sha256:{digest}\n"

    def install(self, dirs=(".codex", ".pi")):
        creates = "".join(f"CREATE {d}/\n" for d in dirs)
        self.expect(("apply",), 0, self.report("CREATE", creates + f"CREATE {STATE}\n"))

    def test_preview_and_missing_check_never_write(self):
        before = self.snapshot()
        plan = self.report("CREATE", f"CREATE .codex/\nCREATE .pi/\nCREATE {STATE}\n")
        self.expect((), 0, plan)
        self.expect(("preview",), 0, plan)
        self.expect(("check",), 1, self.report("MISSING"))
        self.expect(("rollback",), 0, self.hash_line("MANIFEST", DECLARATION) + "UNCHANGED\n")
        self.assertEqual(self.snapshot(), before)

    def test_native_shapes_idempotence_hash_parity_and_rollback(self):
        before = self.snapshot()
        self.install()
        files = {name: (self.root / name).read_bytes() for name in CONFIGS}
        codex, pi, opencode, claude = CONFIGS
        self.assertEqual(tomllib.loads(files[codex].decode()), {
            "mcp_servers": {SERVER: {"url": URL, "enabled_tools": TOOLS}}})
        self.assertEqual(json.loads(files[pi]), {"mcpServers": {SERVER: {"url": URL,
            "exposure": "hidden", "toolExposure": dict.fromkeys(TOOLS, "direct")}}})
        self.assertEqual(json.loads(files[opencode]), {"mcp": {SERVER: {
            "type": "remote", "url": URL, "oauth": False, "enabled": False}}})
        self.assertEqual(json.loads(files[claude]), {"mcpServers": {SERVER: {
            "type": "http", "url": URL}}})
        installed = self.snapshot()
        ok = self.hash_line("MANIFEST", DECLARATION) + "".join(
            self.hash_line("OK", name) for name in CONFIGS)
        stamps = {name: (self.root / name).stat().st_mtime_ns for name in (*CONFIGS, STATE)}
        for mode in ("check", "apply", "preview"):
            self.expect((mode,), 0, ok)
            self.assertEqual(self.snapshot(), installed)
            self.assertEqual(stamps, {name: (self.root / name).stat().st_mtime_ns for name in stamps})
        self.expect(("rollback",), 0, self.report("REMOVE", f"REMOVE .codex/\nREMOVE .pi/\nREMOVE {STATE}\n"))
        self.assertEqual(self.snapshot(), before)
        self.install()
        self.assertEqual({name: (self.root / name).read_bytes() for name in CONFIGS}, files)
        self.expect(("check",), 0, ok)

    def test_rollback_preserves_existing_directories_and_unrelated_files(self):
        self.put(".codex/keep.txt", b"synthetic")
        self.install(dirs=(".pi",))
        self.put(".pi/keep.txt", b"synthetic")
        expected = {p: v for p, v in self.snapshot().items() if p not in (*CONFIGS, STATE)}
        self.expect(("rollback",), 0, self.report("REMOVE", f"KEEP .pi/\nREMOVE {STATE}\n"))
        self.assertEqual(self.snapshot(), expected)

    def test_foreign_configs_are_not_adopted_even_if_identical(self):
        path = self.put(CONFIGS[0], b"# synthetic custom configuration\n")
        self.refuse(CONFIGS[0], "not owned by bootstrap")
        path.unlink()
        self.install(dirs=(".pi",))
        (self.root / STATE).unlink()
        self.refuse(CONFIGS[0], "not owned by bootstrap")

    def test_alternate_opencode_configuration_blocks_all_changes(self):
        for name in ("opencode.jsonc", ".opencode/opencode.json", ".opencode/opencode.jsonc"):
            with self.subTest(name=name):
                path = self.put(name, b"{}\n")
                self.refuse(name, "alternate OpenCode configuration exists")
                path.unlink()

    def test_changed_missing_and_replaced_managed_configs_fail_closed(self):
        self.install()
        path = self.root / CONFIGS[-1]
        original = path.read_bytes()
        path.write_bytes(b"{\"unmanaged\":true}\n")
        self.refuse(CONFIGS[-1], "managed configuration drift")
        path.rename(path.with_suffix(".saved"))
        self.refuse(CONFIGS[-1], "managed configuration drift")
        path.write_bytes(original)
        self.refuse(CONFIGS[-1], "managed configuration drift")

    def test_strict_declaration_rejects_overrides_and_traversal(self):
        policy = json.loads((self.root / DECLARATION).read_bytes())
        for invalid in (dict(policy, url="https://example.invalid/mcp"),
                        dict(policy, tools=TOOLS + ["write"]),
                        dict(policy, headers={"Authorization": "synthetic"}),
                        dict(policy, path="../outside"), dict(policy, server="../outside"),
                        '{"server":"other",' + json.dumps(policy)[1:], "{"):
            with self.subTest(invalid=invalid):
                self.put(DECLARATION, (invalid if isinstance(invalid, str) else json.dumps(invalid)).encode())
                self.refuse(DECLARATION, "invalid Context7 declaration")
                self.assertFalse((self.root.parent / "outside").exists())

    def test_invalid_ownership_cannot_target_parent_paths(self):
        self.install()
        receipt = self.root / STATE
        data = json.loads(receipt.read_bytes())
        victim = self.root.parent / "outside"
        victim.write_bytes(b"synthetic")
        self.put(STATE, json.dumps(dict(data, files={"../outside": [0, 0]})).encode())
        self.refuse(STATE, "invalid ownership receipt")
        self.assertEqual(victim.read_bytes(), b"synthetic")

    def test_symlinks_at_input_parent_output_or_receipt_are_not_followed(self):
        outside = self.root.parent / "outside"
        outside.mkdir()
        victim = outside / "sentinel"
        victim.write_bytes(b"synthetic")
        for name in (".codex", CONFIGS[-1], STATE, DECLARATION):
            with self.subTest(name=name):
                path = self.root / name
                if name == DECLARATION:
                    path.unlink()
                try:
                    path.symlink_to(outside if name == ".codex" else victim,
                                    target_is_directory=name == ".codex")
                except (OSError, NotImplementedError) as exc:
                    self.skipTest(f"symlinks unavailable: {exc}")
                self.refuse(name, "symlinks and reparse points are not supported")
                path.unlink()
                self.assertEqual(list(outside.iterdir()), [victim])
                self.assertEqual(victim.read_bytes(), b"synthetic")


if __name__ == "__main__":
    unittest.main(verbosity=2)
