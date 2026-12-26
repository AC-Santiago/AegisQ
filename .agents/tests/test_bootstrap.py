"""Exercise the bootstrap CLI in disposable, synthetic projects."""

import hashlib
import json
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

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
        return {
            str(p.relative_to(self.root)): (
                ("link", str(p.readlink()))
                if p.is_symlink()
                else ("file", p.read_bytes())
                if p.is_file()
                else ("dir",)
            )
            for p in self.root.rglob("*")
        }

    def cli(self, *args):
        return subprocess.run(
            [sys.executable, "-B", str(self.root / SCRIPT), *args],
            cwd=self.root / ".agents",
            capture_output=True,
            text=True,
            check=False,
        )

    def expect(self, args, code, out="", err=""):
        result = self.cli(*args)
        self.assertEqual(
            (result.returncode, result.stdout, result.stderr), (code, out, err)
        )

    def refuse(self, name, reason, modes=("preview", "check", "apply", "rollback")):
        before = self.snapshot()
        for mode in modes:
            with self.subTest(mode=mode):
                self.expect((mode,), 2, err=f"REFUSED {name}: {reason}\n")
                self.assertEqual(self.snapshot(), before)

    def report(self, status, suffix=""):
        return (
            self.hash_line("MANIFEST", DECLARATION)
            + "".join(status + " " + name + "\n" for name in CONFIGS)
            + suffix
        )

    def hash_line(self, status, name):
        digest = hashlib.sha256((self.root / name).read_bytes()).hexdigest()
        return f"{status} {name} sha256:{digest}\n"

    def install(self, dirs=(".codex", ".pi")):
        creates = "".join(f"CREATE {d}/\n" for d in dirs)
        self.expect(("apply",), 0, self.report("CREATE", creates + f"CREATE {STATE}\n"))

    def injected(self, mode, body):
        script = f"""import ctypes,errno,os,runpy,sys
from pathlib import Path
namespace = runpy.run_path(sys.argv[1])
globals_ = namespace['manage'].__globals__
{body}
sys.argv = [sys.argv[1], {mode!r}]
sys.exit(namespace['main']())
"""
        return subprocess.run(
            [sys.executable, "-B", "-c", script, str(self.root / SCRIPT)],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_atomic_publication_collision_preserves_files_and_directories(self):
        for target in (".codex", CONFIGS[-1]):
            with self.subTest(target=target):
                self.setUp()
                # Inject at the underlying publication boundary, not at preflight.
                result = self.injected(
                    "apply",
                    f"""
original = globals_.get('rename_noreplace', Path.rename)
def collide(source, destination):
    if Path(destination) == Path(globals_['__file__']).parents[2] / {target!r}:
        if {target == ".codex"!r}:
            Path(destination).mkdir()
        else:
            Path(destination).write_bytes(b'synthetic peer change')
    return original(source, destination)
if 'rename_noreplace' in globals_:
    globals_['rename_noreplace'] = collide
else:
    Path.rename = collide
""",
                )
                self.assertEqual(
                    (result.returncode, result.stdout, result.stderr),
                    (
                        2,
                        "",
                        "REFUSED bootstrap: filesystem operation failed (errno 17)\n",
                    ),
                )
                path = self.root / target
                if target == ".codex":
                    self.assertTrue(path.is_dir())
                    self.assertEqual(list(path.iterdir()), [])
                else:
                    self.assertEqual(path.read_bytes(), b"synthetic peer change")
                for mode in ("apply", "rollback"):
                    result = self.cli(mode)
                    self.assertEqual(result.returncode, 2)
                    self.assertEqual(result.stdout, "")
                    self.assertIn("drift", result.stderr)
                self.assertNotEqual(
                    json.loads((self.root / STATE).read_bytes())[
                        "dirs" if target == ".codex" else "files"
                    ][target][:2],
                    [path.stat().st_dev, path.stat().st_ino],
                )

    def test_directory_appearing_before_publication_is_not_populated(self):
        result = self.injected(
            "apply",
            """
original = globals_['rename_noreplace']
def publish(source, destination):
    original(source, destination)
    if destination.name == '.toolchain-state.json':
        (destination.parents[1] / '.codex').mkdir()
globals_['rename_noreplace'] = publish
""",
        )
        self.assertEqual(
            (result.returncode, result.stdout, result.stderr),
            (2, "", "REFUSED bootstrap: filesystem operation failed (errno 17)\n"),
        )
        self.assertEqual(list((self.root / ".codex").iterdir()), [])
        self.refuse(".codex", "managed directory drift", modes=("apply", "rollback"))

    def test_cleanup_edit_at_removal_boundary_survives(self):
        result = self.injected(
            "apply",
            """
def failed(fd):
    raise OSError(errno.EIO, 'synthetic failure')
os.fsync = failed
original = Path.unlink
def edited(path, *args, **kwargs):
    if path.name == '0' and path.parent.name.startswith('.toolchain-'):
        path.write_bytes(b'synthetic peer change')
        (path.parent.parent / 'witness').write_text(str(path))
    return original(path, *args, **kwargs)
Path.unlink = edited
""",
        )
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        # Either cleanup isolated the original name before unlink, or retained it.
        self.assertFalse(
            any(
                p.name == "0" and p.read_bytes() != b"synthetic peer change"
                for p in (self.root / ".agents").glob(".toolchain-*/0")
            )
        )
        # A public unlink of the staged name would trigger, then destroy the edit.
        witness = self.root / ".agents/witness"
        if witness.exists():
            self.assertEqual(
                Path(witness.read_text()).read_bytes(), b"synthetic peer change"
            )
        self.assertNotIn("Traceback", result.stderr)

    def test_cleanup_edit_between_inspection_and_detach_is_retained(self):
        for mode in ("apply", "rollback"):
            with self.subTest(mode=mode):
                self.setUp()
                if mode == "rollback":
                    self.install()
                result = self.injected(
                    mode,
                    f"""
original = globals_['rename_noreplace']
root = Path(globals_['__file__']).parents[2]
def detach(source, destination):
    source, destination = Path(source), Path(destination)
    target = root / {CONFIGS[0]!r} if {mode == "rollback"!r} else source.parent / '0'
    if source == target and destination.name == 'entry':
        source.write_bytes(b'synthetic peer change')
        (root / '.agents/witness').write_text(str(source))
    return original(source, destination)
globals_['rename_noreplace'] = detach
if {mode == "apply"!r}:
    def failed(fd): raise OSError(errno.EIO, 'synthetic failure')
    os.fsync = failed
""",
                )
                witness = self.root / ".agents/witness"
                path = Path(witness.read_text())
                self.assertEqual(path.read_bytes(), b"synthetic peer change")
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")
                self.assertEqual(
                    result.stderr,
                    f"REFUSED {path}: concurrent change retained; inspect and retry cleanup\n",
                )
                if mode == "rollback":
                    for recovery in ("apply", "rollback"):
                        retry = self.cli(recovery)
                        self.assertEqual(retry.returncode, 2)
                        self.assertEqual(retry.stdout, "")
                        self.assertEqual(path.read_bytes(), b"synthetic peer change")

    def test_interrupted_isolation_restores_before_validation_without_adoption(self):
        for changed in (False, True):
            for mode in ("apply", "rollback"):
                with self.subTest(changed=changed, mode=mode):
                    self.setUp()
                    before = self.snapshot()
                    if mode == "rollback":
                        self.install()
                    result = self.injected(
                        mode,
                        f"""
original = globals_['rename_noreplace']
root = Path(globals_['__file__']).parents[2]
def detach(source, destination):
    result = original(source, destination)
    if Path(destination).name == 'entry' and Path(destination).parent.name.startswith('.toolchain-cleanup-'):
        if {changed!r}:
            if Path(destination).is_dir():
                (Path(destination) / 'peer').write_bytes(b'synthetic peer change')
            else:
                Path(destination).write_bytes(b'synthetic peer change')
        os._exit(73)
    return result
globals_['rename_noreplace'] = detach
""",
                    )
                    self.assertEqual(
                        (result.returncode, result.stdout, result.stderr), (73, "", "")
                    )
                    receipt = json.loads((self.root / STATE).read_bytes())
                    detached = self.root / receipt["quarantine"][0] / "entry"
                    self.assertTrue(detached.exists())
                    self.refuse(
                        STATE,
                        "incomplete operation; run apply or rollback",
                        modes=("preview", "check"),
                    )
                    if changed:
                        retry = self.cli(mode)
                        self.assertEqual(retry.returncode, 2)
                        self.assertEqual(retry.stdout, "")
                        self.assertTrue(
                            "drift" in retry.stderr or "cleanup residue" in retry.stderr
                        )
                        restored = self.root / receipt["pending"][0]
                        peer = restored / "peer" if restored.is_dir() else restored
                        self.assertEqual(peer.read_bytes(), b"synthetic peer change")
                    else:
                        retry = self.cli(mode)
                        self.assertEqual((retry.returncode, retry.stderr), (0, ""))
                        if mode == "apply":
                            self.assertEqual(self.cli("check").returncode, 0)
                            self.assertEqual(self.cli("rollback").returncode, 0)
                        self.assertEqual(self.snapshot(), before)

    def test_apply_preserves_peer_edit_between_inspection_and_snapshot(self):
        for flush in (1, 2, 5):
            with self.subTest(flush=flush):
                self.setUp()
                result = self.injected(
                    "apply",
                    f"""
fsync, stat = os.fsync, Path.stat
calls = 0
edited = False
root = Path(globals_['__file__']).parents[2]
def fail_flush(fd):
    global calls
    calls += 1
    if calls == {flush}:
        raise OSError(errno.EIO, 'synthetic staging failure')
    fsync(fd)
def edit_after_stat(path, *args, **kwargs):
    global edited
    info = stat(path, *args, **kwargs)
    target = (path.name == '0' and path.parent.name.startswith('.toolchain-'))
    if {flush} == 5:
        from stat import S_ISREG
        target = path.name.startswith('.toolchain-') and path.parent == root / '.agents' and S_ISREG(info.st_mode)
    if calls == {flush} and not edited and target:
        edited = True
        path.write_bytes(b'peer edit')
        os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns))
        (root / 'witness').write_text(path.relative_to(root).as_posix())
    return info
os.fsync = fail_flush
Path.stat = edit_after_stat
""",
                )
                path = self.root / (self.root / "witness").read_text()
                self.assertEqual(path.read_bytes(), b"peer edit")
                self.assertEqual(
                    (result.returncode, result.stdout, result.stderr),
                    (
                        2,
                        "",
                        f"REFUSED {path}: concurrent change retained; inspect and retry cleanup\n",
                    ),
                )
                self.assertFalse((self.root / STATE).exists())
                self.install()
                self.assertEqual(self.cli("rollback").returncode, 0)
                self.assertEqual(path.read_bytes(), b"peer edit")

    def test_detach_preserves_edits_even_with_original_mtime(self):
        self.install()
        result = self.injected(
            "rollback",
            """
original = globals_['rename_noreplace']
def edit(source, destination):
    if source.name == 'config.toml':
        info = source.stat()
        source.write_bytes(b'x' * info.st_size)
        os.utime(source, ns=(info.st_atime_ns, info.st_mtime_ns))
    return original(source, destination)
globals_['rename_noreplace'] = edit
""",
        )
        path = self.root / CONFIGS[0]
        self.assertEqual(
            (result.returncode, result.stdout, result.stderr),
            (
                2,
                "",
                f"REFUSED {path}: concurrent change retained; inspect and retry cleanup\n",
            ),
        )
        self.assertEqual(path.read_bytes(), b"x" * path.stat().st_size)
        self.assertTrue((self.root / STATE).exists())

    def test_interrupted_restore_refuses_a_replaced_parent(self):
        self.install()
        result = self.injected(
            "rollback",
            """
original = globals_['rename_noreplace']
def stop(source, destination):
    original(source, destination)
    if source.name == 'config.toml':
        os._exit(73)
globals_['rename_noreplace'] = stop
""",
        )
        self.assertEqual(
            (result.returncode, result.stdout, result.stderr), (73, "", "")
        )
        parent = self.root / ".codex"
        parent.rename(self.root / "original")
        parent.mkdir()
        self.refuse(".codex", "managed directory drift", modes=("rollback",))
        self.assertEqual(list(parent.iterdir()), [])

    def test_cleanup_restore_collision_retains_both_entries_and_reports_location(self):
        self.install()
        result = self.injected(
            "rollback",
            f"""
original = globals_['rename_noreplace']
root = Path(globals_['__file__']).parents[2]
def detach(source, destination):
    result = original(source, destination)
    if Path(source) == root / {CONFIGS[0]!r}:
        Path(destination).write_bytes(b'synthetic detached edit')
        Path(source).write_bytes(b'synthetic replacement')
    return result
globals_['rename_noreplace'] = detach
""",
        )
        receipt = json.loads((self.root / STATE).read_bytes())
        detached = self.root / receipt["quarantine"][0] / "entry"
        self.assertEqual(
            (self.root / CONFIGS[0]).read_bytes(), b"synthetic replacement"
        )
        self.assertEqual(detached.read_bytes(), b"synthetic detached edit")
        self.assertEqual(
            (result.returncode, result.stdout, result.stderr),
            (
                2,
                "",
                f"REFUSED {self.root / CONFIGS[0]}: cleanup retained data at {detached}; reconcile before retry\n",
            ),
        )
        before = self.snapshot()
        retry = self.cli("rollback")
        self.assertEqual(retry.returncode, 2)
        self.assertIn(str(detached), retry.stderr)
        self.assertEqual(self.snapshot(), before)

    def test_publication_io_failures_before_and_after_atomic_move_recover(self):
        # Receipt publication is move 1; the two directories and four files
        # exercise every subsequent actual no-replace publication boundary.
        for count in range(2, 8):
            for after in (False, True):
                for recovery in ("apply", "rollback"):
                    with self.subTest(count=count, after=after, recovery=recovery):
                        self.setUp()
                        before = self.snapshot()
                        result = self.fault("apply", "rename_noreplace", count, after)
                        self.assertEqual(
                            (result.returncode, result.stdout, result.stderr),
                            (
                                2,
                                "",
                                "REFUSED bootstrap: filesystem operation failed (errno 5)\n",
                            ),
                        )
                        result = self.cli(recovery)
                        self.assertEqual((result.returncode, result.stderr), (0, ""))
                        if recovery == "apply":
                            self.assertEqual(self.cli("check").returncode, 0)
                            self.assertEqual(self.cli("rollback").returncode, 0)
                        self.assertEqual(self.snapshot(), before)

    def test_initial_receipt_collision_is_never_adopted(self):
        result = self.injected(
            "apply",
            """
original = globals_['rename_noreplace']
def collide(source, destination):
    if Path(destination).name == '.toolchain-state.json':
        Path(destination).write_bytes(b'synthetic peer receipt')
    return original(source, destination)
globals_['rename_noreplace'] = collide
""",
        )
        self.assertEqual(
            (result.returncode, result.stdout, result.stderr),
            (2, "", "REFUSED bootstrap: filesystem operation failed (errno 17)\n"),
        )
        self.assertEqual((self.root / STATE).read_bytes(), b"synthetic peer receipt")
        self.assertTrue(all(not (self.root / name).exists() for name in CONFIGS))
        self.refuse(STATE, "invalid ownership receipt")

    def test_windows_no_replace_dispatch_supports_apply_and_rollback(self):
        # Simulate Windows' os.rename contract; this is not a Windows run.
        body = """
real = os.rename
def exclusive(source, destination):
    if Path(destination).exists():
        raise FileExistsError(errno.EEXIST, 'occupied')
    real(source, destination)
os.rename = exclusive
sys.platform = 'win32'
"""
        before = self.snapshot()
        result = self.injected("apply", body)
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        self.assertEqual(self.cli("check").returncode, 0)
        result = self.injected("rollback", body)
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        self.assertEqual(self.snapshot(), before)

    def test_unsupported_filesystem_never_journals_rollback(self):
        self.install()
        before = self.snapshot()
        result = self.injected(
            "rollback",
            """
def unsupported(*args):
    ctypes.set_errno(errno.ENOTSUP)
    return -1
class Library:
    renameat2 = staticmethod(unsupported)
ctypes.CDLL = lambda *a, **kw: Library()
sys.platform = 'linux'
""",
        )
        self.assertEqual((result.returncode, result.stdout), (2, ""))
        self.assertIn("atomic no-replace operation unavailable", result.stderr)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.cli("check").returncode, 0)
        self.assertEqual(self.cli("rollback").returncode, 0)

    def test_unsupported_atomic_rename_fails_before_writing(self):
        before = self.snapshot()
        for mode in ("apply", "rollback"):
            result = self.injected(mode, "sys.platform = 'unsupported'")
            self.assertEqual(
                (result.returncode, result.stdout, result.stderr),
                (
                    2,
                    "",
                    "REFUSED bootstrap: atomic no-replace rename unavailable on this platform\n",
                ),
            )
            self.assertEqual(self.snapshot(), before)

    def test_absent_platform_stat_constant(self):
        script = "import stat,runpy,sys; stat.__dict__.pop('FILE_ATTRIBUTE_REPARSE_POINT',None); sys.argv=[sys.argv[1],'apply']; runpy.run_path(sys.argv[0],run_name='__main__')"
        result = subprocess.run(
            [sys.executable, "-B", "-c", script, str(self.root / SCRIPT)],
            capture_output=True,
            text=True,
        )
        self.assertEqual(
            (result.returncode, result.stdout, result.stderr),
            (
                0,
                self.report("CREATE", f"CREATE .codex/\nCREATE .pi/\nCREATE {STATE}\n"),
                "",
            ),
        )
        self.expect(
            ("check",),
            0,
            self.hash_line("MANIFEST", DECLARATION)
            + "".join(self.hash_line("OK", name) for name in CONFIGS),
        )

    def test_interrupted_mutations_are_recoverable(self):
        faults = [
            ("apply", op, n)
            for op, total in (
                ("open", 3),
                ("mkdir", 2),
                ("rename_noreplace", 7),
                ("replace", 5),
                ("rmdir", 2),
            )
            for n in range(1, total + 1)
        ]
        faults += [
            ("rollback", op, n)
            for op, total in (("replace", 1), ("unlink", 5), ("rmdir", 2))
            for n in range(1, total + 1)
        ]
        for mode, operation, count in faults:
            with self.subTest(mode=mode, operation=operation, count=count):
                self.setUp()
                if mode == "rollback":
                    self.install()
                target = (
                    "globals_['rename_noreplace']"
                    if operation == "rename_noreplace"
                    else f"Path.{operation}"
                )
                script = f"""import os,runpy,sys
from pathlib import Path
namespace = runpy.run_path(sys.argv[1])
globals_ = namespace['manage'].__globals__
original = {target}
count = 0
def interrupt(*args, **kwargs):
    global count
    result = original(*args, **kwargs)
    count += 1
    if count == {count}: os._exit(73)
    return result
{target} = interrupt
sys.argv = [sys.argv[1], {mode!r}]
sys.exit(namespace['main']())
"""
                result = subprocess.run(
                    [sys.executable, "-B", "-c", script, str(self.root / SCRIPT)],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(
                    (result.returncode, result.stdout, result.stderr), (73, "", "")
                )
                for name in CONFIGS:
                    path = self.root / name
                    if path.exists():
                        data = path.read_bytes()
                        (tomllib.loads if name.endswith("toml") else json.loads)(
                            data.decode()
                        )
                if mode == "apply" and operation == "rename_noreplace" and count == 5:
                    path = self.root / CONFIGS[0]
                    original = path.read_bytes()
                    path.write_bytes(b"synthetic drift")
                    self.refuse(CONFIGS[0], "managed configuration drift")
                    # Restore bytes AND the recorded timestamp, not a replacement file.
                    receipt = json.loads((self.root / STATE).read_bytes())
                    path.write_bytes(original)
                    import os

                    os.utime(
                        path,
                        ns=(path.stat().st_atime_ns, receipt["files"][CONFIGS[0]][2]),
                    )
                if (operation, count) in (("rename_noreplace", 5), ("unlink", 2)):
                    self.refuse(
                        STATE,
                        "incomplete operation; run apply or rollback",
                        modes=("preview", "check"),
                    )
                recovery = (
                    "rollback"
                    if mode == "apply"
                    and operation == "rename_noreplace"
                    and count > 1
                    and count % 2 == 0
                    else mode
                )
                had_receipt = (self.root / STATE).exists()
                suffix = "".join(
                    f"REMOVE {d}/\n"
                    for d in (".codex", ".pi")
                    if (self.root / d).exists()
                )
                removed = "".join(
                    f"REMOVE {n}\n" for n in CONFIGS if (self.root / n).exists()
                )
                if recovery != mode:
                    # Preserve the original scenario: the opposite recovery must
                    # finish despite an ordinary post-publication I/O exception.
                    result = self.fault(recovery, "Path.replace", 1, True)
                    self.assertEqual(result.returncode, 2)
                result = self.cli(recovery)
                expected = (
                    (
                        self.hash_line("MANIFEST", DECLARATION)
                        + removed
                        + suffix
                        + f"REMOVE {STATE}\n"
                        if had_receipt
                        else self.hash_line("MANIFEST", DECLARATION) + "UNCHANGED\n"
                    )
                    if recovery == "rollback"
                    else (
                        self.hash_line("MANIFEST", DECLARATION)
                        + "".join(self.hash_line("OK", n) for n in CONFIGS)
                        if had_receipt
                        else self.report(
                            "CREATE", f"CREATE .codex/\nCREATE .pi/\nCREATE {STATE}\n"
                        )
                    )
                )
                self.assertEqual(
                    (result.returncode, result.stdout, result.stderr), (0, expected, "")
                )
                if recovery == "apply":
                    self.assertEqual(self.cli("check").returncode, 0)
                    self.assertEqual(self.cli("rollback").returncode, 0)
                self.assertFalse((self.root / STATE).exists())
                self.assertTrue(
                    all(not (self.root / name).exists() for name in CONFIGS)
                )

    def fault(self, mode, operation, count=1, after=False):
        """Inject an ordinary filesystem exception through the public CLI."""
        target = (
            "globals_['rename_noreplace']"
            if operation == "rename_noreplace"
            else operation
        )
        script = f"""import errno,os,runpy,sys,tempfile
from pathlib import Path
namespace = runpy.run_path(sys.argv[1])
globals_ = namespace['manage'].__globals__
original = {target}
count = 0
def fail(*args, **kwargs):
    global count
    count += 1
    if count == {count} and not {after!r}:
        raise OSError(errno.EIO, 'synthetic failure')
    result = original(*args, **kwargs)
    if count == {count}:
        raise OSError(errno.EIO, 'synthetic failure')
    return result
{target} = fail
sys.argv = [sys.argv[1], {mode!r}]
sys.exit(namespace['main']())
"""
        return subprocess.run(
            [sys.executable, "-B", "-c", script, str(self.root / SCRIPT)],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_concurrent_stage_directory_is_not_owned(self):
        before = self.snapshot()
        script = """import runpy,sys
from pathlib import Path
mkdir = Path.mkdir
def race(path, *args, **kwargs):
    if path.name == ".pi":
        mkdir(path)
    return mkdir(path, *args, **kwargs)
Path.mkdir = race
sys.argv = [sys.argv[1], "apply"]
runpy.run_path(sys.argv[0], run_name="__main__")
"""
        result = subprocess.run(
            [sys.executable, "-B", "-c", script, str(self.root / SCRIPT)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            (result.returncode, result.stdout, result.stderr),
            (2, "", "REFUSED bootstrap: filesystem operation failed (errno 17)\n"),
        )
        (stage,) = (self.root / ".agents").glob(".toolchain-*")
        relative = stage.relative_to(self.root).as_posix()
        expected = {**before, relative: ("dir",), f"{relative}/.pi": ("dir",)}
        self.assertEqual(self.snapshot(), expected)
        self.install()
        self.expect(
            ("rollback",),
            0,
            self.report("REMOVE", f"REMOVE .codex/\nREMOVE .pi/\nREMOVE {STATE}\n"),
        )
        self.assertEqual(self.snapshot(), expected)

    def test_prepublication_exceptions_clean_only_owned_temporaries(self):
        faults = [
            ("Path.mkdir", 1, True),
            ("Path.mkdir", 1, False),
            ("Path.open", 2, False),
            ("os.fsync", 2, False),
            ("os.fsync", 5, False),
            ("rename_noreplace", 1, False),
            ("tempfile.mkdtemp", 1, False),
            ("tempfile.NamedTemporaryFile", 1, False),
        ]
        for operation, count, after in faults:
            with self.subTest(operation=operation, count=count, after=after):
                self.setUp()
                self.put(".codex/keep.txt", b"synthetic prior directory")
                self.put(
                    ".agents/.toolchain-foreign/keep.txt", b"synthetic unrelated stage"
                )
                before = self.snapshot()
                result = self.fault("apply", operation, count, after)
                self.assertEqual(
                    (result.returncode, result.stdout, result.stderr),
                    (
                        2,
                        "",
                        "REFUSED bootstrap: filesystem operation failed (errno 5)\n",
                    ),
                )
                expected = dict(before)
                if operation == "Path.mkdir" and after:
                    # The call raised without returning: this is indistinguishable
                    # from a concurrent creation. Never adopt the observed path.
                    (stage,) = (self.root / ".agents").glob(".toolchain-*/.pi")
                    relative = stage.relative_to(self.root).as_posix()
                    expected[relative] = expected[relative.rsplit("/", 1)[0]] = ("dir",)
                self.assertEqual(self.snapshot(), expected)
                self.install(dirs=(".pi",))
                self.expect(
                    ("rollback",),
                    0,
                    self.report("REMOVE", f"REMOVE .pi/\nREMOVE {STATE}\n"),
                )
                self.assertEqual(self.snapshot(), expected)

    def test_postpublication_exceptions_preserve_apply_and_rollback_recovery(self):
        for operation, count, after in (
            ("rename_noreplace", 1, True),
            ("Path.replace", 1, False),
            ("Path.replace", 1, True),
            ("Path.replace", 5, False),
            ("Path.replace", 5, True),
        ):
            for recovery in ("apply", "rollback"):
                with self.subTest(operation=operation, after=after, recovery=recovery):
                    self.setUp()
                    self.put(".codex/keep.txt", b"synthetic prior directory")
                    self.put(".agents/.toolchain-foreign", b"synthetic unrelated file")
                    before = self.snapshot()
                    result = self.fault("apply", operation, count, after)
                    self.assertEqual(
                        (result.returncode, result.stdout, result.stderr),
                        (
                            2,
                            "",
                            "REFUSED bootstrap: filesystem operation failed (errno 5)\n",
                        ),
                    )
                    self.assertTrue((self.root / STATE).is_file())
                    if recovery == "apply":
                        # The recovery report hashes the final canonical bytes.
                        result = self.cli("apply")
                        expected = self.hash_line("MANIFEST", DECLARATION) + "".join(
                            self.hash_line("OK", n) for n in CONFIGS
                        )
                        self.assertEqual(
                            (result.returncode, result.stdout, result.stderr),
                            (0, expected, ""),
                        )
                        self.expect(("check",), 0, expected)
                    present = [n for n in CONFIGS if (self.root / n).exists()]
                    dirs = [d for d in (".pi",) if (self.root / d).exists()]
                    expected = (
                        self.hash_line("MANIFEST", DECLARATION)
                        + "".join(f"REMOVE {n}\n" for n in present)
                        + "".join(f"REMOVE {d}/\n" for d in dirs)
                        + f"REMOVE {STATE}\n"
                    )
                    self.expect(("rollback",), 0, expected)
                    self.assertEqual(self.snapshot(), before)
                    self.expect(
                        ("rollback",),
                        0,
                        self.hash_line("MANIFEST", DECLARATION) + "UNCHANGED\n",
                    )
                    self.assertEqual(self.snapshot(), before)

    def test_failed_preparation_preserves_modified_and_unrelated_stage_entries(self):
        self.put(".codex/keep.txt", b"synthetic prior file")
        before = self.snapshot()
        script = """import errno,runpy,sys
from pathlib import Path
namespace = runpy.run_path(sys.argv[1])
globals_ = namespace['manage'].__globals__
def fail(self, target):
    stage = next(p for p in self.parent.glob('.toolchain-*') if p.is_dir())
    (stage / '0').write_bytes(b'synthetic concurrent edit')
    (stage / 'keep.txt').write_bytes(b'synthetic unrelated file')
    raise OSError(errno.EIO, 'synthetic failure')
original = globals_['rename_noreplace']
def publication(source, destination):
    if Path(destination).name == '.toolchain-state.json':
        return fail(Path(source), destination)
    return original(source, destination)
globals_['rename_noreplace'] = publication
sys.argv = [sys.argv[1], 'apply']
sys.exit(namespace['main']())
"""
        result = subprocess.run(
            [sys.executable, "-B", "-c", script, str(self.root / SCRIPT)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            (result.returncode, result.stdout, result.stderr),
            (2, "", "REFUSED bootstrap: filesystem operation failed (errno 5)\n"),
        )
        (stage,) = (self.root / ".agents").glob(".toolchain-*")
        expected = dict(before)
        relative = stage.relative_to(self.root).as_posix()
        expected.update(
            {
                relative: ("dir",),
                f"{relative}/0": ("file", b"synthetic concurrent edit"),
                f"{relative}/keep.txt": ("file", b"synthetic unrelated file"),
            }
        )
        self.assertEqual(self.snapshot(), expected)
        self.install(dirs=(".pi",))
        self.expect(
            ("rollback",), 0, self.report("REMOVE", f"REMOVE .pi/\nREMOVE {STATE}\n")
        )
        self.assertEqual(self.snapshot(), expected)

    def test_partial_temporary_writes_and_write_errors(self):
        for target in ("stage", "receipt"):
            for error in (False, True):
                with self.subTest(target=target, error=error):
                    self.setUp()
                    before = self.snapshot()
                    script = f"""import errno,runpy,sys,tempfile
from pathlib import Path
class Partial:
    def __init__(self, stream): self.stream = stream
    def __getattr__(self, name): return getattr(self.stream, name)
    def __enter__(self):
        self.stream.__enter__()
        return self
    def __exit__(self, *args): return self.stream.__exit__(*args)
    def write(self, data):
        result = self.stream.write(data[:7])
        if {error!r}: raise OSError(errno.EIO, 'synthetic partial write')
        return result
original = {"Path.open" if target == "stage" else "tempfile.NamedTemporaryFile"}
def opened(*args, **kwargs):
    stream = original(*args, **kwargs)
    return Partial(stream) if {target == "receipt"!r} or args[1:2] == ('xb',) else stream
{"Path.open" if target == "stage" else "tempfile.NamedTemporaryFile"} = opened
sys.argv = [sys.argv[1], 'apply']
runpy.run_path(sys.argv[0], run_name='__main__')
"""
                    result = subprocess.run(
                        [sys.executable, "-B", "-c", script, str(self.root / SCRIPT)],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    if error:
                        self.assertEqual(
                            (result.returncode, result.stdout, result.stderr),
                            (
                                2,
                                "",
                                "REFUSED bootstrap: filesystem operation failed (errno 5)\n",
                            ),
                        )
                        self.assertEqual(self.snapshot(), before)
                        self.install()
                    else:
                        expected = self.report(
                            "CREATE", f"CREATE .codex/\nCREATE .pi/\nCREATE {STATE}\n"
                        )
                        self.assertEqual(
                            (result.returncode, result.stdout, result.stderr),
                            (0, expected, ""),
                        )
                    expected = self.hash_line("MANIFEST", DECLARATION) + "".join(
                        self.hash_line("OK", n) for n in CONFIGS
                    )
                    self.expect(("check",), 0, expected)
                    self.expect(
                        ("rollback",),
                        0,
                        self.report(
                            "REMOVE", f"REMOVE .codex/\nREMOVE .pi/\nREMOVE {STATE}\n"
                        ),
                    )
                    self.assertEqual(self.snapshot(), before)

    def test_resumed_rollback_reports_only_files_actually_removed(self):
        self.install()
        result = self.fault("rollback", "Path.unlink", 1, True)
        self.assertEqual(
            (result.returncode, result.stdout, result.stderr),
            (2, "", "REFUSED bootstrap: filesystem operation failed (errno 5)\n"),
        )
        self.assertFalse((self.root / CONFIGS[0]).exists())
        expected = (
            self.hash_line("MANIFEST", DECLARATION)
            + "".join(f"REMOVE {n}\n" for n in CONFIGS[1:])
            + f"REMOVE .codex/\nREMOVE .pi/\nREMOVE {STATE}\n"
        )
        self.expect(("rollback",), 0, expected)
        before = self.snapshot()
        self.expect(
            ("rollback",), 0, self.hash_line("MANIFEST", DECLARATION) + "UNCHANGED\n"
        )
        self.assertEqual(self.snapshot(), before)

    def test_preview_and_missing_check_never_write(self):
        before = self.snapshot()
        plan = self.report("CREATE", f"CREATE .codex/\nCREATE .pi/\nCREATE {STATE}\n")
        self.expect((), 0, plan)
        self.expect(("preview",), 0, plan)
        self.expect(("check",), 1, self.report("MISSING"))
        self.expect(
            ("rollback",), 0, self.hash_line("MANIFEST", DECLARATION) + "UNCHANGED\n"
        )
        self.assertEqual(self.snapshot(), before)

    def test_native_shapes_idempotence_hash_parity_and_rollback(self):
        before = self.snapshot()
        self.install()
        files = {name: (self.root / name).read_bytes() for name in CONFIGS}
        codex, pi, opencode, claude = CONFIGS
        self.assertEqual(
            tomllib.loads(files[codex].decode()),
            {"mcp_servers": {SERVER: {"url": URL, "enabled_tools": TOOLS}}},
        )
        self.assertEqual(
            json.loads(files[pi]),
            {
                "mcpServers": {
                    SERVER: {
                        "url": URL,
                        "exposure": "hidden",
                        "toolExposure": dict.fromkeys(TOOLS, "direct"),
                    }
                }
            },
        )
        self.assertEqual(
            json.loads(files[opencode]),
            {
                "mcp": {
                    SERVER: {
                        "type": "remote",
                        "url": URL,
                        "oauth": False,
                        "enabled": False,
                    }
                }
            },
        )
        self.assertEqual(
            json.loads(files[claude]),
            {"mcpServers": {SERVER: {"type": "http", "url": URL}}},
        )
        installed = self.snapshot()
        ok = self.hash_line("MANIFEST", DECLARATION) + "".join(
            self.hash_line("OK", name) for name in CONFIGS
        )
        stamps = {
            name: (self.root / name).stat().st_mtime_ns for name in (*CONFIGS, STATE)
        }
        for mode in ("check", "apply", "preview"):
            self.expect((mode,), 0, ok)
            self.assertEqual(self.snapshot(), installed)
            self.assertEqual(
                stamps, {name: (self.root / name).stat().st_mtime_ns for name in stamps}
            )
        self.expect(
            ("rollback",),
            0,
            self.report("REMOVE", f"REMOVE .codex/\nREMOVE .pi/\nREMOVE {STATE}\n"),
        )
        self.assertEqual(self.snapshot(), before)
        self.install()
        self.assertEqual(
            {name: (self.root / name).read_bytes() for name in CONFIGS}, files
        )
        self.expect(("check",), 0, ok)

    def test_rollback_preserves_existing_directories_and_unrelated_files(self):
        self.put(".codex/keep.txt", b"synthetic")
        self.install(dirs=(".pi",))
        self.put(".pi/keep.txt", b"synthetic")
        expected = {
            p: v for p, v in self.snapshot().items() if p not in (*CONFIGS, STATE)
        }
        self.expect(
            ("rollback",), 0, self.report("REMOVE", f"KEEP .pi/\nREMOVE {STATE}\n")
        )
        self.assertEqual(self.snapshot(), expected)

    def test_foreign_configs_are_not_adopted_even_if_identical(self):
        path = self.put(CONFIGS[0], b"# synthetic custom configuration\n")
        self.refuse(CONFIGS[0], "not owned by bootstrap")
        path.unlink()
        self.install(dirs=(".pi",))
        (self.root / STATE).unlink()
        self.refuse(CONFIGS[0], "not owned by bootstrap")

    def test_alternate_opencode_configuration_blocks_all_changes(self):
        for name in (
            "opencode.jsonc",
            ".opencode/opencode.json",
            ".opencode/opencode.jsonc",
        ):
            with self.subTest(name=name):
                path = self.put(name, b"{}\n")
                self.refuse(name, "alternate OpenCode configuration exists")
                path.unlink()

    def test_changed_missing_and_replaced_managed_configs_fail_closed(self):
        self.install()
        path = self.root / CONFIGS[-1]
        original = path.read_bytes()
        path.write_bytes(b'{"unmanaged":true}\n')
        self.refuse(CONFIGS[-1], "managed configuration drift")
        path.rename(path.with_suffix(".saved"))
        self.refuse(CONFIGS[-1], "managed configuration drift")
        path.write_bytes(original)
        self.refuse(CONFIGS[-1], "managed configuration drift")

    def test_strict_declaration_rejects_overrides_and_traversal(self):
        policy = json.loads((self.root / DECLARATION).read_bytes())
        for invalid in (
            dict(policy, url="https://example.invalid/mcp"),
            dict(policy, tools=TOOLS + ["write"]),
            dict(policy, headers={"Authorization": "synthetic"}),
            dict(policy, path="../outside"),
            dict(policy, server="../outside"),
            '{"server":"other",' + json.dumps(policy)[1:],
            "{",
        ):
            with self.subTest(invalid=invalid):
                self.put(
                    DECLARATION,
                    (
                        invalid if isinstance(invalid, str) else json.dumps(invalid)
                    ).encode(),
                )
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
                    path.symlink_to(
                        outside if name == ".codex" else victim,
                        target_is_directory=name == ".codex",
                    )
                except (OSError, NotImplementedError) as exc:
                    self.skipTest(f"symlinks unavailable: {exc}")
                self.refuse(name, "symlinks and reparse points are not supported")
                path.unlink()
                self.assertEqual(list(outside.iterdir()), [victim])
                self.assertEqual(victim.read_bytes(), b"synthetic")


if __name__ == "__main__":
    unittest.main(verbosity=2)
