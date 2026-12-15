"""Public CLI checks in disposable synthetic projects, never client invocation."""
from pathlib import Path
import hashlib
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).absolute().parents[2]


class SkillAdapters(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='aegisq-skill-adapters-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        tools = self.root / '.agents/tools'
        tools.mkdir(parents=True)
        for name in ('skill_adapters.py', 'bootstrap.py', 'check_policy.py'):
            shutil.copyfile(ROOT / '.agents/tools' / name, tools / name)
        self.source = self.root / '.agents/skills/demo/SKILL.md'
        self.source.parent.mkdir(parents=True)
        self.source.write_text('---\nname: demo\ndescription: Synthetic test skill\n---\n'
                               'BODY SENTINEL: read [reference](reference.md).\n', encoding='utf-8')
        self.source.with_name('reference.md').write_text('REFERENCE SENTINEL\n', encoding='utf-8')
        self.view = self.root / '.claude/skills/demo/SKILL.md'

    def run_cli(self, *args):
        return subprocess.run([sys.executable, '-B', str(self.root / '.agents/tools/skill_adapters.py'), *args],
                              cwd=self.root, capture_output=True, text=True, timeout=10)

    def snapshot(self):
        return {p.relative_to(self.root).as_posix(): p.read_bytes()
                for p in self.root.rglob('*') if p.is_file() and not p.is_symlink()}

    def assert_result(self, result, code, out, err=''):
        self.assertEqual((result.returncode, result.stdout, result.stderr), (code, out, err))

    def test_native_default_writes_nothing(self):
        before = self.snapshot()
        for args in ((), ('apply',), ('check',)):
            self.assert_result(self.run_cli(*args), 0, 'NATIVE: no adapters requested\n')
        self.assertEqual(self.snapshot(), before)
        self.assertFalse((self.root / '.claude').exists())

    def test_preview_and_missing_check_are_read_only(self):
        before = self.snapshot()
        self.assert_result(self.run_cli('--claude'), 0, 'CREATE .claude/skills/demo/SKILL.md\n')
        self.assert_result(self.run_cli('check', '--claude'), 1, 'MISSING .claude/skills/demo/SKILL.md\n')
        self.assertEqual(self.snapshot(), before)

    def test_apply_pointer_check_and_idempotence(self):
        before = self.snapshot()
        self.assert_result(self.run_cli('apply', '--claude'), 0, 'CREATE .claude/skills/demo/SKILL.md\n')
        pointer = self.view.read_text(encoding='utf-8')
        self.assertEqual(pointer, '---\nname: demo\ndescription: Synthetic test skill\n---\n\n'
                         '<!-- Generated pointer; edit only the canonical skill. -->\n'
                         'Read `.agents/skills/demo/SKILL.md` from the project root before acting.\n'
                         'Resolve all relative references from `.agents/skills/demo/`, not this view.\n')
        self.assertNotIn('BODY SENTINEL', pointer)
        self.assertNotIn('REFERENCE SENTINEL', pointer)
        ok = f'OK .claude/skills/demo/SKILL.md sha256:{hashlib.sha256(self.view.read_bytes()).hexdigest()}\n'
        after = self.snapshot()
        identity = self.view.stat().st_mtime_ns
        for mode in ('apply', 'check', 'preview'):
            self.assert_result(self.run_cli(mode, '--claude'), 0, ok)
        self.assertEqual(self.view.stat().st_mtime_ns, identity)
        self.assertEqual(self.snapshot(), after)
        self.assertEqual({k: v for k, v in after.items() if not k.startswith('.claude/')}, before)
        self.assertEqual((self.root / '.agents/skills/demo/reference.md').read_text(), 'REFERENCE SENTINEL\n')
        # Body changes stay canonical; pointers require no stale body regeneration.
        self.source.write_text(self.source.read_text().replace('BODY SENTINEL', 'NEW BODY'))
        self.assert_result(self.run_cli('check', '--claude'), 0, ok)
        self.assertEqual(self.view.stat().st_mtime_ns, identity)

    def test_collision_preflight_does_not_publish_other_skill(self):
        other = self.root / '.agents/skills/aaa/SKILL.md'
        other.parent.mkdir()
        other.write_text('---\nname: aaa\ndescription: Another synthetic skill\n---\nBODY\n')
        self.view.parent.mkdir(parents=True)
        self.view.write_text('user content\n')
        before = self.snapshot()
        self.assert_result(self.run_cli('apply', '--claude'), 2, '',
                           'REFUSED .claude/skills/demo/SKILL.md: collision or pointer drift\n')
        self.assertEqual(self.snapshot(), before)
        self.assertFalse((self.root / '.claude/skills/aaa').exists())

    def test_generated_drift_is_not_overwritten(self):
        self.assertEqual(self.run_cli('apply', '--claude').returncode, 0)
        self.view.write_text('edited pointer\n')
        before = self.snapshot()
        for mode in ('preview', 'check', 'apply'):
            self.assert_result(self.run_cli(mode, '--claude'), 2, '',
                               'REFUSED .claude/skills/demo/SKILL.md: collision or pointer drift\n')
        self.assertEqual(self.snapshot(), before)

    def test_invalid_source_is_rejected_without_writes(self):
        self.source.write_text('---\nname: wrong\ndescription: Synthetic test skill\n---\nBODY\n')
        before = self.snapshot()
        self.assert_result(self.run_cli('apply', '--claude'), 2, '',
                           'REFUSED .agents/skills/demo/SKILL.md: name no coincide con demo\n')
        self.assertEqual(self.snapshot(), before)
        self.assertFalse((self.root / '.claude').exists())

    def test_links_are_rejected_without_following(self):
        # Synthetic target inside test scratch; no HOME or external file is read.
        target = self.root / 'outside'
        target.mkdir()
        try:
            (self.root / '.claude').symlink_to(target, target_is_directory=True)
        except OSError as exc:
            self.skipTest(f'symlink creation unavailable: {exc}')
        before = self.snapshot()
        self.assert_result(self.run_cli('apply', '--claude'), 2, '',
                           'REFUSED .claude: symlinks and reparse points are not supported\n')
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(list(target.iterdir()), [])

    def test_unexpected_view_is_rejected(self):
        unknown = self.root / '.claude/skills/unknown'
        unknown.mkdir(parents=True)
        before = self.snapshot()
        self.assert_result(self.run_cli('apply', '--claude'), 2, '',
                           'REFUSED .claude/skills/unknown: unexpected view entry\n')
        self.assertEqual(self.snapshot(), before)
        self.assertFalse(self.view.exists())


if __name__ == '__main__':
    unittest.main(verbosity=2)
