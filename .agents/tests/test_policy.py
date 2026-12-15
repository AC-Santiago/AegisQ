"""Offline policy/document checks, not a client-discovery or authorization test."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
CHECK = ROOT / '.agents/tools/check_policy.py'


class PolicyCheck(unittest.TestCase):
    def run_check(self, root):
        return subprocess.run(
            [sys.executable, '-B', str(CHECK), '--root', str(root)],
            capture_output=True, encoding='utf-8', env={**os.environ, 'PYTHONUTF8': '1'},
            check=False,
        )

    def assert_result(self, result, code, stdout='', stderr=''):
        self.assertEqual((result.returncode, result.stdout, result.stderr), (code, stdout, stderr))

    def test_repository(self):
        self.assert_result(self.run_check(ROOT), 0, 'Política local: 7 skills verificadas.\n')

    def test_invalid_skill_frontmatter(self):
        self.check_mutation(
            '.agents/skills/engineering-workflow/SKILL.md',
            lambda text: text.replace('name: engineering-workflow', 'name: otro-id', 1),
            '.agents/skills/engineering-workflow/SKILL.md: name no coincide con engineering-workflow',
        )

    def test_lock_drift(self):
        self.check_mutation(
            '.agents/skills/engineering-workflow/SKILL.md', lambda text: text + '\nDrift.\n',
            'skills-lock.json: hash local distinto para engineering-workflow',
        )

    def test_broken_relative_link(self):
        self.check_mutation(
            '.agents/skills/index.md', lambda text: text + '\n[Ausente](ausente.md)\n',
            '.agents/skills/index.md: enlace no válido: ausente.md',
        )

    def test_unindexed_skill(self):
        self.check_mutation(
            '.agents/skills/index.md',
            lambda text: text.replace('(engineering-workflow/SKILL.md)', '(index.md)'),
            '.agents/skills/index.md: no indexa engineering-workflow',
        )

    def test_comment_is_not_an_index_entry(self):
        self.check_mutation(
            '.agents/skills/index.md',
            lambda text: '\n'.join(f'<!-- {line} -->'
                                   if '[engineering-workflow](engineering-workflow/SKILL.md)' in line
                                   else line for line in text.split('\n')),
            '.agents/skills/index.md: no indexa engineering-workflow',
        )

    def test_declared_license_notice_must_exist(self):
        self.check_mutation(
            'skills-lock.json',
            lambda text: text.replace('.agents/licenses/python-testing.txt',
                                      '.agents/licenses/ausente.txt', 1),
            'skills-lock.json: aviso de licencia no válido para python-testing',
        )

    def test_modified_license_notice_is_rejected(self):
        for name in ('python-testing', 'python-testing-patterns', 'rust-engineer',
                     'rust-ffi', 'security-auditor'):
            for content in ('   ', 'Non-license placeholder.\n'):
                with self.subTest(name=name, content=content):
                    self.check_mutation(
                        f'.agents/licenses/{name}.txt', lambda text: content,
                        f'skills-lock.json: aviso de licencia no válido para {name}',
                    )

    def test_missing_license_notice_digest_is_rejected(self):
        def without_digest(text, name):
            lock = json.loads(text)
            lock['skills'][name].pop('licenseNoticeSha256', None)
            return json.dumps(lock, ensure_ascii=False)

        for name in ('python-testing', 'python-testing-patterns', 'rust-engineer',
                     'rust-ffi', 'security-auditor'):
            with self.subTest(name=name):
                self.check_mutation(
                    'skills-lock.json', lambda text: without_digest(text, name),
                    f'skills-lock.json: aviso de licencia no válido para {name}',
                )

    def test_unresolved_upstream_notice_is_rejected(self):
        def unresolved(text, name):
            lock = json.loads(text)
            if name == 'unsafe-checker':
                entry = lock['localSkills'].pop(name)
                entry.update(source='example/skills', sourceType='github',
                             skillPath=f'skills/{name}/SKILL.md', revision='a' * 40)
                lock['skills'][name] = entry
            lock['skills'][name]['licenseNotice'] = 'unresolved'
            return json.dumps(lock, ensure_ascii=False)

        for name in ('python-testing', 'unsafe-checker'):
            with self.subTest(name=name):
                self.check_mutation(
                    'skills-lock.json', lambda text: unresolved(text, name),
                    f'skills-lock.json: aviso de licencia no válido para {name}',
                )

    def test_missing_upstream_pin(self):
        self.check_mutation(
            'skills-lock.json', lambda text: text.replace('"revision":', '"lost":', 1),
            'skills-lock.json: revisión upstream no fijada para python-testing',
        )

    def check_mutation(self, relative, mutate, message):
        with tempfile.TemporaryDirectory() as temp:
            dst = Path(temp)
            shutil.copyfile(ROOT / 'AGENTS.md', dst / 'AGENTS.md')
            shutil.copyfile(ROOT / 'skills-lock.json', dst / 'skills-lock.json')
            shutil.copytree(ROOT / '.agents/skills', dst / '.agents/skills')
            shutil.copytree(ROOT / '.agents/licenses', dst / '.agents/licenses')
            shutil.copyfile(ROOT / '.agents/maintenance.md', dst / '.agents/maintenance.md')
            # Fixture stubs for repository destinations outside this unit.
            for target in ('README.md', 'PRODUCT.md', 'DESIGN.md', 'CHANGELOG.md', 'SECURITY.md',
                           'website/README.md', '.agents/toolchain.md',
                           'website/src/content/docs/internals/architecture.md',
                           'website/src/content/docs/internals/hybrid-kem-dem.md',
                           'website/src/content/docs/api-reference/streaming.md',
                           'website/src/content/docs/internals/security-model.md'):
                stub = dst / target
                stub.parent.mkdir(parents=True, exist_ok=True)
                stub.touch()
            path = dst / relative
            original = path.read_text(encoding='utf-8')
            changed = mutate(original)
            self.assertNotEqual(changed, original)
            path.write_text(changed, encoding='utf-8', newline='\n')
            snapshot = {p.relative_to(dst): p.read_bytes() for p in dst.rglob('*') if p.is_file()}
            result = self.run_check(dst)
            self.assert_result(result, 1, stderr=message + '\n')
            self.assertEqual(snapshot, {p.relative_to(dst): p.read_bytes() for p in dst.rglob('*') if p.is_file()})

    def test_high_risk_and_release_gates_are_in_root_policy(self):
        policy = ' '.join((ROOT / 'AGENTS.md').read_text(encoding='utf-8').split())
        for rule in ('No realizar modificaciones remotas en GitHub',
                     'sin fallback determinista en producción',
                     '`wrapping_*` requiere intención explícita y justificación documentada con `SAFETY`',
                     'revisión especializada separada del implementador',
                     'vectores externos pertinentes y evidencia de Lab',
                     'modelo de amenazas y aprobación explícita',
                     'Release Manifest obligatorio', 'artefactos y hashes',
                     'documentación compatible y CI verificada',
                     'seguridad y Lab según riesgo',
                     'No bloquear un hotfix por mejoras visuales ni experimentos ajenos'):
            with self.subTest(rule=rule):
                self.assertTrue(rule in policy, f'Control ausente: {rule}')

    def test_synthetic_routing_and_policy(self):
        # Hand-curated scenarios check routing and retrieval, not agent behavior.
        index = (ROOT / '.agents/skills/index.md').read_text(encoding='utf-8')
        policy = (ROOT / 'AGENTS.md').read_text(encoding='utf-8')
        rows = [line.split('|')[1:-1] for line in index.splitlines() if line.startswith('| ')]
        for scenario, skills, guard in (
            ('Refactor Rust', ('rust-engineer',), 'no_std'),
            ('FFI y secretos', ('unsafe-checker', 'rust-ffi', 'security-auditor'), 'Zeroizar'),
            ('Corrección de streaming', ('rust-engineer', 'security-auditor'), 'nonces por frame'),
            ('Actualización de dependencia', ('rust-engineer', 'security-auditor'), 'No agregar dependencias al core'),
            ('Release', (), 'aprobación explícita del Owner'),
            ('Solo documentación', (), 'no autoriza un despliegue'),
        ):
            with self.subTest(scenario=scenario):
                matches = [fields for fields in rows if fields[0].strip() == scenario]
                self.assertEqual(len(matches), 1)
                directs = matches[0][1]
                for name in (*skills, 'engineering-workflow'):
                    self.assertIn(f'`{name}`', directs)
                    self.assertTrue((ROOT / '.agents/skills' / name / 'SKILL.md').is_file())
                self.assertEqual(directs.count('`'), 2 * (len(skills) + 1))
                self.assertIn(guard, policy)
                self.assertTrue(matches[0][2].strip())
        for guard in ('no hacer reset', 'Admin MCP', 'No enviar código', 'escritura',
                      'No cambiar parámetros FIPS 203', 'No suprimir', 'reporte privado'):
            with self.subTest(guard=guard):
                self.assertIn(guard, policy)


if __name__ == '__main__':
    unittest.main()
