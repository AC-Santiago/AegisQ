"""Canonical record boundaries and strict local inventory version compatibility."""

import hashlib
import importlib.util
import json
import unittest

from test_policy import CHECK, SyntheticRepository

spec = importlib.util.spec_from_file_location("policy_inventory", CHECK)
policy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(policy)


class InventoryEncoding(SyntheticRepository, unittest.TestCase):
    def test_canonical_record_boundaries(self):
        folder = self.root / "records"
        folder.mkdir()
        # Legitimate Unicode text and escaped control characters, no digest manipulation.
        (folder / "z.txt").write_bytes("café\n".encode())
        (folder / "a.txt").write_bytes(b'quote" and slash\\\r\n')
        expected = (
            b'[["a.txt","quote\\" and slash\\\\\\r\\n"],["z.txt","caf\xc3\xa9\\n"]]'
        )
        self.assertEqual(policy.skill_encoding(folder), expected)
        self.assertEqual(
            json.loads(expected),
            [["a.txt", 'quote" and slash\\\r\n'], ["z.txt", "café\n"]],
        )

    def test_empty_tree_encoding(self):
        folder = self.root / "empty"
        folder.mkdir()
        self.assertEqual(policy.skill_encoding(folder), b"[]")

    def test_v2_public_cli(self):
        self.check()

    def test_versions_are_strict(self):
        target = self.root / "skills-lock.json"
        original = json.loads(target.read_text())
        for version in (1, 3, True, 2.0, "2", None):
            with self.subTest(version=version):
                lock = dict(original, version=version)
                target.write_text(json.dumps(lock))
                self.check("skills-lock.json: esquema local v2 no válido")

    def test_schema_validation_preserved(self):
        target = self.root / "skills-lock.json"
        lock = json.loads(target.read_text())
        lock["skills"] = []
        target.write_text(json.dumps(lock))
        self.check("skills-lock.json: esquema local v2 no válido")


# Reviewed v1 inventory from 4242c0e; pins source bytes and every provenance field.
ORIGINAL_LOCK = json.loads(r"""{
  "version": 1,
  "skills": {
    "python-testing": {
      "source": "affaan-m/everything-claude-code",
      "sourceType": "github",
      "skillPath": "skills/python-testing/SKILL.md",
      "revision": "48dafdd288ca415bed92be9fc86580cb742e0363",
      "license": "MIT",
      "licenseNotice": ".agents/licenses/python-testing.txt",
      "licenseNoticeSha256": "326146379f01bb137c0a5d3c54770c1aa31076705c8b88a7f6b26a460f6221b2",
      "computedHash": "00c08569e19ea1609af5936daca7c7835e28fd6b0ee4db1662be3e951685d15c"
    },
    "python-testing-patterns": {
      "source": "wshobson/agents",
      "sourceType": "github",
      "skillPath": "plugins/python-development/skills/python-testing-patterns/SKILL.md",
      "revision": "1bd26dec1b194168ee9533d1236977633baeaa1d",
      "license": "MIT",
      "licenseNotice": ".agents/licenses/python-testing-patterns.txt",
      "licenseNoticeSha256": "8ceaab71b527eb5db43810b74afc618ee36556197d2d51c45fd00aac483988c1",
      "computedHash": "9fd192a2bf3aa7e9e538174c74da3ed28562256650effdd1ac461ea2ab9e3036"
    },
    "rust-engineer": {
      "source": "sammcj/agentic-coding",
      "sourceType": "github",
      "skillPath": "Skills_disabled/rust-engineer/SKILL.md",
      "revision": "ff27757997989effd3e0e336da7e4f8412493c92",
      "license": "Apache-2.0",
      "licenseNotice": ".agents/licenses/rust-engineer.txt",
      "licenseNoticeSha256": "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30",
      "computedHash": "0984207d6622ab3c3bd928b93c84dd1fdcfb2d07feff137d0e6d2ed1bb48cf6b"
    },
    "rust-ffi": {
      "source": "mohitmishra786/low-level-dev-skills",
      "sourceType": "github",
      "skillPath": "skills/rust/rust-ffi/SKILL.md",
      "revision": "7a58e5b7ab6978a8805da1b6020c49e4f079acff",
      "license": "MIT",
      "licenseNotice": ".agents/licenses/rust-ffi.txt",
      "licenseNoticeSha256": "bff4c77f3ad34eeec1f1b00dc894d8f65ec529232cf1d9cec9f6429ba39069d7",
      "computedHash": "4e01b0898c619d9e4a9c820df015a216d507dff8fd238f3929345cf5aa4d1fbf"
    },
    "security-auditor": {
      "source": "sickn33/antigravity-awesome-skills",
      "sourceType": "github",
      "skillPath": "skills/security-auditor/SKILL.md",
      "revision": "2138ff8fd03e70a03e116098923de0bdab3d2748",
      "license": "MIT",
      "licenseNotice": ".agents/licenses/security-auditor.txt",
      "licenseNoticeSha256": "af98370a7edc0f00ec46979d049517833c9a7fa2ba74e3cf8cc42f7db557299d",
      "computedHash": "8e372f6202bd63d1ce83b7683399e47aa25a3ab8719246c3cbd134e4e31173bf"
    }
  },
  "localSkills": {
    "unsafe-checker": {
      "source": "AegisQ (autoría local)",
      "skillPath": ".agents/skills/unsafe-checker/SKILL.md",
      "license": "MIT",
      "computedHash": "3d91dc044997d430f9fc9e607d50144d5637283f146940baf3f210354e8433ff"
    },
    "engineering-workflow": {
      "source": "AegisQ (autoría local)",
      "skillPath": ".agents/skills/engineering-workflow/SKILL.md",
      "license": "MIT",
      "computedHash": "67d05c7ea7a5f456fb93c23f9c858472155c5bcc556270d59b8e8a6b08cdc469"
    }
  }
}
""")


class RepositoryMigration(unittest.TestCase):
    maxDiff = None

    def test_same_sources_and_provenance(self):
        root = CHECK.parents[2]
        current = json.loads((root / "skills-lock.json").read_text(encoding="utf-8"))
        expected_hashes = {}
        for group in ("skills", "localSkills"):
            self.assertEqual(current[group].keys(), ORIGINAL_LOCK[group].keys())
            for name, original in ORIGINAL_LOCK[group].items():
                with self.subTest(name=name):
                    entry = current[group][name]
                    self.assertEqual(
                        {k: v for k, v in entry.items() if k != "computedHash"},
                        {k: v for k, v in original.items() if k != "computedHash"},
                    )
                    folder = root / ".agents/skills" / name
                    records = [
                        [
                            p.relative_to(folder).as_posix(),
                            p.read_bytes().decode("utf-8"),
                        ]
                        for p in sorted(folder.rglob("*"))
                        if p.is_file()
                    ]
                    legacy = b"".join(
                        p.encode("utf-8") + text.encode("utf-8") for p, text in records
                    )
                    self.assertEqual(
                        hashlib.sha256(legacy).hexdigest(), original["computedHash"]
                    )
                    encoded = json.dumps(
                        records, ensure_ascii=False, separators=(",", ":")
                    ).encode("utf-8")
                    self.assertEqual(policy.skill_encoding(folder), encoded)
                    expected_hashes[name] = hashlib.sha256(encoded).hexdigest()
        observed = {
            name: entry["computedHash"]
            for group in ("skills", "localSkills")
            for name, entry in current[group].items()
        }
        self.assertEqual(observed, expected_hashes)
        self.assertEqual(current["version"], 2)


if __name__ == "__main__":
    unittest.main()
