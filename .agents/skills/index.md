# Skills Index

Mapa compacto de skills locales para agentes. Las rutas son relativas al root del repo.

## Rust core

| Skill | Use when | Path |
|------|----------|------|
| `rust-engineer` | ownership, borrowing, lifetimes, async, clippy | `.agents/skills/rust-engineer/SKILL.md` |

## FFI / unsafe

| Skill | Use when | Path |
|------|----------|------|
| `unsafe-checker` | unsafe, raw pointers, ABI, SAFETY comments, UB review | `.agents/skills/unsafe-checker/SKILL.md` |
| `rust-ffi` | bindgen, cbindgen, extern "C", safe wrappers | `.agents/skills/rust-ffi/SKILL.md` |

## Security

| Skill | Use when | Path |
|------|----------|------|
| `security-auditor` | threat modeling, crypto review, DevSecOps | `.agents/skills/security-auditor/SKILL.md` |

## Python testing

| Skill | Use when | Path |
|------|----------|------|
| `python-testing-patterns` | pytest, fixtures, mocking, async, TDD | `.agents/skills/python-testing-patterns/SKILL.md` |
| `python-testing` | quick/simple pytest cases | `.agents/skills/python-testing/SKILL.md` |

## Load order

- Rust core → `rust-engineer`
- Unsafe/FFI → `unsafe-checker` + `rust-ffi`
- Security/crypto review → `security-auditor`
- New Python tests → `python-testing-patterns`
- Quick fallback → `python-testing`

## Origen y licencias

`unsafe-checker` es un texto propio de AegisQ, con la licencia MIT del proyecto. Las demás vienen
de otros repositorios, anotados en [skills-lock.json](../../skills-lock.json), y conservan su licencia:

| Skill | Licencia | Aviso |
|------|----------|-------|
| `python-testing` | MIT | [python-testing.txt](../licenses/python-testing.txt) |
| `python-testing-patterns` | MIT | [python-testing-patterns.txt](../licenses/python-testing-patterns.txt) |
| `rust-engineer` | Apache-2.0 | [rust-engineer.txt](../licenses/rust-engineer.txt) |
| `rust-ffi` | MIT | [rust-ffi.txt](../licenses/rust-ffi.txt) |
| `security-auditor` | MIT | [security-auditor.txt](../licenses/security-auditor.txt) |

Una skill de otro repositorio solo entra con su aviso de licencia en `.agents/licenses/`.
