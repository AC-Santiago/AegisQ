# Skills Index

Mapa compacto de skills locales para agentes. Las rutas son relativas al root del repo.

## Rust core

| Skill | Use when | Path |
|------|----------|------|
| `rust-engineer` | ownership, borrowing, lifetimes, async, clippy | `.agents/skills/rust-engineer/SKILL.md` |

## FFI / unsafe

| Skill | Use when | Path |
|------|----------|------|
| `unsafe-checker` | revisión defensiva local AegisQ: unsafe, ownership, ABI, GIL y unwind | `.agents/skills/unsafe-checker/SKILL.md` |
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

## Procedencia de unsafe-checker

`unsafe-checker` conserva su ID; su `SKILL.md` es una redacción original local de
AegisQ, basada en las referencias oficiales Rust citadas allí, no una copia del
paquete anterior `zhanghandong/rust-skills`. No se atribuye una licencia al material
histórico ni se cambia su licencia. La carpeta contiene solo `SKILL.md`.

La entrada local en `skills-lock.json` conserva la estructura v1. Su `computedHash`
es el SHA-256 de los bytes exactos de `SKILL.md`, sin normalizar saltos de línea
ni incluir el nombre. No reproduce el algoritmo del instalador externo.
Generador reproducible (desde la raíz):

```sh
python3 - <<'PY'
import hashlib
from pathlib import Path
print(hashlib.sha256(Path('.agents/skills/unsafe-checker/SKILL.md').read_bytes()).hexdigest())
PY
```

## Load order

- Rust core → `rust-engineer`
- Unsafe/FFI → `unsafe-checker` + `rust-ffi`
- Security/crypto review → `security-auditor`
- New Python tests → `python-testing-patterns`
- Quick fallback → `python-testing`
