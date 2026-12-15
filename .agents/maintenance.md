# Mantenimiento de AegisQ

Consultar según la tarea; los límites de [AGENTS.md](../AGENTS.md) siguen
aplicando. Los procedimientos de release y hosting no conceden autorización.

## Contratos técnicos y API

- Guías canónicas: [arquitectura](../website/src/content/docs/internals/architecture.md),
  [híbrido](../website/src/content/docs/internals/hybrid-kem-dem.md),
  [streaming](../website/src/content/docs/api-reference/streaming.md) y
  [modelo de seguridad](../website/src/content/docs/internals/security-model.md).
  Consultar parámetros FIPS 203 y sus tamaños en
  `crates/aegisq-core/src/mlkem/params.rs` y en
  la documentación de cada formato; no mantener una tabla paralela aquí.
  `hybrid.rs` ensambla y parsea el one-shot; streaming tiene framing propio.
- `#[pyfunction]`: retornar `PyResult<T>`, usar `py.detach()` en operaciones
  costosas y `core_error_to_pyerr` del bridge para mapear errores. Para bytes
  prestados evitar copias innecesarias a `Vec`; las salidas Python y getters
  de claves sí crean copias. No prometer zero-copy de extremo a extremo.
- `AegisCipher` es la API principal y `MlKem` la avanzada. Exportar clases y
  excepciones públicas desde `aegisq/__init__.py`. Usar type hints completos
  y docstrings Google Style. Ejemplos: `SecurityLevel.ML_KEM_512`,
  `SecurityLevel.ML_KEM_768`, `SecurityLevel.ML_KEM_1024`.
- Ver `aegisq/exceptions.py` y el bridge para la jerarquía: no atribuir herencia
  de `ValueError` a `InvalidParameterError` ni usar `DecapsulationError` para
  tamaños incorrectos. `abi3-py311` no prueba compatibilidad con runtimes futuros
  ni free-threaded. Usar prefijos por nivel en constantes (`K_768`, `ETA1_768`)
  y referencias a los algoritmos FIPS 203. `wrapping_*` no es UB por sí mismo.

## Verificación por superficie

Usar solo checks pertinentes al cambio. Con el entorno de producto preparado:

| Superficie | Checks y referencias |
| --- | --- |
| Rust | `cargo test --workspace`; `cargo fmt --all -- --check`; `cargo clippy --workspace -- -D warnings` |
| Python/bridge | `maturin develop` (o `maturin develop --release` para release); `pytest tests/python/ -v`; `ruff check aegisq/`; `ruff format --check aegisq/` |
| Dependencias | `cargo audit`; `cargo deny check bans licenses sources`; `cargo tree -p aegisq-core` |
| Web | [Runbook de website](../website/README.md): Astro check, build, contratos y hosting |
| Política y skills (Python 3.11+) | `python3 -B .agents/tools/check_policy.py`; `python3 -B .agents/tests/test_policy.py` |

Los tests Rust viven en los módulos; los Python y corpus NIST en `tests/python/`.
En Web, preservar Pagefind y controles nativos Starlight, mantener ambas fuentes
canónicas, y no duplicar referencias completas ni historial. La CI Web valida,
no publica. Las pruebas estáticas de skills no prueban activación en clientes.

## Hosting (solo si está autorizado)

`aegisq.dev` (portada) y `docs.aegisq.dev` (docs) usan dos Workers Static Assets
con Custom Domains. Seguir el [runbook de website](../website/README.md) y el
orden de despliegue de AGENTS.md. Mantener las credenciales fuera del repositorio.

## GitFlow y dependencias

Ramas `feature/`, `fix/`, `chore/`, `docs/`, `refactor/` o `test/` en kebab-case;
referenciar el issue si existe. Convención de tipos: `feat`, `fix`, `docs`,
`style`, `refactor`, `perf`, `test`, `chore`, `ci`, `build`, `revert`.

`.github/dependabot.yml` cubre Cargo, Actions, `uv` y pnpm (`npm`); los bumps
apuntan a `develop`, pero GitHub lee la configuración desde `main`. No asumir
que el merge a `develop` activó los ajustes, ni que el YAML activa alertas.
Los PR de seguridad apuntan a la rama predeterminada: priorizar corrección
mínima aprobada; si afecta lo publicado seguir flujo hotfix/release y portar a
`develop`. Un servicio de auditoría desactivado no significa cero hallazgos.

1. Clasificar bump normal, migración incompatible o vulnerabilidad. Verificar
   si ya está en los manifiestos y lockfiles de las ramas vigentes antes de
   integrarlo o cerrarlo.
2. Revisar upstream, transitivas, licencias, features y requisitos de runtime
   y compilador. Los grupos no reemplazan revisión; `0.x` puede romper en minor.
3. Verificar contra base actual: Rust `--locked`, Python `uv sync --locked --dev`
   y web `--frozen-lockfile` según runbook. Ejecutar checks pertinentes,
   auditorías y regresiones; para Criterion, compilar y correr benchmarks en
   modo de prueba; para Actions, revisar todos los workflows afectados.
4. Para bumps con código, PR manual a `develop` con migración y pruebas; enlazar
   el sustituto antes de cerrar el PR del bot. CI actual y aprobación antes de
   squash. El paquete sigue el flujo RC y la web su aprobación independiente.

### 12.7 — Convención de versiones

- Fuente de la versión de checkout: `pyproject.toml` y los dos manifiestos
  Cargo. Usar `X.Y.Z-rcN` en los manifiestos (SemVer, necesario para Cargo);
  Python lo normaliza a `X.Y.ZrcN` (PEP 440 en `pip` y `__version__`).
  Etiqueta RC: `vX.Y.ZrcN`; estable: `vX.Y.Z`. No inferir PyPI desde una rama.
- Después de un release, `develop` avanza a la siguiente prerelease mediante
  PR aislado que actualiza los tres manifiestos y lockfiles coherentes; no
  mezclar cambios funcionales.

## Release autorizado (también hotfix)

1. Verificar correspondencia de los manifiestos y tag RC, publicar desde
   `develop` con `vX.Y.ZrcN` y esperar el éxito de TestPyPI.
2. Preparar `release/vX.Y.Z` desde `develop` (para hotfix, `hotfix/vX.Y.Z`
   desde el tag estable afectado), actualizar los tres manifiestos y changelog,
   ejecutar las verificaciones y abrir PR a `main`.
3. Tras squash merge, crear y pushear el tag estable autorizado en `main`.
   El tag, no el merge, dispara `.github/workflows/release.yml`.
4. Verificar publicación PyPI, instalación y GitHub Release antes de concluir.
5. Llevar diferencias de contenido a `develop` por PR y preparar la siguiente
   prerelease. Comparar árboles completos: no abrir sync vacío por hashes
   diferentes tras squash.

El job `check-branch` / step `verify-rc` comprueba el tag RC de la misma versión
base, no el éxito de TestPyPI; verificarlo por separado. No saltarse el RC ni
publicar como efecto secundario de documentación.
