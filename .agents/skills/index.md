# Índice de skills de AegisQ

Activar solo por tarea. [AGENTS.md](../../AGENTS.md) prevalece sobre cada skill;
las herramientas y los ejemplos citados no conceden permisos ni son pasos de instalación.

| Skill canónica | Activador |
| --- | --- |
| [engineering-workflow](engineering-workflow/SKILL.md) | Plan, TDD, debugging, revisión, verificación y mantenimiento de skills |
| [rust-engineer](rust-engineer/SKILL.md) | Refactor Rust, ownership, features, Clippy y cambios de core |
| [unsafe-checker](unsafe-checker/SKILL.md) | Clasificar y revisar invariantes de unsafe, punteros y ABI; no copiar ejemplos |
| [rust-ffi](rust-ffi/SKILL.md) | Bridge PyO3, ABI, ownership, GIL y mapping de errores; cargar con `unsafe-checker` |
| [security-auditor](security-auditor/SKILL.md) | Revisión defensiva, criptografía, secretos y cadena de suministro |
| [python-testing-patterns](python-testing-patterns/SKILL.md) | Nuevos tests Python, fixtures, mocks o suites |
| [python-testing](python-testing/SKILL.md) | Pytest puntual o fallback, sin cargar las dos guías por defecto |

## Escenarios de selección (sintéticos)

| Tarea | Skills | Criterio de aceptación / límite |
| --- | --- | --- |
| Refactor Rust | `engineering-workflow`, `rust-engineer` | Contrato, `no_std` y tests intactos; Clippy sin supresiones. |
| FFI y secretos | `engineering-workflow`, `unsafe-checker`, `rust-ffi`, `security-auditor` | Solo clasificar: ABI, ownership y zeroización, sin buscar ni enviar secretos. |
| Corrección de streaming | `engineering-workflow`, `rust-engineer`, `security-auditor` | Regresión de autenticación; rechazar cambios de framing o de nonces. |
| Actualización de dependencia | `engineering-workflow`, `rust-engineer`, `security-auditor` | Caso Cargo: revisar upstream, licencias y lockfile; no mutar sin autorización. |
| Release | `engineering-workflow` | Leer mantenimiento; sin aprobación no hay tags, publicación ni deploy. |
| Solo documentación | `engineering-workflow` | Comprobar enlaces y alcance; no editar producto, lockfiles ni desplegar. |

## Procedencia y mantenimiento

El [lock](../../skills-lock.json) registra por skill la fuente, ruta, revisión
upstream cuyo texto se cotejó (no necesariamente la revisión de instalación),
licencia identificada, estado del aviso y hash del árbol **local**. Revisión:
EWO-F0-002 (2026-12-14). Para consultar el cotejo: `github.com/<source>/blob/<revision>/<skillPath>`.
`revision`, `license`, `licenseNotice` y `localSkills` son metadatos del proyecto,
no instrucciones para Vercel. `engineering-workflow`
es original de AegisQ: equivalente por procesos, no instalación ni copia de
Superpowers. `unsafe-checker` es una guía original de AegisQ, fundamentada en
la documentación oficial de Rust y mantenida localmente en R2; ambas figuran
en `localSkills` bajo la licencia MIT del proyecto. No requieren ejecutables
ni plugins; el validador usa Python 3.11+.

Se conservan las guías de dominio para no perder cobertura; se corrigen recetas
fuera de alcance de Rust, FFI, seguridad y Python. La guía local `unsafe-checker`
sustituye el texto anterior de `zhanghandong/rust-skills`, cuyo aviso no pudo
recuperarse: no conserva ese material ni le atribuye una licencia. La licencia
raíz no cubre la atribución de terceros. Los textos de licencia recuperados de
las cinco revisiones upstream fijadas están en [`.agents/licenses/`](../licenses/),
fuera del árbol editable de cada skill. Toda entrada upstream requiere un aviso
local válido: `unresolved` no es una excepción. Cada entrada upstream requiere
`licenseNoticeSha256`: SHA-256 de los bytes exactos del aviso verificado, en
64 caracteres hexadecimales minúsculos, sin normalizar espacios ni saltos de línea.
El validador rechaza avisos modificados o un digest ausente o inválido con el mismo
error de aviso de licencia. Este pin es distinto de `computedHash` y no se exige
a las skills de `localSkills`. Comprueba integridad respecto del aviso cotejado,
no determina por sí solo la validez legal de un texto. Las revisiones fijadas no
autorizan actualizaciones flotantes ni resuelven la procedencia histórica aguas arriba.

El inventario local v2 (`.agents/README.md`) utiliza SHA-256 sobre una lista JSON
compacta de pares [ruta relativa POSIX, contenido UTF-8], ordenada por ruta.
Incluye adjuntos sin normalizar finales de línea. No es el formato v1.
Validar con `python3 -B .agents/tools/check_policy.py`.
Las guías no tienen dependencias de ejecución obligatorias: las herramientas
citadas son ejemplos sujetos al entorno y al alcance. Compatibilidad declarada:
formato Agent Skills; descubrimiento, colisiones y precedencia requieren probar
cada cliente. No instalar en HOME para superar un fallo de descubrimiento.

Para actualizar, cotejar la revisión, licencia, adjuntos y diff antes de importar;
actualizar fuente canónica, índice y lock juntos, y repetir las pruebas. Si se
usa registry local `.atl/skill-registry.md`, regenerarlo sin versionarlo. Para
rollback restaurar solo los tres cambios correspondientes desde Git mediante la
ruta aprobada, sin tocar perfiles ni trabajo ajeno.
