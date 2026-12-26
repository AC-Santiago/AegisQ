# Ingeniería de agentes en AegisQ

Empezá en [AGENTS.md](../AGENTS.md). Leé solo las [skills canónicas](skills/index.md) que activa la tarea. Para verificar o preparar los adaptadores locales, consultá [la guía de herramientas](toolchain.md).

## Actualizar una skill

1. Verificá la fuente, revisión exacta, licencia y avisos antes de incorporar contenido. Revisá referencias y ejecutables; no ejecutes instaladores ni comandos copiados de una skill.
2. Mantené un solo directorio editable en `skills/<id>/`. Registrá la procedencia, el cambio local y el hash según el [manifest](../skills-lock.json); actualizá el [índice](skills/index.md) y corré sus validadores.
3. Revisá el diff y comprobá activación y referencias en los clientes pertinentes. Para volver atrás, usá la revisión anterior de la unidad de cambio con autorización; no limpies ni sobrescribas el checkout del usuario. Un registro local generado es descartable, no canónico.

La presencia de una skill en una carpeta o en el índice no prueba que un cliente la cargue. Verificá perfil, colisiones, alcance y permisos sin modificar el HOME del usuario.

## Inventario local v2 y enlaces

`skills-lock.json` usa ahora la versión local entera `2` (no es el formato v1
de Vercel). El validador rechaza v1, versiones desconocidas, booleanos y números
no enteros; no interpreta silenciosamente hashes anteriores como v2.

`computedHash` conserva SHA-256, pero cambia su entrada: bytes UTF-8 del JSON
compacto de una lista de registros `[ruta, contenido]`, sin espacios separadores,
sin BOM ni salto final (`ensure_ascii=False`, `separators=(',', ':')`). Cada ruta
es relativa POSIX al directorio de la skill; los registros se ordenan por esa
ruta con el orden de cadenas de Python. Se incluyen todos los archivos y
adjuntos, incluso archivos vacíos; no se incluyen directorios vacíos. El contenido
se decodifica como UTF-8 estricto, sin normalizar Unicode ni finales de línea.
JSON delimita y escapa ambos campos; por ejemplo, un archivo `a.txt` con los dos
bytes `x` y LF se codifica como `[["a.txt","x\n"]]` (la secuencia `\n` son dos
caracteres en el JSON). Un árbol sin archivos se codifica como `[]`. No se admiten
enlaces simbólicos ni adjuntos que no sean UTF-8 en los árboles de skills.
Los enlaces a documentos internos fuera de esos árboles conservan la verificación
de que el destino resuelto permanece dentro del repositorio.

Migración AUT-012-D desde `4242c0e`: solo cambian `version` y los siete
`computedHash`. Se cotejan los mismos árboles locales contra sus pines v1 y la
codificación v2 independiente en `test_inventory.py`; quedan intactos IDs,
fuentes, rutas upstream, revisiones, licencias, avisos y `licenseNoticeSha256`.
No se importó contenido ni se consultó red. Es un esquema local, no una garantía
nueva de autenticidad. Una actualización futura de skills debe revisar también
los pines explícitos de esta prueba de migración, no regenerarlos a ciegas.

Los enlaces relativos deben existir y permanecer dentro del repositorio, incluso
tras decodificar la URL. Para destinos Markdown (extensión `.md`)
se valida el fragmento contra encabezados; para otros archivos solo se comprueba
existencia, no la semántica del fragmento de su formato. Un directorio con
fragmento no se acepta. Las rutas o fragmentos inválidos producen error. Los
errores de UTF-8 y enlaces simbólicos identifican ruta relativa y causa, sin
mostrar contenido. JSON con más de 100 niveles de contenedores se rechaza de
forma controlada, conservando validación de esquema y claves duplicadas.

Verificá sin red con:

```sh
python3 -B -m unittest discover -s .agents/tests -p test_policy.py
python3 -B -m unittest discover -s .agents/tests -p test_inventory.py
python3 -B .agents/tools/check_policy.py
```
