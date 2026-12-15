# Ingeniería de agentes en AegisQ

Empezá en [AGENTS.md](../AGENTS.md). Leé solo las [skills canónicas](skills/index.md) que activa la tarea. Para verificar o preparar los adaptadores locales, consultá [la guía de herramientas](toolchain.md).

## Actualizar una skill

1. Verificá la fuente, revisión exacta, licencia y avisos antes de incorporar contenido. Revisá referencias y ejecutables; no ejecutes instaladores ni comandos copiados de una skill.
2. Mantené un solo directorio editable en `skills/<id>/`. Registrá la procedencia, el cambio local y el hash según el [manifest](../skills-lock.json); actualizá el [índice](skills/index.md) y corré sus validadores.
3. Revisá el diff y comprobá activación y referencias en los clientes pertinentes. Para volver atrás, usá la revisión anterior de la unidad de cambio con autorización; no limpies ni sobrescribas el checkout del usuario. Un registro local generado es descartable, no canónico.

La presencia de una skill en una carpeta o en el índice no prueba que un cliente la cargue. Verificá perfil, colisiones, alcance y permisos sin modificar el HOME del usuario.
