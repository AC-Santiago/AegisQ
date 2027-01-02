# ADR 0004 · La CLI instala la skill de AegisQ

- **Estado:** aceptado por Santiago el 1 ene 2027. Publicar la CLI 0.3.0 necesita otro permiso.
- **Fecha:** 2027-01-01. Base: `e20f107` (1.10.1-rc1).

## Contexto

Mucha gente programa con un agente, como Claude Code o Codex. Sin instrucciones, el agente puede inventar la API o dejar una contraseña en la conversación: `keygen` la muestra una sola vez, y quien ejecuta la orden es el agente. Una skill es una carpeta con un `SKILL.md` que el agente lee cuando la tarea lo pide.

Sustituye al #128, que se cerró. Aquel PR trataba de las skills con las que se **desarrolla** AegisQ. Esta es para quien lo **usa**.

## Órdenes

```text
aegisq skills add      pregunta para qué agentes, y si es para la persona o solo para la carpeta
aegisq skills list     dónde está y si es la de esta versión
aegisq skills remove   lo mismo que add, para quitarla
```

Para no preguntar: `--agent NOMBRE`, que se puede repetir, y `--user` o `--project`.

## Decisiones

| Tema | Decisión | Alternativa | Coste de la decisión |
|---|---|---|---|
| Contenido | Una skill, `aegisq`, en un solo archivo de texto, en inglés | Una por lenguaje. El agente tendría que elegir, y las reglas de seguridad se repetirían | El agente lee también la parte que no usa |
| De dónde sale | Va dentro del ejecutable | Descargarla. La CLI no usa red | Para tener una skill nueva hay que actualizar la CLI |
| Alcance | La carpeta personal o la carpeta actual | Buscar la raíz del proyecto. Puede acertar mal | Hay que ejecutarla en la raíz |
| Skill distinta | Error. `--force` la sustituye o la quita | Sustituirla siempre. Borraría los cambios de la persona | También lo pide al actualizar desde otra versión |
| Otros archivos en su carpeta | No se tocan | Borrar la carpeta entera | Puede quedar una carpeta con ellos |
| Carpeta que es un enlace | Error, también con `--force` | Seguirlo. Cambiaría un archivo de otra herramienta | Hay que quitar antes el enlace |
| `--project` a través de un enlace | Vale si no sale del proyecto, como `.claude/skills` hacia `.agents/skills` | Seguirlo siempre. Podría cambiar o borrar la skill de la persona | Ninguno |
| Dependencias | Ninguna nueva | Una librería de menús | Las preguntas son texto y números |

## Dónde la lee cada agente

Según su documentación oficial, consultada el 1 ene 2027:

| Agente | En el proyecto | Para la persona |
|---|---|---|
| `claude-code` | `.claude/skills` | `~/.claude/skills`, o la carpeta de `CLAUDE_CONFIG_DIR` |
| `codex`, `cursor`, `github-copilot`, `gemini-cli`, `opencode`, `pi` | `.agents/skills` | `~/.agents/skills` |
| `antigravity` | `.agents/skills` | `~/.gemini/config/skills` |

Comprobado en Linux, en un proyecto: Claude Code, Codex, OpenCode y Pi la encuentran. Pi solo si el proyecto es de confianza.

El 2 ene 2027, con la orden de cada uno que lista las skills: GitHub Copilot CLI 1.0.129 y Gemini CLI 0.74.1 la encuentran en un proyecto y en la carpeta personal. Gemini CLI, en un proyecto, solo si es de confianza. Cursor y Antigravity no se han probado.

Varios agentes comparten carpeta. Instalarla o quitarla para uno vale para todos los que la leen, y la orden los nombra.

## Cómo no se queda antigua

Las pruebas ejecutan los ejemplos de Python y de terminal que hay en la skill. El de Rust tiene que ser igual al del README del crate, que se compila y se ejecuta con sus pruebas.

## Queda fuera

- `--json` en `skills`, y detectar qué agentes hay instalados.
- Otros agentes y otras carpetas. Con Node, `npx skills` instala skills en muchos más.
