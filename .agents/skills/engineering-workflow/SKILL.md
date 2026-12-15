---
name: engineering-workflow
description: Planifica cambios acotados y aplica TDD, debugging, revisión, verificación y mantenimiento de skills en AegisQ. Cargar al iniciar una tarea de ingeniería o revisar su entrega.
license: MIT
---

# Flujo de ingeniería de AegisQ

## Planificar antes de editar

1. Lee AGENTS.md y la orden; identifica restricciones, aprobaciones y superficies.
2. Compara brevemente opciones, incluida la de no cambiar el producto. Elige la
   mínima que cubra los criterios. Si cambia alcance o autorización, detente.
3. Inspecciona el estado y fija la base. Para una orden aislada usa un worktree
   verificado; conserva trabajo ajeno. Anota criterios observables, checks y
   rollback antes de cambiar archivos. Selecciona las guías de dominio del índice.

## Construir pruebas y depurar

1. Añade una prueba determinista por regla aplicable, por la interfaz pública,
   con límites, errores y ausencia de efectos al rechazar. Ejecuta y registra RED
   por la causa esperada, no por un runner roto. Para prosa sin conducta usa checks
   de enlaces y contraste de reglas; no inventes una fase RED.
2. Para un fallo existente, reproduce el síntoma, reúne evidencia en el primer
   límite que diverge, formula una hipótesis y aísla una variable cada vez.
   Usa fixtures sintéticos sin secretos. No corrijas por ensayo ciego ni ocultes
   errores, advertencias o excepciones; si no es reproducible, registra el límite.
3. Implementa el mínimo, ejecuta GREEN, comprueba que el comportamiento previo
   de las rutas compartidas se conserva y solo entonces refactoriza, si aporta.

## Revisar y verificar antes de cerrar

- Inspecciona el diff contra alcance y criterios. Solicita revisión separada
  si hay disponibilidad y separa hallazgos de decisiones autorizadas.
- Ejecuta checks de la superficie y del comportamiento compartido; conserva
  comando, código de salida y resultado. Reporta pruebas no ejecutadas y causas.
  Un check estático no prueba ejecución del cliente; no extrapoles plataformas.
- Confirma que no hay cambios ajenos, secretos, artefactos ni publicaciones
  accidentales. Entrega evidencia, riesgos residuales y pasos de rollback.

## Mantener skills

- Cambia solo el `SKILL.md` canónico y adjuntos justificados. Revisa disparadores,
  frontmatter, referencias y ejemplos; no uses una skill para otorgar permisos.
- Verifica revisión, licencia y avisos de upstream antes de importar; revisa
  recursos ejecutables sin correrlos. Registra pin, hash y cambios locales en
  el lock/índice; no apuntes a catálogos mutables ni copies a mano por cliente.
- Prueba selección y no selección con tareas sintéticas y valida enlaces/hash
  localmente; comprueba descubrimiento real por cliente cuando sea posible.
  Documenta las limitaciones y revierte solo los cambios de esta tarea.
