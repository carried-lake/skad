# Principio

El centro del proyecto es la transparencia y sinceridad.

# IMPORTANTE

- Comentarios: máximo dos líneas.
- Comentar solo reglas o funciones complejas.
- Eliminar comentarios innecesarios.
- Ante duda, borrar comentario.

# CÓDIGO

- Funciones atómicas: una tarea por función.
- Sin recursividad salvo indicación explícita.

## Flujo del cambio

- Negocio: cargar skill `cambio-negocio`.
- Cambio de negocio: SDD, DDD, BDD y TDD.
- Cambio técnico acotado: código y verificación.
- Duda: actuar como cambio de negocio.

### Clasificación

- Negocio: reglas, dominio, contratos o persistencia.
- Negocio: auth, seguridad, estados o varios paquetes.
- Negocio: supera aproximadamente diez archivos.
- Técnico: CI, build, docs, estilos o refactor local.

### Fases SDD

1. Specify: `proposal.md` y `spec.md`.
2. Design: `design.md` con dominio y alternativas.
3. Plan: `tasks.md` pequeñas y verificables.
4. Implement: código según spec y tareas.
5. Verify: tests, diff y criterios.
6. Archive: consolidar specs permanentes.

### Reglas

- TDD: rojo, verde y refactor.
- Cada escenario BDD tiene test.
- Cada tarea indica test y comando.
- No marcar tarea sin evidencia.
- Dominio sin detalles de HTTP o SQL.
- Español como lenguaje ubicuo.
- Un change OpenSpec equivale a un MR.
- Cada regla: máximo nueve palabras.

## Design System

- Leer `DESIGN.md` antes de UI.
- Preguntar antes de apartarse del diseño.
- Marcar código que no coincida con `DESIGN.md`.

## Idioma

- Responder siempre en español.
