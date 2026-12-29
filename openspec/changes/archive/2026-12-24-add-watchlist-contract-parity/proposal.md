# Proposal

**Tipo:** negocio

## Why

La auditoría arquitectónica confirmó que la validación de watchlist está
duplicada entre la TUI, SQLite y PostgreSQL, y que ambos motores aplican
políticas distintas para los aliases. Además, la suite de integración con
Postgres no se ejecuta en CI, por lo que una divergencia puede pasar inadvertida
hasta producción.

## What Changes

- Centralizar en `internal/watchlist` las reglas puras de normalización,
  preparación y conflicto de etiquetas y aliases, con errores tipados.
- Adoptar una política global estricta: etiquetas y aliases de ítems activos
  comparten un espacio único; ningún alias puede coincidir con etiqueta o alias
  de otro ítem activo, y liberarlo al hacer baja lógica.
- Hacer que la encuesta de la TUI, SQLite y PostgreSQL consuman el mismo
  contrato de validación, eliminando la copia local de las reglas.
- Agregar una matriz de pruebas de paridad que ejecute los mismos casos contra
  el contrato puro, SQLite y PostgreSQL.
- Agregar un job de CI con PostgreSQL descartable que ejecute toda la suite de
  integración (`-tags integration`) y falle si los tests se omiten o fallan.

## Capabilities

### New Capabilities

- `persistence-verification`: garantía automática de paridad de reglas entre
  adaptadores de persistencia y ejecución de la integración Postgres en CI.

### Modified Capabilities

- `watchlist-matching`: unicidad global de aliases entre ítems activos y
  contrato único de validación compartido por todos los adaptadores.
- `local-watchlist`: la encuesta valida el borrador y la persistencia con las
  mismas reglas de conflicto de etiquetas y aliases.

## Out of Scope

- Refactorizar `Model`, `inventory` o el pipeline de escaneo.
- Unificar los modelos `LocalItem` e `Item` o sus esquemas de persistencia.
- Cambiar la ingesta de escaneos, el triage o la autenticación.
- Aislamiento multitenant o rate limiting de `/api/scans`.
- Rediseñar la interfaz de la TUI o del panel web.

## Impact

- Dominio: `internal/watchlist` (reglas puras y errores).
- Persistencia: `internal/store/sqlite/watchlist.go`,
  `internal/watchlist/postgres/store.go`, migraciones solo si la política
  necesita respaldo en base.
- TUI: `internal/tui/survey.go` y pruebas relacionadas; sin cambios de UI.
- Pruebas y CI: nuevos tests de paridad, `.gitlab-ci.yml`,
  `docs/desarrollo.md`.
