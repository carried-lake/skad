# Proposal

**Tipo:** técnico

## Why

`Model` (`internal/tui/model.go:84-165`) agrupa todos los campos en un único
struct plano: datos de escaneo, navegación, watchlist, encuesta, popups y
contextos externos. Con los P0/P1 aplicados la lógica de dominio ya sale de la
TUI, pero el estado sigue mezclado visualmente y es difícil de leer y revisar.

## What Changes

- Agrupar los campos de `Model` en sub-structs internos por responsabilidad
  (`scanState`, `navState`, `overlayState`, `watchlistState`,
  `contextPanelState`) manteniendo el acceso actual a los campos.
- Actualizar únicamente el constructor `NewModel` y los pocos literales
  afectados; los métodos de `Model` y los llamadores no cambian.
- Conservar sin cambios todo comportamiento, textos, orden de campos en la
  lógica y pruebas existentes.

## Capabilities

### New Capabilities

Ninguna. Es un refactor mecánico sin cambio observable; se declara
`skip_specs: true` en `.openspec.yaml`.

### Modified Capabilities

Ninguna.

### Specs relacionadas (sin delta)

- `inventory-tui`: estado y comportamiento visible de la TUI.
- `local-watchlist`: encuesta y watchlist local en la TUI.

El refactor preserva el comportamiento de estas specs; no modifica requisitos.

## Out of Scope

- Extraer comportamiento, métodos o vistas a nuevos paquetes.
- Separar lógica de dominio, mover persistencia o cambiar `Update`/`render`.
- Renombrar campos, exports ni rediseñar la TUI.
- Tocar `inventory`, watchlist, ingesta o CI.

## Impact

- `internal/tui/model.go` (definición de `Model`, sub-structs y `NewModel`).
- Posibles literales de `Model` en tests si dejan de compilar.
- Sin cambios de API, JSON, esquema ni UI.
