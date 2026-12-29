# Proposal

**Tipo:** negocio

## Why

La auditoría arquitectónica confirmó que la TUI contiene reglas de dominio
(`classify`, `remediationTarget`, `matchWatchlist`) mezcladas con estado y
render. Eso obliga a probar y evolucionar esas reglas a través de `Model` y
aumenta el coste de cambio.

## What Changes

- Extraer a paquetes de dominio las reglas puras usadas por la TUI:
  coincidencia local de watchlist contra productos y resolución de objetivo de
  remediación.
- Hacer que `Model` consuma esas funciones puras y delegue `classify` en
  `priority.Build` sin recalcular reglas propias en la UI.
- Agregar tests de caracterización y tests unitarios de dominio; conservar sin
  cambios la interfaz, los textos, el orden y los resultados visibles.
- Eliminar helpers de dominio duplicados en `internal/tui` una vez verdes los
  tests.

## Capabilities

### New Capabilities

Ninguna. Es un refactor puro que preserva el comportamiento observable; se
declara `skip_specs: true` en `.openspec.yaml`.

### Modified Capabilities

Ninguna.

### Specs relacionadas (sin delta)

- `inventory-tui`: presentación y navegación de la TUI.
- `local-watchlist`: watchlist local y pestaña Tecnologías.
- `watchlist-matching`: semántica de coincidencias de watchlist.
- `remediation`: comportamiento del plan de remediación mostrado.

El refactor preserva el comportamiento de estas specs; no modifica requisitos.

## Out of Scope

- Cambiar reglas de priorización, matching, remediación o mensajes de UI.
- Rediseñar la estructura completa de `Model` o dividirlo en sub-modelos.
- Tocar persistencia, contratos de push, `inventory.Load` o `CVESyncHandler`.

## Impact

- TUI: `internal/tui/model.go`, `internal/tui/watchlist.go`,
  `internal/tui/view.go`, `internal/tui/update.go` y tests.
- Dominio: `internal/watchlist`, `internal/remediation` y
  `internal/priority` (posibles helpers puros).
- Sin cambios de esquema, API HTTP ni persistencia.
