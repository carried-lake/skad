# Proposal

**Tipo:** negocio

## Why

La auditoría mostró que la watchlist local de la TUI y la watchlist central del
panel evolucionan por caminos separados sin contrato explícito. El push no envía
ítems manuales locales y el servidor deriva su propia watchlist por CPE, por lo
que dos personas pueden creer que vigilan lo mismo cuando no ocurre.

## What Changes

- Definir explícitamente dos ámbitos: watchlist local por dispositivo (SQLite,
  manual, solo TUI) y watchlist central del panel (PostgreSQL, manuales del
  panel más ítems `origin=scan` derivados de servicios con CPE).
- Dejar constancia de que no hay sincronización entre ambos ámbitos: el push no
  incluye ítems de watchlist local, el panel no lee la watchlist local y la TUI
  no recibe la watchlist central.
- Agregar pruebas de contrato que impidan mezclar ambos ámbitos y documentar la
  frontera en la documentación de diseño.
- No cambiar payload, esquema ni UI.

## Capabilities

### New Capabilities

Ninguna.

### Modified Capabilities

- `local-watchlist`: agregar el requisito de aislamiento de la watchlist local
  respecto del panel central.
- `scan-push`: agregar el requisito de que el payload excluya ítems de watchlist
  local.
- `watchlist-matching`: agregar el requisito de que la watchlist central solo
  considere ítems activos del servidor.

## Out of Scope

- Sincronizar ítems manuales locales al servidor o viceversa.
- Cambiar `contract_version`, payload, esquemas o migraciones.
- Cambiar la UI, el matching o la ingesta de escaneos.
- Añadir aislamiento multitenant.

## Impact

- Contrato y documentación de watchlist (`local-watchlist`, `watchlist-matching`,
  `scan-push`).
- Pruebas de contrato en `internal/scanpush`, `internal/tui` y
  `internal/watchlist/postgres` (integración bajo tag).
- Documentación en `docs/designs/watchlist-panel.md` y/o `docs/desarrollo.md`.
