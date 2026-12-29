# Proposal

**Tipo:** técnico

## Why

`internal/catalog/postgres` implementa `catalog.Store` sobre la tabla legada
`demo_cves`, pero no tiene callers de producción ni tests. El catálogo del
servidor se sirve por las tablas y flujos de sincronización actuales; mantener
este paquete genera ruido y riesgo de que alguien lo use como backend vigente.

## What Changes

- Retirar el paquete completo `internal/catalog/postgres`
  (`postgres.go`); no tiene archivos de test que retirar.
- Actualizar las referencias de documentación vigente que lo listan como
  backend activo (`docs/desarrollo.md`, `ROADMAP.md`).
- Mantener intactos `demo/seed.sql`, la tabla `demo_cves`, sus scripts de
  generación y los documentos históricos.

## Capabilities

### New Capabilities

Ninguna. Es un retiro de código sin uso, sin comportamiento observable; se
declara `skip_specs: true` en `.openspec.yaml`.

### Modified Capabilities

Ninguna.

### Specs relacionadas (sin delta)

- `local-inventory`: requisito de carga de catálogo JSON/Postgres. Sigue
  vigente y cubierto por los flujos actuales del servidor y del catálogo
  JSON/detección; el retiro del paquete legado no cambia requisitos.

## Out of Scope

- Borrar `demo/seed.sql`, la tabla `demo_cves` o scripts de demo.
- Cambiar `internal/catalog`, `catalog/postgres` de otros flujos ni el panel.
- Tocar migraciones, ingestión, CVEs sync o la TUI.
- Editar documentos históricos (`docs/done/`, `docs/demo/`, openspec archivado).

## Impact

- Eliminación de `internal/catalog/postgres/postgres.go`.
- Documentación vigente: `docs/desarrollo.md` y `ROADMAP.md`.
- Sin cambios de API, esquema, datos ni dependencias.
