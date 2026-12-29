# Design

## Context

Ver `proposal.md` — Why. `internal/catalog/postgres/postgres.go` define un
`Store` que cumple `catalog.Store` consultando `demo_cves` y `demo_meta`. Las
búsquedas en el repo muestran que solo se referencia a sí mismo y en
documentación; `cmd/server` no lo importa y no tiene tests. El directorio solo
contiene `postgres.go`.

## Goals / Non-Goals

**Goals:**
- Eliminar el paquete legado sin callers y dejar la documentación vigente
  coherente.
- Verificar que no queda ningún import ni dependencia de build tras el borrado.

**Non-Goals:**
- Eliminar `demo/seed.sql`, `demo/catalog.json`, `scripts/gen-demo-catalog.sh`
  ni la tabla `demo_cves`.
- Cambiar el backend real de catálogo del servidor (`cves`/`cve_products` y
  sincronización) ni el catálogo JSON/TUI.
- Reescribir documentos históricos o especificaciones archivadas.

## Domain Model

No aplica cambio de dominio: se retira un adaptador de infraestructura sin uso
cuya única responsabilidad era exponer `catalog.Store` sobre la tabla legada
`demo_cves`. El contrato `catalog.Store` permanece intacto con sus
implementaciones vigentes (JSON y detección).

## Decisions

### D1. Borrado directo del paquete, sin shim de deprecación

Eliminar `internal/catalog/postgres/postgres.go` y el directorio. Al no existir
callers ni tests, no se necesita alias ni wrapper de compatibilidad.

- **Alternativas:** dejar un archivo de deprecación con comentario (mantiene el
  paquete compilable y confunde); `// Deprecated` en las funciones (sigue
  invitando a importarlo). El borrado es concluyente y reversible con git.

### D2. Conservar demo_cves y su seed

`demo/seed.sql` y los scripts de demo generan `demo_cves`; son artefactos de
demostración, no backend del servidor. Este cambio no los toca para evitar
romper scripts de demo.

- **Alternativas:** borrar `demo_cves` del seed (fuera de alcance y puede romper
  documentación/demo). Se documenta la retirada del paquete Go en docs vigentes.

### D3. Actualizar solo documentación vigente

Quitar la entrada `internal/catalog/postgres/` de la estructura en
`docs/desarrollo.md` y actualizar la referencia en `ROADMAP.md` para indicar
que el backend legado fue retirado. No modificar `docs/done/`, `docs/demo/` ni
`openspec/changes/archive/` (registro histórico).

- **Alternativas:** dejar docs desactualizadas (inducen a error); reescribir
  histórico (pierde trazabilidad). Solo docs vigentes.

## Risks / Trade-offs

- **[Algún consumidor externo no rastreado importe el paquete]** → el repo es
  un módulo Go único; `go list ./...` y `go test ./...` tras borrar detectan
  imports rotos inmediatamente.
- **[Confusión con `demo_cves`]** → tareas incluyen `grep` que confirma que no
  quedan referencias a `internal/catalog/postgres` en código ni docs vigentes.
- **[Pérdida de ejemplo histórico de backend Postgres]** → queda en historial
  git y docs archivadas; el backend vigente está en otros flujos.

## Migration Plan

1. Confirmar callers y tests ausentes (`grep -rn`, `go list ./...`).
2. Eliminar `internal/catalog/postgres/postgres.go` y el directorio vacío.
3. Actualizar `docs/desarrollo.md` y `ROADMAP.md`.
4. Ejecutar `go test ./... -count=1`, `go vet ./...`, `go build ./cmd/tui
   ./cmd/server`, `gofmt` y `go list ./... | grep catalog/postgres` (sin salida).
5. Rollback: revertir el MR (un archivo Go y dos ediciones de docs).
