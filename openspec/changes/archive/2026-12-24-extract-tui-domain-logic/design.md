# Design

## Context

Ver `proposal.md` — Why. Tras `add-watchlist-contract-parity` (P0),
`surveyConflict` ya delega en el contrato de `internal/watchlist`. Quedan en la
TUI:

- `matchWatchlist` (`internal/tui/watchlist.go`): cruza `LocalItem` con
  `catalog.CVE`, agrupa por CVE y ordena por severidad/año/id.
- `remediationTarget` (`internal/tui/model.go`): decide si un candidato
  corresponde a un contenedor único y arma `remediation.Target`.
- `classify` (`internal/tui/model.go`): recalcula `priority.Build` al cambiar
  nivel o llegar inventario.

## Goals / Non-Goals

**Goals:**
- Mover las reglas puras a paquetes sin dependencias de Bubble Tea ni render.
- Dejar en `Model` solo adaptación de estado, selección y presentación.
- Mantener idénticas salidas, orden, mensajes y tests de UI.

**Non-Goals:**
- Rediseñar `Model` en sub-modelos o separar vista/update por pantalla.
- Cambiar reglas de prioridad, coincidencias, remediación o watchlist.
- Mover I/O, contratos de persistencia o `inventory.Load`.

## Domain Model

- **Coincidencia local**: relación entre un ítem local (etiqueta/aliases) y un
  CVE cuyo `Product` coincide; se agrupa por CVE y se ordena por severidad, año
  y `CVEID` descendentes.
- **Objetivo de remediación**: para un candidato y los servicios inventariados,
  indica si aplica a un contenedor único (nombre/imagen) o al host; no decide
  pasos del plan.
- **Filtro de prioridad**: construir el reporte `Actuar`/`Revisar` según
  candidatos, nivel mínimo y umbral EPSS (ya reside en `priority.Build`).

Invariantes: un solo resultado por CVE con todas sus etiquetas; el orden de
coincidencias no cambia; `remediationTarget` no altera el plan ni la
priorización; `priority.Build` sigue siendo la única implementación del filtro.

## Decisions

### D1. Nuevo paquete de aplicación `internal/watchapp` para emparejar

Mover `matchWatchlist` a `internal/watchapp` como función pura que recibe
`[]watchlist.LocalItem` y `[]catalog.CVE` y devuelve coincidencias con
`catalog.CVE` y etiquetas ordenadas. Usa `priority.ParseSeverity` para el orden.

- **Alternativas:** poner la función en `internal/watchlist` (obligaría al
  dominio de watchlist a depender de `catalog` y `priority`); mantenerla en la
  TUI (problema original). Un paquete de aplicación sin UI ni persistencia
  mantiene el dominio limpio y es testeable directo.
- **Compatibilidad:** la TUI reemplaza su tipo local `watchlistCVEMatch` por el
  resultado de `watchapp` o lo mapea sin cambiar vistas.

### D2. `remediationTarget` pasa a `internal/remediation`

Mover la resolución del objetivo como función pura exportada en
`internal/remediation` que recibe `priority.Candidate` y
`[]discovery.Service` y devuelve `remediation.Target`. Mantiene exactamente la
regla actual: ignora servicio vacío, devuelve vacío si hay más de un contenedor
o alguno no es contenedor, y solo nombra contenedor/imagen cuando hay uno.

- **Alternativas:** nuevo paquete de aplicación (duplica un dominio ya
  existente); dejar en TUI (acopla dominio y vista). `remediation` ya conoce
  `Target`, `priority` y `detect`; agregar `discovery` no crea ciclo.

### D3. `classify` deja de ser regla de la TUI

Eliminar la función `classify` y reemplazar sus dos llamadas (`withInventory` y
cambio de nivel `s`) por el resultado explícito de `priority.Build` usando la
función de dominio ya existente. Si hace falta un helper de aplicación, recibe
candidatos/nivel/umbral y devuelve `priority.Report`, sin tener `Model`.

- **Alternativas:** crear una copia de `Build` en otro paquete (duplica regla);
  cachear el reporte en `Bundle` (cambio de contrato de inventario). La regla
  ya vive en `priority`; el cambio elimina el envoltorio de UI que parecía
  lógica propia.

### D4. Estrategia TDD: caracterización primero

Antes de mover nada, agregar tests de caracterización de la TUI para un
escenario con varias CVE/etiquetas, contenedor único/múltiple y cambio de nivel
de severidad. Luego tests unitarios en `watchapp` y `remediation` (rojo), mover
código y hacer fallar los tests de UI si cambia orden/texto.

- **Alternativas:** mover directo confiando en cobertura actual (los tests de
  render existen, pero no aíslan estas reglas). Primero capturar comportamiento
  evita cambios sutiles de orden.

## Risks / Trade-offs

- **[Cambio sutil en orden de coincidencias]** → tests de caracterización y
  tabla de orden severidad/año/id.
- **[Ciclo de imports `remediation` → `discovery`]** → verificar con
  `go test ./internal/remediation ./internal/discovery` y `go build ./...`; si
  aparece, invertir la dependencia con un tipo mínimo local en `remediation`.
- **[Tipo de coincidencia usado por varias vistas]** → conservar el campo
  `cve`/`labels` mediante alias o adaptador en `internal/tui` hasta terminar.
- **[Cobertura actual no aísla la regla]** → pruebas unitarias nuevas en
  dominio/aplicación; no se confía solo en snapshots.

## Migration Plan

1. Tests de caracterización TUI verdes.
2. Tests rojos y creación de `watchapp` / función de remediación.
3. Refactor de llamadas en TUI; suite TUI y `watchapp` verde.
4. Eliminar helpers duplicados y `classify`; `go test ./...`, `go vet`, `gofmt`.
5. Rollback: revertir el MR; no hay datos ni esquema afectados.
