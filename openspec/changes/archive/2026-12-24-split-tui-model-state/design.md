# Design

## Context

Ver `proposal.md` — Why. `Model` (`internal/tui/model.go:84-165`) declara hoy
53 campos planos usados por `update.go`, `view.go`, `survey.go`, `context.go`,
`watchlist.go`, `mouse.go` y `ping.go`. El único literal de `Model` con campos
es `NewModel` (`model.go:184`); los tests crean modelos con helpers o asignan
campos por selector.

## Goals / Non-Goals

**Goals:**
- Reducir visualmente `Model` agrupando campos por concern con cambio nulo de
  comportamiento.
- Minimizar el diff en llamadores usando campos embebidos anónimos cuyos
  selectores quedan promovidos (`m.services`, `m.view`, etc.).
- Dejar `NewModel` como único constructor actualizado.

**Non-Goals:**
- Añadir métodos a los sub-structs o mover lógica de `Model`.
- Renombrar campos o cambiar firmas de métodos.
- Reorganizar paquetes o dividir `Model` en varios modelos Bubble Tea.

## Domain Model

El estado de `Model` se agrupa por responsabilidad:

| Grupo | Responsabilidad | Campos |
|---|---|---|
| `scanState` | Datos y ciclo del escaneo | `services`, `cves`, `findings`, `totals`, `candidates`, `report`, `level`, `epssThreshold`, `diff`, `triage`, `loading`, `pingFrame`, `progress`, `err`, `snapshot`, `source`, `scannedAt`, `sources`, `warnings`, `distro`, `packageBackend`, `packageSource`, `runtime`, `catalogProducts` |
| `navState` | Navegación y layout | `view`, `cursor`, `offset`, `cveCursor`, `cveOffset`, `priorityCursor`, `priorityOffset`, `detailOffset`, `solutionOffset`, `contextOffset`, `changesOffset`, `focus`, `viewFocus`, `filter`, `filterDraft`, `filtering`, `all`, `width`, `height` |
| `overlayState` | Popups y ayuda | `help`, `helpOffset`, `popup`, `popupCandidate`, `popupPanel`, `popupNoticeTitle`, `popupNotice`, `popupScroll` |
| `watchlistState` | Watchlist local y encuesta | `watchlistItems`, `watchlistCVEs`, `watchlistErr`, `watchlistSeq`, `watchlistCursor`, `watchlistOffset`, `watchlistCVECursor`, `watchlistCVEOffset`, `survey`, `surveyResult` |
| `contextPanelState` | Contexto externo por CVE | `contexts`, `contextSeq`, `contextCancel` |

`Model` conserva `ctx`, `opts`, `res` y embebe los cinco grupos. Invariante: cada
campo existe en un solo grupo y ningún selector ni método cambia de significado.

## Decisions

### D1. Campos embebidos anónimos en lugar de campos nombrados

Declarar los grupos como tipos privados y embeberlos anónimamente en `Model`.
Los selectores promovidos (`m.watchlistItems`, `m.view`) siguen compilando sin
tocar `update.go`, `view.go`, etc.; solo `NewModel` cambia a literales anidados.

- **Alternativas:** campos nombrados (`m.scan.services`) obligan a editar
  cientos de referencias y aumentan el riesgo de error mecánico; métodos
  accesores añaden ceremonia sin ganancia. La promoción conserva el diff
  pequeño y el comportamiento.
- **Restricción:** Go no permite inicializar campos promovidos en un literal
  compuesto; por eso se actualiza `NewModel` y se verifica que no existan otros
  literales con campos (`grep -rn "Model{" internal cmd`).

### D2. Grupos sin métodos y sin colisiones de nombres

Los sub-structs solo contienen datos; no se les agregan métodos para evitar
promoción accidental de métodos o colisiones. Se evita el nombre
`contextState` porque ya existe un tipo homónimo para el estado por CVE; el
grupo se llama `contextPanelState`.

- **Alternativas:** reutilizar `contextState` como grupo (rompe el tipo
  existente); crear paquetes nuevos (fuera de alcance). Nombres privados y
  distintos eliminan ambigüedad.

### D3. Validación por compilación y suite existente

No se agregan tests nuevos de comportamiento porque no cambia ninguno; la red
es la suite TUI existente (render ASCII, update, encuesta, watchlist,
contexto), `go build` y la verificación de que el diff solo mueve campos y
actualiza `NewModel`.

- **Alternativas:** snapshot nuevo del struct (frágil y ruidoso); tests de
  reflexión (bajo valor). Compilación + suite actual detectan regresiones de
  selectores y literales.

## Risks / Trade-offs

- **[Campo promovido usado en literal compuesto fuera de `NewModel`]** →
  `go build`/`go test` fallarán; tarea previa verifica que solo existe
  `NewModel`.
- **[Colisión de nombres entre grupos]** → el compilador rechaza selectores
  ambiguos; revisar nombres únicos antes de escribir.
- **[Confusión al leer `m.field` sin ver el grupo]** → dejar un comentario
  breve en cada grupo indicando su concern y mantener agrupados los campos.
- **[Diff mecánico grande pero superficial]** → limitar a `model.go` y a
  `NewModel`; revisar `git diff --word-diff` o `git diff` enfocado.

## Migration Plan

1. Verificar baseline (`go test ./internal/tui -count=1`) y ausencia de otros
   literales `Model{...}` con campos.
2. Crear los cinco sub-structs privados y cambiar `Model` a `ctx`/`opts`/`res`
   más los embebidos.
3. Actualizar `NewModel` al literal anidado.
4. `go test ./internal/tui -count=1`, `go test ./... -count=1`, `go vet`,
   `gofmt` y `go build ./cmd/tui`.
5. Rollback: revertir el MR; cambio solo de struct/literal, sin datos.
