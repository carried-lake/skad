# Implementation Tasks (histórico)

Tareas T1-T13 sintetizadas de las revisiones del panel (2026-12-01), movidas desde `DESIGN.md` el 2026-12-06. Las referencias `Pass N` remiten a [`README.md`](README.md). El estado vigente y lo pendiente viven en [`../../TODO.md`](../../TODO.md).

## Implementation Tasks

Sintetizadas de esta revisión. Cada tarea viene de un hallazgo concreto y lleva el
paso de `tasks.md` cuando se abra el change de OpenSpec. Las referencias
`Pass N` remiten al historial en [`docs/reviews/`](docs/reviews/README.md).

- [x] **T1 (P1, human: ~3h / CC: ~20min)** — config/main — `PANEL_ENABLED`, `TZ` y
  `PANEL_SINCE`, guardia de loopback y página "panel desactivado".
  - Surfaced by: Pass 2 D10/8A — el estado apagado cae en el 404 inglés del stdlib.
  - Files: `internal/config/config.go`, `cmd/server/main.go`, `.env.example`, `internal/handlers/panel.go`
  - Verify: `go test ./internal/config` + `httptest` de `/` desactivado y 404
    en `/watchlist`.
  - Hecho (F3): `PANEL_ENABLED`, `TZ` y `PANEL_SINCE` validados en
    `config.Load`, rutas en `cmd/server` y página de panel desactivado. F4
    levantó la guardia de loopback al exigir `API_KEY`.
- [x] **T2 (P1, human: ~2h / CC: ~15min)** — migrations — `000005` con columnas de
  `cves`, `cve_products`, `watchlist_items`, `watchlist_aliases`, `sync_runs` e índices.
  - Surfaced by: Pass 2 D7 — la frescura no tiene fuente válida.
  - Files: `migrations/000005_watchlist_panel.up.sql`, `.down.sql`
  - Verify: `sqlx migrate run` desde cero y sobre base existente; `revert` deja el esquema previo.
  - Hecho (P2): aplicada y revertida contra Postgres 16; índice de backfill incluido.
- [x] **T3 (P1, human: ~4h / CC: ~25min)** — nvd — todos los CPE y CVSS score/vector
  con prioridad v3.1, v4.0, v3.0, v2.
  - Surfaced by: Pass 1 D3 — la celda muestra un producto que puede no ser el que matcheó.
  - Files: `internal/nvd/types.go`, `internal/nvd/types_test.go`
  - Verify: `go test ./internal/nvd` con payload de dos CPE y métricas de cada
    versión.
  - Hecho (P2): `Products`, `CVSSScore`/`CVSSVector` con prioridad y tests verdes.
- [x] **T4 (P1, human: ~4h / CC: ~30min)** — internal/handlers/cves_sync — upsert transaccional,
  propagación de errores de batch y fila en `sync_runs` por corrida.
  - Surfaced by: Pass 2 D7 — hace falta un registro del proceso, no de las filas.
  - Files: `internal/handlers/cves_sync.go`, `internal/handlers/cves_sync_test.go`
  - Verify: test de lote con error deja el lote sin cambios y escribe `status='error'`.
  - Hecho (P2/F3): upsert transaccional con rollback, propagación de errores y
    fila en `sync_runs` al inicio y al cierre de cada corrida.
- [x] **T5 (P1, human: ~5h / CC: ~35min)** — watchlist — store con match mode derivado,
  normalización de aliases y chequeo de colisión entre ítems.
  - Surfaced by: Pass 4 D15/D16 — el form pide un enum de storage y el contrato de alias no existe.
  - Files: `internal/watchlist/watchlist.go`, `internal/watchlist/postgres/store.go`
  - Verify: tests de los tres modos y de alias duplicado entre ítems distintos.
  - Hecho (F2): store normalizado, matching exact/vendor/alias y seed idempotente.
- [x] **T6 (P1, human: ~4h / CC: ~30min)** — internal/handlers/panel — consulta con filtros de
  fecha opcionales (sin ventana por defecto), total real, CPE matcheados y orden
  severidad→recencia.
  - Surfaced by: Pass 1 D2/D3 — severidad primero con `LIMIT 100` esconde CVEs nuevas.
  - Files: `internal/watchlist/postgres/store.go`, `internal/handlers/panel.go`
  - Verify: test con >100 matches devuelve `total` real; `EXPLAIN (ANALYZE)`
    confirma Index Only Scan y top-N sort acotado (D3: 45 ms con 1.000 CVEs),
    sin exigir ausencia de Sort: `GROUP BY` y el orden por `CASE` lo requieren.
  - Hecho (F3): total real, cursor `(ranking, fecha, cve_id)`, CPE por match y
    orden severidad→fecha. Decisión: no hay ventana por defecto; `desde` y
    `hasta` son filtros opcionales.
- [x] **T7 (P1, human: ~1d / CC: ~45min)** — templates — layout, panel y detalle, más
  `static/panel.css` embebido con tokens y las dos paletas.
  - Surfaced by: Pass 4 D17 y Pass 5 D18 — "tabla utilitaria" sin tokens ni entrega de CSS.
  - Files: `internal/handlers/templates/`, `internal/handlers/static/panel.css`
  - Verify: `httptest` de HTML generado; captura en gris distingue los cuatro niveles de severidad.
  - Hecho (F3): assets dentro del paquete para `//go:embed`, tokens y paleta clara/oscura.
- [x] **T8 (P1, human: ~6h / CC: ~40min)** — internal/handlers/panel — `#verdict`, las tres ramas
  vacías, banner de error y botón `POST /panel/sync`.
  - Surfaced by: Pass 1 D1 y Pass 2 D8/D11 — sin verdict, una frase vacía falsa y un CTA detrás de bearer.
  - Files: `internal/handlers/panel.go`, `templates/panel.html`
  - Verify: `httptest` de las tres ramas y de una sync disparada desde el panel.
  - Hecho (F3): veredicto con frescura, estados vacío/error y sync con `TryLock` (síncrona).
- [x] **T9 (P1, human: ~6h / CC: ~40min)** — internal/handlers/panel — alta y baja con 303 a
  `return_to` validado, validación por campo y página de confirmación de baja.
  - Surfaced by: Pass 2 D5/D6/D9 — sin PRG ni estado de éxito, constraints como 500, baja de un click.
  - Files: `internal/handlers/panel.go`, `internal/handlers/templates/delete.html`
  - Verify: POST inválido devuelve 422 con el mensaje del campo; `return_to` absoluto se rechaza.
  - Hecho (F3): 303 en éxito, 422 con valores preservados y confirmación con conteo.
- [x] **T10 (P1, human: ~4h / CC: ~30min)** — internal/handlers/panel — detalle con tabla de tres
  columnas y lookup en minúsculas.
  - Surfaced by: Pass 3 D12 — dice PHP pero nunca por qué; una URL en mayúsculas da 404.
  - Files: `internal/handlers/panel.go`, `templates/cve.html`
  - Verify: `/cves/CVE-2026-12345` resuelve; la tabla explica etiqueta, modo y CPE.
  - Hecho (F3): detalle con CVSS, productos, NVD, matches y `return_to` para volver.
- [x] **T11 (P2, human: ~5h / CC: ~35min)** — templates — breakpoints y lista de
  accesibilidad.
  - Surfaced by: Pass 6 D19/D20 — sin comportamiento por ancho y una sola línea de a11y.
  - Files: `static/panel.css`, `templates/layout.html`, `templates/panel.html`, `templates/cve.html`
  - Verify: 375px/900px/1440px sin scroll lateral de página; recorrido con teclado.
  - Hecho (F3): breakpoints 1100/720 px y criterios de a11y en el HTML. La
    verificación manual con lector de pantalla quedó como pendiente en `TODO.md`.
- [x] **T12 (P2, human: ~2h / CC: ~15min)** — docs — README y `.env.example` con el panel,
  sus variables, los filtros y el botón de sync.
  - Surfaced by: Pass 1 D2 y Pass 2 D7 — ventana, frescura y config del panel sin lugar documentado.
  - Files: `README.md`, `.env.example`
  - Verify: alguien que no conoce el repo enciende el panel siguiendo solo el README.
  - Hecho (F3/F4): README y `.env.example` documentan activación, rutas,
    filtros, límite de 100 filas y login desde F4. La ventana por defecto de 30
    días no existe.

- [ ] **T13 (P1, human: ~1h / CC: ~15min)** — internal/handlers/panel — ocultar
  el `<details>Detalle técnico</details>` cuando el bind no es loopback.
  - Surfaced by: revisión 2026-12-06 — el panel ya puede exponerse y el detalle
    crudo filtra la base.
  - Files: `internal/handlers/panel.go`, `internal/handlers/templates/layout.html`
  - Verify: con bind público el HTML no incluye `ErrorDetail`; con loopback sí.
