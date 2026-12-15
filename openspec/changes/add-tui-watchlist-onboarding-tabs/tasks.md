# Tasks

## 1. Watchlist local en SQLite

- [x] 1.1 Escribir en `internal/store/sqlite/watchlist_test.go` los tests rojos de alta normalizada, duplicado, etiqueta vacía, aliases, borrado y reapertura de la base; verificar que fallan con `go test ./internal/store/sqlite -run Watchlist`.
- [x] 1.2 Añadir `watchlist_items` al esquema de `Open` y los métodos `WatchlistAll`, `WatchlistAdd` y `WatchlistDelete`; verificar que pasan los tests de 1.1 con `go test ./internal/store/sqlite -run Watchlist`.

## 2. Productos conocidos del catálogo

- [x] 2.1 Escribir en `internal/inventory/inventory_test.go` un test rojo que cargue el catálogo JSON y espere `Bundle.CatalogProducts` con los nombres del snapshot; verificar el fallo con `go test ./internal/inventory -run CatalogProducts`.
- [x] 2.2 Implementar `catalog.ProductLister` en `JSONStore` y poblar `Bundle.CatalogProducts` en `use`; verificar `go test ./internal/catalog ./internal/inventory`.

## 3. Matching y vista Tecnologías

- [x] 3.1 Escribir en `internal/tui/watchlist_test.go` tests rojos de coincidencia por etiqueta/alias, deduplicación por CVE y orden por severidad/año; verificar el fallo con `go test ./internal/tui -run WatchlistMatch`.
- [x] 3.2 Implementar los helpers de matching y el estado `watchlistItems`/`watchlistCVEs`; verificar `go test ./internal/tui -run WatchlistMatch`.
- [x] 3.3 Escribir un test rojo que distinga "producto fuera de catálogo" de "0 CVEs" usando `CatalogProducts` e implementar `watchlistKnown`; verificar `go test ./internal/tui -run WatchlistKnown`.
- [x] 3.4 Escribir un test rojo de respuesta asíncrona vieja ignorada e implementar `watchlistCmd` con `watchlistSeq`; verificar `go test ./internal/tui -run WatchlistSeq`.
- [x] 3.5 Escribir tests rojos de render de la pestaña Tecnologías (vacía, con coincidencias, detalle y popup) e implementar `renderTechnologiesBody`; verificar `go test ./internal/tui -run Technologies`.

## 4. Encuesta de inicio

- [x] 4.1 Escribir un test rojo de apertura tras la primera carga, listas de detectadas y seguidas, y omisión con `esc` que no reabre al refrescar; implementar el estado de encuesta; verificar `go test ./internal/tui -run SurveyOpen`.
- [x] 4.2 Escribir tests rojos de alta y baja desde la encuesta, validación visible y persistencia en el fake; implementar las transiciones; verificar `go test ./internal/tui -run SurveyEdit`.
- [x] 4.3 Escribir un test rojo de `--no-survey` en `cmd/tui` y del cableado de `WatchlistStore`; implementar el flag y el wiring; verificar `go test ./cmd/tui -run NoSurvey`.
- [x] 4.4 Escribir un test rojo de error de base local que muestra banner y permite omitir la encuesta; implementar el manejo del error; verificar `go test ./internal/tui -run SurveyError`.
- [x] 4.5 Escribir un test rojo de `e` para reabrir la encuesta desde Tecnologías; implementar el atajo y documentarlo en ayuda/footer; verificar `go test ./internal/tui -run SurveyReopen`.

## 5. Pestañas y pestaña Agente

- [x] 5.1 Escribir tests rojos de `1`–`5`, barra con cinco pestañas, pestaña activa resaltada y alias `v`/`n`; implementar `viewTechnologies`, `viewAgents`, `tabBar` y el manejo de teclas; verificar `go test ./internal/tui -run Tabs`.
- [x] 5.2 Escribir tests rojos de la pestaña Agente: `5` muestra "Agente" y "en trabajo", no ofrece acciones y `1`/`esc` vuelve a Prioridad; implementar `renderAgentBody`; verificar `go test ./internal/tui -run Agent`.
- [x] 5.3 Ajustar `headerHeight`/`bodyHeight`, footer y ayuda, y actualizar los golden files `testdata/model_100x30.golden` y `testdata/model_windows_100x30.golden`; verificar `go test ./internal/tui -run 'Golden|Resize|Footer'`.
- [x] 5.4 Documentar pestañas, encuesta y `--no-survey` en `README.md`, `docs/` y `usage()`; verificar con `go test ./cmd/tui` y con `go run ./cmd/tui --help`.

## 6. Integración y cierre

- [x] 6.1 Escribir un test de integración del modelo que simule arranque, encuesta, alta de `php` y navegación a Tecnologías con catálogo fixture; verificar `go test ./internal/tui -run Integration`.
- [x] 6.2 Ejecutar `go test ./...`, `go vet ./...` y `gofmt -l .`; corregir cualquier fallo y dejar la salida limpia.
- [x] 6.3 Probar manualmente `go run ./cmd/tui --fixtures` (encuesta, alta, pestañas `4` y `5`) y `go run ./cmd/tui --fixtures --no-survey`; anotar la evidencia en este change.

## 7. Envío y omisión de la encuesta

- [x] 7.1 Escribir tests rojos de borrador sin persistencia, envío con `alt+e`, omisión con descarte y pantallas de resultado; verificar `go test ./internal/tui -run SurveyResult`.
- [x] 7.2 Implementar el borrador, los comandos de envío/omisión y las pantallas "Datos enviados" / "Encuesta omitida"; verificar `go test ./internal/tui -run Survey`.
- [x] 7.3 Actualizar README, `docs/demo/README.md` y `usage()` con los comandos de enviar/omitir; verificar `go test ./...` y la prueba manual con pty.

## Workflow follow-up

- Revisar el MR y archivarlo con `/opsx-archive` después de que la suite y la revisión estén en verde.
