# Tasks

## 1. Contrato y guardias automáticas

- [x] 1.1 Agregar test de contrato en `internal/scanpush` que serialice `BuildPayload` con watchlist local poblada y verifique claves exactas del payload sin sección/etiquetas de watchlist; verificar con `go test ./internal/scanpush -run 'Test.*Watchlist|Test.*Payload'`.
- [x] 1.2 Agregar test en `internal/tui` que confirme que cargar inventario no modifica `watchlistItems` locales y que ítems centrales no entran al modelo; verificar con `go test ./internal/tui -run 'Test.*Watchlist|TestIntegrationArranque'`.
- [x] 1.3 Agregar test de integración PostgreSQL (tag integration) que confirme que la watchlist central solo tiene manuales y `origin=scan`, sin entrada para ítems locales; verificar con `TEST_DATABASE_URL=... go test -p 1 -tags integration ./internal/watchlist/postgres ./internal/ingest/postgres`.

## 2. Documentación de la frontera

- [x] 2.1 Documentar en `docs/designs/watchlist-panel.md` la sección de alcance y sincronización: watchlist local por dispositivo, watchlist central del panel, ausencia de sync y propiedad de cada dato; verificar con `grep -n 'Alcance y sincronización\|watchlist local\|watchlist central' docs/designs/watchlist-panel.md`.
- [x] 2.2 Agregar referencia operativa en `docs/desarrollo.md` sobre la frontera y que el push no envía la watchlist local; verificar con `grep -n 'watchlist local\|watchlist central' docs/desarrollo.md`.

## 3. Verificación integral

- [x] 3.1 Ejecutar `go test ./... -count=1`, `go vet ./...`, `go build ./cmd/tui ./cmd/server` y `git ls-files -z '*.go' | xargs -0 gofmt -l` sin errores ni salida.
- [x] 3.2 Ejecutar la suite de integración con PostgreSQL descartable (`TEST_DATABASE_URL=... go test -p 1 -tags integration ./internal/watchlist/postgres ./internal/ingest/postgres`) y registrar evidencia.
- [x] 3.3 Validar el change con `openspec validate define-watchlist-sync-boundary --strict`.
