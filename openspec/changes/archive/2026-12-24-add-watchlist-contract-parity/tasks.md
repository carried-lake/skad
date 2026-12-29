# Tasks

## 1. Contrato puro de watchlist

- [x] 1.1 Escribir tests rojos de `ValidarConflictos` y normalización en `internal/watchlist`; verificar con `go test ./internal/watchlist` que fallan por API ausente.
  - Cubrir: alias igual a etiqueta ajena, alias igual a alias ajeno, alias propio deduplicado, etiqueta vacía, más de 20 aliases, ocupación sin ítem activo.
- [x] 1.2 Implementar `OcupacionActiva` y `ValidarConflictos` en `internal/watchlist` reutilizando `Normalizar`/`PrepararAliases`; verificar con `go test ./internal/watchlist` en verde.
- [x] 1.3 Agregar tests de los casos BDD de conflicto de alias y baja lógica al paquete de dominio; verificar con `go test ./internal/watchlist -run 'TestValidarConflictos|TestAlias'`.

## 2. Paridad de adaptadores

- [x] 2.1 Escribir test rojo de integración PostgreSQL donde un alias colisiona con alias de otro ítem activo; verificar con `TEST_DATABASE_URL=... go test -tags integration -run TestParidadWatchlist ./internal/watchlist/postgres` que falla.
- [x] 2.2 Crear el arnés `internal/watchlist/wlparity` con la matriz de casos y adaptador SQLite; verificar con `go test ./internal/store/sqlite ./internal/watchlist` en verde.
- [x] 2.3 Migrar `surveyConflict` de la TUI al contrato compartido y agregar escenario de alias en conflicto en borrador; verificar con `go test ./internal/tui -run 'TestSurvey|TestEncuesta'` y `go test ./internal/tui`.
- [x] 2.4 Migrar `checkWatchlistConflicts` de SQLite al contrato compartido eliminando la copia local; verificar con `go test ./internal/store/sqlite` y `go test ./internal/tui -run 'TestIntegrationArranqueEncuesta'`.
- [x] 2.5 Implementar `Create` PostgreSQL transaccional con advisory lock y validación compartida; verificar con `go test ./internal/watchlist/postgres` y `TEST_DATABASE_URL=... go test -p 1 -tags integration ./internal/watchlist/postgres`.
- [x] 2.6 Extender la matriz de paridad a SQLite y PostgreSQL con todos los casos; verificar con `go test ./internal/store/sqlite` y `TEST_DATABASE_URL=... go test -p 1 -tags integration ./internal/watchlist/postgres`.

## 3. CI de integración PostgreSQL

- [x] 3.1 Agregar guardia `REQUIRE_INTEGRATION` en helpers de integración para no omitir tests en CI; verificar que `TEST_DATABASE_URL= REQUIRE_INTEGRATION=1 go test -tags integration ./internal/watchlist/postgres -run TestSeedIdempotente` falla explícitamente.
- [x] 3.2 Agregar job `integration-postgres` en `.gitlab-ci.yml` con servicio PostgreSQL descartable y ejecución de `go test -p 1 -tags integration -count=1 ./internal/watchlist/postgres ./internal/ingest/postgres ./internal/handlers`; verificar el job localmente con `TEST_DATABASE_URL=... go test -p 1 -tags integration -count=1 ./internal/watchlist/postgres ./internal/ingest/postgres ./internal/handlers` y revisar `.gitlab-ci.yml`.
- [x] 3.3 Actualizar `docs/desarrollo.md` con el job CI, la guardia `REQUIRE_INTEGRATION` y la consulta de preflight de aliases duplicados en PostgreSQL; verificar con `grep -n 'integration-postgres\|REQUIRE_INTEGRATION\|preflight' docs/desarrollo.md`.

## 4. Verificación final

- [x] 4.1 Ejecutar verificación completa y registrar salida: `go test ./... -count=1`, `go test -race ./...`, `go vet ./...`, `go build ./cmd/tui ./cmd/server`, `git ls-files -z '*.go' | xargs -0 gofmt -l` (sin salida).
- [x] 4.2 Validar artefactos OpenSpec con `openspec validate add-watchlist-contract-parity --strict` y confirmar que todos los escenarios tienen test asociado.
- [x] 4.3 Ejecutar la suite de integración contra PostgreSQL descartable aplicando migraciones; verificar con `TEST_DATABASE_URL=... go test -p 1 -tags integration ./...` en verde y registrar evidencia.

## Workflow follow-up

- Archivar el cambio con `/opsx-archive` cuando la verificación esté completa y el MR aprobado.
