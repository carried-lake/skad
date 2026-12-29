# Tasks

## 1. Retiro del paquete legado

- [x] 1.1 Confirmar ausencia de callers y tests: `grep -rn 'internal/catalog/postgres' cmd internal --include='*.go'` sin coincidencias fuera del propio paquete y `find internal/catalog/postgres -type f` mostrando solo `postgres.go`.
- [x] 1.2 Eliminar `internal/catalog/postgres/postgres.go` y el directorio vacío; verificar con `test ! -e internal/catalog/postgres/postgres.go` y `go list ./... | grep catalog/postgres` sin salida.
- [x] 1.3 Compilar tras el retiro y confirmar que el contrato `catalog.Store` y sus implementaciones vigentes siguen intactos; verificar con `go test ./internal/catalog ./cmd/server -count=1`.

## 2. Documentación vigente

- [x] 2.1 Quitar `internal/catalog/postgres/` de la estructura en `docs/desarrollo.md` y actualizar la referencia de `ROADMAP.md` para indicar que el backend legado fue retirado; verificar con `grep -rn 'internal/catalog/postgres' docs/desarrollo.md ROADMAP.md` sin salida.
- [x] 2.2 Verificar que `demo/seed.sql`, `demo/catalog.json`, `scripts/gen-demo-catalog.sh` y documentos históricos no cambiaron; comprobar con `git diff --name-only -- demo scripts docs/done docs/demo openspec/changes/archive` sin salida.

## 3. Verificación integral

- [x] 3.1 Ejecutar `go test ./... -count=1`, `go vet ./...`, `go build ./cmd/tui ./cmd/server` y `git ls-files -z '*.go' | xargs -0 gofmt -l` sin errores ni salida.
- [x] 3.2 Confirmar que `go list ./internal/catalog/...` devuelve solo el paquete `internal/catalog`; verificar con `go list ./internal/catalog/...`.
