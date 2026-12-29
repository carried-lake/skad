# Tasks

## 1. Red de seguridad

- [x] 1.1 Agregar tests de caracterización de `Load` para ruta feliz, fallback de detección nativa, warnings de enriquecimiento/noticias/metadata, fallo de `Saver` y mapping explícito; verificar con `go test ./internal/inventory -count=1` en verde antes del refactor.
- [x] 1.2 Escribir test rojo de la etapa de persistencia (`persistScan`) para éxito con diff y fallo de `Saver` como warning; verificar que `go test ./internal/inventory -run TestPersistScan` falla por función ausente.

## 2. Extracción por etapas

- [x] 2.1 Implementar la etapa de persistencia y hacerla usar en `Load`; verificar con `go test ./internal/inventory -run 'TestPersistScan|TestCaracterizacion'`.
- [x] 2.2 Escribir tests rojos de resolución de origen/detección por etapa (mapping, selección, fallback a catálogo); verificar fallo por funciones ausentes con `go test ./internal/inventory`.
- [x] 2.3 Implementar las etapas de origen, descubrimiento y detección/catálogo reutilizadas por `Load`; verificar con `go test ./internal/inventory -run 'TestResolve|TestDetect|TestCaracterizacion'`.
- [x] 2.4 Escribir tests rojos de las etapas de enriquecimiento/noticias/metadata y exposición/prioridad; verificar fallo por funciones ausentes con `go test ./internal/inventory`.
- [x] 2.5 Implementar esas etapas y dejar `Load` como coordinador delgado; verificar con `go test ./internal/inventory -count=1` y `go test ./cmd/tui -count=1`.
- [x] 2.6 Eliminar código muerto y duplicado del cuerpo antiguo de `Load`; verificar con `go test ./internal/inventory ./cmd/tui`.

## 3. Verificación integral

- [x] 3.1 Ejecutar `go test ./... -count=1`, `go vet ./...`, `go build ./cmd/tui ./cmd/server` y `git ls-files -z '*.go' | xargs -0 gofmt -l` sin errores ni salida.
- [x] 3.2 Verificar que `inventory.Options`, `Bundle` y `Output` no cambiaron de contrato; comprobar con `go test ./internal/inventory -run TestOutput` y revisar `git diff` de tipos exportados.
