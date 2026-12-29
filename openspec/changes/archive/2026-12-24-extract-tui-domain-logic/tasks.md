# Tasks

## 1. Caracterización y reglas puras

- [x] 1.1 Agregar tests de caracterización TUI para coincidencias con varias etiquetas/orden, objetivo contenedor único/múltiple y cambio de nivel de severidad; verificar con `go test ./internal/tui -run 'TestCaracterizacion|TestPriority|TestWatchlist'` en verde.
- [x] 1.2 Escribir tests rojos de `internal/watchapp` para agrupar por CVE, deduplicar etiquetas y ordenar por severidad/año/id; verificar que `go test ./internal/watchapp` falla por paquete/función ausente.
- [x] 1.3 Implementar `internal/watchapp` y pasar los tests; verificar con `go test ./internal/watchapp`.
- [x] 1.4 Escribir tests rojos de resolución de objetivo de remediación para servicio vacío, un contenedor y varios/no contenedores; verificar que `go test ./internal/remediation` falla por función ausente.
- [x] 1.5 Implementar la función pura de objetivo en `internal/remediation`; verificar con `go test ./internal/remediation`.

## 2. Migración de la TUI

- [x] 2.1 Reemplazar `matchWatchlist` en la TUI por `watchapp` y eliminar el tipo local duplicado; verificar con `go test ./internal/tui` y `go test ./internal/watchapp`.
- [x] 2.2 Reemplazar `remediationTarget` en la TUI por la función de `internal/remediation`; verificar con `go test ./internal/tui -run 'TestEnvironment|TestRemediation|TestSolution'` y `go test ./internal/remediation`.
- [x] 2.3 Eliminar `classify` y construir el reporte con `priority.Build` en los dos flujos de actualización; verificar con `go test ./internal/tui -run 'TestPriority|TestUpdate'` y `go test ./internal/tui`.
- [x] 2.4 Eliminar helpers y campos de dominio ya sin uso en `internal/tui`; verificar con `go test ./internal/tui ./internal/watchapp ./internal/remediation`.

## 3. Verificación integral

- [x] 3.1 Ejecutar `go test ./... -count=1`, `go vet ./...`, `go build ./cmd/tui ./cmd/server` y `git ls-files -z '*.go' | xargs -0 gofmt -l` sin errores ni salida.
- [x] 3.2 Verificar que los tests de caracterización siguen pasando sin cambios y que no hay nuevas dependencias de dominio hacia `internal/tui`; comprobar con `go list -deps ./internal/watchapp ./internal/remediation | grep '/internal/tui'` sin salida.
