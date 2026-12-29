# Tasks

## 1. Preparación y agrupación del struct

- [x] 1.1 Verificar baseline y literales de `Model`: `go test ./internal/tui -count=1` en verde y `grep -rn 'Model{' internal/tui cmd` mostrando solo `NewModel` con campos y el literal de mapas.
- [x] 1.2 Definir los sub-structs privados `scanState`, `navState`, `overlayState`, `watchlistState` y `contextPanelState` con los campos del diseño y embeberlos anónimamente en `Model`; verificar que compila con `go test ./internal/tui -run '^$'` (fallará solo por `NewModel` hasta el paso siguiente).
- [x] 1.3 Actualizar `NewModel` al literal anidado de los sub-structs y corregir cualquier literal de test afectado; verificar con `go test ./internal/tui -count=1`.
- [x] 1.4 Revisar que no se perdió ni duplicó ningún campo comparando el struct con `git diff -- internal/tui/model.go`; verificar con `go build ./internal/tui` y `go vet ./internal/tui`.

## 2. Verificación integral

- [x] 2.1 Ejecutar `go test ./... -count=1`, `go vet ./...`, `go build ./cmd/tui ./cmd/server` y `git ls-files -z '*.go' | xargs -0 gofmt -l` sin errores ni salida.
- [x] 2.2 Confirmar que no cambió lógica ni métodos en el diff; verificar con `git diff -- internal/tui | grep -E '^[-+]func '` sin salida y `git diff --stat` limitado a `internal/tui/model.go` y literales de test.
- [x] 2.3 Confirmar que no hay campos promovidos usados en literales nuevos fuera de `NewModel`; verificar con `grep -rn 'Model{' internal/tui cmd` y revisión de coincidencias.
