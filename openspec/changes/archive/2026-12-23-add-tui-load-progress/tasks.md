# Tasks

## 1. Eventos de progreso y emisión

- [x] 1.1 Crear `internal/progress/progress.go` con `Event`, `Observer`, `WithObserver` y `Emit`, y tests de propagación por contexto en `internal/progress/progress_test.go`; verificar con `go test ./internal/progress -count=1`.
- [x] 1.2 Agregar `OnProgress` a `inventory.Options` y emitir fases locales (`descubrimiento`, `exposicion`, `prioridad`) en `inventory.Load`; test rojo en `internal/inventory/progress_test.go` y verificar con `go test ./internal/inventory -count=1`.
- [x] 1.3 Emitir eventos en `detect.Native.Load` (OSV por paquete `actual/total`, Arch) y en `loadWindowsDetection` (MSRC), con tests en `internal/detect/progress_test.go` e `internal/inventory`; verificar con `go test ./internal/detect ./internal/inventory -count=1`.
- [x] 1.4 Emitir eventos en `enrich` (KEV/EPSS, incluyendo `caché` y error), `news` (CSIRT) y `cvesources.Chain.ResolveMany` (avance y estado CIRCL/NVD/EUVD), con tests de cada paquete; verificar con `go test ./internal/enrich ./internal/news ./internal/cvesources -count=1`.
- [x] 1.5 Conectar `OnProgress` en `cmd/tui/tui.go` y agregar `resources.program`/`sendProgress` en la TUI, registrando el programa en `tui.Run`; verificar con `go test ./cmd/tui ./internal/tui -count=1`.

## 2. Estado, captions y pantalla de carga

- [x] 2.1 Agregar `internal/tui/progress.go` con `progressMsg`, `loadProgress`, actualización pura y caption dinámica; tests rojos en `internal/tui/progress_test.go` para descubrimiento, consulta, `ok`, `cache`, error, omitida y espera. Verificar con `go test ./internal/tui -run 'TestProgreso|TestPing.*Progreso' -count=1`.
- [x] 2.2 Actualizar `Model`/`Update`/`model.go` para recibir `progressMsg`, resetear progreso al iniciar recarga y conservar `loading`; tests en `internal/tui/update_test.go`; verificar con `go test ./internal/tui -run 'TestProgreso|TestRecarga' -count=1`.
- [x] 2.3 Actualizar `renderLoading` y la cabecera de recarga para mostrar frase dinámica, línea de fase/avance/tiempo y lista de fuentes con estados textuales; tests en `internal/tui/view_test.go` y `ping_test.go` incluyendo `--no-color`; verificar con `go test ./internal/tui -run 'TestPing|TestPantallaCarga|TestProgreso|TestVista' -count=1`.
- [x] 2.4 Documentar el feedback en `docs/demo/README.md` (o `README.md` de teclas) y verificar con `grep` y `go test ./internal/tui -count=1`.

## 3. Verificación esperada

- [x] 3.1 Ejecutar `go test ./... -count=1`, `go vet ./...` y `gofmt`; verificar además que `skad` compile con `go build ./cmd/tui ./cmd/server` y que un test de `--no-color` muestre los estados sin ANSI.
