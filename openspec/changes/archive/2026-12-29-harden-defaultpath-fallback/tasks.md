# Tasks

## 1. Escenarios en rojo

- [x] 1.1 Agregar en `internal/store/store_test.go` tests de resolución para
  historial nuevo poblado, nuevo vacío con heredado poblado, nuevo ausente con
  heredado regular y heredado no regular. Verificación (rojo):
  `go test ./internal/store -run TestDefaultPath -count=1` falla por el vacío
  que cede al nuevo y por el heredado no regular.
- [x] 1.2 Agregar tests de errores de estadística con un `stat` inyectable
  para historial nuevo y heredado. Verificación (rojo):
  `go test ./internal/store -run TestDefaultPath -count=1` falla porque hoy
  no existe resolvedor con `stat` inyectable.

## 2. Resolución endurecida

- [x] 2.1 Implementar en `internal/store/store.go` un resolvedor interno que
  reciba SO, entorno, home y `stat`, aplique archivo regular y tamaño, y
  propague errores distintos de «no existe» nombrando la ruta. Verificación:
  `go test ./internal/store -run TestDefaultPath -count=1` en verde.
- [x] 2.2 Conectar `DefaultPath` al resolvedor interno conservando Windows y
  XDG. Verificación: `go test ./internal/store -count=1` en verde, incluidos
  `TestDefaultPathWindows` y `TestDefaultPathLinuxConservaXDG`.

## 3. Verificación final

- [x] 3.1 Ejecutar suite completa, vet y formato. Verificación:
  `go test ./... -count=1`, `go vet ./...` y `gofmt -l` sin salida en fuentes.

## Workflow follow-up

- Archivar el change con `/opsx-archive` después de la validación y del MR.
