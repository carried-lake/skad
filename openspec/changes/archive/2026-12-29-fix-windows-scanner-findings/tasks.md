# Tasks

## 1. MSRC sin `$select`

- [x] 1.1 Rojo: agregar test con servidor que devuelve 403 si llega `$select` y 200 sin él; quitar `$select` de la consulta de vulnerabilidades y pasar a verde con `go test ./internal/msrc -run 'MSRC'`.
- [x] 1.2 Verde: verificar paginación y degradación ante 403/HTML sin `$select` con `go test ./internal/msrc`; documentar en `docs/escaner.md` que la consulta MSRC no usa `$select` y verificar con `grep -n "select" docs/escaner.md`.

## 2. Nombre Windows 11 desde el build

- [x] 2.1 Rojo: test en `internal/discovery` de host legado `Windows 10 Pro` con build `26200.8037` que espera `os_name=Windows 11 Pro`; implementar normalización por build `>= 22000` en la entrada del modelo y pasar a verde con `go test ./internal/discovery -run Windows`.
- [x] 2.2 Rojo: test en `internal/inventory` con fixture Windows legado 25H2 y catálogo MSRC `Windows 11 Version 25H2` que espera fuente `msrc`; aplicar normalización al modelo crudo y verificar `go test ./internal/inventory -run Windows`.
- [x] 2.3 Documentar la regla build `>= 22000` en `docs/escaner.md` y verificar con `grep -n "22000" docs/escaner.md`.

## 3. Registro 4624 en XML

- [x] 3.1 Rojo: reemplazar el fixture JSON de 4624 por XML y el test de comando a `/f:xml`; implementar el parser XML y pasar a verde con `go test ./internal/exposure -run Windows`.
- [x] 3.2 Rojo: test de XML inválido y de error del runner que espera aviso de revisión SSH incompleta sin usuarios inactivos; verificar con `go test ./internal/exposure -run Windows`.
- [x] 3.3 Eliminar el parser JSON y comentarios obsoletos del lector 4624; verificar `go test ./internal/exposure` y `grep -n "/f:json" internal/exposure/windows.go` sin resultados.

## 4. Bloque `windows` en `inventory --json`

- [x] 4.1 Rojo: test de `inventory --fixtures --distro=windows --json` que espera `windows.host`, `windows.services` con `pid`, `windows.software` y `windows.listeners` con `scope`; implementar el reporte y el campo opcional, y pasar a verde con `go test ./internal/inventory -run Windows`.
- [x] 4.2 Rojo: test no Windows que espera ausencia de `windows` y `contract_version=2`; verificar que el push v3 no cambia con `go test ./internal/scanpush ./internal/inventory -run 'Contrato|Payload'`.
- [x] 4.3 Documentar el bloque `windows` en `docs/escaner.md` y verificar con `grep -n '"windows"' docs/escaner.md`.

## 5. Banner TUI con todos los warnings

- [x] 5.1 Rojo: test con dos warnings (MSRC y SSH incompleta) que espera ambos visibles en líneas distintas y la altura del cuerpo ajustada; implementar `bannerLines` y ajustar `bannerHeight`, y pasar a verde con `go test ./internal/tui -run Banner`.
- [x] 5.2 Rojo: test de un solo warning que conserva una línea; verificar `go test ./internal/tui`.

## 6. Verificación final

- [x] 6.1 Ejecutar `go test ./...`, `go vet ./...` y `gofmt -l .`; verificar salida sin errores ni archivos pendientes.
- [x] 6.2 Ejecutar compilación cruzada Windows `GOOS=windows GOARCH=amd64 go build ./...` y `GOOS=windows GOARCH=arm64 go build ./...`; verificar sin errores.
- [x] 6.3 Ejecutar `openspec validate fix-windows-scanner-findings --strict` y `git diff --check`; verificar sin errores.
- [x] 6.4 Revisar `git diff --stat`: solo `internal/`, tests, `docs/escaner.md` y artefactos del change; verificar ausencia de `.gitlab-ci.yml`, migraciones y cambios de push v3.

## Workflow follow-up

- Abrir MR con este change y, tras merge, repetir la aceptación del change `add-windows-vm-acceptance` con un binario construido desde el commit corregido.
- Actualizar la evidencia `docs/done/2026-12-24-c10-vm-windows.md` o crear una corrida nueva y archivar `add-windows-vm-acceptance` cuando todos los criterios pasen.
- Archivar este change con `/opsx-archive` después del MR.
