# Tasks: reemplazar Trivy por detección nativa

## 1. Artefactos y documentación (Fase 0)

- [x] 1.1 Crear el change de OpenSpec con proposal, design, tasks y deltas de
  `vuln-detection`, `distro-discovery`, `local-inventory` e `inventory-tui`.
  Verificación: `openspec validate remove-trivy-native-detection --strict`.
- [x] 1.2 Escribir `docs/resumen.md` con el resumen funcional del proyecto:
  binarios, API, panel, escáner, fuentes, persistencia, seguridad y límites.
  Verificación: el archivo existe y enlaza a README, ROADMAP y docs de demo.
- [x] 1.3 Actualizar `README.md`: intro, requisitos, configuración, ejecución,
  detección nativa, estructura, límites y problemas comunes. Verificación: no
  quedan menciones operativas a Trivy, `install-trivy.sh` ni `TRIVY_CACHE_DIR`.
- [x] 1.4 Sincronizar `docs/demo/README.md`, `docs/demo/GUION.md`,
  `docs/wazuh.md`, `ROADMAP.md` y `TODO.md`. Verificación: `grep -ri trivy`
  solo deja referencias históricas explicadas, sin instrucciones vigentes.
- [x] 1.5 Revisar que la documentación describa el estado objetivo del change
  sin tocar código. Verificación: `git diff --stat` solo lista `docs/`,
  `README.md`, `ROADMAP.md`, `TODO.md` y `openspec/`.

## 2. Núcleo OSV (Debian/Ubuntu)

- [x] 2.1 Agregar el parser de OSV con un fixture recortado de Debian.
  Rojo: `go test ./internal/detect -run TestParseOSV` falla porque no existe.
  Verde: el test pasa y verifica CVE, `upstream`, `urgency`, `fixed` y `details`.
- [x] 2.2 Implementar la selección de ecosistema desde `/etc/os-release`
  (`Debian:13`, `Ubuntu:24.04`, derivadas por `UBUNTU_CODENAME`).
  Rojo: `go test ./internal/discovery -run TestRelease` falla.
  Verde: Debian, Ubuntu, Mint y release desconocida quedan cubiertos.
- [x] 2.3 Implementar el cliente OSV con HTTP inyectable y timeout.
  Rojo: `go test ./internal/detect -run TestOSVClient` falla.
  Verde: URL, body, error HTTP y JSON inválido quedan cubiertos.
- [x] 2.4 Implementar caché diario por `osv:<eco>:<paquete>:<versión>`.
  Rojo: `go test ./internal/detect -run TestOSVCache` falla.
  Verde: cache hit, caché vencido sin red y sin caché (aviso, sin cero) pasan.
- [x] 2.5 Construir `catalog.Store` desde OSV y resolver producto con el
  mapping. Rojo: `go test ./internal/detect -run TestOSVStore` falla.
  Verde: agrupación por producto/CVE, severidad y `fixed_version` pasan.

## 3. Núcleo Arch

- [x] 3.1 Implementar el parser de `issues/all.json`.
  Rojo: `go test ./internal/detect -run TestParseArch` falla.
  Verde: grupos, `packages`, `issues`, `affected`, `fixed` y severidad pasan.
- [x] 3.2 Implementar `vercmp` de ALPM en Go.
  Rojo: `go test ./internal/detect -run TestVercmp` falla.
  Verde: tabla con epoch, pkgrel, `alpha`/`beta`/`rc`, `~`, separadores y
  versiones mixtas pasa.
- [x] 3.3 Implementar la consulta y el caché `arch-asa:all` con TTL diario.
  Rojo: `go test ./internal/detect -run TestArchCache` falla.
  Verde: descarga, caché, sin red y sin caché (aviso, sin cero) pasan.
- [x] 3.4 Construir `catalog.Store` desde el tracker de Arch.
  Rojo: `go test ./internal/detect -run TestArchStore` falla.
  Verde: un CVE por issue, severidad del grupo y versión que corrige pasan.

## 4. Wiring con el inventario

- [x] 4.1 Exponer en `discovery.Service` el paquete fuente que resolvió la
  versión y la release de la distro. Rojo:
  `go test ./internal/discovery -run TestServiceSource` falla.
  Verde: Debian/Arch y `inventory --json` conservan el contrato.
- [x] 4.2 Reemplazar `inventory.loadDetect` por `loadNative` y eliminar el
  `Scanner` de Trivy de `inventory.Options`. Rojo:
  `go test ./internal/inventory -run TestLoadNative` falla.
  Verde: Debian/Arch con fuentes falsas producen conteos y fuentes `osv`/
  `arch-asa`.
- [x] 4.3 Mantener el fallback al catálogo JSON en Debian y el `--catalog`
  explícito. Rojo: `go test ./internal/inventory -run TestFallbackCatalog`
  falla. Verde: fallback con aviso, Arch sin catálogo implícito y `--catalog`
  marcado como externo pasan.
- [x] 4.4 Renombrar `SourceTrivy`/`CacheTrivy` y actualizar fixtures de
  alert/watch/ingest/handlers. Rojo: `go test ./...` falla por nombres
  `trivy`. Verde: `go test ./...` pasa con `osv`/`arch-asa`.

## 5. Contenedores

- [x] 5.1 Agregar la inspección de contenedores con `podman exec` para
  `/etc/os-release` y paquetes. Rojo:
  `go test ./internal/detect -run TestContainerScan` falla.
  Verde: Debian y Arch producen hallazgos; salida inválida degrada con aviso.
- [x] 5.2 Cubrir la familia no soportada (RPM/Oracle Linux).
  Rojo: `go test ./internal/detect -run TestContainerUnsupported` falla.
  Verde: `mysql:8` queda en `—` con aviso y no en `0`.
- [x] 5.3 Integrar los contenedores en `inventory.Load`.
  Rojo: `go test ./internal/inventory -run TestContainersNative` falla.
  Verde: el contenedor mapeado recibe conteos solo si su familia es soportada.

## 6. Eliminación y limpieza

- [x] 6.1 Borrar `internal/detect/scanner.go`, `scripts/install-trivy.sh` y
  `demo/trivy-rootfs.json`/`demo/trivy-image-mysql8.json`.
  Verificación: `git grep -n -i trivy -- ':!docs/done'` no encuentra código ni
  instrucciones vigentes.
- [x] 6.2 Reemplazar los fixtures de Trivy por fixtures de OSV y Arch.
  Verificación: `go test ./internal/detect -count=1` pasa sin leer `demo/trivy*`.
- [x] 6.3 Actualizar `docs/wazuh.md` y `README.md` con `sources[].name` nuevo.
  Verificación: los ejemplos usan `osv`/`arch-asa` y no `trivy`.

## 7. Verificación final

- [x] 7.1 Ejecutar `go test ./... -count=1`, `go vet ./...`,
  `git ls-files -z '*.go' | xargs -0 gofmt -l` y
  `go build ./cmd/tui ./cmd/server`.
- [x] 7.2 Ejecutar `GOOS=windows GOARCH=amd64 go build ./...` y
  `GOOS=windows GOARCH=arm64 go build ./...`.
- [x] 7.3 Smoke determinista: `go run ./cmd/tui inventory --fixtures --json`
  no cambia respecto del catálogo actual.
- [x] 7.4 Smoke real: `inventory` en Debian/Ubuntu consulta OSV y en Arch el
  tracker; sin red usa el caché con aviso; sin caché los conteos quedan en `—`.
- [x] 7.5 Ejecutar `openspec validate remove-trivy-native-detection --strict`
  y `git diff --check`.

## Workflow follow-up

- Un solo MR para este change. No mezclar el reemplazo de Trivy con F4, F5 ni
  con la aceptación de C10.
- Archivar con `/opsx-archive` después de la validación y del MR.
- Si aparece una fuente RPM/Oracle Linux, planificarla en un change aparte.
