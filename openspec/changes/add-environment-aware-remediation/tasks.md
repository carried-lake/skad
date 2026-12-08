# Tasks

## 1. Detección del entorno de ejecución

- [x] 1.1 Crear `internal/runtimeenv/detect_test.go` con `TestDetect` para podman (`container=podman` y `/run/.containerenv`), docker (`/.dockerenv` y cgroup), host, Windows y entorno desconocido; debe fallar antes de implementar (`go test ./internal/runtimeenv -run TestDetect -count=1`).
- [x] 1.2 Crear `internal/runtimeenv/detect.go` con `Environment{Kind, Runtime}`, la interfaz `Sources` y `Detect`; pasar `go test ./internal/runtimeenv -run TestDetect -count=1`.
- [x] 1.3 Agregar `TestDetectFixturesFuerzaHost` (fuentes que simulan contenedor deben resolver `host` cuando se pide fixtures) y `ForceHost`; pasar `go test ./internal/runtimeenv -count=1`.

## 2. Planificador de remediación por entorno

- [x] 2.1 Extender `internal/remediation/remediation_test.go` con `TestContextoEntorno` (host Debian, contenedor podman, desconocido) y hacerlo fallar (`go test ./internal/remediation -run TestContextoEntorno -count=1`).
- [x] 2.2 Agregar `Env.Runtime`, `Target` y `Plan.Context` en `internal/remediation`, y actualizar `For`; pasar `go test ./internal/remediation -run TestContextoEntorno -count=1`.
- [x] 2.3 Agregar `TestExposicionWindows` (Telnet y servicio en todas las interfaces con `Get-NetTCPConnection`/`New-NetFirewallRule`, sin `ss`/`ufw`) y `TestSSHWindows`; implementar los planes Windows y pasar `go test ./internal/remediation -run 'TestExposicionWindows|TestSSHWindows' -count=1`.
- [x] 2.4 Agregar `TestCVEContenedor` (nombra contenedor e imagen, usa `podman`, no `apt`/`pacman`) y `TestCVEContenedorGenerico` (varios contenedores, sin nombre); implementar y pasar `go test ./internal/remediation -run 'TestCVEContenedor|TestCVEContenedorGenerico' -count=1`.
- [x] 2.5 Agregar `TestExposicionContenedor` (publicación de puertos y verificación dentro/fuera, sin `ufw`) y `TestSkadDentroDeContenedor` (sin `ufw`/`systemd`, apunta a imagen o despliegue); implementar y pasar `go test ./internal/remediation -run 'TestExposicionContenedor|TestSkadDentroDeContenedor' -count=1`.
- [x] 2.6 Agregar `TestProductoHostYContenedorPrefiereHost` (mismo producto en host y contenedor usa el plan de host) y `TestPlanDeterministaEntorno` (dos generaciones idénticas); implementar la resolución conservadora y pasar `go test ./internal/remediation -count=1`.

## 3. Integración en la TUI

- [x] 3.1 Agregar `TestEtiquetaEntorno` en `internal/tui` (host Debian, host Windows, fixtures y contenedor podman) y hacerlo fallar (`go test ./internal/tui -run TestEtiquetaEntorno -count=1`).
- [x] 3.2 Resolver el entorno en `Model` (detección real o forzada en fixtures) y componer la etiqueta con `packageLabel`; pasar `go test ./internal/tui -run TestEtiquetaEntorno -count=1`.
- [x] 3.3 Agregar `TestDetalleServicioContenedor` (el detalle marca `(contenedor)` y muestra nombre o imagen) y hacerlo fallar; implementar en `serviceLabel`/detalle y pasar `go test ./internal/tui -run TestDetalleServicioContenedor -count=1`.
- [x] 3.4 Agregar `TestSolucionMuestraContextoYEntorno` (línea `debian/dpkg · host`, comando Windows sin `ss`, CVE de contenedor con `podman` y sin `apt`) y hacerlo fallar; conectar `remediationTarget(candidate)` y `Plan.Context` al panel Solución; pasar `go test ./internal/tui -run 'TestSolucionMuestraContextoYEntorno|TestDetalleExposicionMuestraPasos|TestPanelSolucionSiempreVisible' -count=1`.
- [x] 3.5 Regenerar los goldens con `UPDATE_GOLDEN=1 go test ./internal/tui -run 'TestGolden' -count=1`, revisar que el único cambio sea la etiqueta `· host`, y pasar `go test ./internal/tui -count=1`.

## 4. Documentación

- [x] 4.1 Actualizar `docs/resumen.md` (secciones Solución y Triage) y `docs/tutorial-skad.md` con el distintivo de entorno, los planes por SO/contenedor y el límite de comandos de referencia; verificar con `rg -n "contenedor podman|· host" docs/resumen.md docs/tutorial-skad.md`.
- [x] 4.2 Confirmar que la ayuda de la TUI sigue limitada a atajos y no promete comandos ejecutables (`go run ./cmd/tui --help` y revisar `renderHelp`).

## 5. Verificación de integración

- [x] 5.1 Ejecutar `go test ./... -count=1` y corregir cualquier regresión.
- [x] 5.2 Ejecutar `go vet ./...` y `gofmt -l .` sin salida.
- [x] 5.3 Ejecutar `go run ./cmd/tui inventory --fixtures --json` y confirmar que el contrato JSON no incorpora campos de entorno.

## Workflow follow-up

- Archivar el change con `/opsx-archive` cuando la revisión del MR esté aprobada.
- Verificar el resultado archivado con `openspec validate --all`.
