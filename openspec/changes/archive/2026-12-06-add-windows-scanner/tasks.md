# Tasks: escáner nativo en Windows

## 1. Plataforma y selección

- [x] 1.1 Escribir `TestDetectWindowsPorGOOS`,
  `TestDetectWindowsPorOverride` y `TestDetectWindowsSinFixturesFalla` (rojo).
  Verificación: `go test ./internal/discovery -run 'TestDetectWindows'` falla
  por ausencia de la familia `windows`.
- [x] 1.2 Implementar `FamilyWindows`, `DistroWindows`, `SourceGOOS`,
  `DetectOptions.GOOS` y el orden override → GOOS → os-release → probe;
  actualizar `resolveDistro` de `cmd/tui`. Verificación:
  `go test ./internal/discovery ./cmd/tui -run 'TestDetect|TestResolveDistro'`.
- [x] 1.3 Escribir `TestDiscoverWindowsRealFueraDeWindowsFalla` (rojo) y el
  stub no-Windows con `ErrWindowsOnly`; comprobar el mensaje accionable.
  Verificación: `go test ./internal/discovery -run 'TestDiscoverWindowsReal'`.

## 2. Mapping y modelo Windows

- [x] 2.1 Escribir `TestMappingWindowsService`, `TestMappingWindowsExecutable`
  y `TestMappingWindowsSoftware` (rojo). Implementar `WindowsHints` e índices
  `ProductByWindowsService/Executable/Software`. Verificación:
  `go test ./internal/discovery -run 'TestMappingWindows'`.
- [x] 2.2 Agregar a `demo/mapping.json` el producto `windows` con CPE y los
  bloques Windows de `openssh`/`apache2`; escribir `TestWindowsMappingDemo`
  (rojo → verde). Verificación: `go test ./internal/discovery -run
  'TestWindowsMappingDemo'` y `jq empty demo/mapping.json`.
- [x] 2.3 Escribir `TestDiscoverWindowsConstruyeInventario`,
  `TestWindowsOSExpuesto`, `TestWindowsOSLoopback`,
  `TestWindowsServicioSinMapping` y `TestWindowsPuertosPorPID` (rojo).
  Verificación: `go test ./internal/discovery -run 'TestDiscoverWindows|TestWindows'`.
- [x] 2.4 Implementar `WindowsData`, `KindWindowsHost`,
  `KindWindowsService`, `DiscoverWindowsWith`, resolución de versión por
  software/InstallLocation, puerto del host y warnings. Verificación:
  `go test ./internal/discovery`.
- [x] 2.5 Escribir `TestOutputWindows` y
  `TestContratoInventoryWindows` en `internal/ingest` (rojo → verde);
  comprobar `distro=windows`, `package_backend=registry`,
  `package_source=goos|fixtures`, `kind` nuevos y `contract_version=1`.
  Verificación: `go test ./internal/inventory ./internal/ingest -run
  'TestOutputWindows|TestContratoInventoryWindows'`.

## 3. Colectores nativos Windows

- [x] 3.1 Escribir `TestParseWindowsImagePath` con comillas, argumentos y
  variables de entorno (rojo → verde). Implementar el parser puro compartido.
  Verificación: `go test ./internal/discovery -run 'TestParseWindowsImagePath'`.
- [x] 3.2 Escribir `TestWindowsServicesFromSCM` con entradas de
  `EnumServicesStatusEx` (drivers, detenidos, running) (rojo → verde).
  Implementar la conversión y la llamada nativa detrás de `//go:build windows`.
  Verificación: `go test ./internal/discovery -run 'TestWindowsServicesFromSCM'`
  y `GOOS=windows go build ./internal/discovery`.
- [x] 3.3 Escribir `TestWindowsSoftwareFromRegistry` con valores de 64 bits,
  `WOW6432Node`, `SystemComponent`, `KB` y duplicados (rojo → verde).
  Implementar la conversión y el lector de registro build-tagged. Verificación:
  `go test ./internal/discovery -run 'TestWindowsSoftwareFromRegistry'` y
  `GOOS=windows go build ./internal/discovery`.
- [x] 3.4 Escribir `TestWindowsListenersFromTCPTable` con IPv4/IPv6,
  `0.0.0.0`, loopback, IP de LAN, duplicados y PID (rojo → verde). Implementar
  la conversión y `GetExtendedTcpTable` build-tagged. Verificación:
  `go test ./internal/discovery -run 'TestWindowsListenersFromTCPTable'` y
  `GOOS=windows go build ./internal/discovery`.
- [x] 3.5 Escribir `TestWindowsListenerOwner` con PID de servicio, PID de
  proceso sin servicio y PID inaccesible (rojo → verde). Implementar el mapa
  PID→servicio y el fallback `QueryFullProcessImageName`. Verificación:
  `go test ./internal/discovery -run 'TestWindowsListenerOwner'`.
- [x] 3.6 Escribir `TestWindowsCollectorDegradaSinPermisos` con SCM/registro
  denegados (rojo → verde). Implementar warnings y continuación sin abortar.
  Verificación: `go test ./internal/discovery -run
  'TestWindowsCollectorDegrada'`.
- [x] 3.7 Implementar `collectWindows` build-tagged y su stub no-Windows; correr
  `GOOS=windows GOARCH=amd64 go build ./...`, `GOOS=windows GOARCH=arm64 go
  build ./...` y `GOOS=windows go vet ./...`.

## 4. Detección MSRC

- [x] 4.1 Escribir `TestMSRCFixtureParse`, `TestMSRCPaginacion` y
  `TestMSRCJSONInvalido` (rojo → verde). Implementar `internal/msrc` con
  `vulnerability`, `affectedProduct`, `@odata.nextLink` y errores explícitos.
  Verificación: `go test ./internal/msrc -run 'TestMSRC'`.
- [x] 4.2 Escribir `TestWindowsBuildCompare` (menor, igual, mayor, múltiples
  filas) y `TestWindowsProductLine` (10 22H2, 11 24H2, Server 2022/2025,
  arquitectura, desconocida) (rojo → verde). Implementar comparación numérica y
  derivación. Verificación: `go test ./internal/msrc -run
  'TestWindowsBuild|TestWindowsProductLine'`.
- [x] 4.3 Escribir `TestMSRCCacheTTL`, `TestMSRCOfflineUsaCache` y
  `TestMSRCSinCacheFalla` (rojo → verde). Implementar caché diario, gzip y
  fecha de fuente. Verificación: `go test ./internal/msrc -run 'TestMSRC'`.
- [x] 4.4 Escribir `TestMSRCCatalogCounts`, `TestMSRCCatalogByProducts` y
  `TestMSRCCatalogFuente` (rojo → verde). Implementar `catalog.Store`, conteo
  por CVE única, `ByProducts` solo `afecta`, severidad, resumen, KB/build y
  snapshot. Verificación: `go test ./internal/msrc -run 'TestMSRCCatalog'`.
- [x] 4.5 Escribir `TestWindowsUsaMSRC`, `TestWindowsNoUsaTrivy`,
  `TestWindowsSinMSRCNoCargaDebian` y `TestWindowsCatalogoExplicito` (rojo).
  Implementar `loadMSRC` y la rama Windows en `inventory.Load`. Verificación:
  `go test ./internal/inventory -run 'TestWindows'`.
- [x] 4.6 Escribir `TestEnrichConservaFuentesAnteriores` (rojo → verde) y
  corregir `enrich` para agregar fuentes en vez de reemplazarlas. Verificación:
  `go test ./internal/inventory -run 'TestEnrichConservaFuentes'`.

## 5. Exposición Windows

- [x] 5.1 Escribir `TestParseSecurityLog4624` con usuarios, cuentas de máquina,
  `SYSTEM` y eventos desordenados (rojo → verde). Implementar el parser puro.
  Verificación: `go test ./internal/exposure -run 'TestParseSecurityLog4624'`.
- [x] 5.2 Escribir `TestWindowsSSHKeys` con `ProfileList`, perfil de usuario,
  ausencia y clave ilegible (rojo → verde). Implementar el cálculo de rutas y
  conteo de llaves. Verificación: `go test ./internal/exposure -run
  'TestWindowsSSHKeys'`.
- [x] 5.3 Escribir `TestReviewSSHPreservaLinux` y
  `TestReviewSSHWindowsIncompleto` (rojo → verde). Extraer
  `AccessSource`, inyectarlo en `Options` y conservar `lastlog`/`lastlog2`/
  `wtmp` en Linux. Verificación: `go test ./internal/exposure -run
  'TestReviewSSH'`.
- [x] 5.4 Implementar los lectores nativos de llaves y `wevtutil` (selección
  por `runtime.GOOS` en `exposure.go`); verificado
  `GOOS=windows go build ./internal/exposure`, `go vet` y `gofmt`. La prueba
  en la VM Windows con y sin administrador (evidencia de salida) se cubre en
  8.5.

## 6. TUI y almacenamiento

- [x] 6.1 Escribir `TestPackageLabelWindows` y
  `TestPackageLabelFixturesWindows` (rojo → verde); ajustar `packageLabel` si
  hace falta. Verificación: `go test ./internal/tui -run 'TestPackageLabel'`.
- [x] 6.2 Escribir `TestDetalleServicioWindows` y
  `TestDetalleHostWindows` (rojo → verde); mostrar `Servicio`/`Host` y la fuente
  `msrc`, y actualizar el golden afectado. Verificación:
  `go test ./internal/tui -run 'TestDetalle.*Windows|TestGolden'`.
- [x] 6.3 Escribir `TestBannerMSRCNoDisponible` (rojo → verde); reutilizar el
  banner de warnings para la fuente MSRC y la revisión incompleta. Verificación:
  `go test ./internal/tui -run 'TestBannerMSRC'`.
- [x] 6.4 Escribir `TestDefaultPathWindows` y
  `TestDefaultPathLinuxConservaXDG` (rojo → verde). Partir `DefaultPath` en
  función pura + wrapper y usar `%LocalAppData%` en Windows. Verificación:
  `go test ./internal/store -run 'TestDefaultPath'` y
  `GOOS=windows go build ./internal/store`.

## 7. Fixtures y demo

- [x] 7.1 Crear `demo/windows-fixtures.json` y `demo/msrc-fixtures.json` con
  host Windows 11 24H2, OpenSSH, un listener en `todas`, un CVE afectado y uno
  no afectado. Verificación: `jq empty` sobre ambos archivos.
- [x] 7.2 Escribir `TestInventoryWindowsFixturesDeterminista` (rojo → verde):
  `--fixtures --distro=windows` en Linux no ejecuta comandos ni red y produce
  `distro=windows`, `package_source=fixtures`. Implementar el selector y loader
  de fixtures. Verificación: `go test ./internal/inventory -run
  'TestInventoryWindowsFixtures'`.
- [x] 7.3 Agregar CVEs Windows a `demo/kev.json` y `demo/epss.csv`; escribir
  `TestDemoWindowsPriorizaCVE` (rojo → verde) y comprobar que el golden Linux
  no cambia. Verificación: `go test ./internal/inventory ./internal/tui -run
  'TestDemoWindowsPriorizaCVE|TestGolden'`.
- [x] 7.4 Agregar el golden Windows 100x30 y
  `TestGoldenWindows100x30` (rojo → verde). Verificación:
  `go test ./internal/tui -run 'TestGoldenWindows100x30'`.
- [x] 7.5 Ejecutar `inventory --fixtures --distro=windows --json`, validar el
  JSON con `jq` y pasarlo por `ingest.Decode`; verificar que el contrato y los
  `kind` nuevos son aceptados. Verificación: comando y test de contrato.

## 8. Documentación, CI e integración

- [x] 8.1 Documentar en `README.md` el build/run en Windows (`tui.exe`),
  `--distro=windows`, permisos, MSRC (online/caché), límites de software y la
  demo con fixtures. Verificación: seguir los comandos documentados desde cero.
- [x] 8.2 Actualizar `ROADMAP.md` y `TODO.md` con la fase Windows, su estado y
  el fuera de alcance; verificar enlaces y que el pendiente quede accionable.
- [x] 8.3 Agregar a `.gitlab-ci.yml` un job de compilación cruzada Windows
  amd64/arm64 (`go build` y `go vet`). Verificación: YAML válido y pipeline
  verde.
- [x] 8.4 Verificación final: `go test ./... -race -count=1`, `go vet ./...`,
  `gofmt -l cmd internal`, `GOOS=windows GOARCH=amd64 go build ./...`,
  `GOOS=windows GOARCH=arm64 go build ./...`, `GOOS=windows go vet ./...` y
  `openspec validate add-windows-scanner --strict`.
- [x] 8.5 Aceptación manual en VM Windows 11 amd64: ejecutar `inventory --json`,
  la TUI, `--fixtures --distro=windows`, `triage` y dos escaneos para el diff;
  repetir una corrida sin administrador. Guardar comandos y salida como
  evidencia. Evidencia:
  `docs/done/2026-12-29-c10-vm-windows.md` (primera corrida en
  `docs/done/2026-12-24-c10-vm-windows.md`).

## Workflow follow-up

- Sincronizar specs y archivar con `/opsx-archive` después de la validación y
  del MR.
- Verificar las specs principales después de archivar.
