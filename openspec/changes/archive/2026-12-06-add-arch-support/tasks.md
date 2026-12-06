# Tasks: descubrimiento nativo en distribuciones basadas en Arch

## 1. Detección de familia

- [x] 1.1 Escribir `TestParseOSRelease`, `TestDetectarFamiliaDebian`,
  `TestDetectarFamiliaArch`, `TestDetectarFamiliaDesconocida` y
  `TestDetectarFamiliaPorProbe` (rojo). Verificación:
  `go test ./internal/discovery -run 'TestParseOSRelease|TestDetectarFamilia'`.
- [x] 1.2 Implementar `internal/discovery/distro.go`: parseo de `ID`/`ID_LIKE`,
  override, probe de `dpkg-query`/`pacman` y selección de backend. Verificación:
  los tests anteriores y `go test ./internal/discovery`.
- [x] 1.3 Agregar `--distro=auto|debian|arch` y `DISTRO` a `inventory`, `tui` y
  `watch`; escribir `TestResolveDistroFlagGana` y
  `TestResolveDistroInvalido` (rojo → verde). Verificación:
  `go test ./cmd/tui -run 'TestResolveDistro'`.

## 2. Backend Arch con pacman

- [x] 2.1 Escribir `TestParsePacmanQ`, `TestParsePacmanQFormatoInvalido`,
  `TestParsePacmanQo`, `TestParsePacmanQoRutaDesconocida` y
  `TestParsePacmanQoConExitUno` (rojo). Verificación:
  `go test ./internal/discovery -run 'TestParsePacman'`.
- [x] 2.2 Implementar `internal/discovery/pacman.go` con `Packages` y `Owners`;
  una sola llamada a `pacman -Qo` por lote, tolerancia a exit 1 con salida
  válida y error explícito de formato. Verificación: los tests anteriores.
- [x] 2.3 Extraer la interfaz `PackageBackend` y mover el código actual de
  `dpkg` a su implementación; escribir `TestBackendDebianConservaSalida`
  (rojo → verde). Verificación:
  `go test ./internal/discovery -run 'TestBackend|TestParsePackage|TestDiscover'`.
- [x] 2.4 Integrar la selección en `Discover`; escribir
  `TestDiscoverArchResuelveServicios` y `TestDiscoverSinBackendDegrada` (rojo →
  verde). Verificación: `go test ./internal/discovery`.

## 3. Mapping Arch

- [x] 3.1 Agregar a `demo/mapping.json` los sources/units Arch de la tabla de
  `design.md`. Verificación:
  `go test ./internal/discovery -run TestMapping`.
- [x] 3.2 Escribir `TestArchApacheResuelveApache2`,
  `TestArchSSHResuelveOpenSSH`, `TestArchSambaResuelveSamba` y
  `TestArchUnidadSinMapping` (rojo → verde). Verificación:
  `go test ./internal/discovery -run TestArch`.

## 4. Fixtures deterministas

- [x] 4.1 Crear `demo/host-fixtures.json` con unidades, `systemctl show`,
  paquetes, dueños, sockets y contenedores del host Debian de demo. Verificación:
  el archivo valida con `python3 -m json.tool demo/host-fixtures.json`.
- [x] 4.2 Escribir `TestFixtureRunnerRespondeDescubrimiento` y
  `TestFixtureRunnerDelegaComandosExternos` (rojo → verde). Implementar
  `discovery.FixtureRunner` con fallback al `ExecRunner` para comandos que no
  son de descubrimiento. Verificación:
  `go test ./internal/discovery -run TestFixtureRunner`.
- [x] 4.3 Escribir `TestFixturesNoEjecutaComandosDelHost` en
  `internal/inventory`: con `Fixtures: true` y sin `Runner`, el inventario es
  el Debian de fixtures y `distro=debian`. Verificación:
  `go test ./internal/inventory -run TestFixtures`.
- [x] 4.4 Eliminar `scripts/demo-stubs` y simplificar `scripts/skad`:
  `--run` no agrega `--fixtures`; `--demo` solo lo pasa explícito. Verificación:
  `bash -n scripts/skad` y prueba manual de ambos comandos.

## 5. Catálogo según familia

- [x] 5.1 Escribir `TestArchSinTrivyNoCargaCatalogoDebian`,
  `TestDebianSinTrivyMantieneFallback` y
  `TestCatalogoExplicitoSeRespetaEnArch` (rojo). Verificación:
  `go test ./internal/inventory -run 'TestArch|TestDebian|TestCatalogo'`.
- [x] 5.2 Implementar la política en `loadDetect`/`loadCatalog`: fallback JSON
  solo en Debian, `--fixtures` y `--catalog` explícito; warning accionable en
  Arch. Verificación: los tests anteriores.
- [x] 5.3 Agregar `CatalogExplicit` a `inventory.Options` y marcarlo desde
  `cmd/tui` cuando el usuario pase `--catalog`. Verificación:
  `go test ./cmd/tui -run 'TestCatalog'`.

## 6. Observabilidad

- [x] 6.1 Escribir `TestOutputIncluyeDistroYBackend` y
  `TestOutputFixturesMarcaFixturesDebian` (rojo). Implementar `distro`,
  `package_backend` y `package_source` en `Inventory`/`Output`. Verificación:
  `go test ./internal/inventory -run 'TestOutput.*Distro|TestOutputFixtures'`.
- [x] 6.2 Escribir `TestCabeceraMuestraBackend` y actualizar el golden si
  corresponde. Implementar `arch/pacman`, `debian/dpkg` y `fixtures/debian` en
  la cabecera o detalle. Verificación:
  `go test ./internal/tui -run 'TestCabecera|TestGolden'`.

## 7. Verificación funcional en Arch

- [x] 7.1 Ejecutar en CachyOS `go run ./cmd/tui inventory --json` y comprobar
  `distro=arch`, `package_backend=pacman`, servicios reales, versiones y sin
  error de `dpkg-query`. Verificación: salida del comando en la evidencia.
- [x] 7.2 Ejecutar `skad --run` y comprobar que abre la TUI real sin aviso de
  stubs; ejecutar `skad --demo` y comprobar el host Debian de fixtures.
  Verificación: captura PTY o salida de `inventory --fixtures --json`.
- [x] 7.3 Ejecutar `skad --watch --once --fixtures` y confirmar que la demo no
  depende de stubs del `PATH`. Verificación: salida y log de `watch`.

## 8. Documentación y cierre

- [x] 8.1 Actualizar `README.md`, `docs/demo/README.md`, `TODO.md` y `ROADMAP.md`
  con soporte Arch, `--distro`/`DISTRO`, límites del catálogo y la demo
  determinista.
- [x] 8.2 Verificación final: `go test ./... -race -count=1`, `go vet ./...`,
  `go build ./cmd/...`, `gofmt -l cmd internal`, `bash -n scripts/skad` y
  `openspec validate add-arch-support --strict`.
- [x] 8.3 Archivar con `openspec archive add-arch-support -y` y comprobar las
  specs principales.
