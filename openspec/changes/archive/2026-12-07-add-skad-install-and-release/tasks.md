# Tasks: instalación con un solo `skad` y matriz de release

## 1. CLI único

- [x] 1.1 Agregar `parseCommand(args []string) (string, []string)` con los alias
  `--run`, `--demo`, `--inventory`, `--watch`, `--triage`, `-h`/`--help` y
  `--version`. Rojo: `go test ./cmd/tui -run TestParseCommand` falla porque la
  función no existe. Verde: la tabla cubre alias, subcomandos, flags sueltos y
  comando desconocido. Verificación: `go test ./cmd/tui -run TestParseCommand`.
- [x] 1.2 Implementar el comando `demo` sin duplicar la TUI. Rojo:
  `go test ./cmd/tui -run TestDemoArgs` falla porque falta el helper que
  antepone `--fixtures`. Verde: `demo` y `--demo` producen los mismos argumentos
  y respetan los flags extra. Verificación: mismo comando.
- [x] 1.3 Agregar `var version = "dev"` y `skad --version`. Rojo:
  `go test ./cmd/tui -run TestVersionLine` falla. Verde: sin `-ldflags` informa
  `dev` y con `-X main.version=0.0.1` informa `0.0.1`. Verificación:
  `go build -o /tmp/opencode/skad -ldflags "-X main.version=0.0.1" ./cmd/tui` y
  `/tmp/opencode/skad --version`.
- [x] 1.4 Renombrar `scripts/skad` a `scripts/run` y dejarlo solo con `go run`,
  derivando `server`/`--server` a `cmd/server`. Rojo:
  `bash -n scripts/run` falla porque no existe. Verde: `bash -n` limpio y
  `./scripts/run inventory --fixtures --json` conserva `reviewed=576`.
- [x] 1.5 Crear `scripts/install` que compile `skad` y `skad-server` en
  `[directorio]` → `SKAD_BIN_DIR` → `~/.local/bin`, con `--force` para pisar un
  archivo ajeno. Rojo: `bash -n scripts/install` falla. Verde: instalación en
  `HOME` temporal dos veces, conflicto sin `--force` (código 1) y con `--force`
  (código 0). Evidencia: salida de los cuatro comandos.
- [x] 1.6 Renombrar `deploy/systemd/tui-watch.service` a
  `skad-watch.service` con `ExecStart=/usr/local/bin/skad watch` y agregar
  `dist/` a `.gitignore`. Verificación: `grep -n "ExecStart" deploy/systemd/*.service`
  y `git check-ignore -v dist/`.

## 2. Mapping embebido

- [x] 2.1 Agregar `internal/inventory/mapping.default.json` (copia de
  `demo/mapping.json`) y el test `TestEmbeddedMappingIgualAlDemo`. Rojo: el test
  falla porque el archivo embebido no existe. Verde: los bytes coinciden.
  Verificación: `go test ./internal/inventory -run TestEmbeddedMappingIgualAlDemo`.
- [x] 2.2 Implementar el fallback en `inventory.Load`. Rojo:
  `go test ./internal/inventory -run TestLoadSinMappingEnDisco` falla porque sin
  `demo/mapping.json` el inventario no se resuelve. Verde: `t.Chdir` a un
  directorio vacío y el inventario sale con los productos mapeados. Verificación:
  mismo comando.
- [x] 2.3 Separar `ParseMapping(raw []byte, source string)` de
  `LoadMapping(path)` en `internal/discovery/mapping.go`. Rojo:
  `go test ./internal/discovery` falla porque la función no existe. Verde: los
  tests de mapping existentes pasan sin cambios. Verificación:
  `go test ./internal/discovery`.
- [x] 2.4 Verificar el binario fuera del repo. Rojo: `skad inventory --json`
  desde `/tmp` vacío falla antes de 2.2 porque el mapping por defecto no
  existe. Verde: los productos mapeados salen con el mapping embebido.
  `--fixtures` necesita `demo/` y no se verifica fuera del repo. Evidencia:
  salida de ambos comandos.

## 3. Matriz de release

- [x] 3.1 Agregar el stage `release` en `.gitlab-ci.yml` con `rules` de tag
  `^v\d+\.\d+\.\d+$`, la matriz linux/amd64, linux/arm64 y windows/amd64,
  `CGO_ENABLED=0`, `-trimpath`, `-ldflags "-s -w -X main.version=$VERSION"`,
  `.tar.gz`/`.zip` con `skad`, `skad-server` y `README.md`, y `SHA256SUMS`.
  Verificación: `python3 -c "import yaml,sys;yaml.safe_load(open('.gitlab-ci.yml'))"`
  y revisión del job con `grep -n "release:" -A 40 .gitlab-ci.yml`.
- [x] 3.2 Agregar `bash -n scripts/run && bash -n scripts/install` al job `checks`.
  Verificación: `bash -n` de ambos scripts en local.
- [x] 3.3 Probar el empaquetado en local antes del tag: construir los tres
  targets en `/tmp/opencode/dist`, empaquetar, descomprimir linux/amd64 en un
  directorio vacío y correr `./skad --version`, `./skad triage --json --db ...`
  y `./skad inventory --json --db ...`. Evidencia: salidas y `sha256sum -c`.
- [x] 3.4 Empujar el tag `v0.0.1` después del merge y verificar el pipeline.
  Evidencia: URL del pipeline y lista de artefactos (3 paquetes y
  `SHA256SUMS`). Sin tag no se marca.

## 4. Documentación

- [x] 4.1 Agregar «Instalación» al README antes de «Arranque rápido»
  (Windows experimental, Linux, `PATH`) y separar `skad` instalado de
  `./scripts/run` en la sección del lanzador. Verificación:
  `sed -n '/## Instalación/,/## Arranque rápido/p' README.md`.
- [x] 4.2 Actualizar `docs/tutorial-skad.md`: Paso 0 con `./scripts/install`,
  recuadro de desarrollo con `./scripts/run` y `skad --version`. Verificación:
  lectura del Paso 0.
- [x] 4.3 Actualizar `docs/resumen.md`, la estructura del README y `TODO.md`
  (renombre de la unidad y de los scripts). Verificación:
  `grep -rn "scripts/skad\|scripts/dev\|tui watch" --include='*.md' .` no deja
  referencias vigentes fuera del historial y los cambios archivados.

## 5. Cierre

- [x] 5.1 `go test ./... -count=1`, `go vet ./...`, `gofmt -l .`,
  `bash -n scripts/run && bash -n scripts/install`, `git diff --check`.
- [x] 5.2 `openspec validate add-skad-install-and-release --strict`.
- [x] 5.3 Un solo MR; el tag y el release se hacen después del merge. No
  archivar el change hasta que el pipeline del tag esté verde.
