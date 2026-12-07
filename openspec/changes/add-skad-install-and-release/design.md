# Design: instalación con un solo `skad` y matriz de release

## Contexto

Hoy conviven tres piezas: `cmd/tui` (CLI real), `cmd/server` (API y panel) y
`scripts/skad` (bash que traduce comandos y ejecuta `go run`). El binario no
entiende `--inventory`, y el script sí; el script se enlaza como `skad` en el
`PATH`, nombre que también tendría el binario. La instalación real depende de Go,
bash y el repo.

Restricciones del proyecto: Go 1.26, un módulo, sin CGO obligatorio (SQLite con
`modernc.org/sqlite`, Postgres con `pgx`), y CI en GitLab con `golang:1.26`.

## Decisiones

### D1: `skad` es el binario; el desarrollo usa `scripts/run`

- `cmd/tui` acepta subcomandos y alias con guion, así la documentación actual
  (`skad --inventory`) sigue siendo válida sin duplicar el mapa de comandos.
- `scripts/skad` desaparece. `scripts/run` solo hace `go run` y deriva
  `server`/`--server` a `cmd/server`. No traduce nada más.
- `scripts/install` compila y copia; no enlaza scripts.

Alternativa descartada: mantener `scripts/skad` y que detecte un binario
instalado. Conserva el nombre ambiguo y dos rutas de ejecución.

### D2: `install` vive en `scripts/install`, no en el binario

Un subcomando `install` dentro de `skad` obligaría al ejecutable a compilarse o
copiarse a sí mismo, algo que no funciona en el `.zip` de Windows y agrega una
acción de desarrollo a la superficie de usuario.

### D3: mapping embebido como último recurso

Orden de resolución: `--mapping` explícito → archivo por defecto
(`demo/mapping.json`) → mapping embebido con `go:embed`. Si el usuario pasó una
ruta explícita y falla, el error se propaga; el respaldo no enmascara errores de
configuración.

La copia embebida es `internal/inventory/mapping.default.json` y un test compara
sus bytes con `demo/mapping.json` para que no se desincronicen. El catálogo
(`demo/catalog.json`, 441 KB) NO se embebe: es dato de demo y de respaldo Debian,
no parte del binario.

Alternativa descartada: resolver el archivo junto al ejecutable. Obliga a
repartir un `mapping.json` al lado del binario en cada plataforma y rompe el
objetivo de «un archivo y listo» en Windows.

### D4: stage shell, no GoReleaser

La matriz son tres targets y dos binarios: un `for` en el job alcanza y no
requiere imagen extra, token ni archivo de configuración adicional. GoReleaser
queda para cuando existan paquetes nativos o changelog automático.

### D5: versión por tag manual

`var version = "dev"` en `cmd/tui`; el release inyecta `-X main.version=$VERSION`
desde `CI_COMMIT_TAG`. `scripts/install` usa
`git describe --tags --dirty`. Sin tag, `dev`. No se agrega archivo
`VERSION`.

### D6: Windows experimental

El binario compila y el CI corre `go vet` cruzado, pero la aceptación en hardware
real sigue abierta en C10 (sin suite ni VM). El release publica el `.zip` y el
README lo marca experimental; no bloquea linux/amd64.

## Cambios por archivo

| Archivo | Cambio |
| --- | --- |
| `cmd/tui/main.go` | `parseCommand`, `demo`, `--version`, `usage` con nombre `skad` |
| `cmd/tui/main_test.go` | tabla de `parseCommand` |
| `scripts/run` | nuevo: `go run ./cmd/tui`, `server` a `cmd/server` |
| `scripts/install` | nuevo: compila `skad` y `skad-server`, `[dir] [--force]` |
| `internal/discovery/mapping.go` | `ParseMapping(raw, source)`; `LoadMapping` delega |
| `internal/inventory/mapping.default.json` | copia embebida del mapping |
| `internal/inventory/embedded.go` | `//go:embed` del mapping |
| `internal/inventory/inventory.go` | fallback al mapping embebido |
| `deploy/systemd/skad-watch.service` | renombre y `ExecStart` con `skad` |
| `.gitignore` | `dist/` |
| `.gitlab-ci.yml` | stage `release`, `bash -n` en `checks` |

## Formato del release

```
dist/
  skad_0.0.1_linux_amd64.tar.gz      (skad, skad-server, README.md)
  skad_0.0.1_linux_arm64.tar.gz
  skad_0.0.1_windows_amd64.zip       (skad.exe, skad-server.exe, README.md)
  SHA256SUMS
```

Build: `CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath
-ldflags "-s -w -X main.version=$VERSION"`.

Smoke del job: descomprimir linux/amd64 en un directorio vacío, comprobar
`README.md`, listar el contenido del `.tar.gz` y ejecutar `skad --version` y
`skad triage --json --db ...`. El `.zip` de Windows se valida como PE amd64 (no
se ejecuta en el runner Linux). `skad inventory --json` sin `demo/` se verifica
en un host real y con `TestLoadSinMappingEnDisco`, porque el contenedor de CI no
tiene `systemctl`.

## Riesgos

- **Drift del mapping embebido**: test de igualdad contra `demo/mapping.json`.
- **Sobrescritura de binarios**: `scripts/install` exige `--force` si el destino
  no es de este proyecto.
- **Referencias obsoletas**: el renombre toca README, tutorial, `docs/resumen.md`,
  `TODO.md` y la unidad systemd; un grep en la aceptación lo verifica.
- **Ruido en CI**: el job de release solo corre con tag, no en MR ni en `main`.

## Verificación

Cada tarea de `tasks.md` arranca con el test o comando que falla antes del
cambio. Cierre con `go test ./... -count=1`, `go vet ./...`, `gofmt -l .`,
`bash -n scripts/run && bash -n scripts/install` y
`openspec validate add-skad-install-and-release --strict`.
