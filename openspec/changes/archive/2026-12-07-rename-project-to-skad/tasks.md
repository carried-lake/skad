# Tasks

> Rename sin comportamiento nuevo: donde no existe un test que pueda fallar
> primero (module path, systemd, docs), la verificación es el comando indicado.
> Excepción al ciclo TDD declarada según `AGENTS.md`.

## 1. Preparación y module path

- [x] 1.1 Crear la rama `Refactor/rename-project-to-skad`; verificar con `git branch --show-current`.
- [x] 1.2 Reemplazar `github.com/fabian/api-noticias-y-cves` por `github.com/fabian/skad` en `go.mod` y en todos los `.go`; verificar que `grep -rn "github.com/fabian/api-noticias-y-cves" --include="*.go" --include="go.mod" .` no devuelva nada.
- [x] 1.3 Compilar con el module path nuevo; verificar con `go build ./...` y `go test ./... -count=1`.

## 2. Ruta de datos y User-Agent

- [x] 2.1 Cambiar `internal/store/defaultpath_test.go` para esperar `.../skad/scans.db` y ejecutar `go test ./internal/store -run TestDefaultPath` para ver el rojo.
- [x] 2.2 Actualizar `defaultPath` a `skad` y agregar test de fallback a la ruta vieja; verificar en verde con `go test ./internal/store -run TestDefaultPath` y `go test ./internal/store -count=1`.
- [x] 2.3 Cambiar el `User-Agent` de `internal/news/news.go` a `skad (demo)`; verificar con `grep -n "User-Agent" internal/news/news.go` y `go test ./internal/news -count=1`.
- [x] 2.4 Actualizar las rutas `scans.db` en `README.md` y `docs/`; verificar con `grep -rn "api-noticias-y-cves/scans.db" README.md docs/` sin resultados.

## 3. Despliegue

- [x] 3.1 Cambiar `deploy/systemd/skad-watch.service` a `/opt/skad`, `/etc/skad`, `/var/lib/skad` y `StateDirectory=skad`; verificar con `grep -n "api-noticias-y-cves" deploy/systemd/skad-watch.service` sin resultados y `systemd-analyze verify deploy/systemd/skad-watch.service` (si está disponible).
- [x] 3.2 Documentar en el `README.md` el movimiento manual de `/var/lib/api-noticias-y-cves` a `/var/lib/skad` al reinstalar la unidad; verificar que la sección de despliegue mencione ambas rutas.

## 4. Documentación y Engram

- [x] 4.1 Actualizar títulos y menciones al repositorio en `README.md`, `DESIGN.md`, `ROADMAP.md`, `TODO.md` y `docs/`; verificar con `grep -rn "api-noticias-y-cves" README.md DESIGN.md ROADMAP.md TODO.md docs/ | grep -v "docs/done/"` sin resultados.
- [x] 4.2 Cambiar `.engram/config.json` a `{"project_name": "skad"}`; verificar con `python3 -m json.tool .engram/config.json` y que el valor sea `skad`.

## 5. Remoto y carpeta local

- [x] 5.1 Renombrar el proyecto en GitLab a `Carried3199/skad` con `glab api`; verificar con `glab api projects/Carried3199%2Fskad --jq .path_with_namespace`.
- [x] 5.2 Actualizar el remote local a `git@gitlab.com:Carried3199/skad.git`; verificar con `git remote -v` y `git fetch --dry-run`.
- [x] 5.3 Renombrar la carpeta local a `skad` y mover la sesión al nuevo directorio; verificar con `pwd`.

## 6. Verificación de integración

- [x] 6.1 Ejecutar `go test ./... -count=1`, `go vet ./...` y `gofmt -l` sobre los archivos versionados; todo debe quedar verde y sin archivos listados.
- [x] 6.2 Ejecutar `CGO_ENABLED=0 go build ./...` y `GOOS=windows GOARCH=amd64 go build ./...`; ambos deben compilar.
- [x] 6.3 Ejecutar `openspec validate rename-project-to-skad` y confirmar que no quedan referencias al nombre viejo fuera de `openspec/changes/archive/`, `docs/done/` y `DESIGN.md.review.fwrwrg/`.

## Workflow follow-up

- Revisar el diff completo antes de commitear; el commit lo hace el humano.
- Archivar el change después del MR, cuando la validación esté completa.
