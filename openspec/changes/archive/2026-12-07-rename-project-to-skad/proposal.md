# Proposal: renombrar el proyecto a `skad`

## Why

El producto ya se llama `skad` en todos los binarios, variables de entorno
(`SKAD_*`), el instalador, el tutorial y la unidad systemd, pero el repositorio,
el module path de Go, el directorio de datos y la documentación principal siguen
usando `api-noticias-y-cves`. Esa mezcla obliga a explicar dos nombres para el
mismo proyecto y hace que las rutas de despliegue no coincidan con el nombre que
ve el usuario.

## What Changes

- Renombrar el proyecto de GitLab de `Carried3199/api-noticias-y-cves` a
  `Carried3199/skad` y actualizar el remote local. GitLab redirige la URL vieja.
- Cambiar el module path de `github.com/fabian/api-noticias-y-cves` a
  `github.com/fabian/skad` en `go.mod` y en todos los imports de `cmd/` e
  `internal/`.
- Mover el historial local por defecto de `.../api-noticias-y-cves/scans.db` a
  `.../skad/scans.db`, con fallback a la ruta vieja (lectura/escritura) cuando
  el archivo nuevo todavía no existe (no se pierde historial).
- Actualizar el `User-Agent` del cargador de alertas CSIRT
  (`internal/news`), las rutas de
  `deploy/systemd/skad-watch.service`, `.engram/config.json` y el nombre del
  directorio local del repo.
- Actualizar títulos, rutas de datos y menciones al repositorio en `README.md`,
  `DESIGN.md`, `ROADMAP.md`, `TODO.md` y `docs/`.

## Fuera de alcance

- No se renombra el dominio `noticias`: el agregador de Hacker News sigue
  llamándose igual en paquetes, endpoints, tablas y migraciones.
- No se reescribe el historial de git ni los changes archivados de
  `openspec/changes/archive/` (son registro histórico).
- No se renombra `DESIGN.md.review.fwrwrg/` (directorio de una revisión previa).
- No se cambian variables `SKAD_*`, nombres de binarios ni el contrato HTTP.

## Capabilities

### New Capabilities

Ninguna.

### Modified Capabilities

Ninguna: el rename no cambia comportamiento observable salvo la ubicación del
historial, que `release-packaging` ya describe como "directorio de datos del
sistema" sin fijar el nombre. El change declara `skip_specs: true`.

## Impact

- `go.mod` y ~70 archivos Go con imports del module path.
- `internal/store/store.go` y sus tests (`scans.db`).
- `internal/news/news.go` (`User-Agent`).
- `deploy/systemd/skad-watch.service`, `.engram/config.json`, `.gitlab-ci.yml`
  (sin cambios propios, solo verificación).
- `README.md`, `DESIGN.md`, `ROADMAP.md`, `TODO.md`, `docs/*.md`.
- Proyecto de GitLab y carpeta local del repositorio.
