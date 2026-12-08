# Design

## Context

Ver `proposal.md` — Why. El nombre `skad` ya está en binarios, flags, variables
`SKAD_*`, instalador, tutorial y systemd. Lo que falta es el identificador del
repositorio y las rutas que lo derivan:

- `go.mod` declara `module github.com/fabian/api-noticias-y-cves` y todos los
  paquetes de `cmd/` e `internal/` lo importan.
- `internal/store/store.go` fija `.../api-noticias-y-cves/scans.db` como ruta
  por defecto del historial.
- `.engram/config.json` fija el proyecto de memoria como
  `api-noticias-y-cves`.
- `deploy/systemd/skad-watch.service` usa `/opt`, `/etc` y `/var/lib` con el
  nombre viejo.
- El remoto es `git@gitlab.com:Carried3199/api-noticias-y-cves.git`.

## Goals / Non-Goals

**Goals:**

- Un solo nombre (`skad`) para repositorio, module path, rutas de datos,
  despliegue y documentación.
- Cero pérdida del historial SQLite existente y cero cambios de contrato.
- Verificación con `go test ./...`, `go vet ./...` y `gofmt -l`.

**Non-Goals:**

- Renombrar el dominio `noticias` (paquetes, handlers, tablas, endpoints).
- Reescribir historia de git o changes archivados.
- Tocar `DESIGN.md.review.fwrwrg/`.
- Cambiar binarios, variables `SKAD_*` ni el contrato HTTP.

## Decisions

### Module path: `github.com/fabian/skad`

Se conserva el prefijo `github.com/fabian` que usan los demás repos del autor.
Alternativa descartada: `gitlab.com/Carried3199/skad`, que refleja el hosting
pero rompe la convención existente y obliga a tocar todos los imports igual.
El path es solo un identificador: no requiere que el repo exista en GitHub.

El cambio se hace con una sustitución literal de
`github.com/fabian/api-noticias-y-cves` sobre `go.mod` y los `.go`; no se usa
un reemplazo genérico de `api-noticias-y-cves` para no tocar rutas de datos,
docs ni la unidad systemd por accidente.

### Directorio de datos: ruta nueva con fallback a la vieja

`defaultPath` pasa a devolver `.../skad/scans.db`. `DefaultPath` conserva
compatibilidad: si el archivo nuevo no existe y el viejo
(`.../api-noticias-y-cves/scans.db`) sí, devuelve el viejo. Así el primer
arranque tras el rename no crea una base vacía. El fallback se mantiene hasta
que el archivo nuevo exista; el usuario puede mover el archivo para fijar la
ruta nueva.

Alternativa descartada: migrar/copiar automáticamente al arrancar. Es un efecto
secundario silencioso sobre datos del usuario; el fallback es predecible y
conserva una sola base, que se abre en lectura/escritura.

`defaultPath` se mantiene pura y testeable por SO; el `os.Stat` vive en
`DefaultPath`.

### systemd: rutas con `skad`

`Documentation=file:///opt/skad/README.md`, `EnvironmentFile=-/etc/skad/watch.env`,
`XDG_DATA_HOME=/var/lib/skad`, `StateDirectory=skad` y el log en
`/var/lib/skad/watch.log`. Un host que ya tenga la unidad vieja debe mover
`/var/lib/api-noticias-y-cves` a `/var/lib/skad` antes de reinstalar; se anota en
el README de despliegue.

### Engram: proyecto `skad`

`.engram/config.json` pasa a `{"project_name": "skad"}`. Engram no tiene comando
de rename de proyecto: las observaciones viejas quedan bajo
`api-noticias-y-cves` y siguen consultables con `engram search --all` o
`--project api-noticias-y-cves`. Se documenta como costo aceptado.

### Remoto GitLab y carpeta local

El proyecto se renombra vía API (`PUT /projects/:id` con `path=skad`) usando
`glab api`; GitLab redirige la URL anterior. Después se actualiza el remote local
a `git@gitlab.com:Carried3199/skad.git` y se verifica con `git fetch`.

La carpeta local se renombra al final, cuando el código y el remoto ya están
verdes, y la sesión se mueve al nuevo directorio para no dejarla con un `cwd`
inválido.

### Documentación

Se actualizan títulos y menciones al repositorio en `README.md`, `DESIGN.md`,
`ROADMAP.md`, `TODO.md` y `docs/`, incluidas las rutas `scans.db`. Los changes
archivados no se tocan: describen el estado de ese momento.

## Risks / Trade-offs

- [Sustitución masiva de imports deja referencias mixtas] → el reemplazo es
  literal del path completo; tras aplicarlo, `grep` no debe encontrar el path
  viejo en `.go`/`go.mod` y `go build ./...` lo confirma.
- [El fallback de datos oculta una migración pendiente] → el README indica cómo
  mover el archivo; el fallback solo aplica mientras la ruta nueva no exista.
- [Renombrar GitLab rompe clones o CI con URL vieja] → GitLab redirige el path
  anterior; se verifica `git fetch` después de actualizar el remote.
- [Pérdida de continuidad en Engram] → las memorias viejas quedan accesibles por
  proyecto explícito y `--all`; no se borra nada.
- [Algún test fija el nombre viejo] → se actualizan los tests de
  `internal/store` de forma explícita (rojo → verde), no con `sed` ciego.

## Migration Plan

1. Rama `Refactor/rename-project-to-skad` desde `main`.
2. Aplicar los cambios de código y docs; dejar `go test ./...`, `go vet ./...` y
   `gofmt -l` verdes.
3. Renombrar el proyecto en GitLab y actualizar el remote local.
4. Renombrar la carpeta local y mover la sesión.
5. Rollback: el rename de GitLab se revierte con otro `PUT` a
   `path=api-noticias-y-cves`; el código vuelve con `git revert` del MR. Los
   datos no se modifican en ningún paso.
