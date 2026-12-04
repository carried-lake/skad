# Proposal: panel local de watchlist y CVEs

## Why

Hoy la watchlist solo se puede editar con SQL y F2 ya resuelve el store y el
matching, pero no hay forma de ver en el navegador qué CVEs afectan al stack ni
de agregar o quitar etiquetas sin tocar la base. F3 cierra esa brecha con un
panel server-rendered en loopback, que es el prerrequisito de F4 (auth) y F5
(alertas).

## What Changes

- Montar rutas de panel en `cmd/server` solo cuando `PANEL_ENABLED=true`; con el
  panel apagado, `/` muestra una página explicativa y `/watchlist` y
  `/cves/{cve_id}` responden 404.
- `GET /` con veredicto (`#verdict`), formulario de alta, lista de la watchlist
  y tabla de CVEs que matchean, con filtros de severidad y rango de fechas.
- Alta y baja de etiquetas por formulario (`POST /watchlist`,
  `GET`/`POST /watchlist/{id}/delete` con confirmación y conteo), con respuesta
  303 y `return_to` validado como ruta relativa.
- Detalle `GET /cves/{cve_id}` con severidad, CVSS, productos, descripción y
  explicación del match por etiqueta.
- Paginación de la tabla con cursor opaco propio (ranking de severidad, fecha y
  CVE), tope de 100 filas y contador `Mostrando N de M`; no reutiliza el cursor
  de la API y `hasta` sigue siendo solo un filtro de fecha.
- Frescura de la última sync de CVEs desde `sync_runs`, y `POST /panel/sync`
  para disparar una ingesta manual desde el panel.
- Templates HTML y CSS embebidos con `//go:embed`, sin JavaScript ni toolchain
  nueva.
- Variables nuevas `PANEL_SINCE` (opcional, fila divisoria de novedades) y `TZ`
  (zona de render, por defecto `America/Santiago`).
- Performance: el panel responde en menos de 1 segundo con 1.000 CVEs y 20
  etiquetas; se agregan índices solo si `EXPLAIN ANALYZE` lo justifica.

## Capabilities

### New Capabilities

- `local-panel`: rutas, páginas, formularios, filtros, paginación, detalle,
  estados de error/vacío, accesibilidad y frescura del panel local.

### Modified Capabilities

- `runtime-config`: validar `PANEL_SINCE` y `TZ` al arrancar, además de exigir
  bind loopback cuando el panel está activo.

## Impact

- Código: `cmd/server/main.go`, `internal/handlers/panel.go` y templates/CSS
  nuevos, `internal/watchlist/postgres` (consultas filtradas, conteos y detalle),
  `internal/config` (variables nuevas) y `internal/handlers/cves_sync.go`
  (registro en `sync_runs`).
- Contrato: rutas HTTP nuevas solo con `PANEL_ENABLED=true`; los endpoints de
  `/api/*` y `/health` no cambian.
- Base de datos: sin migración nueva; se usan `watchlist_*`, `cves`,
  `cve_products` y `sync_runs` de `000005`.
- Dependencias: ninguna nueva; HTML con `html/template` y CSS con `go:embed`.

## Fuera de alcance

- Login, cookies, CSRF y multiusuario (F4).
- Alertas por email o webhook (F5).
- Despliegue público, Dockerfile y reverse proxy.
- Noticias de Hacker News o el CSIRT dentro del panel.
- Edición de ítems existentes (solo alta y baja).
- Cambios al contrato de `/api/*` o a la TUI.
