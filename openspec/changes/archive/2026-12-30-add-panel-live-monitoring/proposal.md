# Proposal

Tipo: negocio.

## Why

El panel se actualiza solo al recargar (salvo la sync manual) y muestra el
último escaneo por host sin un historial visible de actividad. Para operarlo
como monitoreo en línea de la máquina hace falta que las vistas reflejen un
escaneo nuevo en segundos y que exista un bloque con escaneos recientes y
cambios de triaje auditables, sin agregar procesos ni dependencias nuevas.

## What Changes

- Endpoint SSE `GET /panel/events` en el mismo binario `skad-server`: se abre
  con sesión de panel y recibe un evento cuando la ingesta de un escaneo hizo
  commit.
- Script mínimo mismo-origen `/static/panel-live.js` con `EventSource`: ante un
  evento debounce y recarga la página salvo que el foco esté en un campo de
  formulario o la pestaña esté oculta; al volver a visible recarga una vez.
- Bloque «Actividad reciente» en la página principal con los últimos escaneos
  (de `scans`, entre todos los hosts) y los últimos cambios de triaje
  (`triage_history`), ordenados por fecha descendente y con tope de filas.
- Migración aditiva `000014_triage_history`: tabla append-only con host, clave,
  estado anterior, estado nuevo, nota, `changed_at` y `received_at`. La ingesta
  calcula el diff del snapshot de triage dentro de la misma transacción y
  registra solo altas y cambios de estado o nota.
- La CSP del panel permite un script propio (`script-src 'self'`) y el archivo
  `/static/panel-live.js` es público como el CSS. Sin sesión, `/panel/events`
  responde 401 en lugar de redirigir al login; la conexión se cierra al vencer
  la sesión.
- Documentación de la cadencia de monitoreo en línea: `WATCH_INTERVAL=60s` (o
  30s) en la unit del agente; el default global sigue en 1h.

## Capabilities

### New Capabilities

- `panel-live-monitoring`: evento SSE publicado tras la ingesta aceptada,
  refresco automático del navegador y bloque de actividad reciente con scans y
  triaje.

### Modified Capabilities

- `scan-ingestion`: el snapshot de triage además deja historial append-only de
  altas y cambios de estado o nota del host.
- `local-panel`: la página principal admite el script propio de refresco y
  muestra el bloque «Actividad reciente».
- `panel-auth`: la CSP admite `script-src 'self'`, `/static/panel-live.js` es
  público y `/panel/events` responde 401 sin sesión y se cierra al vencerla.

## Impact

- `cmd/server`: publicación del evento tras la ingesta, registro de la ruta SSE
  y ajustes del servidor HTTP para streaming.
- `internal/handlers`: handler SSE, plantillas del panel y render del bloque de
  actividad; `internal/ingest/postgres`: diff de triage e historial; nueva
  consulta de actividad.
- `migrations/000014_triage_history.{up,down}.sql`.
- `internal/ingest/postgres` tests, `internal/handlers` tests, `cmd/server`
  tests.
- `docs/panel.md`, `docs/configuracion.md`, `docs/vigilancia.md` y
  `deploy/systemd/skad-watch.service` (nota de `WATCH_INTERVAL`).
- Sin dependencias externas, sin procesos nuevos, sin cambios en el contrato
  del agente (`contract_version` no cambia).

## Fuera de alcance

- Separar el panel en otro proceso o binario.
- WebSockets, frameworks de frontend o JavaScript más allá del script de
  refresco.
- Editar el triaje desde el panel (solo llega desde el agente).
- Reconstruir transiciones de triaje anteriores al deploy.
- Deploy, proxy/TLS, backup, métricas y T13 (van en `add-server-deploy`).
- Retención o purga automática de `scans`, `triage_history` o `findings`.
