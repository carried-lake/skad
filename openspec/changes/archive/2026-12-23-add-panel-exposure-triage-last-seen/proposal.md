# Proposal

## Why

Las vistas de máquinas del panel muestran hoy los hallazgos v3 solo con CVE,
servicio, versiones, severidad, evidencia y fuente. El agente ya calcula en
cada host la exposición del host, el enriquecimiento KEV/EPSS, la prioridad y el
triage local, pero nada de eso viaja al servidor: el panel no puede explicar
qué máquina está expuesta, qué hallazgo explota activamente ni cuál ya fue
clasificado. Tampoco existe un registro de último contacto por host, así que una
VM que deja de reportar se confunde con un escaneo simplemente viejo.

## What Changes

- **Snapshot de hallazgos en el push v3 (aditivo)**: cada hallazgo enviado por
  el agente incluye `kind`, `priority`, `exposed`, `kev`, `kev_added`, `epss` y
  `epss_percentile`. El payload incluye además los hallazgos de exposición
  (`telnet`, `ssh-unused`, `all-interfaces`) con sus campos propios y sin exigir
  `cve_id` ni `version`.
- **Snapshot de triage**: el payload v3 incorpora la lista completa de estados
  de triage local del agente (`key`, `state`, `note`, `updated_at`). El servidor
  la refleja por host en una tabla nueva con alcance `(host, key)`; el panel es
  de solo lectura y la edición sigue en `skad triage` / TUI local. No hay
  retorno de estados ni resolución de conflictos.
- **Último contacto por host**: el servidor mantiene `last_seen` por host y lo
  actualiza en cualquier contacto autenticado a la ingesta de escaneos, incluso
  si el payload se rechaza o el escaneo es retrocedido. El panel muestra el
  último contacto y marca los hosts que dejaron de reportar según un umbral
  configurable.
- **Panel de máquinas enriquecido**: `/maquinas` y `/maquinas/{host}` muestran
  exposición, KEV/EPSS, prioridad y triage de cada hallazgo, además del último
  contacto y la frescura del escaneo. El bloque «Escaneos» de `/` también usa
  `last_seen` para señalar hosts sin reportar.
- **Persistencia aditiva e idempotente**: una migración nueva amplía
  `findings`, crea `triage_states` en Postgres y `host_status`, y completa
  `last_seen` para hosts con escaneos previos.

## Capabilities

### New Capabilities

- Ninguna.

### Modified Capabilities

- `scan-push`: el payload v3 transporta el snapshot enriquecido de hallazgos
  (incluida exposición) y el snapshot de triage local, sin romper agentes v2 ni
  v3 previos.
- `scan-ingestion`: valida y persiste los campos extendidos, los hallazgos de
  exposición y el snapshot de triage por host; expone `last_seen` por host.
- `triage`: define el reflejo central de solo lectura de los estados locales
  con alcance `(host, key)` y su reemplazo atómico por snapshot.
- `api-contract`: documenta que todo contacto autenticado de un agente hacia la
  ingesta de escaneos actualiza `last_seen` del host, aun cuando la ingesta se
  rechace.
- `runtime-config`: agrega la validación de `HOST_STALE_AFTER` con default `24h`
  para marcar hosts sin reportar.
- `local-panel`: amplía las vistas de máquinas y la frescura del panel con
  exposición, KEV/EPSS, prioridad, triage de solo lectura y hosts que dejaron de
  reportar.

## Fuera de alcance

- Edición del triage desde el panel, envío de estados del servidor al agente,
  resolución de conflictos de escritura o sincronización bidireccional.
- Sincronización de KEV/EPSS en el servidor, recálculo de prioridad en el
  servidor o enriquecimiento de la tabla global de CVEs de `/` con esas
  métricas.
- Endpoint nuevo de heartbeat: `last_seen` se alimenta de los contactos
  autenticados existentes de ingesta de escaneos.
- Alertas o resumen del servidor, cambios en los canales de notificación o
  entrega SIEM.
- Cambiar la detección de exposición, el cálculo de prioridad local, el
  contrato de `inventory --json`, la autenticación o los roles.
- Historial navegable de escaneos, retención, paginación de hallazgos o
  búsqueda/filtros nuevos en la tabla de hallazgos.
- Mostrar KEV/EPSS en la tabla global de `/` o en el detalle `/cves/{id}`.

## Impact

- Agente/push: `internal/scanpush/payload.go`, `cmd/tui/inventory.go`,
  `cmd/tui/watch.go` y `internal/watch/cycle.go` para incluir el snapshot de
  triage local en cada push.
- Contrato e ingesta: `internal/ingest/ingest.go`, `internal/ingest/decode.go`
  y `internal/ingest/postgres/store.go`; manejo de contacto autenticado en
  `internal/handlers/scans.go` y `internal/handlers/scan_auth.go`.
- Migración nueva de Postgres sobre `findings`, `triage_states` y
  `host_status`, con backfill idempotente de `last_seen` desde `scans`.
- Panel: `internal/handlers/panel.go`, `internal/handlers/panel_machines.go`,
  plantillas `maquinas.html`, `maquina.html`, `panel.html`, `static/panel.css`
  y configuración del umbral (`internal/config/config.go`, `.env.example`).
- Documentación: `docs/panel.md`, `docs/vigilancia.md`, `docs/api.md` y
  `docs/escaner.md` según corresponda.
- Tests de contrato, validación, ingesta/migración, cliente de push, handlers,
  configuración y panel; sin dependencias nuevas.
