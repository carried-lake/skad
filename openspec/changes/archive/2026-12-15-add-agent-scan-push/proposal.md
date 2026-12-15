# Proposal

## Why

El servidor ya acepta escaneos en `POST /api/scans`, pero el agente local no
tiene forma de enviarlos: hoy cada operador debe ejecutar `inventory --json` y
armar un `curl` a mano. En un colector central con varias máquinas eso no
escala, no hay identidad estable de agente, la ingesta depende de una
`API_KEY` compartida y el reemplazo de watchlist borra filas físicamente sin
dejar rastro auditable.

## What Changes

- Cliente HTTP chico y reutilizable en `internal/scanpush` para enviar el
  escaneo al servidor central con `POST /api/scans`, timeout acotado y manejo
  de errores tipados (401/403/409/413/5xx).
- `inventory --push` envía el escaneo manualmente y devuelve código distinto de
  cero si falla; con `--json` el JSON del inventario queda limpio en stdout y
  los avisos/resultado del push van a stderr.
- `watch` envía automáticamente cuando `SKAD_SERVER_URL` está configurada. El
  push es best-effort: warning en el log, no aborta el ciclo ni la outbox de
  alertas, y el siguiente ciclo reintenta con un escaneo más nuevo.
- Identidad persistente del agente: `agent_id` UUID generado una vez y guardado
  en SQLite local. El JSON de inventario y el payload de push pasan a
  `contract_version=2` e incluyen `agent_id`.
- Payload de push acotado a `contract_version`, `host`, `agent_id`,
  `scanned_at`, `services` y `sources` (sin `findings`, `priority` ni
  `changes`).
- Variables de cliente propias y validadas: `SKAD_SERVER_URL`,
  `SKAD_API_KEY` y `SKAD_HOST`. En modo push el `host` es explícito y
  obligatorio (`--host`/`SKAD_HOST`), sin caer al hostname del sistema.
- **BREAKING**: el servidor acepta únicamente `contract_version=2`; un payload
  v1 se rechaza con 400. El servidor y los agentes se actualizan juntos.
- Migración aditiva `000008_agent_push`: columna `scans.agent_id`, tabla
  `agent_tokens` (hash del token, host vinculado, revocación) y soft-delete
  `watchlist_items.deleted_at` con unicidad parcial de etiquetas activas.
- Conflicto de identidad: si un `host` ya está asociado a otro `agent_id`, o un
  `agent_id` aparece bajo otro `host`, la ingesta responde `409` sin escribir.
- Tokens por agente acuñados y revocados por CLI del servidor
  (`skad-server agent-token issue|revoke`), guardados solo como hash; se
  aceptan únicamente en `POST /api/scans` y solo para el host vinculado. La
  `API_KEY` sigue siendo la credencial del panel y de administración.
- Soft-delete de entradas de watchlist: el reemplazo por host y la baja manual
  marcan `deleted_at` en vez de borrar filas; todas las lecturas y el matching
  ignoran ítems borrados y la etiqueta puede reutilizarse entre filas activas.
- Documentación de `SKAD_*`, tokens por agente y operación con `systemd` y
  Windows Service.

## Capabilities

### New Capabilities

- `scan-push`: comportamiento del agente que empuja escaneos al servidor
  central (identidad persistente, payload mínimo v2, `inventory --push`, push
  best-effort en `watch` y configuración de cliente validada).
- `agent-tokens`: emisión, revocación, almacenamiento con hash y vínculo a host
  de tokens de agente, separados de la credencial del panel.

### Modified Capabilities

- `scan-ingestion`: contrato v2 con `agent_id`, conflicto 409 por host/agente y
  reemplazo con soft-delete de la watchlist activa.
- `api-contract`: `POST /api/scans` acepta Bearer de agente vinculado al host o
  la `API_KEY` administrativa; agrega 403 por host no correspondido y 401 para
  token revocado.
- `watchlist-matching`: las consultas y el matching consideran solo ítems
  activos; la baja y el reemplazo son lógicos y la unicidad de etiqueta aplica
  solo a filas activas.
- `continuous-watch`: integración del push automático opcional y best-effort
  en cada ciclo exitoso, sin alterar la outbox ni el resultado del ciclo.
- `local-inventory`: el JSON de inventario sube a `contract_version=2` e
  incluye `agent_id` persistente del agente.

## Fuera de alcance

- Sincronizar la watchlist local de la TUI con el servidor (`watchlist` dentro
  del payload, origen `agent`, precedencia local y watchlist por máquina): es
  el segundo change de F8.
- Compatibilidad hacia atrás con `contract_version=1`.
- Retención, purga o compactación de filas soft-deleted; en este change solo se
  marca `deleted_at` y se excluyen de las lecturas.
- Cola local de push, reintentos programados o historial completo en el
  servidor: el push es best-effort y el siguiente ciclo de `watch` recupera.
- Emisión o revocación de tokens desde el panel o por API HTTP; solo CLI.
- HTTPS/TLS, mTLS, reverse proxy o rotación automática de tokens.
- Push desde la TUI, `triage` o el panel; `skad service install` con
  `kardianos/service` (queda documentado como opción futura; este change solo
  documenta unidades `systemd`/Windows Service).
- Cambiar la credencial del panel a variables nuevas: los agentes dejan de usar
  `API_KEY` y usan tokens propios; `API_KEY` sigue siendo panel/admin.

## Impact

- Código nuevo: `internal/scanpush` y comandos `agent-token` en `cmd/server`.
- Código modificado: `internal/ingest` y `internal/ingest/postgres`,
  `internal/handlers` (auth de escaneos y validación de errores), `cmd/tui`
  (`inventory`, `watch`, flags y apertura del store), `internal/watch`,
  `internal/inventory`, `internal/store/sqlite` y
  `internal/watchlist/postgres`.
- Datos: migración `000008_agent_push` en Postgres; tabla de identidad de
  agente en SQLite local; unicidad parcial de `watchlist_items.label`.
- Contrato: `inventory --json` y `POST /api/scans` en `contract_version=2`.
- Configuración: `SKAD_SERVER_URL`, `SKAD_API_KEY`, `SKAD_HOST`.
- Documentación: README, `docs/configuracion.md`, `docs/api.md`,
  `docs/escaner.md`, `docs/vigilancia.md` y guías de operación.
- Pruebas: unitarias de `scanpush` y auth de tokens, contrato entre
  `inventory.Output` y `ingest.Decode`, integración de migración/ingesta/
  soft-delete y de `watch` con push fallido.
