# Configuración y migraciones

La aplicación carga `.env` del directorio actual (con `godotenv`) y luego lee el
entorno del proceso. Las variables de entorno tienen prioridad sobre `.env`.

## Variables de entorno

| Variable | Default | Descripción |
| --- | --- | --- |
| `DATABASE_URL` | — | **Obligatoria** para `run`, `backfill-cves` y `agent-token`. Cadena de conexión de Postgres/Supabase. `tui` e `inventory` no la usan. |
| `SERVER_PORT` | `8080` | Puerto HTTP. |
| `SERVER_BIND` | vacío (todas las interfaces) | Interfaz de escucha. `.env.example` usa `127.0.0.1`; vacío escucha en todas. Solo loopback (`127.0.0.0/8`, `::1`, `[::1]`, `localhost`) muestra el detalle técnico del panel (T13). |
| `API_KEY` | vacío | Token Bearer para `POST`, `/metrics`, credencial del panel y scrape de Prometheus. Si está vacío, los `POST` y `/metrics` responden `503`; con `PANEL_ENABLED=true` el arranque falla. |
| `PANEL_ENABLED` | `false` | Activa el panel local. Exige `API_KEY`; puede escuchar en cualquier bind, pero debe ir detrás de TLS si se expone. |
| `PANEL_COOKIE_SECURE` | `false` | Marca la cookie de sesión del panel como `Secure`. Ponelo en `true` con HTTPS (directo o reverse proxy). |
| `PANEL_SINCE` | vacío | Fecha `YYYY-MM-DD` para la fila divisoria "Nuevas desde…". Vacío desactiva la divisoria. |
| `TZ` | `America/Santiago` | Zona horaria con la que el panel muestra y filtra fechas. Una zona IANA inválida impide arrancar. |
| `SHUTDOWN_TIMEOUT` | `10s` | Presupuesto máximo para drenar HTTP y syncs al recibir SIGTERM/SIGINT. Un valor inválido o no positivo impide arrancar. |
| `HN_MAX_ITEMS` | `50` | Noticias máximas por categoría en cada sync. |
| `HN_WORKERS` | `8` | Workers concurrentes del sync de HN. |
| `HN_RPS` | `5` | Requests por segundo contra Hacker News. |
| `SYNC_INTERVAL` | `1h` | Intervalo del sync programado de HN. Vacío desactiva el scheduler. |
| `NVD_API_KEY` | vacío | API key de NVD (opcional, sube el rate limit y habilita el enriquecimiento de CPE/CVSS). |
| `CVE_SYNC_INTERVAL` | `6h` | Intervalo del sync programado de CVEs. Vacío desactiva el scheduler. |
| `CVE_SYNC_DAYS` | `7` | Ventana de días hacia atrás que pide el sync de NVD. |
| `CVE_SOURCE_ORDER` | `circl,nvd,euvd` | Orden de la cadena de metadatos de CVE. Fuentes válidas: `circl`, `nvd`, `euvd`; sin duplicados. |
| `CIRCL_BASE_URL` | `https://cve.circl.lu` | Base de la API de CIRCL. Debe ser una URL absoluta `http` o `https`. |
| `CNA_BASE_URL` | `https://cveawg.mitre.org` | Base de CVE.org para completar productos CNA del sync y del backfill. Debe ser una URL absoluta `http` o `https`. |
| `EUVD_BASE_URL` | `https://euvdservices.enisa.europa.eu` | Base de la API de ENISA EUVD. Debe ser una URL absoluta `http` o `https`. |
| `CVE_SOURCE_TIMEOUT` | `20s` | Timeout por request de CIRCL, CVE.org y EUVD (entre 1s y 120s); también deriva el presupuesto por lote CNA. |
| `CVE_SOURCE_CACHE_TTL` | `24h` | Vencimiento del caché por CVE (`cve_source_cache` en SQLite). |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn` o `error`. Un valor desconocido impide arrancar. |
| `LOG_DIR` | `logs` | Carpeta de logs rotados por día. |
| `TUI_MIN_SEVERITY` | `alta` | Nivel mínimo de la TUI (`critica`, `alta`, `media`, `baja`, `todas`). `--min-severity` gana. |
| `WATCH_INTERVAL` | `1h` | Intervalo entre ciclos de `skad watch`. Para monitoreo en línea usar `60s` o `30s` en el servicio; el default global sigue en `1h`. Una duración inválida o no positiva impide arrancar. |
| `WATCH_SUMMARY_HOUR` | `8` | Hora local (0–23) del resumen diario. |
| `WATCH_SHUTDOWN_TIMEOUT` | `10s` | Espera máxima del ciclo en curso al recibir SIGTERM/SIGINT. |
| `WATCH_MAX_DELIVERIES` | `100` | Eventos pendientes que intenta entregar cada ciclo. |
| `WATCH_WEBHOOK_URL` | vacío | URL `http(s)` del webhook de Wazuh. `--webhook` gana. |
| `WATCH_WEBHOOK_TOKEN` | vacío | Token Bearer opcional del webhook. Se envía en `Authorization` y no se loguea. |
| `WATCH_SYSLOG_ADDR` | vacío | Syslog del SIEM: `udp://host:puerto` o `tcp://host:puerto`. `--syslog` gana. |
| `SKAD_SERVER_URL` | vacío | URL absoluta `http`/`https` del servidor central. Vacía desactiva el push; en `inventory --push` es obligatoria. |
| `SKAD_API_KEY` | vacío | Token Bearer del agente (el devuelto por `skad-server agent-token issue`). Obligatorio si `SKAD_SERVER_URL` está definida; nunca se imprime en errores ni logs. |
| `SKAD_HOST` | vacío | Host explícito del agente y del push. `--host` gana sobre esta variable; con URL configurada no se cae al hostname del sistema. |

## Validación al arranque

`config.Load` valida `DATABASE_URL`, `SERVER_PORT`, `HN_MAX_ITEMS`,
`HN_WORKERS`, `HN_RPS`, `CVE_SYNC_DAYS`, `PANEL_SINCE`, `TZ`,
`PANEL_COOKIE_SECURE`, `API_KEY` (cuando el panel está activo), las duraciones
de los schedulers y la configuración de la cadena de fuentes
(`CVE_SOURCE_ORDER`, `CIRCL_BASE_URL`, `CNA_BASE_URL`, `EUVD_BASE_URL`, `CVE_SOURCE_TIMEOUT`,
`CVE_SOURCE_CACHE_TTL`). Un valor inválido impide arrancar con un error que
nombra la variable; no se reemplaza en silencio por el default. Los comandos de
demo usan `config.LoadOptional`, que no exige `DATABASE_URL` pero también
rechaza valores con formato inválido.

El cliente de push valida `SKAD_SERVER_URL` (URL absoluta `http`/`https` con
host), `SKAD_API_KEY` (no vacía si hay URL) y `SKAD_HOST` (host explícito en
`inventory --push` y en `watch` con URL configurada). `--host` gana sobre
`SKAD_HOST`; un error nunca imprime el token. `SKAD_SERVER_URL` vacía deja el
push deshabilitado (salvo `--push` explícito, que la exige).

`PANEL_ENABLED=true` exige `API_KEY` no vacía: el panel siempre pide login. El
bind no está limitado a loopback, pero si el panel va a escuchar fuera de la
máquina usá TLS (proxy inverso o terminación TLS) y `PANEL_COOKIE_SECURE=true`.
Con bind distinto de loopback (incluido vacío) el detalle técnico de errores se
omite del HTML y se registra en el log; la guía operativa está en
[despliegue.md](despliegue.md). `GET /metrics` expone métricas Prometheus solo
con `Authorization: Bearer <API_KEY>` y responde `401` sin token, `503` sin
`API_KEY` y `405` a otros métodos.

## Migraciones

Los archivos viven en `migrations/` con el formato de `sqlx`:
`000001_init.up.sql`, `000001_init.down.sql`, etc. `sqlx` registra lo aplicado
en la tabla `_sqlx_migrations`.

```bash
sqlx migrate run     # aplica todas las pendientes
sqlx migrate info    # estado
sqlx migrate revert  # revierte la última
```

Si no querés instalar `sqlx`, aplicá los `.up.sql` en orden con `psql`:

```bash
for f in migrations/*.up.sql; do
  psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f "$f"
done
```

Notas:

- Las migraciones son aditivas; para cambios nuevos agregá el siguiente número
  (por ejemplo `000015_...`) en vez de editar una ya aplicada.
- `000004_cursor_indexes` recrea los índices de cursor para que coincidan con
  `ORDER BY fecha_publicacion DESC NULLS LAST, id DESC`.
- `000005_watchlist_panel` agrega `cves.vendor/product/cvss_score/cvss_vector/
  updated_at`, las tablas `cve_products`, `watchlist_items`, `watchlist_aliases`
  y `sync_runs`, y un índice de backfill.
- `000006_scan_ingestion` agrega `origin` y `host` a `watchlist_items` y las
  tablas `scans`/`scan_sources`.
- `000007_cve_sources` agrega `cves.source`, `cves.source_updated_at`,
  `cves.provenance` y la tabla `cve_source_attempts` (procedencia de la cadena
  CIRCL/NVD/EUVD).
- `000008_agent_push` agrega `scans.agent_id`, la tabla `agent_tokens` y
  `watchlist_items.deleted_at` con unicidad parcial de etiquetas activas.
  `scans.agent_id` queda nulo solo en escaneos históricos.
- `000009_normalize_cna_products` normaliza vendor/product CNA sin CPE al
  naming canónico de CPE.
- `000010_scan_host_os` agrega los metadatos de SO por escaneo (`distro`,
  `os_name`, `os_version`, `os_build`, `os_architecture`, `package_backend` y
  `package_source`).
- `000011_scan_findings` crea `findings` para los hallazgos CVE del último
  escaneo por host.
- `000012_panel_findings_triage_seen` amplía `findings` (triage, KEV, EPSS y
  exposición) y crea `triage_states` y `host_status`.
- `000013_findings_cve_index` agrega el índice aditivo
  `idx_findings_cve_lower_host_scan` sobre `findings(lower(cve_id), host,
  scan_id)` para la consulta de voz de `/api/noticias`.
- `000014_triage_history` crea `triage_history` append-only para altas y
  cambios de estado o nota de triage por host, con índices de lectura reciente,
  y el índice `idx_scans_received` para la actividad reciente del panel.

## Contrato de inventario v2 y push v3

El JSON de `inventory --json` mantiene `contract_version=2`, con su bloque
`findings` de exposición, y no cambia para la TUI. El payload que arma
`internal/scanpush` y se envía a `POST /api/scans` usa `contract_version=3` e
incluye `agent_id` (UUID v4 persistido en SQLite local), `host`, `scanned_at`,
servicios, fuentes y el bloque `findings` de CVEs con `key`, `cve_id`,
`service`, `version`, `fixed_version` opcional, `severity`, `evidence` y
`source` opcional. El servidor acepta v2 y v3 para no romper agentes antiguos;
los campos del hallazgo v3 se detallan en [docs/api.md](api.md). Cada base local
distinta genera su propio `agent_id`; no clones el archivo SQLite entre máquinas.

| Campo de hallazgo v3 | Obligatorio | Descripción |
| --- | --- | --- |
| `key` | sí | Identidad estable del hallazgo en el host. |
| `cve_id` | sí | Identificador de la CVE. |
| `service` | sí | Servicio o producto afectado. |
| `version` | sí | Versión instalada detectada. |
| `fixed_version` | no | Versión corregida; ausente si no se publicó. |
| `severity` | sí | Severidad reportada por el agente. |
| `evidence` | sí | Evidencia que sostiene el hallazgo. |
| `source` | no | Fuente de detección.
- Contra Supabase, si el pooler rechaza DDL, usá la conexión directa para las
  migraciones y el pooler session (puerto 5432) para la API.

## Seed de watchlist

El seed incluye PHP, Apache HTTP Server y PostgreSQL, sus `vendor`/`product` y
aliases conocidos. No es una migración: se aplica a mano y es idempotente.

```bash
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/seed_watchlist.sql
```

Verificación rápida de que hay matches (el panel ya los muestra en `/`):

```sql
SELECT c.cve_id, w.label
FROM cves c
JOIN cve_products cp ON cp.cve_id = c.cve_id
JOIN watchlist_items w ON (
     (w.match_mode = 'exact'  AND cp.vendor = w.vendor AND cp.product = w.product)
  OR (w.match_mode = 'vendor' AND cp.vendor = w.vendor)
  OR EXISTS (
       SELECT 1 FROM watchlist_aliases a
       WHERE a.watchlist_item_id = w.id
         AND a.alias IN (cp.vendor, cp.product)
     )
)
ORDER BY c.cve_id, w.label
LIMIT 20;
```

Para revertir el seed alcanza con borrar sus etiquetas; los aliases caen por
`ON DELETE CASCADE`:

```sql
DELETE FROM watchlist_items
WHERE label IN ('php', 'apache http server', 'postgresql');
```

## Schedulers

- Se disparan **después** del primer intervalo, no al arrancar. Para forzar una
  ingesta inmediata usá los endpoints `POST .../sync`.
- Un solo sync por tipo a la vez. Si el scheduler y un `POST` coinciden, el
  segundo recibe `409` (o el scheduler omite la corrida y lo registra en el log).
- Al apagar, se dejan de programar ticks y se espera a que terminen los syncs en
  curso hasta `SHUTDOWN_TIMEOUT`. Recién después se cierra el pool.
