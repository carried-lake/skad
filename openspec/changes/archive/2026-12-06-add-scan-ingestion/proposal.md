# Proposal: ingestión de escaneos en el servidor

## Why

F2 quedó parcial: la watchlist del panel solo se llena a mano. El escáner ya
produce un JSON completo con servicios, versiones, puertos, hallazgos, fuentes y
diff (C5 a C9), pero `cmd/server` no tiene forma de consumirlo. F7 cierra esa
brecha: un `inventory --json` ingerido debe alimentar la watchlist `exact` del
host y mostrar la frescura real de cada escaneo.

## Decisiones confirmadas (encuesta 2026-12-06)

1. El escáner emite `host` en el JSON, con `os.Hostname` y override `--host`;
   la ingesta exige el campo.
2. El escáner resuelve el CPE: el mapping curado agrega `cpe.vendor` y
   `cpe.product` por producto, y cada servicio expone su `cpe` en el JSON.
3. La watchlist gana `origin` (`manual`/`scan`) y `host`; las entradas de
   escaneo usan la etiqueta `<host>/<servicio>` y se reemplazan por host.
4. La ingesta entra por `POST /api/scans`, autenticado con la misma `API_KEY`
   de la API, con cuerpo JSON versionado.
5. Un servicio sin CPE curado no se inventa: se omite y se informa el conteo de
   servicios sin mapear.

## What Changes

- **Contrato de `inventory --json`:** agrega `contract_version`, `host` y
  `scanned_at` en el nivel superior, y `cpe: {vendor, product}` opcional en cada
  servicio. Los campos actuales se conservan.
- **Mapping curado:** cada producto de `demo/mapping.json` puede declarar su
  `cpe`; los productos sin equivalente NVD quedan sin `cpe` y se consideran no
  mapeables para la watchlist.
- **Endpoint `POST /api/scans`:** recibe el JSON del escáner, valida contrato,
  host, fecha y límite de tamaño, y responde con conteos de servicios, mapeados,
  sin mapear y entradas reemplazadas. Usa el auth Bearer existente.
- **Persistencia Postgres:** migración aditiva con `scans` y `scan_sources`
  para guardar el último (y el historial de) escaneo por host, más `origin` y
  `host` en `watchlist_items`.
- **Reemplazo atómico:** cada ingesta reemplaza en una transacción las entradas
  `exact` del host; dos ingestas seguidas dejan el mismo conjunto sin duplicar.
- **Panel:** distingue las entradas manuales de las generadas por escaneo, no
  ofrece borrar estas últimas desde el panel y muestra la frescura por host:
  último escaneo, servicios mapeados/sin mapear y fecha de cada fuente.
- **Documentación:** README y `docs/demo/README.md` documentan el contrato y el
  endpoint; `ROADMAP.md` y `TODO.md` reflejan F7 al cerrarse.

## Capabilities

### New Capabilities

- `scan-ingestion`: contrato versionado del escaneo, validación, ingesta
  autenticada, reemplazo atómico por host, conteo de servicios sin mapear y
  frescura por host.

### Modified Capabilities

- `local-inventory`: el JSON agrega `host`, `scanned_at`, `contract_version` y
  el `cpe` por servicio resuelto desde el mapping curado.
- `api-contract`: nuevo endpoint de mutación autenticado para ingerir escaneos,
  con validación de contrato y límite de cuerpo.
- `local-panel`: muestra el origen y host de las entradas, la frescura por host
  y no permite borrar entradas generadas por escaneo.
- `watchlist-matching`: la watchlist admite ítems de origen `scan` con host,
  etiqueta `<host>/<servicio>` y reemplazo atómico sin afectar los manuales.

## Impact

- Código: `internal/discovery` (CPE en mapping y servicio), `internal/inventory`
  (campos de contrato), `cmd/tui` (`--host` y armado del JSON), `internal/ingest`
  (nuevo contrato y orquestador), `internal/ingest/postgres` (nuevo adaptador),
  `internal/handlers` (endpoint), `cmd/server` (ruta), panel (vista y store).
- Datos: migración `000006_scan_ingestion` aditiva e idempotente; no toca las
  tablas existentes salvo agregar columnas a `watchlist_items`.
- Contrato: `inventory --json` sigue siendo compatible; los campos nuevos son
  aditivos y el endpoint rechaza versiones desconocidas.
- Dependencias: ninguna nueva; se usa `pgx` ya presente en `cmd/server`.
- Documentación: README, `docs/demo/README.md`, ROADMAP y TODO.

## Fuera de alcance

- Portar a Postgres el resto de `store.Store` (cachés, triage y outbox): F7
  implementa solo la persistencia de escaneos y la alimentación de la watchlist.
- Ingesta automática desde `tui watch`: el escáner seguirá siendo un push manual
  o por cron en esta fase.
- Escaneo remoto por SSH, multiusuario, autenticación por host o multi-tenant.
- Borrar o editar desde el panel las entradas generadas por escaneo.
- Matching difuso, ML o mapeo automático de paquetes a CPE sin curación.
- Retención o compactación del historial de escaneos; se guarda el historial y
  se muestra el último por host.
- Cambios en la detección de CVEs, priorización, alertas o canales del SIEM.
