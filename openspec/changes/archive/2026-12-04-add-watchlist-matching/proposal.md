# Proposal

## Why

El API ya guarda CVEs enriquecidas con vendor, product y CVSS, pero no responde
la pregunta central del panel: **¿qué CVEs afectan a las tecnologías que uso?**.
Hoy hay que cruzar a mano `producto` contra una lista mental de PHP, Apache y
PostgreSQL. F2 entrega el motor de watchlist y matching que F3 convertirá en
panel HTML; sin él, el panel no tiene nada que mostrar ni explicar.

## What Changes

- **Nuevo paquete `internal/watchlist`** con normalización de texto
  (`lower(btrim())` y colapso de espacios), tipos `Item`, `Alias` y `Match`, y
  el contrato de store (`List`, `Create`, `Delete`, `Resolve`).
- **Store Postgres** de watchlist sobre `watchlist_items` y
  `watchlist_aliases` (ya creadas en `000005_watchlist_panel`): alta, baja,
  listado y resolución de aliases. La etiqueta es única; un alias no puede
  repetir la etiqueta de otro ítem.
- **Matching explicable** en tres modos: `exact` (vendor y product), `vendor`
  (solo vendor) y `alias` (algún alias igual a vendor o product). El modo se
  deriva de los datos, no se pregunta.
- **Consulta agrupada por CVE** que devuelve una fila por CVE con todas sus
  etiquetas y coincidencias, ordenada por severidad y fecha, con el conteo total
  de matches.
- **Seed mínimo idempotente** (`migrations/seed_watchlist.sql`) para PHP, Apache
  HTTP Server y PostgreSQL, con aliases conocidos, aplicable con `psql`.
- **Tests de normalización, modos de match, unicidad de etiqueta y datos
  reales** con fixtures de NVD, más una integración opcional contra Postgres.

## Capabilities

### New Capabilities

- `watchlist-matching`: gestión normalizada de la watchlist y resolución
  explicable de qué CVEs la afectan, con etiquetas y modo de coincidencia.

### Modified Capabilities

Ninguna. F2 no cambia el contrato HTTP ni las capacidades existentes; el panel
HTML y sus rutas llegan en F3.

## Out of Scope

- Panel HTML, rutas HTTP, templates y estilos (F3).
- Auth del panel y exposición fuera de loopback (F4).
- Notificaciones, resumen diario y estados de triage (C8/F5).
- Sincronización de escaneos del Track C hacia la watchlist: el escaneo corre en
  `cmd/tui` con SQLite y el servidor todavía no persiste escaneos; queda para
  cuando F3 tenga el panel y exista un camino servidor para esa escritura.
- Cambios a `/api/cves`, `/api/noticias`, sync, migraciones existentes o al
  catálogo de la TUI.
- Scoring compuesto o matching difuso: solo igualdad normalizada.

## Impact

- **Código:** nuevo `internal/watchlist` (normalización, store y query) y
  `migrations/seed_watchlist.sql`; sin cambios en `cmd/`.
- **Datos:** usa las tablas creadas por `000005_watchlist_panel`; el seed inserta
  tres ítems y sus aliases con `ON CONFLICT DO NOTHING`.
- **Tests:** unitarios con `pgxmock` para el store y sin base para el matching;
  integración opcional con `TEST_DATABASE_URL` para el SQL real y el seed.
- **Dependencias:** ninguna nueva; se reutiliza `pgx/v5` y `pgxmock/v4`.
