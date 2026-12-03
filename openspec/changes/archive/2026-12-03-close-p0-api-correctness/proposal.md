# Proposal

## Why

Los endpoints de noticias y CVEs acumulaban fallos de correctitud: la
paginación podía perder filas con fecha nula, los errores de batch del sync se
ignoraban, el apagado no esperaba a los schedulers, dos syncs podían solaparse,
el contrato de auth no coincidía con el código y la severidad/fechas se
interpretaban distinto según el endpoint. Cerrar P0 deja una base confiable
antes de agregar README, CI, health y el panel.

## What Changes

- La paginación por cursor recorre una sola vez las filas con
  `fecha_publicacion` nula y el modelo usa `*time.Time` para escanear `NULL`.
- El sync de CVEs ejecuta cada lote en una transacción: si una fila falla,
  revierte el lote, registra `cve_id` y propaga el error.
- El apagado drena los schedulers antes de cerrar el pool, con
  `SHUTDOWN_TIMEOUT` configurable.
- Un sync por tipo usa `TryLock`: el segundo POST responde 409 y el scheduler
  omite la ejecución solapada.
- Auth devuelve 503 si `API_KEY` está vacía y 401 si el token falta o es
  inválido; GET/HEAD/OPTIONS siguen públicos.
- Fechas y severidad se normalizan con helpers compartidos entre body, query y
  sync.
- Los índices de cursor usan `(fecha_publicacion DESC NULLS LAST, id DESC)` y
  el listado de noticias agrega categorías después del `LIMIT` para que el
  índice evite el Sort.

## Capabilities

### New Capabilities

- `api-contract`: comportamiento verificable de paginación, sync, auth,
  normalización de entradas y uso de índices en la API de noticias y CVEs.

### Modified Capabilities

<!-- Ninguna: openspec/specs aún no cubría la API. -->

## Impact

- **Código:** `handlers/`, `main.go`, `config/config.go`, `migrations/`.
- **API:** contrato de errores de auth (503/401), 409 en syncs concurrentes y
  paginación estable con fechas nulas.
- **Datos:** migración aditiva `000004_cursor_indexes`; la migración del panel
  pasa a `000005_watchlist_panel`.
- **Operación:** `SHUTDOWN_TIMEOUT` en `.env.example`; el apagado espera syncs
  en curso o cancela al vencer el presupuesto.
- **Compatibilidad:** sin cambios de rutas ni de formato de respuesta exitoso.
