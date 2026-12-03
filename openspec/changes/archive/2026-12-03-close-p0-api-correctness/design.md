# Design

## Context

La API ya expone listados paginados de noticias y CVEs, dos syncs con
schedulers y autenticación Bearer para métodos que mutan estado. P0 corrige
fallos de correctitud detectados en revisión, sin cambiar rutas ni el formato de
las respuestas exitosas.

Restricciones:

- Migraciones aditivas e idempotentes; no se editan migraciones históricas.
- Tests unitarios por defecto, sin exigir Postgres en `go test`.
- El apagado no puede cerrar el pool mientras un scheduler lo usa.
- El panel futuro reutiliza los handlers y la paginación actuales.

## Goals / Non-Goals

**Goals:**

- Garantizar un recorrido de cursor completo cuando hay fechas nulas.
- Hacer visible y atómico cualquier fallo de persistencia del sync.
- Evitar ingestas duplicadas y usos del pool durante el apagado.
- Unificar auth, fechas y severidad en un contrato comprobable.
- Alinear los índices con el orden keyset real y demostrarlo con `EXPLAIN`.

**Non-Goals:**

- README, CI, health con ping, validación completa de configuración y límites
  de servidor (P1).
- Enriquecimiento de CVEs, watchlist, panel o alertas (P2-P5).
- Cambiar el orden de presentación del panel futuro, que empieza por severidad
  y no usa el cursor keyset.

## Decisions

### Cursor con nulos al final

La condición keyset con fecha incluye explícitamente las filas nulas, y un
cursor sin fecha continúa por `id` entre las nulas. El cursor emitido omite la
fecha cuando la última fila no la tiene.

**Alternativa descartada:** `COALESCE(fecha, creado_en)`. Cambia el orden real
y exige un fallback coherente también en el cursor.

### Fechas nulas como puntero

Los modelos usan `*time.Time` y el handler inserta `nil` cuando no hay fecha.
Un `time.Time` cero no representa ausencia y podía romper el escaneo de
Postgres.

### Lotes transaccionales con fail-fast

Cada lote de 500 CVEs se ejecuta en una transacción. El primer error se registra
con `cve_id`, se revierte el lote y se devuelve el error; `Run` no continúa con
lotes posteriores. Un error de persistencia suele ser sistémico, y seguir
golpeando la base solo amplifica el fallo.

**Alternativa descartada:** continuar con el siguiente lote y devolver un
resumen parcial. El endpoint HTTP no tiene forma clara de expresar éxito parcial
sin ampliar el contrato.

### Exclusión con TryLock y 409

Cada tipo de sync tiene un mutex; `Run` usa `TryLock`. Si ya hay una ingesta, el
POST responde 409 y el scheduler loguea la omisión como info.

**Alternativa descartada:** `singleflight`, que habría retenido la segunda
petición hasta terminar la primera. Un 409 explica el estado inmediatamente.

### Auth: configuración antes que credenciales

`RequireAuth` comprueba `API_KEY` vacía antes de validar el token. Un 503 sin
`WWW-Authenticate` indica un servidor mal configurado; un 401 con challenge
indica un problema del cliente.

### Un helper de fechas

`parseFecha` concentra los cinco formatos y `parseFechaParam` deriva de él para
el query. Evita que body y query acepten formatos distintos.

### Severidad normalizada en escritura y lectura

Se guarda `upper(trim(severidad))` y el filtro usa
`UPPER(severidad) = UPPER($n)`. Normalizar solo al escribir no corrige filas
históricas en minúsculas.

### Índices y agregación de categorías

La migración `000004_cursor_indexes` recrea los índices con
`(fecha_publicacion DESC NULLS LAST, id DESC)`. El listado de noticias cambia el
`LEFT JOIN + GROUP BY` por una subquery correlacionada de categorías para que el
`LIMIT` se resuelva con el índice antes de agregar. Con `GROUP BY`, Postgres
agrupaba y ordenaba todas las filas y el índice no evitaba el Sort.

**Alternativa descartada:** mantener el `GROUP BY` y aceptar el Sort. La
aceptación de P0 exige un plan sin ordenamiento adicional y la subquery reduce
la consulta de 39 ms a 0,2 ms con 20.000 filas.

## Risks / Trade-offs

- **Subquery por fila:** agrega un subplan por cada fila devuelta; con
  `LIMIT 51` son 51 búsquedas por clave primaria, aceptable frente a ordenar
  20.000 grupos.
- **Índices recreados sin `CONCURRENTLY`:** la migración bloquea escrituras
  brevemente. El tamaño actual del proyecto lo permite; si crece, se parte en
  una fase de transición.
- **Fail-fast en sync:** un lote fallido deja sin procesar los posteriores. El
  upsert es idempotente, así que la siguiente ejecución reintenta sin duplicar.

## Migration Plan

1. Aplicar `000004_cursor_indexes.up.sql`; el down restaura `id ASC`.
2. Desplegar el binario con la consulta de noticias reescrita.
3. Revertir con `000004_cursor_indexes.down.sql` si hiciera falta; la consulta
   reescrita sigue funcionando con el índice viejo, solo vuelve el Sort.

## Open Questions

Ninguna bloqueante. El panel futuro usará `hasta` por fecha, no este cursor.
