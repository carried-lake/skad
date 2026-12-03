# Tasks

## 1. Paginación y fechas nulas

- [x] 1.1 Incluir filas nulas en la condición keyset con fecha y continuar por
  `id` cuando el cursor no tiene fecha; verificar con
  `TestCondicionCursorConFecha`, `TestCondicionCursorSinFecha`,
  `TestSiguienteCursorSinFecha` y `TestPaginacionRecorreFechasNulasUnaVez`.
- [x] 1.2 Usar `*time.Time` en los modelos y aceptar `NULL` de Postgres;
  verificar con `TestCVEFechaPublicacionNulaJSON`,
  `TestNoticiaFechaPublicacionNulaJSON`, `TestCrearCVEsinFecha` y
  `TestListarCVEsConFechaNula`.

## 2. Sync de CVEs

- [x] 2.1 Ejecutar cada lote en una transacción, registrar `cve_id` y hacer
  rollback ante el primer error; verificar con `TestPersistCVEConfirmaLote`,
  `TestPersistCVERevierteLoteYRegistraError` y
  `TestPersistCVELoteVacioNoAbreTransaccion`.
- [x] 2.2 Propagar el error desde `Run` para que el endpoint responda 500 y el
  scheduler lo registre; verificar con `go test ./handlers/`.
- [x] 2.3 Impedir syncs simultáneos por tipo con `TryLock`, responder 409 y
  omitir el solapamiento en el scheduler; verificar con
  `TestSyncHandlerRechazaSyncSimultaneo` y
  `TestCVESyncHandlerRechazaSyncSimultaneo` con clientes falsos.

## 3. Apagado

- [x] 3.1 Agrupar schedulers con `WaitGroup`, cortar ticks al recibir la señal y
  cancelar syncs solo al vencer el presupuesto; verificar con
  `TestSchedulerDrenaSyncEnCurso`, `TestSchedulerWaitAgotaTimeout` y
  `TestSchedulerCancelarRunCtxLiberaSyncColgado`.
- [x] 3.2 Esperar HTTP y schedulers antes de cerrar el pool, con
  `SHUTDOWN_TIMEOUT` validado; verificar con `TestParseDrainTimeout`,
  `TestSchedulerIntervaloInvalidoNoArranca` y `go test . -race`.

## 4. Auth e entradas

- [x] 4.1 Devolver 503 sin `API_KEY` y 401 con token inválido; verificar con
  `TestRequireAuth`.
- [x] 4.2 Compartir los formatos de fecha entre body y query; verificar con
  `TestParseFecha` y `TestParseRangoMismosFormatosQueBody`.
- [x] 4.3 Normalizar severidad en escritura y filtro; verificar con
  `TestNormalizarSeveridad`, `TestCrearYListarCVESeveridadNormalizada` y
  `TestPersistCVEConfirmaLote` con `" high "`/`"low"`.

## 5. Índices de cursor

- [x] 5.1 Crear la migración aditiva `000004_cursor_indexes` con
  `(fecha_publicacion DESC NULLS LAST, id DESC)` y su down reversible;
  verificar `pg_indexes` después de aplicar down y up.
- [x] 5.2 Reescribir el listado de noticias con subquery correlacionada de
  categorías; verificar que la consulta vieja y la nueva devuelven las mismas
  20.000 filas con `EXCEPT` en ambos sentidos.
- [x] 5.3 Validar los planes con Postgres 16 y 20.000 filas por tabla (10 % con
  fecha nula): CVEs pasa de `Incremental Sort` a `Index Scan using
  idx_cves_fecha_id` (0,05 ms); noticias pasa de `Incremental Sort`/39 ms a
  `Index Scan using idx_noticias_hn_fecha_id` sin Sort (0,2 ms).
- [x] 5.4 Renumerar la migración futura del panel a `000005_watchlist_panel`
  en `TODO.md` y `DESIGN.md`; verificar con `grep -n 000005`.

## 6. Cierre

- [x] 6.1 Ejecutar `go test ./... -race`, `go vet ./...`, `go build ./...` y
  `gofmt -l .` sin errores.
- [x] 6.2 Actualizar `TODO.md` con la evidencia de P0 y este cambio de OpenSpec.
