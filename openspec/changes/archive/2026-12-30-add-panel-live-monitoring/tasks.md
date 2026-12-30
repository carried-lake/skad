# Tasks

## 1. Persistencia de historia de triage y actividad

- [x] 1.1 Escribir en `internal/ingest/postgres` tests rojos del diff de triage: alta (`from_state` nulo), cambio de estado o nota, snapshot idéntico sin filas, payload sin `triage`, clave eliminada sin fila, rollback sin filas y aislamiento entre hosts. Verificación: `go test ./internal/ingest/postgres -run TestHistorialTriage -count=1` falla por ausencia de historia.
- [x] 1.2 Crear `migrations/000014_triage_history.up.sql` y `.down.sql` aditivas e idempotentes con la tabla `triage_history`, sus índices y el índice global `scans (received_at DESC, id DESC)`; verificar aplicar dos veces la migración up sin error y que down limpie solo lo de 000014 con `psql` o el harness de migraciones del repo.
- [x] 1.3 Implementar en `internal/ingest/postgres` la lectura del snapshot previo y el registro del diff en `triage_history` dentro de la transacción de ingesta, preservando `changed_at` del snapshot y `received_at` del servidor. Verificación: `go test ./internal/ingest/postgres -run TestHistorialTriage -count=1` en verde y `go test ./internal/ingest/... -count=1`.
- [x] 1.4 Escribir tests rojos y luego implementar la consulta de actividad reciente del store del panel (`ActividadReciente` con scans recientes y cambios de triage, límite y desempate por `received_at` e id) y su fake de `PanelStore`. Verificación: `go test ./internal/handlers -run TestActividadRecienteStore -count=1` y `go test ./internal/ingest/... -count=1`.

## 2. SSE, autenticación y CSP

- [x] 2.1 Escribir tests rojos y luego implementar `ScanHub` en `internal/handlers` (suscriptores, publicación no bloqueante, cancelación) y el callback `OnScan` en `ScansHandler`, invocado solo tras ingesta aceptada. Verificación: `go test ./internal/handlers -run 'TestScanHub|TestScansHandlerOnScan' -count=1` en verde.
- [x] 2.2 Escribir tests rojos y luego implementar en `PanelAuth` la sesión con canal `done` que se cierra en logout o expiración, el wrapper SSE que responde 401 sin sesión y el rate limit conservado. Verificación: `go test ./internal/handlers -run 'TestPanelAuth.*(SSE|Sesion|401|Logout)' -count=1` en verde.
- [x] 2.3 Escribir tests rojos y luego implementar `GET /panel/events` como stream `text/event-stream` con evento `scan`, comentario de latido, cierre por sesión/logout/contexto y uso de `http.ResponseController` para deadlines y flush. Verificación: `go test ./internal/handlers -run TestPanelLivestream -count=1` en verde.
- [x] 2.4 Actualizar `statusRecorder` con `Unwrap`, registrar `/panel/events` y conectar `ScansHandler.OnScan` con el hub en `cmd/server`, sin alterar `/health`, API ni schedulers; tests de `cmd/server` cubren evento tras ingesta aceptada y silencio tras 400/409. Verificación: `go test ./cmd/server -count=1`.

## 3. Script de refresco y bloque de actividad

- [x] 3.1 Escribir tests rojos de la vista: `GET /` muestra «Actividad reciente» con hasta 10 entradas combinadas ordenadas, escaneos de varios hosts enlazados a `/maquinas/{host}`, cambio de triage con `anterior → nuevo` y nota, estado vacío y error de base 500; luego implementar vista, plantilla y consulta en `PanelHandler`. Verificación: `go test ./internal/handlers -run TestActividadReciente -count=1` en verde.
- [x] 3.2 Crear `internal/handlers/static/panel-live.js` embebido y servirlo público en `GET /static/panel-live.js`, con `EventSource`, debounce, guardas de foco editable y pestaña oculta y recarga al volver visible; incluir el `<script defer>` solo en el layout autenticado. Verificación: tests de handler/layout en `go test ./internal/handlers -run 'TestPanelLiveScript|TestLayoutScript' -count=1` y revisión manual en navegador de recarga sin pisar formularios.
- [x] 3.3 Actualizar la CSP del panel a `script-src 'self'; connect-src 'self'` y los tests de headers/HTML público para `/static/panel-live.js`, `/login`, `/` y SVG. Verificación: `go test ./internal/handlers -run 'TestPanelAuth.*Headers|TestPanelLiveScript' -count=1` y `go test ./cmd/server -run TestHeaders -count=1`.

## 4. Documentación y verificación final

- [x] 4.1 Documentar en `docs/panel.md` el refresco en vivo, el bloque «Actividad reciente», la CSP con script propio, el 401 de `/panel/events` y el historial `triage_history`; documentar en `docs/configuracion.md`, `docs/vigilancia.md` y `deploy/systemd/skad-watch.service` que para monitoreo en línea se usa `WATCH_INTERVAL=60s` (o 30s) sin cambiar el default global de 1h. Verificación: revisar los documentos y `grep -n "panel-live.js\|triage_history\|WATCH_INTERVAL" docs/panel.md docs/configuracion.md docs/vigilancia.md deploy/systemd/skad-watch.service`.
- [x] 4.2 Ejecutar la verificación completa del repo y registrar evidencia en cada tarea: `go test ./... -count=1`, `go vet ./...`, `gofmt -l .` y `openspec validate add-panel-live-monitoring --strict`.

## Workflow follow-up

- Archivar el change con `/opsx-archive` cuando la verificación esté completa y revisada.
