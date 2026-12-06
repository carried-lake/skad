# Tasks: ejecución continua y envío al SIEM

## 1. Triage

- [x] 1.1 Crear `internal/triage` con `State`, `Parse`, `Entry` y
  `Normalize`; escribir antes `TestParseEstados` (los cuatro estados, con
  mayúsculas, espacios y guiones bajos) y `TestParseEstadoInvalido` (rojo).
  Verificación: `go test ./internal/triage -run TestParse`.
- [x] 1.2 Agregar `TriageEntry` a `internal/store` y los métodos `Triage`,
  `TriageAll` y `SetTriage` a `store.Store`; escribir en
  `internal/store/sqlite` `TestTriageUpsertYReabrir`, `TestTriageAll` y
  `TestTriageEstadoInvalidoNoEscribe` (rojo). Verificación:
  `go test ./internal/store/sqlite -run TestTriage`.
- [x] 1.3 Implementar la tabla `triage_states` con `CREATE TABLE IF NOT
  EXISTS`, el upsert con `actualizado_en` y `ErrNotFound` para claves
  ausentes; un estado inválido no debe tocar la base. Verificación:
  `go test ./internal/store/sqlite -run TestTriage` verde y
  `go test ./internal/store/...` verde.

## 2. Outbox de eventos

- [x] 2.1 Agregar `OutboxEvent` a `internal/store` y los métodos
  `EnqueueEvent`, `PendingEvents`, `MarkEventDelivered` y `MarkEventFailed`;
  escribir `TestEnqueueEventDedupe`, `TestPendingEventsOrdenYLimite`,
  `TestMarkEventDelivered` y `TestMarkEventFailedIncrementaIntentos` (rojo).
  Verificación: `go test ./internal/store/sqlite -run 'TestEnqueue|TestPending|TestMarkEvent'`.
- [x] 2.2 Implementar `alert_outbox` con `UNIQUE (clave, canal)` y el índice
  de pendientes; el encolado repetido no crea fila nueva y devuelve el id
  existente. Verificación: los cuatro tests anteriores verdes.
- [x] 2.3 Probar la persistencia real: encolar, cerrar el `Store`, reabrir el
  mismo archivo y verificar pendientes, entregados y triage intactos.
  Verificación: `go test ./internal/store/sqlite -run TestOutboxPersisteAlReabrir`.

## 3. Contrato y emisores del SIEM

- [x] 3.1 Crear `internal/alert` con `Event`, `Finding` y `Summary`; escribir
  `TestEventoAlertaJSON` (campos obligatorios, `schema`, `id`, `ocurrido_en`
  UTC) y `TestEventoResumenJSON` (conteos y clave por fecha) (rojo).
  Verificación: `go test ./internal/alert -run TestEvento`.
- [x] 3.2 Implementar `Webhook` con `httptest`: 200 marca éxito, 500 devuelve
  error con código, token en `Authorization` solo si está configurado y el
  cuerpo del error se recorta a 512 bytes. Verificación:
  `go test ./internal/alert -run TestWebhook`.
- [x] 3.3 Implementar `Syslog` RFC 5424 sobre UDP y TCP con listeners de
  prueba; validar que un mensaje de alerta usa `CVE_ACTUAR`, uno de resumen usa
  `RESUMEN` y que el JSON viaja completo. Verificación:
  `go test ./internal/alert -run TestSyslog`.
- [x] 3.4 Implementar `Multi` (un transporte por canal, nombre estable) y
  validar direcciones: URL `http(s)`, syslog `udp://`/`tcp://` con puerto y
  rechazo de esquema ausente. Verificación:
  `go test ./internal/alert -run 'TestMulti|TestValidar'`.

## 4. Ciclo de watch

- [x] 4.1 Exponer `ScanID` y `Saved` en `inventory.Bundle`; escribir
  `TestLoadExponeScanGuardado` y `TestLoadSaveFallidoNoMarcaSaved` con un
  saver falso (rojo). Verificación:
  `go test ./internal/inventory -run 'TestLoadExponeScan|TestLoadSaveFallido'`.
- [x] 4.2 Implementar `internal/watch.Plan`: claves alertables =
  `Diff.New ∪ Diff.Changed` ∩ `Priority.Actuar`, sin alertas en el primer
  escaneo y con filtro de triage. Tests `TestPlanNuevoActuar`,
  `TestPlanCambiadoActuar`, `TestPlanPrimerEscaneo`,
  `TestPlanRevisarNoAlerta`, `TestPlanMitigadoNoAlerta` y
  `TestPlanEnRevisionSinAlerta` (rojo → verde). Verificación:
  `go test ./internal/watch -run TestPlan`.
- [x] 4.3 Implementar el resumen diario con reloj inyectado:
  `TestResumenUnaVezPorDia`, `TestResumenDiaSiguiente`,
  `TestResumenSinHallazgos` y `TestResumenAntesDeLaHora`. Verificación:
  `go test ./internal/watch -run TestResumen`.
- [x] 4.4 Implementar el encolado por canal con `EnqueueEvent` y el drenaje
  con transporte falso: `TestCicloEncolaPorCanal`, `TestCicloNoAlertaSinGuardado`,
  `TestDrainReintentaPendiente` y `TestDrainUnCanalCaidoNoBloqueaAlOtro`.
  Verificación: `go test ./internal/watch -run 'TestCiclo|TestDrain'`.
- [x] 4.5 Implementar `Cycle` completo (carga → plan → encolar → drenar) y un
  test de dos ciclos con el mismo hallazgo que verifica un solo evento.
  Verificación: `go test ./internal/watch -run TestCycle`.

## 5. Comandos `watch` y `triage`

- [x] 5.1 Implementar `internal/watch.ConfigFromEnv` y `Config.Validate` con
  tests de intervalo, hora, timeout, límite, URL, syslog y "sin canal" (rojo →
  verde). Verificación: `go test ./internal/watch -run 'TestConfig'`.
- [x] 5.2 Agregar `tui triage` con `--set`, `--state`, `--note`, `--json` y
  `--db`; tests de listado vacío, alta, cambio, estado inválido y JSON válido.
  Verificación: `go test ./cmd/tui -run TestTriage`.
- [x] 5.3 Agregar `tui watch` con `--once`, `--interval`, `--summary-hour`,
  `--shutdown-timeout`, `--max-deliveries`, `--webhook`, `--webhook-token` y
  `--syslog`; validar que los flags pisan el entorno y que sin canal falla.
  Verificación: `go test ./cmd/tui -run TestWatch`.
- [x] 5.4 Implementar el loop con ticker, ciclo inmediato, errores que no
  matan el proceso y `--once`; test con cargador falso que cuenta ciclos.
  Verificación: `go test ./cmd/tui -run TestWatchCiclos`.

## 6. Apagado ordenado

- [x] 6.1 Separar contexto de ticks y de ciclo, esperar con `WaitGroup` y
  aplicar `WATCH_SHUTDOWN_TIMEOUT`; tests `TestWatchEsperaCicloEnCurso` y
  `TestWatchTimeoutCancelaCiclo` (rojo → verde). Verificación:
  `go test ./cmd/tui -run TestWatch`.

## 7. Triage en la TUI

- [x] 7.1 Pasar el mapa de triage en `tui.Options` y mostrar estado y nota en
  el detalle; tests `TestDetalleMuestraTriageConNota` y
  `TestDetalleSinTriageMuestraNuevo`. Verificación:
  `go test ./internal/tui -run TestDetalle`.
- [x] 7.2 Actualizar el golden 100x30 si el detalle cambia de alto y verificar
  que la TUI sigue mostrando lo mismo que `inventory --json`. Verificación:
  `go test ./internal/tui -run TestVistaPriorizadaGolden`.

## 8. Documentación y verificación final

- [x] 8.1 Documentar `watch` y `triage` en `README.md` con variables, flags,
  ejemplo de webhook y de syslog, y el criterio de dedupe. Verificación:
  `go run ./cmd/tui help` y `go run ./cmd/tui watch --help` muestran las mismas
  opciones que la tabla.
- [x] 8.2 Agregar `deploy/systemd/tui-watch.service` y `docs/wazuh.md` con el
  ejemplo de unidad, el evento JSON y los campos que Wazuh debe decodificar.
  Verificación: `systemd-analyze verify deploy/systemd/tui-watch.service` si
  está disponible; si no, revisar que la ruta del binario y el `EnvironmentFile`
  coincidan con el README.
- [x] 8.3 Prueba manual con `--once --fixtures` y un listener HTTP local: dos
  corridas del mismo escaneo producen un solo POST; con el listener caído el
  evento queda pendiente y la corrida siguiente lo entrega. Verificación:
  `env -u DATABASE_URL go run ./cmd/tui watch --once --fixtures ...` y
  `sqlite3 <db> 'select clave, canal, entregado_en from alert_outbox'`.
- [x] 8.4 Verificación final: `go test ./... -race -count=1`, `go vet ./...`,
  `go build ./cmd/...` y `gofmt -l cmd internal` limpios; `tui watch --once`
  contra un webhook de prueba y `tui triage --json` con salida válida.
