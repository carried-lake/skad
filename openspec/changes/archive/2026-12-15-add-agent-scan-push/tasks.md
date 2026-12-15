# Tasks

## 1. Identidad de agente y contrato v2

- [x] 1.1 Test rojo de identidad persistente en SQLite (`TestAgentIDGenera,
  ReutilizaYBaseDistinta` en `internal/store/sqlite/identity_test.go`): primera
  llamada crea UUID v4, segunda sobre la misma base lo reutiliza y otra base
  genera uno distinto. Implementar `agent_identity` y `AgentID(ctx)` con
  `crypto/rand` en `internal/store/sqlite/identity.go`. Verificación:
  `go test ./internal/store/sqlite -run TestAgentID -count=1`.
- [x] 1.2 Test rojo del contrato v2 de inventario (`TestContratoInventoryJSONV2`
  en `internal/inventory/contract_test.go`): `contract_version=2`, `agent_id`
  presente y `host/scanned_at/services` intactos. Implementar `AgentID` en
  `inventory.Options`/`Bundle`/`Output` y subir `ContractVersion` a 2.
  Verificación: `go test ./internal/inventory -run TestContratoInventory -count=1`.
- [x] 1.3 Test rojo de decodificación v2 (`TestDecodeExigeAgentID`,
  `TestDecodeRechazaV1` en `internal/ingest/decode_test.go`): v2 con
  `agent_id` válido pasa; v1/99 y `agent_id` vacío o inválido fallan con error
  tipado. Agregar `ErrAgenteInvalido`, `AgentID` a `ingest.Payload` y validar
  versión 2. Verificación:
  `go test ./internal/ingest -run 'TestDecode' -count=1`.
- [x] 1.4 Actualizar el test de contrato `TestContratoInventoryJSON` y
  `TestContratoInventoryWindows` para pasar `AgentID` real y verificar que
  `ingest.Decode` acepta `inventory.Output()` v2. Verificación:
  `go test ./internal/ingest -run TestContratoInventory -count=1`.
- [x] 1.5 Test rojo de CLI con `agent_id` (`TestInventoryJSONIncluyeAgentID` en
  `cmd/tui`, con base temporal): `skad inventory --json` incluye `agent_id` y
  la segunda corrida reutiliza el mismo valor. Cablear `openStore` → `AgentID`
  en `inventory`, `watch` y `tui`. Verificación:
  `go test ./cmd/tui -run TestInventoryJSONIncluyeAgentID -count=1`.
- [x] 1.6 Documentar en `docs/configuracion.md` y `docs/escaner.md` el contrato
  v2, `agent_id` y la ruptura con v1. Verificación:
  `grep -q 'contract_version=2' docs/configuracion.md docs/escaner.md` y
  `go test ./internal/inventory ./internal/ingest -count=1`.

## 2. Migración y tokens de agente en el servidor

- [x] 2.1 Test rojo de migración idempotente (`TestMigracion000008` con build
  tag `integration` en `internal/ingest/postgres`): aplicar `000008_agent_push`
  dos veces deja `scans.agent_id`, `agent_tokens`, `watchlist_items.deleted_at`
  y el índice único parcial activo. Crear `migrations/000008_agent_push.up.sql`
  y `.down.sql`. Verificación con base descartable:
  `TEST_DATABASE_URL=... go test -tags integration ./internal/ingest/postgres
  -run TestMigracion000008 -count=1`.
- [x] 2.2 Test rojo del store de tokens (`TestIssueRevokeYLookupToken` en
  `internal/ingest/postgres`): `issue` guarda solo hash SHA-256, `lookup`
  devuelve el host para token activo y `nil` tras `revoke`; revocar un id no
  afecta otros tokens y repetir revoke es idempotente. Implementar
  `IssueToken`, `RevokeToken` y `LookupTokenHost`. Verificación:
  `go test ./internal/ingest/postgres -run TestIssueRevokeYLookupToken -count=1`.
- [x] 2.3 Test rojo de CLI `skad-server agent-token` (`TestAgentTokenIssueYRevoke`
  en `cmd/server`): `issue --host ci-web-01` imprime id/host/token y no falla
  con host inválido; `revoke --id` inexistente devuelve código distinto de 0.
  Implementar subcomandos y ayuda en `cmd/server/main.go`. Verificación:
  `go test ./cmd/server -run TestAgentTokenIssueYRevoke -count=1`.
- [x] 2.4 Test rojo del middleware de auth de escaneos (`TestRequireScanAuth` en
  `internal/handlers`): 503 sin `API_KEY`, 200 con `API_KEY` o token activo de
  host correcto, 401 sin token/desconocido/revocado, 403 con token de otro
  host; el token no autentica otras rutas ni el panel. Implementar
  `RequireScanAuth` y pasar el principal/host al handler. Verificación:
  `go test ./internal/handlers -run TestRequireScanAuth -count=1`.
- [x] 2.5 Actualizar wiring de `cmd/server` (`registrarScans`) y tests
  (`TestRegistrarScansConToken`) para inyectar el store de tokens.
  Verificación: `go test ./cmd/server -run TestRegistrarScans -count=1`.
- [x] 2.6 Documentar emisión/revocación de tokens, alcance limitado y Bearer en
  `docs/api.md` y `docs/panel.md`. Verificación:
  `grep -q 'agent-token issue' docs/api.md` y `go test ./internal/handlers
  ./cmd/server -count=1`.

## 3. Ingesta v2, identidad y soft-delete en servidor

- [x] 3.1 Test rojo de conflicto de identidad
  (`TestIngestScanConflictoIdentidad` en `internal/ingest/postgres`): mismo host
  con otro `agent_id` da error `ErrAgenteConflicto`; mismo `agent_id` en otro
  host también; misma pareja se acepta. Implementar verificación en la
  transacción de `IngestScan` y mapear a 409. Verificación:
  `go test ./internal/ingest/postgres -run TestIngestScanConflictoIdentidad
  -count=1`.
- [x] 3.2 Test rojo de reemplazo con soft-delete
  (`TestIngestScanSoftDeleteReemplazo`): un servicio retirado queda con
  `deleted_at` y la watchlist activa solo muestra los nuevos; un ítem manual con
  `deleted_at` no bloquea una etiqueta igual; la ingesta repetida no duplica
  activos. Cambiar el `DELETE` por `UPDATE ... deleted_at` y filtrar activos en
  `revisarEtiquetasManuales`/consultas. Verificación:
  `go test ./internal/ingest/postgres -run TestIngestScanSoftDelete -count=1`.
- [x] 3.3 Test rojo de watchlist activa (`TestWatchlistSoftDelete` en
  `internal/watchlist/postgres`): `Delete` marca `deleted_at`, `List`,
  `MatchesPanel`, `DetalleCVE`, `ContarMatchesEtiqueta` y conflictos de
  etiqueta/alias ignoran borrados; reutilizar etiqueta tras baja funciona.
  Aplicar filtros `deleted_at IS NULL` en todas las consultas. Verificación:
  `go test ./internal/watchlist/postgres -run TestWatchlistSoftDelete -count=1`.
- [x] 3.4 Ajustar helpers y tests de integración existentes para aplicar
  `000008` y no contar filas soft-deleted como activas. Verificación:
  `TEST_DATABASE_URL=... go test -p 1 -tags integration ./internal/ingest/postgres
  ./internal/watchlist/postgres -count=1`.
- [x] 3.5 Documentar el reemplazo lógico y su efecto en el panel en
  `docs/panel.md` y `docs/api.md`. Verificación:
  `grep -q 'deleted_at' docs/panel.md docs/api.md` y
  `go test ./internal/ingest/postgres ./internal/watchlist/postgres -count=1`.

## 4. Cliente `scanpush`, `inventory --push` y `watch`

- [x] 4.1 Test rojo de configuración (`TestConfigFromEnv` en
  `internal/scanpush`): URL inválida, URL sin token, push sin host explícito y
  configuración válida; `SKAD_SERVER_URL` vacía deja push deshabilitado y el
  token nunca se imprime en el error. Implementar `ConfigFromEnv` y validación
  de host/URL. Verificación:
  `go test ./internal/scanpush -run TestConfigFromEnv -count=1`.
- [x] 4.2 Test rojo de payload (`TestBuildPayloadV2`): JSON solo con
  `contract_version`, `host`, `agent_id`, `scanned_at`, `services` y `sources`;
  omite `findings`, `priority`, `changes` y `warnings`; conserva CPE opcional y
  fecha en UTC. Implementar el mapeo desde `inventory.Output`. Verificación:
  `go test ./internal/scanpush -run TestBuildPayloadV2 -count=1`.
- [x] 4.3 Test rojo del cliente HTTP (`TestClientPush` con `httptest`): método,
  path, `Content-Type`, `Authorization: Bearer`, 200 parsea resultado, 401/403/409
  incluyen status y mensaje, timeout de 10 s configurado y sin reintentos.
  Implementar `Client`. Verificación:
  `go test ./internal/scanpush -run TestClientPush -count=1`.
- [x] 4.4 Test rojo de `inventory --push` (`TestInventoryPush` en `cmd/tui` con
  servidor `httptest` y base temporal): push exitoso devuelve 0; fallo de red o
  409 devuelve distinto de 0; `--json --push` deja stdout parseable y avisos en
  stderr; `--push` sin URL o sin host explícito falla. Implementar flag `--push`,
  precedencia `--host` > `SKAD_HOST` y envío después de escribir el inventario.
  Verificación: `go test ./cmd/tui -run TestInventoryPush -count=1`.
- [x] 4.5 Test rojo del ciclo de `watch` (`TestRunCyclePush` en
  `internal/watch`): push exitoso no cambia el ciclo; fallo de push deja
  `result.PushErr` y el ciclo sin error; la outbox local se entrega antes del
  push; sin `Push` o con guardado fallido no se intenta push. Agregar
  `Deps.Push`, `Result.PushErr` y la llamada después de `Drain`; warning en
  `cmd/tui/watch.go`. Verificación:
  `go test ./internal/watch -run TestRunCyclePush -count=1`.
- [x] 4.6 Test rojo de flags/host de `watch` (`TestWatchPushConfig` en
  `cmd/tui`): `--host` gana a `SKAD_HOST`; con URL configurada falta host falla;
  el host explícito se usa en el escaneo y en `Deps.Host`; el push cableado
  llama al cliente con la configuración validada. Verificación:
  `go test ./cmd/tui -run 'TestWatch.*Push|TestParseWatchOptions' -count=1`.
- [x] 4.7 Documentar `SKAD_SERVER_URL`, `SKAD_API_KEY`, `SKAD_HOST`,
  `inventory --push` y push en `README.md`, `docs/configuracion.md`,
  `docs/escaner.md`, `docs/vigilancia.md` y `docs/problemas.md`. Verificación:
  `grep -q 'SKAD_SERVER_URL' docs/configuracion.md` y
  `go test ./internal/scanpush ./internal/watch ./cmd/tui -count=1`.

## 5. Operación, despliegue y verificación final

- [x] 5.1 Documentar operación con `systemd` y Windows Service para agente y
  servidor, variables de entorno y permisos del archivo de config; dejar nota
  de `kardianos/service` como opción futura sin agregar dependencia.
  Verificación: `grep -q 'SKAD_SERVER_URL' docs/instalacion.md` y
  `go list -m all | grep -q kardianos && exit 1 || true`.
- [x] 5.2 Actualizar ejemplos de despliegue/curl para usar tokens de agente y
  `contract_version=2`, y quitar el uso de `API_KEY` para agentes. Verificación:
  `grep -q 'Authorization: Bearer <token' docs/api.md` y
  `grep -q 'contract_version.*2' docs/api.md`.
- [x] 5.3 Ejecutar la suite completa y checks de formato/validación:
  `go test ./... -count=1`, `go vet ./...`, `gofmt -l cmd internal`, y
  `openspec validate add-agent-scan-push --strict`. Con base descartable:
  `TEST_DATABASE_URL=... go test -p 1 -tags integration ./... -count=1`.
  Verificación: todos los comandos terminan con código 0.

## Workflow follow-up

- Archivar el change con `/opsx-archive` después de la revisión y el MR.
- El segundo change de F8 (sync de watchlist del agente, origen `agent` y
  watchlist por máquina) se planifica aparte cuando este esté mergeado.
