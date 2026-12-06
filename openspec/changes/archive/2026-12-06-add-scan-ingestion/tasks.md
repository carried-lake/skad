# Tasks

## 1. Contrato del escáner

- [x] 1.1 Agregar `cpe: {vendor, product}` al `Product` del mapping y a los productos con equivalente NVD conocido. Test rojo: `TestMappingCargaCPE` con `go test ./internal/discovery -run TestMappingCargaCPE`; verde al terminar.
- [x] 1.2 Copiar el CPE del producto al `Service` en `fillProduct` y exponerlo en el JSON. Test rojo: `TestResolveUnitExponeCPE` con `go test ./internal/discovery -run TestResolveUnitExponeCPE`; verde al terminar.
- [x] 1.3 Agregar `ContractVersion`, `Host` y `ScannedAt` al `Output` de inventario y resolver host/fecha en `cmd/tui`, con `--host` y validación de formato. Test rojo: `TestOutputContratoEscaneo` y `TestResolveHost` con `go test ./internal/inventory ./cmd/tui -run 'ContratoEscaneo|ResolveHost'`; verde al terminar.
- [x] 1.4 Documentar el contrato nuevo en `docs/demo/README.md` con un ejemplo de `inventory --json` que incluya host, fecha y un `cpe`; verificar con `grep -n 'contract_version' docs/demo/README.md`.

## 2. Dominio de ingesta

- [x] 2.1 Crear `internal/ingest` con `Payload`, `Service`, `CPE`, `Source`, `Version` y `Decode`; validar versión, host, fecha y campos de servicio. Tests rojos: `TestDecodeValido`, `TestDecodeVersionDesconocida`, `TestDecodeHostInvalido` y `TestDecodeFechaAusente` con `go test ./internal/ingest -run TestDecode`; verdes al terminar.
- [x] 2.2 Derivar los ítems de watchlist desde los servicios: etiqueta `<host>/<servicio>`, modo `exact`, deduplicación de etiquetas y conteo de servicios sin CPE. Tests rojos: `TestDerivarItems`, `TestServicioSinCPE` y `TestEtiquetaDuplicada` con `go test ./internal/ingest -run 'TestDerivarItems|TestServicioSinCPE|TestEtiquetaDuplicada'`; verdes al terminar.
- [x] 2.3 Proteger la coincidencia JSON con un test de contrato que serialice un `inventory.Output` de fixture y lo decodifique con `ingest.Decode`. Test rojo: `TestContratoInventoryJSON` con `go test ./internal/ingest -run TestContratoInventoryJSON`; verde al terminar.

## 3. Migración y persistencia Postgres

- [x] 3.1 Crear `migrations/000006_scan_ingestion.up.sql` y `.down.sql` con `origin`/`host` en `watchlist_items` y las tablas `scans` y `scan_sources`; probar idempotencia y que las filas existentes queden como `manual`. Test de integración rojo: `TestMigracionScanIngestion` con `TEST_DATABASE_URL=... go test -tags=integration ./internal/ingest/postgres -run TestMigracionScanIngestion`; verde al terminar.
- [x] 3.2 Implementar `IngestScan` con advisory lock por host, inserción de `scans` y `scan_sources`, borrado e inserción de ítems en una transacción. Tests rojos: `TestIngestScanReemplaza`, `TestIngestScanConservaOtrosHosts` y `TestIngestScanRollback` con `TEST_DATABASE_URL=... go test -tags=integration ./internal/ingest/postgres -run 'TestIngestScan'`; verdes al terminar.
- [x] 3.3 Rechazar escaneos retrocedidos y aceptar el mismo `scanned_at` como idempotente; detectar colisión con etiqueta manual y devolver error tipado. Tests rojos: `TestIngestScanRechazaViejo`, `TestIngestScanIdempotente` y `TestIngestScanColisionManual` con el comando anterior; verdes al terminar.
- [x] 3.4 Exponer lecturas para el panel: últimos escaneos por host, fuentes de un host y lista de watchlist con `origin`/`host`; rechazar la baja manual de ítems `scan`. Tests rojos: `TestUltimosEscaneos`, `TestFuentesHost` y `TestDeleteScanItemRechazado` con `go test -tags=integration ./internal/ingest/postgres -run 'TestUltimosEscaneos|TestFuentesHost|TestDeleteScanItemRechazado'`; verdes al terminar.

## 4. Endpoint y wiring del servidor

- [x] 4.1 Implementar el handler `POST /api/scans`: decodificar, validar, limitar a 8 MiB y mapear errores a 400/409/413. Tests rojos: `TestIngestHandlerExito`, `TestIngestHandlerContrato`, `TestIngestHandlerCuerpoGrande` y `TestIngestHandlerConflicto` con `go test ./internal/handlers -run TestIngestHandler`; verdes al terminar.
- [x] 4.2 Registrar la ruta en `cmd/server` envuelta con `RequireAuth`, sin depender de `PANEL_ENABLED`. Tests rojos: `TestIngestHandlerSinAPIKey`, `TestIngestHandlerTokenInvalido` y `TestRutaScansRegistrada` con `go test ./cmd/server -run 'IngestHandler|RutaScans'`; verdes al terminar.
- [x] 4.3 Documentar el endpoint en `README.md` con auth, ejemplo de `curl`, respuestas y límite de tamaño; verificar con `grep -n 'POST /api/scans' README.md`.

## 5. Panel

- [x] 5.1 Extender el store del panel y la página para mostrar origen y host, ocultar la baja de ítems `scan` y mostrar la frescura por host con sus fuentes. Tests rojos: `TestPanelMuestraHostYOrigen`, `TestPanelSinBajaScan` y `TestPanelFrescuraPorHost` con `go test ./internal/handlers -run 'TestPanelMuestraHostYOrigen|TestPanelSinBajaScan|TestPanelFrescuraPorHost'`; verdes al terminar.
- [x] 5.2 Documentar en `README.md` el bloque de escaneos del panel y la diferencia entre frescura por host y sync global de CVEs; verificar con `grep -n 'frescura por host' README.md`.

## 6. Verificación de integración y cierre

- [x] 6.1 Ejecutar `go test ./...` y confirmar que todos los paquetes pasan.
- [x] 6.2 Ejecutar `go vet ./...` y `gofmt -l $(git ls-files '*.go') $(git ls-files -o --exclude-standard '*.go')`; ambos deben salir limpios.
- [x] 6.3 Ejecutar `openspec validate add-scan-ingestion --strict` y confirmar que el change valida sin errores.
- [x] 6.4 Actualizar `ROADMAP.md` y `TODO.md` con F7 cerrado y verificar que no quedan ítems de F7 pendientes con `grep -n 'F7' ROADMAP.md TODO.md`.

## Workflow follow-up

- Archivar el change con `/opsx-archive` después de la validación completa.
- Abrir el MR del change; un change de OpenSpec equivale a un MR.
