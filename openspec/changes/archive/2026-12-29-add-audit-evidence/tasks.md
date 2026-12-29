# Tasks

## 1. Dominio de evidencia y cadena

- [x] 1.1 Escribir tests rojos de `Observacion` (campos obligatorios, versión de skad, truncado 4 KiB/80 líneas con marca) en `internal/audit` y hacerlos pasar (test: `TestObservacionCampos`; comando: `go test ./internal/audit -run TestObservacion`).
- [x] 1.2 Escribir tests rojos de hash canónico determinista, encadenado y verificación que reporta primera rotura sin modificar registros; implementar y pasar (test: `TestHashCanonicoEncadenado`, `TestVerificarRotura`; comando: `go test ./internal/audit -run 'TestHash|TestVerificar'`).
- [x] 1.3 Escribir tests rojos de redacción `redaccion-v1` (PEM, Bearer/Basic, tokens, `password=`, `secret=`, `api_key=`), ausencia del valor y versión registrada; implementar y pasar (test: `TestRedaccionSinSecretos`; comando: `go test ./internal/audit -run TestRedaccion`).

## 2. Catálogo ISO 27001:2022 y reglas

- [x] 2.1 Escribir tests rojos del catálogo: 19 preguntas de IA + A.8.5/A.8.20, id único, campos completos, cobertura `parcial`/`ninguna`, control sin chequeo sin evaluaciones y versión preservada; implementar catálogo embebido y pasar (test: `TestCatalogoCompleto`, `TestCatalogoVersionado`; comando: `go test ./internal/audit -run TestCatalogo`).
- [x] 2.2 Escribir tests rojos de A.8.20 (servicio en `0.0.0.0` → `no cumple` con firewall faltante; sin exposición → `cumple` con cobertura `parcial`; sin observación de puertos → `sin datos`); implementar regla y pasar (test: `TestReglaA820`; comando: `go test ./internal/audit -run TestReglaA820`).
- [x] 2.3 Escribir tests rojos de A.8.5 (usuario inactivo → `no cumple`; fuente ilegible → `sin datos` con fuente y permiso, sin tratarlo activo ni inactivo); implementar regla y pasar (test: `TestReglaA85`; comando: `go test ./internal/audit -run TestReglaA85`).
- [x] 2.4 Escribir tests rojos de A.8.8 (afectada con corrección → `no cumple`; versión cubre o no afecta → `cumple` sin proponer actualizar; falta versión/fuente → `sin datos`); implementar regla coherente con `remediation` y pasar (test: `TestReglaA88`; comando: `go test ./internal/audit -run TestReglaA88`).
- [x] 2.5 Escribir tests rojos de evaluación (estado, cobertura, datos faltantes, hashes de evidencia, regla/versión), determinismo, independencia de presentación y versión nueva sin reescribir la vieja; implementar y pasar (test: `TestEvaluacionContrato`, `TestReglaVersionada`; comando: `go test ./internal/audit`).

## 3. Captura estructurada en inventario

- [x] 3.1 Escribir tests rojos de resultado estructurado por chequeo en `exposure` (puertos, llaves, último acceso, incompletitud con fuente y permiso) conservando `Finding` y warnings actuales; implementar y pasar (test: `TestReviewEstructurado`, `TestSSHSinFuenteEstructurado`; comando: `go test ./internal/exposure`).
- [x] 3.2 Escribir tests rojos de armado de `Hechos` y observaciones para A.8.20/A.8.5/A.8.8 desde inventario, fixtures y fuentes, sin leer `Finding.Evidence`; implementar y pasar (test: `TestHechosYObservaciones`, `TestReglaNoLeeEvidencia`; comando: `go test ./internal/inventory -run 'TestHechos|TestReglaNoLee'`).
- [x] 3.3 Pasar la versión de skad por `inventory.Options` desde `cmd/tui` y verificar que queda `dev` o la de ldflags en cada observación (test: `TestVersionSkadEnObservacion`; comando: `go test ./cmd/tui ./internal/inventory`).

## 4. Persistencia SQLite append-only y atómica

- [x] 4.1 Escribir tests rojos de migración aditiva idempotente (tablas `audit_observations`/`audit_evaluations` y columna `version_skad` en base vieja, abrir dos veces sin error ni pérdida); implementar y pasar (test: `TestMigracionEvidenciaIdempotente`; comando: `go test ./internal/store/sqlite -run TestMigracionEvidencia`).
- [x] 4.2 Escribir tests rojos de guardado atómico con el escaneo, cadena encadenada, inmutabilidad (UPDATE/DELETE falla) y rollback total si falla una observación o evaluación; implementar y pasar (test: `TestSaveScanEvidenciaAtomica`, `TestEvidenciaInmutable`; comando: `go test ./internal/store/sqlite -run 'TestSaveScanEvidencia|TestEvidenciaInmutable'`).
- [x] 4.3 Escribir tests rojos de recuperación de observaciones/evaluaciones por escaneo y fecha, dos escaneos conservados y verificación de cadena sobre la base; implementar y pasar (test: `TestHistorialEvidenciaDosEscaneos`, `TestVerificarCadenaStore`; comando: `go test ./internal/store/sqlite`).
- [x] 4.4 Integrar evaluación y guardado atómico en el pipeline de `inventory`/`watch` y verificar con fixtures que un escaneo persiste observaciones, evaluaciones y versión; pasar (test: `TestPipelinePersisteEvidencia`; comando: `go test ./internal/inventory ./cmd/tui`).

## 5. Render de brief y protección de datos

- [x] 5.1 Escribir tests rojos del brief (secciones mínimas, estado desde evaluación, reglas fijas solo lectura/no cambiar estado/`sin datos`, contenido mínimo con hashes, dos renders idénticos, `cumple` no emite brief); implementar `internal/brief` y pasar (test: `TestBriefContenido`, `TestBriefDeterminista`, `TestBriefCumpleExcluido`; comando: `go test ./internal/brief`).
- [x] 5.2 Escribir tests rojos de datos hostiles (cierre de bloque, backticks, encabezados y saltos en título, texto largo con marca de recorte, frontera determinista ausente del contenido, reglas byte a byte fijas); implementar y pasar (test: `TestBriefDelimitacion`, `TestBriefTituloSaneado`, `TestBriefRecorte`; comando: `go test ./internal/brief -run 'TestBriefDelimitacion|TestBriefTitulo|TestBriefRecorte'`).
- [x] 5.3 Escribir tests rojos de no fuga de secretos en el brief (solo archivo/línea/tipo; valor de token ausente) y de selección de evaluaciones emitibles (`no cumple`/`sin datos`, clave inexistente o `cumple` inválida); implementar y pasar (test: `TestBriefSinSecretos`, `TestSeleccionBrief`; comando: `go test ./internal/brief`).

## 6. Comando, documentación e integración

- [x] 6.1 Escribir tests rojos de `skad brief --list [--json]`, `--key <clave>` (solo Markdown por stdout, código 0), clave inexistente o `cumple` (código distinto de cero, sin brief) y `--verify` (rotura reportada, sin escritura); implementar en `cmd/tui` y pasar (test: `TestBriefCLI`, `TestBriefVerifyCLI`; comando: `go test ./cmd/tui -run TestBrief`).
- [x] 6.2 Documentar uso de `skad brief`, modelo de integridad, límites del hash y carácter curado no certificador del catálogo en `docs/auditoria.md` y enlazarlo en `docs/escaner.md`; verificar que los comandos documentados corren con bases temporales y fixtures (comando: `./scripts/run inventory --fixtures --db /tmp/opencode/brief.db && ./scripts/run brief --list --json --db /tmp/opencode/brief.db`).
- [x] 6.3 Verificación de integración en fixtures: dos escaneos con cambios generan `cumple`/`no cumple`/`sin datos`, brief emitible por clave, verificación de cadena y sin alterar el JSON de inventario ni el payload de push (test: `TestIntegracionEvidenciaFixtures`; comando: `go test ./cmd/tui ./internal/inventory ./internal/scanpush`).

## 7. Cierre técnico

- [x] 7.1 Ejecutar y registrar la verificación completa (comando: `go test ./... && go vet ./... && gofmt -l .`).

## Workflow follow-up

- Revisar el diff y proponer `/opsx-archive` al cerrar el MR.
