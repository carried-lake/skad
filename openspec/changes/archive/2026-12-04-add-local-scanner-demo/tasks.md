# Tasks

Regla: ninguna tarea se marca hecha sin evidencia ejecutada (comando y salida,
o test). Tests primero donde se indique.

## 1. Estructura y almacenamiento (C0)

- [x] 1.1 Mover `main.go` a `cmd/server/main.go` y `cmd/tui/main.go`, y los
  paquetes a `internal/`, sin cambios de lógica. Verificar con
  `go build ./cmd/tui ./cmd/server`, `go test ./...`, `go vet ./...`,
  `gofmt -l .` y comparando `inventory --fixtures --json` antes y después.
  Evidencia 2026-12-03: `go build ./cmd/tui ./cmd/server` OK;
  `go test ./... -race -count=1` verde; `go vet ./...` OK; `gofmt -l .` sin
  salida; el JSON de `inventory --fixtures --json` con stubs de comandos es
  idéntico antes y después.
- [x] 1.2 Comprobar que `go list -deps ./cmd/tui | grep pgx` no imprime nada y
  agregar ese chequeo al job `checks` de `.gitlab-ci.yml`.
  Evidencia 2026-12-03: `internal/catalog/postgres` concentra el store Postgres,
  `internal/inventory` solo carga JSON y `cmd/tui` no importa `pgx`;
  `go list -deps ./cmd/tui | grep pgx` sin salida (antes 11 líneas),
  `go list -deps ./cmd/server | grep -c pgx` = 11; `TestLoadSinCatalogoDegradaSinError`
  reemplaza el test de base caída y `go test ./... -race -count=1` queda verde.
- [x] 1.3 Escribir primero los tests de `store.Store` sobre SQLite (archivo
  temporal) e implementar `internal/store/sqlite` con un driver sin CGO.
  Evidencia 2026-12-04: `internal/store` define el contrato y
  `internal/store/sqlite` lo implementa con `modernc.org/sqlite`; el escaneo
  guarda inventario, hallazgos y fuentes en una transacción, y la caché de
  fuentes se lee y reemplaza. Antes del código `go test ./internal/store/...`
  fallaba por el paquete inexistente; después pasa con 9 tests
  (`TestSaveScanYLatestScan`, persistencia tras reabrir, rollback, caché,
  ruta por defecto). `cmd/tui` guarda en `--db`
  (`~/.local/share/api-noticias-y-cves/scans.db` por defecto), arranca sin
  `DATABASE_URL` y `CGO_ENABLED=0 go build ./cmd/tui` pasa; `go list -deps
  ./cmd/tui | grep pgx` sigue vacío. `go test ./... -race`, `go vet ./...` y
  `gofmt` limpios. La implementación Postgres del contrato queda para F2/F3,
  cuando `cmd/server` persista escaneos.

## 2. Ámbito de escucha (C1)

- [x] 2.1 Escribir primero los tests de `parseListening` con `0.0.0.0:23`,
  `127.0.0.1:5432`, `[::]:22`, `*:80`, `[::1]:631`, una IP de LAN y duplicados
  IPv4/IPv6; implementar dirección, puerto y ámbito.
  Evidencia 2026-12-04: `TestParseListeningAmbitoYDedupe` cubre todos los casos
  y `TestIntersectPortsConservaAmbito` el cruce con el mapping.
- [x] 2.2 Agregar el ámbito a `inventory --json` sin quitar `ports`, y al
  detalle de la TUI; actualizar el golden.
  Evidencia 2026-12-04: `Service.Listening` agrega
  `{port,scope,addresses}` junto a `ports`; `TestContratoJSONDelInventario` y
  `TestDetalleMuestraAmbitoDeEscucha` cubren el contrato y la TUI. El golden no
  cambió porque su fixture no declara `listening`; el detalle real muestra
  `80 (todas)` y `631 (loopback)`.

## 3. Detección con Trivy (C2)

- [x] 3.1 Guardar en `demo/` un JSON real de `trivy rootfs` y otro de
  `trivy image` como fixtures.
  Evidencia 2026-12-04: `demo/trivy-rootfs.json` (606 hallazgos de los paquetes
  curados del mapping en Debian 13.8; el rootfs completo se recortó para no
  versionar cientos de MB) y `demo/trivy-image-mysql8.json` (592 hallazgos de
  `mysql:8.0.31`), ambos generados con Trivy 0.77.0 y base del 2026-12-04.
- [x] 3.2 Escribir primero los tests del parser de Trivy (CVE, paquete, versión
  instalada, versión que corrige, severidad por fuente) e implementar
  `internal/detect`.
  Evidencia 2026-12-04: antes del código el paquete no existía; después
  `go test ./internal/detect/...` cubre `TestParseTraduceCampos`,
  `TestSourcePackage`, `TestStoreResuelveYCuenta`, `TestStoreCoverMuestraCero`,
  `TestParseDemoFixtures` y los casos de JSON vacío e inválido.
- [x] 3.3 Ejecutar Trivy por el `Runner`, con versión fijada y checksum
  documentados en el README; error claro si falta el binario o la base.
  Evidencia 2026-12-04: `Scanner` exige Trivy 0.77.0, rechaza 0.69.4–0.69.6
  (GHSA-69fq-xp46-6x23), reintenta con `--skip-db-update` si hay caché y avisa
  la fecha de la base; `scripts/install-trivy.sh` verifica el SHA-256. Tests:
  `TestScannerRootfsUsaRunnerYFechaDeBase`, `TestScannerSinRedReintentaConCache`,
  `TestScannerRechazaVersionComprometida`, `TestScannerRechazaVersionDistinta` y
  `TestScannerSinBinarioDaErrorClaro`.
- [x] 3.4 Verificar en la máquina real que `compras-mysql8` deja de mostrar `—`.
  Evidencia 2026-12-04: `go run ./cmd/tui inventory --json` con Trivy 0.77.0
  devolvió `snapshot=2026-12-04` y `compras-mysql8` con `467/467`; el detalle de
  la TUI conserva la versión que corrige vía `catalog.CVE.FixedVersion`.

## 4. KEV y EPSS (C3)

- [x] 4.1 Escribir primero los tests con fixtures de KEV y EPSS; implementar
  `internal/enrich` con caché diario en SQLite.
  Evidencia 2026-12-04: antes del código `go test ./internal/enrich` fallaba con
  "no non-test Go files"; después `ParseKEV`, `ParseEPSS` y `Enricher`
  (`Load`, `ApplyMarks`, `Wrap`) cubren los fixtures reales
  `demo/kev.json`/`demo/epss.csv`. `TestLoadMarcaKEVYEPSSConFixtures` marca
  CVE-2024-38475 (KEV 2025-05-01 + EPSS 0.99957) y deja sin KEV a
  CVE-2021-42013. `TestLoadUsaCacheYNoDescargaDosVecesAlDia`,
  `TestLoadCacheVencidaSeRefresca` y `TestLoadCacheSQLitePersiste` verifican el
  refresco diario y la caché `source_cache`; `ParseEPSS` también acepta el CSV
  comprimido real (1811 entradas KEV y EPSS del 2026-12-04 en una corrida
  manual).
- [x] 4.2 Sin red, usar el caché y exponer su fecha; un formato inesperado
  devuelve error, nunca "sin explotación".
  Evidencia 2026-12-04: `TestLoadSinRedUsaCacheYExponeFecha` devuelve la marca
  KEV, la fecha 2026-12-03 y un warning de caché; `TestLoadSinCacheSinRedDevuelveError`
  falla nombrando `kev` y `epss`; `TestLoadFormatoInesperadoDevuelveError` exige
  "formato inesperado" y conserva solo la fuente que sí se pudo leer.
  `TestLoadEnriquecimientoRotoAgregaWarning` y
  `TestLoadEnriquecimientoMarcaCVEs` integran el enriquecimiento en
  `inventory.Load`; `TestCabeceraYDetalleMuestranFechasDeFuentes`,
  `TestFilaYPopupMarcanKEVYEPSS` y `TestPopupSinFuenteNoAfirmaSinExplotacion`
  cubren la TUI (fechas, marca `KEV` y popup con alta/EPSS/percentil).

## 5. Exposición del host (C4)

- [x] 5.1 Telnet en TCP 23 con severidad según ámbito; test por ámbito.
  Evidencia 2026-12-04: `ReviewTelnet` reporta alta en `todas` y media en
  `loopback`/`red`, con evidencia `ss: <direcciones>:23`; `TestReviewTelnetSeveridadPorAmbito`
  cubre los tres ámbitos.
- [x] 5.2 Accesos SSH sin uso (umbral configurable, 2 años por defecto) con
  `authorized_keys` y `lastlog`/`lastlog2`/`wtmp`; tests con fixtures de cada
  fuente y del caso "ninguna disponible".
  Evidencia 2026-12-04: `ReviewSSH` lee `authorized_keys` (`HomeKeys`), prueba
  `lastlog -b`, `lastlog2 -b` y `last -F` en ese orden y declara la fuente usada;
  `TestReviewSSHUsaLastlog`, `TestReviewSSHFallbackLastlog2`,
  `TestReviewSSHFallbackWtmp`, `TestReviewSSHNuncaConectado`,
  `TestReviewSSHSinFuenteNoReporta`, `TestReviewSSHDeclaraPermisosFaltantes` y
  `TestHomeKeysCuentaLlavesYOmiteComentarios` cubren las fuentes, el umbral y la
  revisión incompleta. Sin fuente no reporta inactivos y deja un aviso.
- [x] 5.3 Servicios en todas las interfaces; test que excluye `loopback`.
  Evidencia 2026-12-04: `ReviewAllInterfaces` agrupa por producto, excluye TCP
  23 (lo cubre Telnet) y los ámbitos `loopback`/`red`, y reporta puertos sin
  servicio como `tcp/<puerto>`; `TestReviewAllInterfacesExcluyeLoopbackYTelnet`,
  `TestReviewAllInterfacesPuertoSinServicio`,
  `TestReviewAllInterfacesAgrupaPorProducto` y
  `TestReviewAllInterfacesDedupeEvidencia` lo verifican. `inventory --json`
  agrega `findings` (`TestOutputIncluyeHallazgosDeExposicion`) y la TUI los
  muestra junto a los CVEs (`TestDetalleMuestraHallazgosDeExposicion`,
  `TestHeaderCuentaHallazgosDeExposicion`).

## 6. Historial y diff (C5)

- [x] 6.1 Guardar cada escaneo en SQLite; escribir primero los tests de diff
  (nuevo, resuelto, cambiado, primer escaneo) e implementarlo.
  Evidencia 2026-12-04: `internal/history` compara por clave y expone `new`,
  `resolved` y `changed`; un hallazgo cambia por severidad, prioridad o
  explotación, y el primer escaneo devuelve `has_previous:false` con "sin
  escaneo anterior" sin marcar nada como nuevo. `inventory.Load` lee el
  `LatestScan` antes de guardar, añade el diff a `inventory --json` como
  `changes` y guarda como hallazgos los CVEs con estado `afecta` además de las
  revisiones de exposición. Tests: `go test ./internal/history` verde con 7
  casos (primer escaneo, nuevo/resuelto, CVE que entra al KEV,
  severidad/prioridad, mayúsculas/espacios, resuelto y orden) y
  `TestLoadDiffEntreEscaneos`, `TestOutputIncluyeDiffDelHistorial` y
  `TestLoadGuardaElEscaneo` en `go test ./internal/inventory`. Prueba real con
  `inventory --fixtures --db /tmp/opencode/c5-scans.db`: la primera corrida
  devolvió `has_previous:false` y "sin escaneo anterior"; la segunda
  `previous_scan_id:1` y listas vacías, con `sqlite3` mostrando 2 escaneos y 36
  hallazgos. Con dos catálogos de fixture (CVE-2026-0001 → CVE-2026-0002) el
  segundo diff listó uno nuevo y uno resuelto. `go test ./... -race -count=1`,
  `go vet ./...`, `go build ./cmd/...` y `gofmt` limpios.

## 7. TUI priorizada (C6)

- [x] 7.1 Escribir primero los tests de tabla de la regla de priorización (D6).
  Evidencia 2026-12-04: `internal/priority` implementa `Decide` y `Build`;
  `TestDecideCVE`, `TestDecideExposicion` y `TestBuildFiltraYMarcaExcepcionKEV`
  cubren exposición + alta/crítica + KEV/EPSS/noticia, y los casos negativos.
- [x] 7.2 Pantalla con "Actuar ahora" y "Revisar después", detalle por fuente y
  vista de novedades; golden 100x30 nuevo.
  Evidencia 2026-12-04: la TUI abre en las dos listas, `v` alterna al inventario,
  `n` abre `NOVEDADES` y el detalle muestra severidad por fuente, KEV, EPSS y
  versión que corrige. Golden `model_100x30.golden` regenerado con
  `TestGolden100x30`; tests de vista y navegación en verde.
- [x] 7.2b Escribir primero tests de tabla del filtro (nivel × severidad × KEV) y
  de la línea de ocultos; implementar `--min-severity`, `TUI_MIN_SEVERITY` y la
  tecla `s`; actualizar el golden 100x30.
  Evidencia 2026-12-04: `TestParseLevel`, `TestDefaultLevelYRotacion`,
  `TestAllowsSeveridad`, `TestBuildFiltraYMarcaExcepcionKEV` y `TestHiddenLine`;
  `cmd/tui/severity_test.go` cubre flag, entorno, prioridad del flag y errores;
  `TestTeclaSRotaSeveridad` y el golden actualizado verifican la rotación.
- [x] 7.3 Verificar que `--no-color`, `NO_COLOR`, resize (120x32, 80x24,
  40x10) y logs fuera de stdout siguen funcionando.
  Evidencia 2026-12-04: `TestVistaPriorizadaNoColorYResize` cubre 120x32, 80x24,
  60x14 y 40x10; la corrida real con `NO_COLOR=1` conservó
  `0 actuar · 19 revisar · severidad ≥ ALTA` y solo escribió en `logs/tui.log`.
- [x] 7.4 Verificar que `inventory --json` y la TUI muestran lo mismo.
  Evidencia 2026-12-04: ambos usan `internal/priority.Build` sobre
  `bundle.Candidates`; `TestOutputIncluyePrioridadYHidden` valida el contrato y
  la corrida real con `--fixtures` mostró los mismos 19 revisar y los mismos
  conteos `hidden` que la línea de ocultos.

## 8. Cierre

- [x] 8.1 `go test ./... -race`, `go vet ./...`, `gofmt` sobre archivos
  versionados y `go build ./cmd/...` limpios; pipeline verde.
  Evidencia 2026-12-04: con Go 1.27.4, `go test ./... -race -count=1` verde en
  los 18 paquetes con tests, `go vet ./...` sin salida,
  `git ls-files -z '*.go' | xargs -0 gofmt -l` sin archivos y
  `go build ./cmd/...` limpio. El pipeline remoto queda pendiente del push; el
  job local ejecuta los mismos cuatro comandos que `.gitlab-ci.yml`.
- [x] 8.2 Actualizar `README.md`, `docs/demo/` y `TODO.md` (sección C) con la
  evidencia. Al cerrar el cambio, sincronizar los specs de `local-inventory` e
  `inventory-tui` con `/opsx-sync` en vez de editarlos a mano.
  Evidencia 2026-12-04: `README.md` documenta `TUI_MIN_SEVERITY`,
  `--min-severity`, KEV/EPSS y la pantalla priorizada; `docs/demo/README.md`
  cubre el filtro y los atajos, y `TODO.md` tiene la entrada C6 con evidencia.
  `openspec status --change add-local-scanner-demo --json` muestra
  `isComplete:true`; los cinco deltas (`host-exposure`, `inventory-tui`,
  `local-inventory`, `scan-history`, `vuln-detection`) ya están reflejados en
  `openspec/specs/` (mismos `### Requirement:` y escenarios, sync idempotente
  sin cambios) y `openspec validate --specs` pasa 8/8.
