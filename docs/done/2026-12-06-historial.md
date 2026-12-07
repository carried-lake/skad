# Historial de ítems cerrados: api-noticias-y-cves

Snapshot de `TODO.md` al 2026-12-06, antes de reducir el TODO a pendientes. Conserva la evidencia de P0-P2, C0-C9, F2 (store/matching/seed), F3 y F4 (auth). El TODO vigente es [`../../TODO.md`](../../TODO.md); el estado por fase, [`../../ROADMAP.md`](../../ROADMAP.md). Las afirmaciones de estado de este snapshot reflejan esa fecha y pueden estar superadas por el roadmap vigente.

---

# TODO: api-noticias-y-cves

Actualizado: 2026-12-06
Leyenda: `[ ]` pendiente, `[x]` hecho, `[~]` en curso.

Ordenado por prioridad. Un ítem no se marca hecho sin evidencia: test que falla
antes, test que pasa después o comando ejecutado con su salida.

> Las entradas cerradas antes de C0.1 conservan rutas, comandos y evidencias de
> esa fecha (`handlers/`, `go run .`, `gofmt -l .`). Desde C0.1 los paquetes
> viven en `internal/`, los binarios se ejecutan con `go run ./cmd/server` o
> `go run ./cmd/tui`, y el CI revisa `gofmt` solo sobre archivos versionados.

> Pendientes abiertos: F7 (ingestión de escaneos, cierra F2), F4 deploy
> (opcional), F5 (email), B4/B7 y T11/T13. Ver Secuenciación en `ROADMAP.md`.

## P0: correctitud

### [x] Arreglar la paginación cuando `fecha_publicacion` es nula

- **Archivos:** `handlers/noticias.go:65-77`, `handlers/cves.go:65-76`,
  `handlers/pagination.go:23-46`.
- **Problema:** con `ORDER BY fecha DESC NULLS LAST`, el cursor con fecha
  excluye todas las filas nulas (`fecha IS NOT NULL AND ...`). Si la página
  termina en una fila nula, el siguiente cursor no tiene fecha y el handler
  devuelve una lista vacía, perdiendo el resto.
- **Fix:** si el cursor tiene fecha, incluir también las filas nulas; si el
  cursor no tiene fecha, continuar por `fecha_publicacion IS NULL AND id < $id`.
  Construir el cursor con `Fecha=nil` cuando la última fila no tiene fecha.
- **Aceptación:** test con 3 filas con fecha y 3 sin fecha, `limit=2`, recorre
  todas las filas exactamente una vez; mismo test para CVEs.
- **Hecho 2026-12-02:** `condicionCursor` y `siguienteCursor` en
  `handlers/pagination.go`, usados por ambos handlers. El cursor con fecha
  incluye las filas nulas y el cursor de una fila nula sigue por `id`.
  Evidencia: `go test ./internal/handlers/` verde con
  `TestCondicionCursorConFecha`, `TestCondicionCursorSinFecha`,
  `TestSiguienteCursorSinFecha` y `TestPaginacionRecorreFechasNulasUnaVez`
  (6 filas, `limit=2`, 3 páginas, sin repetir). El escaneo de filas NULL sigue
  dependiendo del ítem siguiente para funcionar de punta a punta.

### [x] Evitar el escaneo de `NULL` en `fecha_publicacion`

- **Archivos:** `models/cve.go:11`, `models/noticia.go:14`,
  `handlers/cves.go:196-200`, `migrations/000001_init.up.sql:13,24`.
- **Problema:** las columnas son `timestamptz` nullable, pero los modelos usan
  `time.Time`. Un `POST /api/cves` sin fecha guarda `NULL` y el `GET` posterior
  puede fallar al escanear. Lo mismo aplica a noticias creadas a mano.
- **Fix:** usar `*time.Time` en los modelos o `COALESCE` en la consulta. Si se
  usa puntero, ajustar JSON y tests. Si se usa `COALESCE`, el fallback debe ser
  explícito (`creado_en`) y aplicar también al cursor.
- **Aceptación:** `POST /api/cves` sin fecha, luego `GET /api/cves` responde
  200 con la fila; test de handler cubre el caso.
- **Hecho 2026-12-02:** `FechaPublicacion` es `*time.Time` en `models/cve.go` y
  `models/noticia.go`; `nullableFecha` devuelve puntero; `CVEsHandler.Pool` es
  una interfaz mínima (`cveDB`) para inyectar un doble. Evidencia:
  `TestCrearCVEsinFecha` (201 y `fecha_publicacion:null`) y
  `TestListarCVEsConFechaNula` (200, fila nula y cursor sin fecha) con
  `pgxmock`; `TestCVEFechaPublicacionNulaJSON`,
  `TestNoticiaFechaPublicacionNulaJSON` y
  `TestFechaPublicacionAceptaNULLDePostgres` (pgx escanea NULL en `*time.Time`).

### [x] Propagar errores de batch en el sync de CVEs

- **Archivos:** `handlers/cves_sync.go:58-99`.
- **Problema:** `results.Exec()` ignora el error y solo incrementa el contador
  cuando no hay error. Los fallos no se loguean y el endpoint responde como si
  todo hubiera ido bien.
- **Fix:** ejecutar cada batch en una transacción, loguear el error con
  `cve_id`, devolver conteo y error; `Run` decide si falla el sync completo o
  continúa.
- **Aceptación:** test con un lote que fuerza error; el error se ve en logs y el
  contador no lo cuenta como sincronizado.
- **Hecho 2026-12-03:** `persistBatch` abre una transacción por lote, ejecuta el
  `pgx.Batch` y hace `COMMIT` solo si todas las filas pasan; ante el primer
  error registra `cve_id` y `error`, hace `ROLLBACK` y devuelve `(0, error)`.
  `persist` acumula solo lotes confirmados y `Run` propaga el error (falla el
  sync completo, sin seguir golpeando la base). Evidencia:
  `TestPersistCVEConfirmaLote` (2 confirmados), `TestPersistCVERevierteLoteYRegistraError`
  (rollback, contador 0 y log con `cve-2024-2`) y
  `TestPersistCVELoteVacioNoAbreTransaccion`, con `go test ./internal/handlers/` verde;
  `go vet ./...`, `go build ./...` y `go test ./...` limpios.

### [x] Drenar los schedulers antes de cerrar el pool

- **Archivos:** `main.go:98-124`, `main.go:155-183`.
- **Problema:** al recibir SIGTERM, `server.Shutdown` espera HTTP, pero los
  goroutines de sync pueden seguir usando el pool cuando `defer pool.Close()`
  se ejecuta.
- **Fix:** `sync.WaitGroup` para schedulers; cancelar el contexto, esperar a que
  terminen y recién después cerrar el pool. Timeout de drenaje configurable.
- **Aceptación:** test o prueba manual con un sync lento y SIGTERM; el proceso
  espera a que el sync termine o al timeout, sin panic.
- **Hecho 2026-12-03:** `schedulerGroup` agrupa ambos schedulers con un
  `sync.WaitGroup`; `tickCtx` corta los ticks y `runCtx` permite cancelar syncs
  en curso solo si vence el drenaje. En `runServer` el apagado espera
  `server.Shutdown` (con `server.Close` de respaldo) y luego a los schedulers
  antes de que el `defer pool.Close()` cierre el pool. El presupuesto total es
  `SHUTDOWN_TIMEOUT` (default `10s`, validado al arrancar y documentado en
  `.env.example`), con 2 s extra de gracia tras cancelar. Evidencia:
  `TestSchedulerDrenaSyncEnCurso` (no vuelve antes de liberar el sync y no
  dispara un tick extra), `TestSchedulerWaitAgotaTimeout`,
  `TestSchedulerCancelarRunCtxLiberaSyncColgado`,
  `TestSchedulerIntervaloInvalidoNoArranca` y `TestParseDrainTimeout`;
  `go test ./cmd/server -race -count=3` verde y `go test ./...` completo
  verde.

### [x] Evitar syncs simultáneos

- **Archivos:** `handlers/sync.go:44-59`, `handlers/cves_sync.go:22-37`,
  `main.go:98-112`.
- **Problema:** un `POST /api/cves/sync` manual y el scheduler pueden correr a la
  vez. El upsert es idempotente, pero se duplica la carga y los rate limits.
- **Fix:** mutex o `singleflight` por tipo de sync. Si ya está corriendo,
  responder 409 con un mensaje claro o devolver el resultado en curso.
- **Aceptación:** dos POST concurrentes no lanzan dos ingestas; test con un
  cliente falso que cuenta llamadas.
- **Hecho 2026-12-03:** `SyncHandler.Run` y `CVESyncHandler.Run` hacen
  `mu.TryLock()`; si ya hay una ingesta del mismo tipo devuelven
  `ErrSyncEnCurso`. El handler HTTP responde 409 con un mensaje explícito y el
  scheduler loguea la omisión como info, sin duplicar llamadas a HN o NVD.
  `CVESyncHandler.Client` pasó del `*nvd.Client` concreto a la interfaz
  `cveSource` para inyectar el doble. Evidencia:
  `TestSyncHandlerRechazaSyncSimultaneo` y
  `TestCVESyncHandlerRechazaSyncSimultaneo` (segundo POST 409, cliente falso
  con una sola llamada, primer POST termina 200) con
  `go test ./internal/handlers/ -race -count=3` verde; `go test ./... -race`,
  `go vet ./...` y `go build ./...` limpios.

### [x] Alinear el contrato de auth con el código

- **Archivos:** `handlers/auth.go:9-12`, `handlers/auth.go:21-24`,
  `handlers/auth_test.go:23-29`.
- **Problema:** el comentario dice que sin API key configurada devuelve 503,
  pero el código devuelve 401. Un cliente no sabe si el problema es su token o
  la configuración del servidor.
- **Fix:** elegir uno. Recomendado: 503 si `API_KEY` está vacía (servidor mal
  configurado) y 401 si el token falta o es inválido. Actualizar comentario y
  tests.
- **Aceptación:** test con `apiKey=""` y POST espera 503; con key configurada y
  token inválido espera 401.
- **Hecho 2026-12-03:** `RequireAuth` comprueba primero si `apiKey` está vacía
  y devuelve 503 (`Servicio no disponible: API_KEY no configurada`) sin
  `WWW-Authenticate`; con key configurada, token ausente o inválido devuelve
  401 con el challenge Bearer. Los GET/HEAD/OPTIONS siguen públicos en ambos
  casos. Evidencia: `TestRequireAuth` cubre POST con `apiKey=""` (con y sin
  header) → 503 y token inválido → 401; `go test ./internal/handlers/` verde y
  `go test ./... -race`, `go vet ./...` y `go build ./...` limpios.

### [x] Unificar el parseo de fechas

- **Archivos:** `handlers/cves.go:174-193`, `handlers/pagination.go:75-93`.
- **Problema:** dos listas de layouts casi iguales. Un formato aceptado en un
  endpoint no se acepta en el otro.
- **Fix:** un solo helper `parseFecha` con los layouts soportados; usarlo en
  body y query.
- **Aceptación:** tests de ambos endpoints con los mismos formatos.
- **Hecho 2026-12-03:** `handlers/fechas.go` centraliza `layoutsFecha`,
  `parseFecha` y `parseFechaParam`; el body de `POST /api/cves` y los parámetros
  `?desde`/`?hasta` usan el mismo helper y aceptan los cinco formatos
  (RFC3339Nano, RFC3339, fecha sola, sin zona y con espacio). Se eliminó la
  lista duplicada de `cves.go` y `pagination.go`. Evidencia:
  `TestParseFecha` ampliado con `sin zona` y
  `TestParseRangoMismosFormatosQueBody` (compara query y body para los cinco
  formatos) con `go test ./internal/handlers/` verde; `go test ./... -race`,
  `go vet ./...` y `go build ./...` limpios.

### [x] Normalizar la severidad

- **Archivos:** `handlers/cves.go:126-167`, `handlers/cves_sync.go:70-83`,
  `handlers/cves.go:49-52`.
- **Problema:** NVD devuelve `HIGH`, pero `POST /api/cves` acepta `high` y el
  filtro compara exacto. La misma severidad puede no matchear.
- **Fix:** normalizar a mayúsculas y trim al escribir; comparar con
  `upper(severidad) = upper($n)`.
- **Aceptación:** `POST` con `high`, `GET ?severidad=HIGH` devuelve la fila.
- **Hecho 2026-12-03:** `normalizarSeveridad` (`upper(trim())`) se aplica al
  crear por POST, al persistir lotes de NVD y al filtro de listado; la query
  compara con `UPPER(severidad) = UPPER($n)` para cubrir filas antiguas en
  minúsculas. Evidencia: `TestNormalizarSeveridad`,
  `TestCrearYListarCVESeveridadNormalizada` (POST `high` guarda `HIGH` y GET
  `?severidad=HIGH` devuelve la fila) y `TestPersistCVEConfirmaLote` con
  severidades `" high "`/`"low"` normalizadas a `HIGH`/`LOW`; `go test ./... -race`,
  `go vet ./...` y `go build ./...` limpios.

### [x] Corregir el orden de los índices de cursor

- **Archivos:** `migrations/000002_categorias.up.sql:16-17`,
  `migrations/000003_cves_indexes.up.sql:1-2`, `handlers/noticias.go:88`,
  `handlers/cves.go:83`.
- **Problema:** el índice usa `(fecha_publicacion DESC NULLS LAST, id)` pero la
  query ordena `id DESC`. El índice no cubre el desempate completo.
- **Fix:** migración aditiva con `(fecha_publicacion DESC NULLS LAST, id DESC)`
  y borrar el índice viejo solo si no se usa.
- **Aceptación:** `EXPLAIN (ANALYZE, BUFFERS)` muestra Index Scan sin Sort
  adicional con datos representativos.
- **Hecho 2026-12-03:** migración aditiva `000004_cursor_indexes` que recrea
  ambos índices como `(fecha_publicacion DESC NULLS LAST, id DESC)` y revierte
  al orden anterior en el `.down.sql`. `handlers/noticias.go` reemplaza el
  `LEFT JOIN + GROUP BY` por una subquery correlacionada de categorías, para
  que el `LIMIT` se resuelva con el índice en vez de agrupar y ordenar todas
  las filas. Evidencia con Postgres 16 y 20.000 filas por tabla (10 % con fecha
  nula): `EXPLAIN (ANALYZE, BUFFERS)` de CVEs pasa de `Incremental Sort` a
  `Index Scan using idx_cves_fecha_id` (0,05 ms); noticias pasa de
  `Incremental Sort`/39 ms a `Index Scan using idx_noticias_hn_fecha_id` sin
  Sort (0,2 ms). El down y up se aplicaron en el contenedor y
  `pg_indexes` muestra el orden esperado en cada caso. La consulta vieja y la
  nueva devuelven las mismas 20.000 filas (`EXCEPT` en ambos sentidos = 0).
  `go test ./... -race`, `go vet ./...` y `go build ./...` limpios.

## P1: base operativa

### [x] README

- **Contenido:** qué hace, requisitos, `.env`, migraciones, cómo correr, cómo
  correr tests, endpoints, panel, límites conocidos.
- **Aceptación:** alguien que no conoce el repo lo levanta en menos de 10
  minutos siguiendo el README.
- **Hecho 2026-12-03:** `README.md` cubre arranque rápido, requisitos (Go 1.26+,
  Postgres y `sqlx-cli`), tabla completa de variables, migraciones con `sqlx` y
  alternativa con `psql`, comandos `run`/`inventory`/`tui`, contrato de la API
  (auth 401/503, filtros, formatos de fecha, paginación por cursor y ejemplos
  `curl`), tests, logs, estructura, demo y límites conocidos. Se agregaron
  `HN_WORKERS` y `HN_RPS` a `.env.example`, que el código ya aceptaba.
  Evidencia: con Postgres 16 en contenedor y `sqlx-cli 0.7.4`,
  `sqlx migrate run` aplicó las 4 migraciones; el binario arrancó con
  `go run .` y respondió como documenta el README (`/health` 200, `GET
  /api/cves` 200, `POST` sin token 401, `POST` con Bearer 201, `GET
  ?severidad=HIGH` devuelve la fila, `POST /api/noticias` 201). También se
  repitió el arranque en una copia limpia del árbol (sin `.git`, con un `.env`
  nuevo a partir de `.env.example`): `sqlx migrate run` aplicó las 4
  migraciones y `go run .` respondió `/health` 200 y un `POST /api/cves` 201 en
  segundos. `go test ./... -race`, `go vet ./...`, `gofmt -l .` (sin salida) y
  `go build ./...` limpios con Go 1.26.0.

### [x] CI de GitLab

- **Archivo:** `.gitlab-ci.yml`.
- **Contenido:** imagen de Go, cache de módulos, `go test ./...`,
  `go vet ./...`, `gofmt -l .`, `go build ./...`.
- **Aceptación:** pipeline verde en `main`; un `gofmt` roto falla el pipeline.
- **Hecho 2026-12-03:** `.gitlab-ci.yml` usa `golang:1.26`, cachea
  `.go/pkg/mod` con clave por `go.sum`, fija `GOFLAGS=-mod=readonly` y corre el
  job `checks` en merge requests y en la rama por defecto: `go test ./...
  -count=1`, `go vet ./...`, chequeo de `gofmt` sobre archivos versionados
  (`git ls-files '*.go'`, para no recorrer el cache `.go/`) y `go build ./...`.
  Evidencia: YAML parseado con `js-yaml`; los cuatro comandos se ejecutaron
  localmente con Go 1.26.0, `GOPATH` y `GOFLAGS` equivalentes, y quedaron
  verdes; en un fixture con `func  malFormateado( ){}` el mismo bloque de
  `gofmt` imprimió el archivo y salió con código 1, mientras un `.go/` con
  código sucio quedó excluido. El pipeline remoto quedó verde: MR !2 mergeado a
  `main` (`3e84f93`), pipeline del MR `3150084552` y de `main` `3150084868` en
  `success`; el job `checks` (`18622528403`) tardó 73,9 s con
  `go1.26.11 linux/amd64`. Nota de proceso: el merge se hizo ~74 s antes de que
  el job terminara; si se quiere bloquear el merge hasta el verde, activar
  *Pipelines must succeed* en GitLab.

### [x] Health con base de datos

- **Archivo:** `main.go:90-93`.
- **Fix:** `GET /health` hace `pool.Ping` con timeout corto. 200 si responde,
  503 si no.
- **Aceptación:** con la base caída, health devuelve 503; con la base arriba,
  200.
- **Hecho 2026-12-03:** `handlers/health.go` define `HealthHandler` con
  `Pool` (interfaz `pinger`) y `Timeout` (default 2 s); `main.go` monta
  `&handlers.HealthHandler{Pool: pool}`. Responde JSON `{"status":"ok"}` o
  `{"status":"unavailable"}`, y rechaza métodos distintos de GET con 405.
  Evidencia: `TestHealthHandlerOK`, `TestHealthHandlerBaseCaida`,
  `TestHealthHandlerRespetaTimeout` (timeout de 20 ms) y
  `TestHealthHandlerRechazaMetodoNoGET`; prueba real con Postgres 16:
  base arriba `{"status":"ok"} [200]`, contenedor detenido
  `{"status":"unavailable"} [503]` con el error de conexión en el log.
  `go test ./... -race`, `go vet ./...` y `go build ./...` limpios.

### [x] Validación de configuración

- **Archivo:** `config/config.go:46-48`.
- **Fix:** validar `SERVER_PORT`, `HN_WORKERS > 0`, `HN_RPS > 0`,
  `CVE_SYNC_DAYS > 0` y duraciones (`SYNC_INTERVAL`, `CVE_SYNC_INTERVAL`). Un
  intervalo inválido debe fallar al arranque, no solo loguear y omitir el
  scheduler.
- **Aceptación:** tests de `config.Load` con valores inválidos.
- **Hecho 2026-12-03:** `LoadOptional` parsea enteros y flotantes de forma
  estricta (un valor no numérico ya no cae al default) y `Load` ejecuta
  `Config.validate`, que exige `DATABASE_URL`, puerto 1–65535,
  `HN_WORKERS > 0`, `HN_RPS` finito y positivo, `CVE_SYNC_DAYS > 0` e
  intervalos parseables y positivos. Los intervalos vacíos siguen desactivando
  el scheduler correspondiente. Evidencia: `TestLoadValido`,
  `TestLoadRechazaValoresInvalidos` (14 casos: puerto, workers, RPS/NaN, días e
  intervalos), `TestLoadPermiteDesactivarSchedulers`, `TestLoadExigeDatabaseURL`,
  `TestLoadOptionalNoExigeDatabaseURL` y
  `TestLoadOptionalRechazaEnteroInvalido`; además, arrancar el binario con
  `SYNC_INTERVAL="cada rato"` sale con código 1 y
  `config: SYNC_INTERVAL inválido ("cada rato")`. `go test ./... -race`,
  `go vet ./...` y `go build ./...` limpios.

### [x] Límites de servidor

- **Archivo:** `main.go:96`.
- **Fix:** `ReadHeaderTimeout`, `ReadTimeout`, `WriteTimeout`, `IdleTimeout` y
  `http.MaxBytesReader` en los handlers que leen body.
- **Aceptación:** un body de 10 MB en `POST /api/cves` devuelve 413; un cliente
  lento no bloquea el servidor.
- **Hecho 2026-12-03:** `newHTTPServer` configura `ReadHeaderTimeout=5s`,
  `ReadTimeout=30s`, `WriteTimeout=5m` (los syncs corren dentro del handler) e
  `IdleTimeout=60s`. `handlers/body.go` envuelve el body con
  `http.MaxBytesReader` (1 MiB) y distingue `413` de `400`; lo usan
  `POST /api/cves` y `POST /api/noticias`. Evidencia:
  `TestNewHTTPServerConfiguraTimeouts`, `TestCrearCVEReportaBodyDemasiadoGrande`,
  `TestCrearNoticiaReportaBodyDemasiadoGrande` y
  `TestCrearCVEConBodyChicoInvalidoSigueSiendo400`; con el servidor real, un
  JSON de 10 MiB en `POST /api/cves` devolvió `413` con el mensaje de límite, y
  una conexión que envió solo headers parciales fue cerrada por el servidor a
  los 5,00 s. `go test ./... -race`, `go vet ./...` y `go build ./...` limpios.

### [x] `.env.example` con el panel

- **Archivo:** `.env.example`.
- **Fix:** agregar `PANEL_ENABLED=false`, `SERVER_BIND=127.0.0.1` y una nota de
  que el panel no se expone sin auth.
- **Aceptación:** `PANEL_ENABLED=true` con bind vacío falla al arrancar con un
  mensaje accionable.
- **Hecho 2026-12-03:** `.env.example` usa `SERVER_BIND=127.0.0.1` y agrega
  `PANEL_ENABLED=false` con la advertencia de que el panel no tiene auth y no
  debe exponerse. `config.Load` parsea el booleano de forma estricta y, si está
  activo, exige un bind loopback (`127.0.0.1`, `::1`, `[::1]` o `localhost`).
  Evidencia: `TestLoadPanelAceptaLoopback`,
  `TestLoadPanelRechazaBindNoLoopback` (vacío, `0.0.0.0`, IP de LAN y `::`) y
  `TestLoadRechazaPanelEnabledInvalido`; arrancar el binario con
  `PANEL_ENABLED=true SERVER_BIND=''` sale con código 1 y
  `config: PANEL_ENABLED=true exige SERVER_BIND en loopback (127.0.0.1 o ::1)...`.
  `go test ./... -race`, `go vet ./...` y `go build ./...` limpios.

## Antes de P2

### [x] Endurecer el chequeo de `gofmt` en CI

- **Archivo:** `.gitlab-ci.yml`.
- **Fix:** reemplazar `git ls-files '*.go' | xargs gofmt -l` por
  `git ls-files -z '*.go' | xargs -0 gofmt -l`, para que `xargs` no parta una
  ruta con espacios en dos argumentos.
- **Aceptación:** el job `checks` sigue verde en `main`; un archivo `.go` sin
  formatear cuyo nombre tenga espacios hace fallar el pipeline.
- **Hecho 2026-12-03:** el bloque `checks` usa
  `git ls-files -z '*.go' | xargs -0 gofmt -l` y el comentario explica el
  `-z`/`-0`. Evidencia: en un repo git de prueba con `mal formateado.go` sin
  formatear, el bloque nuevo imprime la ruta completa y sale con código 1; tras
  `gofmt -w` sale 0. El comando viejo, con el mismo archivo, devuelve lista
  vacía y solo escribe `stat mal: no such file or directory` /
  `stat formateado.go: no such file or directory` en stderr, así que no
  detectaba el problema. Los cuatro comandos del job, ejecutados con Go 1.26.0
  (`GOPATH=.go`, `GOFLAGS=-mod=readonly`, `GOTOOLCHAIN=local`), quedaron verdes:
  `go test ./... -count=1`, `go vet ./...`, `gofmt` sin archivos listados y
  `go build ./...`. El pipeline remoto se confirmará en el primer push a GitLab
  (no se hizo push en esta sesión).

## P2: enriquecimiento de CVEs

### [x] Migración `000005_watchlist_panel`

- **Archivo:** `migrations/000005_watchlist_panel.up.sql` y `.down.sql`.
- **Contenido:** `cves.vendor`, `cves.product`, `cves.cvss_score`,
  `cves.cvss_vector`, `cves.updated_at`, `cve_products`, `watchlist_items`,
  `watchlist_aliases`, `sync_runs` e índices.
- **Aceptación:** `sqlx migrate run` desde cero y sobre una base existente;
  `sqlx migrate revert` deja el esquema anterior.
- **Hecho 2026-12-03:** migración aditiva e idempotente con las columnas,
  tablas, FK en cascada, backfill de `product` desde `producto` y el índice
  parcial de backfill. Evidencia con Postgres 16: `sqlx migrate run` aplicó las
  5 migraciones en una base vacía; `sqlx migrate revert` eliminó 5 columnas y 4
  tablas (consultas a `information_schema`/`pg_tables` = 0) y el `run` posterior
  volvió a aplicar. En una base con `000001`–`000004` y una fila
  `producto='  PHP   8  '`, al aplicar `000005` quedó `product='php 8'`,
  `vendor=NULL`, `cvss_score=NULL`. `pg_indexes` confirmó
  `idx_cve_products_vendor_product`, `idx_cve_products_product`,
  `idx_watchlist_aliases_alias`, `idx_sync_runs_kind_started`,
  `idx_cves_severidad_fecha` e `idx_cves_backfill` con el `WHERE` esperado.
  `sync_runs` se crea para la frescura del panel; F3 ya escribe una fila por corrida.

### [x] Parsear todos los CPE de NVD

- **Archivos:** `nvd/types.go`.
- **Fix:** `Products []Product` con vendor, product y CPE de todos los
  `cpeMatch`; `Vendor` y `Product` del primero para compatibilidad.
- **Aceptación:** test con un payload con dos CPE devuelve dos productos.
- **Hecho 2026-12-03:** `Product{Vendor, Product, CPE}`,
  `CVE.Products`, `Vendor`/`Product` desde el primer CPE y fallback a `affected`
  solo cuando no hay CPE. El parser separa por `:` no escapados, descarta
  comodines/CPE incompletos, normaliza minúsculas/espacios y deduplica por
  vendor/product. Evidencia: `TestParseProductsTodosLosCPE` (dos CPE, primero
  apache/http_server), `TestParseProductsIgnoraCPEIncompleto`,
  `TestParseProductsSinCPEUsaAffected`, `TestParseProductsDeduplica`,
  `TestParseCPEEscapedColon` y `TestParseProduct`; `go test ./internal/nvd` verde.

### [x] Parsear CVSS score y vector

- **Archivos:** `nvd/types.go`.
- **Fix:** extraer `baseScore` y `vectorString` con prioridad v3.1, v4.0, v3.0,
  v2.
- **Aceptación:** tests con métricas de cada versión y con métricas vacías.
- **Hecho 2026-12-03:** `CVSSScore *float64` distingue ausencia de un 0.0
  válido; `CVSSVector` se toma de la misma métrica; v2 usa `baseSeverity` a
  nivel de métrica. Evidencia: `TestCVSSPrioridad` (v3.1 gana a v4.0),
  `TestCVSSFallbackV2`, `TestBaseSeverityV2EnMetrica`, `TestCVSSVacio`,
  `TestCVSSScoreCeroEsValido` y `TestLastModified`; `go test ./internal/nvd` verde.

### [x] Upsert de CVE y productos en transacción

- **Archivo:** `handlers/cves_sync.go`.
- **Fix:** por lote, `BEGIN`, upsert de `cves`, `DELETE` de `cve_products` del
  CVE y `INSERT` de los productos nuevos, `COMMIT`. Errores logueados.
- **Aceptación:** una CVE con productos reemplaza los viejos, no acumula
  duplicados; un error deja el lote sin cambios.
- **Hecho 2026-12-03:** `persistBatch` construye un `pgx.Batch` por lote con
  upsert, delete e inserts, mantiene un slice paralelo de `cve_id` para loguear
  la sentencia fallida y solo cuenta el lote si todo commitea. Evidencia:
  `TestPersistCVEConfirmaLote`, `TestPersistCVEReemplazaProductos`,
  `TestPersistCVESinProductosConservaCVE`,
  `TestPersistCVERevierteLoteYRegistraError`,
  `TestPersistCVELoteVacioNoAbreTransaccion` y
  `TestIntegracionPersistReemplazaProductos` contra Postgres real (2 productos;
  el re-sync deja 1 y actualiza el CPE). `go test ./internal/handlers -race` verde.

### [x] Backfill de CVEs viejas

- **Archivo:** comando `backfill-cves` en `main.go` y
  `CVESyncHandler.Backfill`.
- **Fix:** leer `cve_id` sin `vendor`/`product`, consultar NVD por `cveId` con
  rate limit y actualizar. Solo si el panel queda vacío por datos viejos.
- **Aceptación:** una CVE vieja pasa de `producto` a `vendor`/`product` y
  aparece en el matching.
- **Hecho 2026-12-03:** `nvd.GetByID` usa el parámetro `cveId` en mayúsculas y
  el delay del cliente; `Backfill` selecciona
  `vendor IS NULL AND product IS NULL AND producto IS NOT NULL`, consulta NVD,
  reutiliza el upsert y continúa si una fila falla. Evidencia:
  `TestGetByIDUsaParametroCveID`, `TestGetByIDSinResultados`,
  `TestGetByIDIgnoraRechazadas`, `TestBackfillEnriqueceYContinuaConErrores`,
  `TestBackfillSinFilasNoAbreTransaccion` y
  `TestIntegracionBackfillEnriqueceVieja` (segunda corrida no llama a NVD).
  Prueba real: `go run . backfill-cves --limit 1` enriqueció
  `cve-2021-44228` con vendor/product, CVSS 10.0 y 166 filas en
  `cve_products`; la consulta de matching se verifica en F2, que es donde se
  implementa. `go run . backfill-cves --limit 5` sin candidatos imprime
  `CVEs enriquecidas: 0`.

### [x] Tests de enriquecimiento

- **Archivos:** `nvd/types_test.go`, `nvd/client_test.go`,
  `handlers/cves_sync_test.go`,
  `handlers/cves_sync_integration_test.go`.
- **Contenido:** CPE sucio, CPE ausente, CVSS v2/v3/v4, severidad vacía.
- **Aceptación:** `go test ./...` verde.
- **Hecho 2026-12-03:** los tests cubren CPE con comodines/incompletos, CPE con
  `:` escapado, deduplicación, fallback `affected`, CVSS v2/v3.1/v4.0, score
  0.0, métricas vacías, `lastModified`, `GetByID` con mayúsculas, rollback y
  reemplazo de productos. Evidencia: `go test ./... -race` verde;
  `TEST_DATABASE_URL=... go test -tags integration ./internal/handlers -run
  TestIntegracion -v` verde con Postgres 16.

### [x] Validar `HN_MAX_ITEMS`

- **Origen:** deuda de configuración detectada al cerrar P1; se agenda en P2.
- **Archivos:** `config/config.go`, `config/config_test.go`.
- **Fix:** exigir `HN_MAX_ITEMS > 0` en `Config.validate`, igual que
  `HN_WORKERS` y `CVE_SYNC_DAYS`. Hoy `HN_MAX_ITEMS=0` hace que el sync no
  inserte nada sin avisar.
- **Aceptación:** `TestLoadRechazaValoresInvalidos` cubre `0` y un valor
  negativo; el arranque falla con un mensaje que nombra la variable.
- **Hecho 2026-12-03:** `Config.validate` rechaza `HN_MAX_ITEMS <= 0`. Evidencia:
  casos `max items cero` y `max items negativo` en
  `TestLoadRechazaValoresInvalidos`; el binario sale con código 1 y
  `config: HN_MAX_ITEMS debe ser mayor que 0, recibido 0` (y `-1`).

## C: escáner local y primera demo usable

Prioridad actual (ver Track C en `ROADMAP.md`). C0 a C9 están cerrados; la
primera demo usable fue C6, C7 agregó el contexto de país, C8 la vigilancia
continua (se adelantó a F4) y C9 el descubrimiento en Arch. Cada ítem sigue la
regla del archivo: no se marca hecho sin evidencia.

### [x] C0.1 Separar binarios en `cmd/` y lógica en `internal/`

- **Archivos:** el `main.go` original se dividió en `cmd/server/main.go` (API,
  schedulers, `backfill-cves`) y `cmd/tui/main.go` (`tui` e `inventory`); los
  paquetes de descubrimiento, catálogo, inventario, TUI, NVD, Hacker News y
  modelos pasaron a `internal/`; `.gitlab-ci.yml` compila ambos binarios.
- **Regla:** un MR solo de movimiento, sin cambios de lógica, para que el diff
  se pueda revisar.
- **Aceptación:** `go build ./cmd/tui` y `go build ./cmd/server` pasan;
  `go list -deps ./cmd/tui | grep pgx` no imprime nada; `go test ./...`,
  `go vet ./...` y `gofmt -l .` limpios; `go run ./cmd/tui inventory --fixtures
  --json` devuelve lo mismo que hoy `go run . inventory --fixtures --json`.
- **Parcial 2026-12-03 (MR1):** binarios en `cmd/server` y `cmd/tui`, paquetes en
  `internal/`, imports y paths de tests actualizados, docs con los comandos
  nuevos y CI compilando ambos binarios. Evidencia:
  `go build ./cmd/tui ./cmd/server`, `go test ./... -race -count=1`,
  `go vet ./...`, `gofmt -l .` sin salida y
  `inventory --fixtures --json` idéntico antes/después (con stubs de
  `systemctl`, `dpkg-query`, `ss` y `podman`).
- **Hecho 2026-12-03 (MR2):** `internal/catalog/postgres` concentra el store
  Postgres y `internal/inventory` solo carga el catálogo JSON; `cmd/tui` ya no
  importa `pgx`. `tui` e `inventory` usan `demo/catalog.json` hasta que C0.2
  agregue SQLite. Evidencia: `go list -deps ./cmd/tui | grep pgx` sin salida
  (antes imprimía 11 líneas), `go list -deps ./cmd/server | grep -c pgx` = 11;
  `TestLoadSinCatalogoDegradaSinError` (reemplaza el test de base caída) y el
  resto de `go test ./... -race -count=1` verdes; `go vet ./...`,
  `gofmt -l .` y `go build ./cmd/tui ./cmd/server` limpios; el JSON de
  `inventory --fixtures --json` sigue idéntico al baseline. CI agrega el check
  de `pgx` para `cmd/tui`.

### [x] C0.2 Interfaz `store.Store` con SQLite

- **Archivos:** `internal/store/store.go` (interfaz) e
  `internal/store/sqlite/`. La implementación Postgres de la misma interfaz
  sigue pendiente y se planifica en F7; F2/F3 usan el store de watchlist.
- **Contenido:** guardar y leer escaneos, hallazgos y caché de fuentes. Driver
  de SQLite sin CGO, para que `cmd/tui` siga siendo un binario estático.
- **Aceptación:** tests del store SQLite contra un archivo temporal; `cmd/tui`
  arranca sin `DATABASE_URL` y sin Postgres instalado.
- **Hecho 2026-12-04:** `internal/store` define `Store` con `SaveScan`,
  `LatestScan`, `Scan`, `SaveCache` y `Cache`, y los tipos `Scan`, `Finding`,
  `Source` y `Cache`; `internal/store/sqlite` implementa el contrato con
  `modernc.org/sqlite` (sin CGO), transacción por escaneo, `ON DELETE CASCADE`,
  WAL y `busy_timeout`. `inventory.Load` guarda el escaneo al terminar si recibe
  un `Saver` y degrada a warning si el historial falla. `cmd/tui` abre el
  archivo con `--db` (default `~/.local/share/api-noticias-y-cves/scans.db` o
  `$XDG_DATA_HOME/...`) y lo usa en `inventory` y en la TUI. Evidencia:
  `go test ./internal/store/... -v` con 9 tests verdes (persistencia tras
  reabrir, rollback con hallazgos duplicados, caché upsert, ruta por defecto) y
  `go test ./internal/inventory` con `TestLoadGuardaElEscaneo` y
  `TestLoadConSaverRotoAgregaWarning` verdes (antes del código,
  `go test ./internal/store/...` fallaba con "no required module provides
  package ...internal/store"). Prueba real:
  `env -u DATABASE_URL go run ./cmd/tui inventory --fixtures --db
  /tmp/opencode/tui-scans.db --json` salió 0 y `sqlite3` mostró
  `scans=1`, inventario de 2.086 bytes y `journal_mode=wal`;
  `CGO_ENABLED=0 go build -o /tmp/opencode/tui-static ./cmd/tui` pasó y
  `go list -deps ./cmd/tui | grep -c 'jackc/pgx'` = 0. `go test ./... -race
  -count=1`, `go vet ./...` y `gofmt -l cmd internal` limpios. El CI agrega el
  build estático con `CGO_ENABLED=0`. La implementación Postgres del mismo
  contrato queda para cuando `cmd/server` persista escaneos: hoy no
  tiene consumidor y C0.2 solo exige el archivo local de la TUI.

### [x] C1 Ámbito de escucha en `internal/discovery/ports.go`

- **Archivos:** `internal/discovery/ports.go` (`parseListening`,
  `intersectPorts`), `internal/discovery/inventory.go` (`Service.Ports`),
  contrato de `inventory --json`, `internal/tui/view.go`.
- **Problema:** `parseListening` corta en el último `:` y se queda solo con el
  puerto; no distingue `0.0.0.0:23` de `127.0.0.1:23`.
- **Fix:** devolver dirección y puerto; clasificar cada puerto como `loopback`,
  `red` o `todas` (`0.0.0.0`, `::`, `*`). Agregar el ámbito al JSON sin quitar
  el campo `ports` actual.
- **Aceptación:** tests con `0.0.0.0:23`, `127.0.0.1:5432`, `[::]:22`, `*:80`,
  `[::1]:631`, una IP de LAN y duplicados IPv4/IPv6; la TUI muestra el ámbito
  en el detalle.
- **Hecho 2026-12-04:** `parseListening` agrupa por puerto, conserva las
  direcciones únicas en `addresses` y asigna el ámbito más amplio encontrado
  (`todas` > `red` > `loopback`). `Service` mantiene `ports` y agrega
  `listening`, por ejemplo
  `{"port":80,"scope":"todas","addresses":["0.0.0.0","::"]}`. La TUI y
  `inventory` en texto muestran `80 (todas)` o `631 (loopback)`, y los
  servicios armados a mano siguen cayendo a los números de `ports`. Evidencia:
  `TestParseListeningAmbitoYDedupe` cubre `0.0.0.0:23`, `127.0.0.1:5432`,
  `[::]:22`, `*:80`, `[::1]:631`, una IP de LAN y el mismo puerto en IPv4/IPv6;
  `TestIntersectPortsConservaAmbito`, `TestDiscoverApacheResuelvePorExecStart` y
  `TestDetalleMuestraAmbitoDeEscucha` verifican el cruce y el detalle;
  `TestContratoJSONDelInventario` exige el campo `listening` con su `scope`.
  `go test ./... -race -count=1`, `go vet ./...`, `go build ./cmd/tui
  ./cmd/server` y `gofmt -l cmd internal` limpios. Prueba real:
  `go run ./cmd/tui inventory --fixtures --db /tmp/opencode/c1-scans.db --json`
  devolvió `apache2` con `ports:[80]`, `scope:"todas"` y `addresses:["*"]`;
  cups con `631` en `127.0.0.1` y `::1` como `loopback`; el texto mostró
  `80 (todas)` y `631 (loopback)`.

### [x] C2 Detección con Trivy en `internal/detect`

- **Archivos:** `internal/detect/` (nuevo), con la misma interfaz que
  `internal/catalog`; `scripts/gen-demo-catalog.sh` queda como respaldo offline.
- **Contenido:** `trivy rootfs / --scanners vuln --format json` para el host y
  `trivy image` por contenedor; traducir el JSON al modelo propio (CVE, paquete,
  versión instalada, versión que corrige, severidad por fuente).
- **Seguridad:** versión de Trivy fijada con checksum o digest; nunca `latest`
  ni v0.69.4, v0.69.5 o v0.69.6 (GHSA-69fq-xp46-6x23).
- **Aceptación:** test con un JSON de Trivy de fixture; el contenedor
  `compras-mysql8` deja de mostrar `—`; sin red y con la base en caché, el
  escaneo funciona y avisa la fecha de la base.
- **Hecho 2026-12-04:** `internal/detect` define `Vulnerability` y `Report`
  (CVE, paquete, paquete fuente desde el PURL, versión instalada, versión que
  corrige, estado, severidad por fuente y resumen), parsea el JSON de Trivy y
  expone un `Store` que implementa `catalog.Store`. `Scanner` ejecuta
  `trivy rootfs / --scanners vuln --pkg-types os --format json` para el host y
  `trivy image` por contenedor; si no hay socket de podman usa
  `podman save` + `trivy image --input`. Verifica la versión fijada
  **0.77.0** (SHA-256
  `c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6`),
  rechaza `0.69.4`–`0.69.6` y, si no hay red con caché, reintenta con
  `--skip-db-update`; la fecha de la base sale de `db/metadata.json` y se
  muestra como snapshot. `scripts/install-trivy.sh` verifica el checksum.
  `inventory` usa detección real sin `--fixtures` y cae al catálogo JSON con un
  warning si Trivy falla. Evidencia: `go test ./internal/detect/...` verde con
  parser (campos, PURL, severidad por fuente, JSON vacío e inválido), store
  (productos, conteos, `Cover`, fecha), scanner (argumentos, reintento offline,
  versión comprometida, versión distinta, fallback podman, binario ausente) y
  parseo de los dos JSON reales de `demo/`; `go test ./internal/inventory/...`
  verde con `TestLoadConDeteccionTrivyMarcaElContenedor` y
  `TestLoadDeteccionFallaUsaCatalogoJSON`. Prueba real con Trivy 0.77.0 y el
  contenedor `compras-mysql8` arriba: `go run ./cmd/tui inventory --json`
  devolvió `snapshot=2026-12-04`, `compras-mysql8` con `467/467` (antes `—`),
  `apache2` `8/8`, `cups` `27/27` y `smbd` `7/7`. En una captura de la TUI
  (120x32) el contenedor muestra `467/467`, `Estado: 467 afectan / 467
  revisadas` y la lista de CVEs con la versión que corrige. `README.md` documenta la
  versión, el checksum, el caché y el modo offline. `go test ./... -race`,
  `go vet ./...`, `go build ./cmd/...` y `gofmt` limpios.

### [x] C3 KEV y EPSS en `internal/enrich`

- **Contenido:** descarga diaria del catálogo KEV de CISA y del CSV de EPSS de
  FIRST a un caché local; cada CVE lleva `kev` (y fecha de alta) y `epss`.
- **Aceptación:** con fixtures, un CVE del KEV queda marcado y otro no; sin red
  se usa el caché y la TUI muestra su fecha; un formato inesperado da error
  explícito, nunca "sin explotación".
- **Hecho 2026-12-04:** `internal/enrich` parsea KEV (JSON) y EPSS (CSV o gzip),
  guarda cada fuente en `source_cache` vía `store.Store`, refresca como máximo
  cada 24 h y expone la fecha de contenido (`dateReleased`/`score_date`). Si la
  descarga falla y hay caché, la usa con warning; sin caché o con formato
  inválido devuelve error y no declara la fuente como cargada.
  `catalog.CVE` agrega `KEV`, `KEVDateAdded`, `EPSS` y `EPSSPercentile`;
  `inventory.Load` envuelve el catálogo con las marcas y `cmd/tui` usa el
  historial SQLite como caché. Fixtures: `demo/kev.json` (3 entradas reales del
  2026-12-03) y `demo/epss.csv` (5 scores reales del 2026-12-04). Evidencia:
  `go test ./internal/enrich -v` verde con 16 tests (parseo, filtrado,
  rechazo de formato, caché fresca/vencida, SQLite y offline);
  `TestLoadMarcaKEVYEPSSConFixtures` marca CVE-2024-38475 y deja sin KEV a
  CVE-2021-42013; `TestLoadSinRedUsaCacheYExponeFecha` y
  `TestLoadCacheSQLitePersiste` cubren el modo sin red; la corrida real con las
  URLs de CISA/FIRST descargó 1811 KEV y 2 EPSS pedidos, guardó el caché y
  releyó offline con las fechas 2026-12-03/2026-12-04. TUI:
  `TestCabeceraYDetalleMuestranFechasDeFuentes`, `TestFilaYPopupMarcanKEVYEPSS`
  y `TestPopupSinFuenteNoAfirmaSinExplotacion`. `go test ./... -race -count=1`,
  `go vet ./...`, `go build ./cmd/...` y `gofmt -l cmd internal` limpios;
  `go run ./cmd/tui inventory --fixtures` funciona sin avisos.

### [x] C4 Revisiones de exposición en `internal/exposure`

- **Contenido (demo):**
  - Telnet en TCP 23: alta si el ámbito es `todas`, media si es `loopback` o
    `red`.
  - Accesos SSH sin uso: llaves en `authorized_keys` y usuarios sin conexión en
    más de un umbral configurable (2 años por defecto), según `lastlog`,
    `lastlog2` o `wtmp`; severidad media.
  - Servicios en todas las interfaces: severidad media.
- **Formato:** cada hallazgo lleva id, severidad, servicio y evidencia (la línea
  o el dato que lo sostiene).
- **Aceptación:** un test con fixtures por revisión; la TUI los muestra junto a
  los CVEs; el hallazgo dice qué fuente de últimos accesos se usó.
- **Hecho 2026-12-04:** `internal/exposure` define `Finding` (id, tipo,
  severidad, servicio, evidencia y fuente) y tres revisiones. Telnet reporta
  alta en `todas` y media en `loopback`/`red`. SSH lee `authorized_keys` con
  `HomeKeys`, prueba `lastlog -b`, `lastlog2 -b` y `last -F` (wtmp) en ese orden
  y declara la fuente; sin fuente no inventa inactivos y deja la revisión como
  incompleta. Todas las interfaces agrupa por producto, excluye TCP 23 y
  `loopback`/`red`, y reporta puertos sin servicio como `tcp/<puerto>`.
  `inventory --json` agrega el arreglo `findings` y la TUI lo muestra en el
  detalle como "Exposición (N)" junto a los CVEs, con la fuente de últimos
  accesos. Evidencia: `go test ./internal/exposure -v` verde (incluye
  `TestReviewTelnetSeveridadPorAmbito`, `TestReviewSSHUsaLastlog`,
  `TestReviewSSHFallbackLastlog2`, `TestReviewSSHFallbackWtmp`,
  `TestReviewSSHSinFuenteNoReporta` y
  `TestReviewAllInterfacesExcluyeLoopbackYTelnet`); `TestLoadEjecutaRevisionesDeExposicion`,
  `TestOutputIncluyeHallazgosDeExposicion`,
  `TestDetalleMuestraHallazgosDeExposicion` y
  `TestHeaderCuentaHallazgosDeExposicion` cubren el cableado. Prueba real:
  `env -u DATABASE_URL go run ./cmd/tui inventory --fixtures --db
  /tmp/opencode/c4-scans.db --json` salió 0, devolvió 18 hallazgos (por ejemplo
  `samba` con `0.0.0.0:139, 0.0.0.0:445` y `openssh` con `0.0.0.0:22`) y avisó
  `SSH: no se pudo leer /root/.ssh/authorized_keys: permission denied` como
  revisión incompleta, sin marcar usuarios como inactivos. `sqlite3` mostró
  `scans=1`, `scan_findings=18`; `go test ./... -race -count=1`, `go vet ./...`,
  `go build ./cmd/...` y `gofmt -l cmd internal` limpios.

### [x] C5 Historial y diff de escaneos

- **Contenido:** cada escaneo se guarda en SQLite con fecha; el diff marca
  nuevo, resuelto y cambiado (por ejemplo, un CVE que entra al KEV).
- **Aceptación:** dos escaneos de fixture producen el diff esperado; el primer
  escaneo dice "sin escaneo anterior" en vez de marcar todo como nuevo.
- **Hecho 2026-12-04:** `internal/history` compara por clave los hallazgos de
  `store.Scan` y expone `new`, `resolved` y `changed`; un hallazgo cambia si
  cambian severidad, prioridad o explotación. `inventory.Load` lee el
  `LatestScan` antes de guardar, calcula el diff y lo publica en
  `inventory --json` como `changes`; el primer escaneo responde
  `has_previous:false` y `"sin escaneo anterior"`. El historial guarda las
  revisiones de exposición y los CVEs con estado `afecta` (las revisadas no
  generan ruido). Evidencia: `go test ./internal/history` verde con 7 casos
  (primer escaneo, nuevo/resuelto, CVE que entra al KEV, severidad/prioridad,
  mayúsculas/espacios, resuelto y orden) y
  `TestLoadDiffEntreEscaneos`/`TestOutputIncluyeDiffDelHistorial` en verde.
  Prueba real con `inventory --fixtures --db /tmp/opencode/c5-scans.db`: la
  primera corrida devolvió `has_previous:false` y `"sin escaneo anterior"`; la
  segunda `previous_scan_id:1`, listas vacías y `sqlite3` mostró 2 escaneos y
  36 hallazgos. Con dos catálogos de fixture (CVE-2026-0001 → CVE-2026-0002) el
  segundo diff listó uno nuevo y uno resuelto. `go test ./... -race -count=1`,
  `go vet ./...`, `go build ./cmd/...` y `gofmt` limpios. La vista de novedades
  dentro de la TUI se cerró en C6.

### [x] C6 TUI priorizada

- **Archivos:** `internal/priority/`, `internal/tui/model.go`,
  `internal/tui/update.go`, `internal/tui/view.go`, `internal/inventory/`,
  `internal/catalog/catalog.go`, `internal/detect/detect.go`,
  `cmd/tui/severity.go`, `internal/tui/testdata/model_100x30.golden`.
- **Contenido:** pantalla principal con **Actuar ahora** (expuesto + alta o
  crítica + KEV, EPSS sobre un umbral configurable o noticia de explotación) y
  **Revisar después** (el resto); detalle con la opinión de cada fuente por
  separado y la versión que corrige; vista de novedades del diff.
  - Filtro de severidad configurable: nivel ALTA por defecto; `--min-severity`
    o `TUI_MIN_SEVERITY` (el flag gana); tecla `s` para rotar CRÍTICA, ALTA,
    MEDIA, BAJA y TODAS; nivel visible en la cabecera; línea de ocultos por
    severidad al pie de cada lista; KEV o noticia de explotación siempre
    visibles con su marca; sin severidad ocultos salvo en TODAS y contados
    aparte; scroll dentro del panel, sin paginación.
- **Aceptación:** golden 100x30 nuevo; `inventory --json` y la TUI muestran lo
  mismo; con todo al día la pantalla lo dice; se mantienen `--no-color`,
  `NO_COLOR`, resize y logs fuera de stdout. `--min-severity=media` muestra las
  medias; `s` rota el nivel; un CVE en KEV bajo el umbral aparece igual; la
  línea de ocultos cuadra con `inventory --json --min-severity=<nivel>`.
- **Hecho 2026-12-04:** `internal/priority` define la regla D6
  (`Decide`/`Build`), los niveles `CRÍTICA..TODAS`, la excepción KEV/noticia y
  la línea de ocultos. `inventory.Load` arma un `Candidate` por CVE y por
  hallazgo de exposición, marca `priority` en cada `findings` y publica
  `priority` (`actuar`, `revisar`, `hidden_actuar`, `hidden_revisar`) más
  `hidden` total en `inventory --json`; `cmd/tui` comparte el flag
  `--min-severity` y `TUI_MIN_SEVERITY` con el mismo parser. La TUI abre en
  Actuar ahora / Revisar después, `v` alterna al inventario, `s` rota el nivel,
  `n` muestra el diff, `pgup`/`pgdown`/`home`/`end` hacen scroll y el detalle
  muestra severidad por fuente de Trivy, KEV, EPSS y versión que corrige.
  Evidencia: `internal/priority` verde con tests de tabla de regla, niveles,
  rotación, visibilidad, KEV bajo umbral, `sin severidad` y línea de ocultos;
  `internal/inventory` verde con `TestOutputIncluyePrioridadYHidden`,
  `TestLoadClasificaPrioridadYGuardaAccion` y
  `TestBuildPriorityMarcaAccionEnFindings`; `internal/tui` verde con
  `TestVistaPriorizadaMuestraListasYDetalle`, `TestExcepcionKEVVisibleBajoUmbral`,
  `TestTeclaSRotaSeveridad`, `TestVistaNovedadesMuestraDiff`,
  `TestVistaInventarioConAtajoV`, `TestDetalleMuestraSeveridadPorFuenteYVersionQueCorrige`,
  `TestScrollDentroDelPanelPriorizado`, `TestVistaPriorizadaNoColorYResize` y el
  golden 100x30 nuevo. Prueba real con `--fixtures`: `inventory --json
  --min-severity=alta` devolvió `hidden` `{media:64, baja:111, sin_severidad:655}`
  y 19 revisar visibles; con `--min-severity=media` los ocultos bajaron a
  `baja:111, sin_severidad:655` y revisar subió a 83; `--min-severity=urgente`
  salió con código 2 y nombra el flag y los valores válidos. La TUI con
  `NO_COLOR=1` mostró `0 actuar · 19 revisar · severidad ≥ ALTA`, escribió el
  log solo en `logs/tui.log` y mantuvo el layout en 100x30.
  `go test ./... -race -count=1`, `go vet ./...`, `go build ./cmd/...` y
  `gofmt -l cmd internal` limpios.

### [x] C7 Noticias por CVE con contexto de país (después de la demo)

- **Contenido:** alertas del CSIRT Nacional de Chile que mencionen el CVE, como
  marca "alertado en Chile"; Hacker News como fuente secundaria.
- **Primer paso:** confirmar si `csirt.gob.cl` publica un feed (RSS, JSON) o hay
  que leer su sitio.
  **Hecho 2026-12-04:** publica API v1 sin auth en
  `https://csirt.gob.cl/api/v1/alerts/` (con `from_date`, `to_date`, `page`,
  `page_size`; límite declarado de 10 req/min) y RSS en
  `https://csirt.gob.cl/rss/alertas`. La API trae `vulnerabilities[].code` con
  los CVE; el RSS no. El cambio OpenSpec `add-csirt-cve-news` queda propuesto
  con la API como fuente y Hacker News fuera de esta iteración.
- **Aceptación:** un CVE alertado por el CSIRT queda marcado y sube a "Actuar
  ahora" si además está expuesto.
- **Hecho 2026-12-04:** `internal/news` consulta la API v1 del CSIRT con ventana
  de 90 días, `page_size=100`, tope de 20 páginas y límite de 10 req/min; cruza
  solo `vulnerabilities[].code` y guarda `demo/csirt-alerts.json` como fixture
  real (AVC26-00739 menciona CVE-2026-93546 del catálogo de demo). La respuesta
  se cachea 24 h en `source_cache` (`csirt`); sin red se usa el caché con aviso
  y sin caché la fuente queda no disponible, nunca "sin alertas". La marca
  viaja por `catalog.Alert`/`CVE.Alerts`, `priority.Candidate` (`alerted`,
  `alerts`) y el contrato JSON (candidatos + `sources`), y la TUI muestra `CL`,
  `CSIRT Chile`, fecha, título y URL en detalle y popup. Evidencia:
  `go test ./internal/news` verde (parser, paginación, tope, dedupe, caché
  fresca/vencida/offline, fixture, límite y `Wrap`);
  `TestDecideCVEConAlertaCSIRT` (expuesto+ALTA+alerta → actuar; alerta sola no
  promueve) y `TestBuildExcepcionAlertaCSIRT`; `TestLoadMarcaAlertasDelCSIRT`,
  `TestOutputIncluyeAlertaYFuenteCSIRT`, `TestFilaYDetalleMarcanAlertaCSIRT`,
  `TestDetalleSinFuenteCSIRTNoAfirmaSinAlerta` y
  `TestConsistenciaTUIYJSONConAlertaCSIRT`. Prueba real:
  `go run ./cmd/tui inventory --fixtures --json` devolvió
  `CVE-2026-93546` con `alerted:true` y la alerta `AVC26-00739` (2026-10-13), y
  `sources` incluyó `csirt` con fecha `2026-12-01`. `go test ./... -race
  -count=1`, `go vet ./...`, `go build ./cmd/...` y `gofmt` sobre archivos
  versionados quedaron limpios.

### [x] C8 Ejecución continua y envío a Wazuh (después de la demo)

- **Hecho 2026-12-06:** change `add-continuous-watch`: `tui watch` con ciclos
  periódicos y `--once`, alerta solo para lo nuevo o cambiado en "Actuar
  ahora", outbox SQLite con dedupe por canal y reintento, resumen diario,
  webhook HTTP y syslog RFC 5424, y triage (`tui triage` + detalle en la TUI).
  Evidencia: `TestCycleDosCorridasUnEvento`, `TestDrainReintentaPendiente` y
  `TestSyslogUDP/TCP`; prueba manual con listener local: dos corridas del mismo
  hallazgo producen un solo POST y el envío a un puerto cerrado queda pendiente
  y se entrega en la corrida siguiente. `go test ./... -race -count=1`,
  `go vet ./...`, `go build ./cmd/...` y `gofmt -l cmd internal` limpios.

### [x] C9 Descubrimiento nativo en Arch (`pacman`)

- **Hecho 2026-12-06:** change `add-arch-support`: detección por
  `/etc/os-release` con override `--distro`/`DISTRO`, backend `pacman` (`-Q` y
  `-Qo` en una sola llamada), aliases Arch en `demo/mapping.json`,
  `FixtureRunner` determinista con `demo/host-fixtures.json`, catálogo Debian
  solo en Debian/`--catalog`, campos `distro`, `package_backend` y
  `package_source`, y `skad --demo` como única vía de fixtures.
- **Evidencia:** `go test ./internal/discovery ./internal/inventory
  ./internal/tui ./cmd/tui`; en CachyOS `inventory --json` devuelve
  `distro=arch`, `package_backend=pacman`, `package_source=os-release` y
  versiones reales; `inventory --fixtures --json` devuelve el host Debian (5
  unidades, 4 mapeadas) con `package_source=fixtures`; `watch --once --fixtures`
  completa sin stubs en el `PATH`.

### [x] Decidir la relación escaneo–watchlist

- **Decisión (2026-12-03):** el escaneo complementa la watchlist. Cada servicio
  detectado crea o actualiza una entrada `exact` de la máquina y se reemplazan
  en cada escaneo; la watchlist manual queda para lo que el escaneo no ve.
- **Evidencia:** anotado en `ROADMAP.md` (F2), `DESIGN.md` y
  `docs/demo/TODO-DEMO.md`.

### [x] C11 Reemplazo de Trivy por fuentes nativas

- **Hecho 2026-12-06:** change `remove-trivy-native-detection` (archivado). Se
  eliminaron `scripts/install-trivy.sh`, `internal/detect/scanner.go`, los
  fixtures `demo/trivy-*.json` y `TRIVY_CACHE_DIR`. `internal/detect` consulta
  OSV.dev en Debian/Ubuntu, el tracker de Arch con `vercmp` propio y MSRC en
  Windows, con caché diaria en `source_cache` y conteos en `—` sin fuente.
  `scripts/skad` queda como único lanzador (`--run`, `--demo`, `--inventory`,
  `--watch`, `--triage`).
- **Evidencia:** `go test ./... -count=1`, `go vet ./...`, `gofmt -l`,
  `go build ./cmd/tui ./cmd/server`, builds cruzados de Windows amd64/arm64 y
  `openspec validate remove-trivy-native-detection --strict`; smoke real en
  Debian/Ubuntu y Arch (sin red usa el caché con aviso; sin caché queda en `—`).

## F2: watchlist y matching

Store, matching y seed cerrados. La alimentación automática desde el escaneo
pasa a F7; F2 queda parcial hasta entonces.

### [x] Store de watchlist

- **Archivos:** `internal/watchlist/watchlist.go` e
  `internal/watchlist/postgres/store.go` (en vez de
  `internal/handlers/panel_store.go`, para no mezclar el SQL con la capa HTTP).
- **Contenido:** listar, crear, borrar y resolver aliases. Normalizar texto con
  `lower(btrim())` y colapsar espacios.
- **Aceptación:** tests de normalización y de unicidad de label.
- **Hecho 2026-12-04:** `List`, `Create` y `Delete` normalizan etiqueta, vendor,
  product y aliases con `watchlist.Normalizar`; la etiqueta única se protege con
  el `23505` de Postgres mapeado a `ErrEtiquetaDuplicada`, la baja inexistente
  devuelve `ErrNoEncontrado` y un alias que coincide con otra etiqueta devuelve
  `ErrValidacion` con el nombre en conflicto. El alta inserta ítem y aliases en
  una sola sentencia (`WITH ... unnest`), sin dejar ítems a medias. Evidencia:
  `TestNormalizar`, `TestPrepararItem`, `TestPrepararAliases`,
  `TestCreateNormalizaYDevuelveAliases`, `TestCreateEtiquetaDuplicada`,
  `TestCreateAliasEnConflicto`, `TestListDevuelveAliases` y
  `TestDeleteInexistente` con `go test ./internal/watchlist/...` verde;
  `TestIntegracionCreateListDelete` repite alta, listado, duplicado y baja
  contra Postgres 16 con `TEST_DATABASE_URL=... go test -tags integration
  ./internal/watchlist/postgres`.

### [x] Matching exact, vendor y alias

- **Archivos:** `internal/watchlist/watchlist.go` (matching puro) e
  `internal/watchlist/postgres/store.go` (query de matches).
- **Contenido:** funciones puras para decidir si un `cve_product` matchea una
  `watchlist_item`; query SQL que devuelve etiquetas y modos.
- **Aceptación:** tests de los tres modos, con case y espacios; una CVE con dos
  productos devuelve una fila y dos etiquetas.
- **Hecho 2026-12-04:** `DerivarModo` elige `exact`, `vendor` o `alias` y
  `Coincide` devuelve el motivo más específico; los aliases son aditivos, así
  que un ítem `exact` también matchea por `httpd`/`php-fpm`. `Matches` agrupa con
  `GROUP BY c.id`, arma las coincidencias con `jsonb_agg`, calcula el total con
  `count(*) OVER ()` y ordena por severidad, fecha con nulos al final y
  `cve_id`; las etiquetas y coincidencias se deduplican y ordenan por
  especificidad. Evidencia: `TestDerivarModo`, `TestCoincideExact`,
  `TestCoincideVendor`, `TestCoincideAlias`,
  `TestCoincideAliasDeItemExacto`, `TestCoincideIgnoraMayusculasYEspacios`,
  `TestOrdenarMatches`, `TestEtiquetas`, `TestMatchesUnaFilaPorCVE`,
  `TestMatchesOrdenYTotal` y `TestMatchesSinResultados`, con
  `go test ./internal/watchlist/...` verde.

### [x] Seed mínimo

- **Archivos:** `migrations/seed_watchlist.sql` y sección del `README.md`.
- **Contenido:** PHP, Apache y PostgreSQL con vendor/product y aliases
  conocidos.
- **Aceptación:** después del seed y un sync, el panel muestra al menos una CVE.
- **Hecho 2026-12-04:** el seed inserta los tres ítems (`php`, `apache http
  server`, `postgresql`) y siete aliases con `ON CONFLICT DO NOTHING`; el README
  documenta `psql -f`, la consulta de verificación y el rollback por etiqueta.
  Evidencia: `TestSeedIdempotente` (aplicado dos veces deja 3 ítems y 7 aliases)
  contra Postgres 16; prueba real con `psql -f -` dos veces (`INSERT 0 0`) y la
  consulta del README con una CVE de demo devolvió `CVE-2099-9100 | php`. El
  render del panel llegó en F3; F2 verifica el match a nivel de store.

### [x] Tests de matching con datos reales

- **Archivos:** `internal/watchlist/postgres/integration_test.go`.
- **Contenido:** fixtures de NVD con PHP, Apache HTTP Server y PostgreSQL.
- **Aceptación:** match esperado y no match de un producto parecido.
- **Hecho 2026-12-04:** `TestIntegracionMatchesConDatosReales` inserta tres CVEs
  y cuatro productos, aplica el seed y comprueba que PHP, Apache y PostgreSQL
  matchean, que la CVE con dos productos de PHP aparece una sola vez con dos
  coincidencias (`exact` y `alias php-fpm`), que la CRITICAL queda primera y que
  `phpmyadmin/phpmyadmin` no matchea con la watchlist de PHP. Evidencia con
  Postgres 16 en contenedor y las cinco migraciones: `TEST_DATABASE_URL=... go
  test -tags integration ./internal/watchlist/postgres -v` verde.

### [ ] Alimentación de la watchlist desde el escaneo

- **Alcance:** cada servicio detectado crea o actualiza una entrada `exact` del
  host y las entradas se reemplazan en cada escaneo.
- **Prerrequisito:** F3, C5 y C8.
- **Aceptación:** dos escaneos ingeridos no duplican entradas y el panel muestra
  solo los servicios del último escaneo.
- **Nota:** el store Postgres y el punto de ingestión se detallan en F7.

## F3: panel local

### [x] Config `PANEL_ENABLED`

- **Archivos:** `internal/config/config.go`, `.env.example`,
  `cmd/server/main.go`.
- **Fix:** panel apagado por defecto; si se activa, exigir `API_KEY` y bind
  loopback (esto último se levantó en F4).
- **Hecho 2026-12-03:** `config.Load` parsea el booleano de forma estricta y
  exige bind loopback cuando está activo (`internal/config/config.go:129`). Evidencia:
  `TestLoadPanelAceptaLoopback`, `TestLoadPanelRechazaBindNoLoopback` y
  `TestLoadRechazaPanelEnabledInvalido`. Prueba real: `PANEL_ENABLED=true
  SERVER_BIND=''` sale con código 1 y un mensaje accionable.
- **Actualizado 2026-12-06 (F4):** el bind público ya no se rechaza porque el
  panel exige `API_KEY` y auth. Evidencia: `TestLoadPanelAceptaBindPublico` y
  `TestLoadPanelAceptaLoopback`; `TestLoadPanelRechazaBindNoLoopback` se retiró.

### [x] Montar las rutas del panel

- **Archivos:** `cmd/server/main.go`, `internal/handlers/panel.go`.
- **Fix:** con `PANEL_ENABLED=false` no registrar rutas de panel; con `true`,
  montar el handler una sola vez y servir la página "panel desactivado" en `/`.
- **Aceptación:** `PANEL_ENABLED=false` responde 404 en `/watchlist` y
  `/cves/{id}`, y `/` muestra la página de panel desactivado; `true` monta las
  rutas sin duplicar registros.
- **Hecho 2026-12-04:** `registrarPanel` monta `GET /{$}`, `POST /watchlist`,
  `GET|POST /watchlist/{id}/delete`, `GET /cves/{cve_id}`,
  `POST /panel/sync` y `GET /static/panel.css` solo con el flag activo; apagado,
  un catch-all responde 404 con la instrucción `PANEL_ENABLED=true`. Evidencia:
  `TestPanelDesactivadoResponde404` (cuatro rutas) y
  `TestPanelActivoMontaRutas` (patrón de cada ruta), más `TestPanelDesactivado`
  en handlers; `go test ./cmd/server ./internal/handlers` verde.

### [x] Handler del panel

- **Archivo:** `internal/handlers/panel.go`.
- **Contenido:** `GET /`, `POST /watchlist`, `POST /watchlist/{id}/delete`,
  `GET /cves/{cve_id}`.
- **Aceptación:** tests `httptest` con store falso; alta y baja cambian el HTML;
  detalle 404 si el CVE no existe.
- **Hecho 2026-12-04:** `PanelHandler` depende de una interfaz `PanelStore` y
  de `PanelSyncer`; `fakePanelStore` cubre home, alta, baja, filtros, detalle,
  sync, CSS y errores. El alta responde 303 y los errores de validación 422 con
  los valores tipeados; `return_to` rechaza open redirects. Evidencia:
  `TestPanelHomeListaWatchlistYMatches`, `TestPanelAltaRedirigeYNormaliza`,
  `TestPanelAltaDuplicadaConservaValores`, `TestReturnToRechazaOpenRedirect`,
  `TestPanelBajaConfirmacionYBaja`, `TestPanelBajaInexistente`,
  `TestPanelDetalleYMolde` y `TestPanelDetalleInexistente`; también
  `TestPanelSyncYEnCurso` (303 y 409).

### [x] Templates del panel

- **Archivos:** `internal/handlers/templates/panel.html`,
  `internal/handlers/templates/cve.html`,
  `internal/handlers/templates/layout.html`,
  `internal/handlers/templates/delete.html` y
  `internal/handlers/static/panel.css`.
- **Contenido:** dos columnas, filtros, tabla, estados vacíos y error. Sin JS. El
  CSS va embebido con `//go:embed` y es el único lugar con estilos.
- **Aceptación:** HTML válido, labels accesibles, severidad no depende solo del
  color (palabra en español + peso + fondo, con `SIN DATOS` para nulos).
- **Hecho 2026-12-04:** layout con `header`/`main`/`h1`, formularios con labels
  visibles, tabla con `caption` y `th scope="col"`, banner con `role="alert"` y
  campos inválidos con `aria-invalid`. La severidad se traduce a `CRÍTICA`,
  `ALTA`, `MEDIA`, `BAJA` o `SIN DATOS` con peso y fondo por clase. Los assets
  viven dentro del paquete para que `//go:embed` los alcance; se sirven con
  `Cache-Control: no-store`. Evidencia: `TestPanelVacioYAccesibilidad`,
  `TestPanelSeveridadNulaMuestraSinDatos` y `TestPanelCSS`.

### [x] Filtros y paginación del panel

- **Archivo:** `internal/handlers/panel.go` e
  `internal/watchlist/postgres/store.go`.
- **Contenido:** severidad, desde, hasta y límite 100, más `Ver más` con un
  cursor propio del panel. No usa el cursor de
  `internal/handlers/pagination.go` ni `hasta` para paginar: el orden empieza por
  severidad, fecha y `cve_id`, y `hasta` es solo filtro.
- **Aceptación:** filtros combinados devuelven el subconjunto correcto; el panel
  no trae más de 100 filas; dos páginas no repiten ni omiten CVEs.
- **Hecho 2026-12-04:** `PanelFilter` y `PanelCursor` viven en
  `internal/watchlist`; `MatchesPanel` aplica `AND`, cuenta el total sobre las
  filas filtradas y continúa con `(ranking, fecha, cve_id)`. La fecha sin hora
  cubre el día en `TZ`. Evidencia: `TestPanelFiltrosYFechaInvalida`,
  `TestPanelPaginacionMuestraCursor`, `TestMatchesPanelFiltrosYArgs`,
  `TestMatchesPanelCursorConFecha`, `TestMatchesPanelCursorSinFecha` y sobre
  Postgres real `TestIntegracionPanelPaginacionSinOmitir` (100 CRITICAL + 50 HIGH
  posteriores: 150 distintas, 0 repetidas, la página 2 trae las 50 HIGH).

### [x] Performance del panel

- **Fix:** medir con 1.000 CVEs y 20 etiquetas; `EXPLAIN ANALYZE` del join;
  agregar índices si faltan.
- **Aceptación:** respuesta menor a 1 segundo en local.
- **Hecho 2026-12-04:** con 1.000 CVEs y 20 etiquetas, `EXPLAIN (ANALYZE,
  BUFFERS)` de la consulta principal dio 45 ms (Index Only Scan sobre
  `watchlist_aliases`, top-N sort de 1.000 filas); no hizo falta migración ni
  índice nuevo. `TestIntegracionPanelPerformance` midió el handler completo en
  95–418 ms según caché, por debajo de 1 s. El panel trae 100 filas por página.

### [ ] T11 Verificación manual de accesibilidad

- **Alcance:** recorrido con teclado y lector de pantalla; 375px, 900px y
  1440px sin scroll lateral de página.
- **Prerrequisito:** T11 implementado (breakpoints y criterios de a11y en HTML).
- **Aceptación:** el recorrido no encuentra controles sin foco ni etiquetas
  inaccesibles; los tres anchos no generan scroll horizontal.

### [ ] T13 Ocultar el detalle técnico con bind público

- **Alcance:** no renderizar `<details>Detalle técnico</details>` ni la cadena
  cruda cuando el bind no es loopback.
- **Aceptación:** con bind público el HTML no incluye `ErrorDetail`; con loopback
  sí.

## F4: endurecer y desplegar

### [x] Auth para deploy

- **Alcance:** API key con cookie HttpOnly y CSRF, o reverse proxy con basic
  auth. Rate limit y headers.
- **Prerrequisito:** F3.
- **Aceptación:** el panel no responde sin credencial.
- **Hecho 2026-12-06:** change `add-panel-auth`. `PANEL_ENABLED=true` exige
  `API_KEY`; `GET|POST /login` valida la clave en tiempo constante y crea una
  sesión de 12 h en memoria. La cookie `panel_session` es HttpOnly,
  SameSite=Strict, `Path=/` y `Secure` según `PANEL_COOKIE_SECURE`. Todo el
  panel salvo `/login` y el CSS pasa por `PanelAuth.Protect`: sin sesión un GET
  responde 303 a `/login?return_to=...` y un POST 303 a `/login`; los métodos
  que mutan estado exigen `csrf_token` de la sesión o responden 403. Hay
  `POST /logout` con borrado de cookie, rate limit por IP (5 logins y 120
  requests por minuto, con `Retry-After`) y headers CSP, `nosniff`,
  `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy` y `no-store`. El
  bind público dejó de estar prohibido porque el panel ya exige credencial; el
  README pide TLS y `PANEL_COOKIE_SECURE=true` para exponerlo. Evidencia:
  `TestLoadPanelExigeAPIKey`, `TestLoadPanelAceptaBindPublico`,
  `TestLoadPanelCookieSecure` y `TestLoadPanelCookieSecureInvalido`;
  `TestPanelLoginCreaSesionYRedirige`, `TestPanelLoginRechazaClaveIncorrecta`,
  `TestPanelSesionVencida`, `TestPanelLogout`, `TestPanelProtegeRutasSinSesion`,
  `TestPanelProtegeCSRF`, `TestPanelLoginRateLimit`,
  `TestPanelRateLimitGeneral`, `TestPanelHeadersDeSeguridad`,
  `TestPanelHomeIncluyeCSRF` y `TestPanelLoginAccesible`; y
  `TestPanelRutasRequierenCredencial` + `TestPanelFlujoLoginCSRFYLogout` sobre
  el mux real de `cmd/server` (303 sin cookie, login 200/401/303, home 200 con
  headers, POST sin CSRF 403, POST con CSRF 303 y logout). `go test ./... -race
  -count=1`, `go vet ./...`, `go build ./cmd/...` y `gofmt -l cmd internal`
  limpios; `openspec validate add-panel-auth --strict` válido. No se repitió
  contra Postgres real en esta sesión porque no hay servicio local; la
  aceptación queda cubierta por los tests `httptest` sobre las rutas reales.

### [ ] Deploy operativo (opcional)

- **Alcance:** Dockerfile, systemd del panel, backup de Supabase y métricas
  básicas.
- **Prerrequisito:** auth (hecha).
- **Aceptación:** un deploy reproducible desde el README, con backup probado y
  métricas expuestas.
- **Nota:** no bloquea F5; solo aplica si se decide exponer el panel.

## F7: ingestión de escaneos en el servidor

Cierra la parte pendiente de F2. Va antes que F5 (ver Secuenciación en
`ROADMAP.md`).

### [ ] Implementación Postgres de `store.Store`

- **Alcance:** persistir escaneos y su diff en Postgres para que `cmd/server`
  deje de depender solo del catálogo.
- **Aceptación:** tests de integración contra Postgres con el mismo contrato que
  SQLite.

### [ ] Punto de ingestión del JSON de `inventory`

- **Alcance:** endpoint autenticado o comando de importación con contrato
  versionado.
- **Aceptación:** un `inventory --json` ingerido aparece en el panel y dos
  ingestas seguidas no duplican entradas.

### [ ] Reemplazo atómico de entradas `exact` y frescura por host

- **Alcance:** cada escaneo reemplaza las entradas `exact` del host y el panel
  expone el último escaneo y la fecha de cada fuente.
- **Aceptación:** tras dos escaneos el panel muestra solo los servicios del
  último y la frescura correcta.

## F5: alertas (futuro)

### [ ] Alertas por email

- **Alcance:** canal email sobre el outbox, dedupe y triage de C8 (no se
  reimplementan webhook ni syslog); preferencias por etiqueta y severidad;
  plantillas; historial de entregas.
- **Prerrequisito:** F2 (cerrada por F7), F3 y C8.
- **Aceptación:** una CVE nueva que matchea genera un email, sin duplicados, y
  el historial muestra qué se envió y cuándo.

### Cruce noticias-CVEs (movido a C7)

- **Cambio:** se reemplaza por C7 (noticias por CVE con contexto de país). En
  vez de extraer tecnologías de los títulos de HN, se parte del CVE y se buscan
  boletines que lo mencionen por id.

## Hecho

- [x] F2 de watchlist (store, matching y seed) cerrado; la ingestión desde el
  escaneo queda como F7.
- [x] F4 de auth para deploy cerrado (1 ítem): login con `API_KEY`, sesión
  HttpOnly, CSRF, rate limit y headers, con el change `add-panel-auth`. El
  resto del alcance de F4 del roadmap (Dockerfile, systemd, backup, métricas)
  queda como opcional y no forma parte de este ítem.
- [x] C8 de ejecución continua cerrado (26 tareas): `tui watch` con outbox y
  dedupe, resumen diario, webhook/syslog, triage y apagado ordenado, con
  evidencia en cada entrada. El cambio OpenSpec es `add-continuous-watch`.
- [x] F3 de panel local cerrado (5 ítems): rutas condicionadas por
  `PANEL_ENABLED`, handler con store falso, templates y CSS embebidos, filtros
  con paginación por cursor propio y performance verificada con 1.000 CVEs y 20
  etiquetas, con evidencia en cada entrada. El cambio OpenSpec es
  `add-local-panel`.
- [x] Track C: C0 (estructura, SQLite), C1 (ámbito de escucha), C2
  (detección con Trivy), C3 (KEV/EPSS), C4 (exposición del host), C5
  (historial y diff), C6 (TUI priorizada y filtro de severidad), C7 (alertas
  del CSIRT por CVE), C8 (vigilancia continua) y C9 (descubrimiento en Arch)
  cerrados con evidencia en sus entradas.
- [x] Demo de inventario local cerrada (pre-C0): `go run . tui` e
  `inventory --json` con systemd, dpkg, podman y `ss`, catálogo offline del
  Debian Security Tracker y 12 productos curados. Cambio OpenSpec archivado como
  `2026-12-03-add-local-inventory-tui`.
- [x] P2 de enriquecimiento cerrado (7 ítems): migración `000005`, parseo de
  todos los CPE, CVSS score/vector, upsert transaccional con reemplazo de
  productos, backfill `backfill-cves`, tests de enriquecimiento y validación de
  `HN_MAX_ITEMS`, con evidencia en cada entrada. El cambio OpenSpec es
  `add-cve-enrichment` (archivado el 2026-12-03).
- [x] P1 de base operativa cerrado (6 ítems): README, CI de GitLab, health con
  base, validación de configuración, límites de servidor y `.env.example` del
  panel, con evidencia en cada entrada.
- [x] P0 de correctitud cerrado (9 ítems) con evidencia en cada entrada;
  archivado en OpenSpec como `2026-12-03-close-p0-api-correctness` y spec
  `openspec/specs/api-contract/spec.md`.
- [x] Paginación por cursor con tests unitarios.
- [x] Auth Bearer para métodos que mutan estado, con tests.
- [x] Parseo de fechas con tests.
- [x] Parseo de descripción, severidad, producto y tiempo de NVD con tests.
- [x] Sync de HN con workers, rate limit y tests de mapper.
- [x] Logs JSON a stdout y archivo diario.
- [x] Apagado ordenado básico del servidor HTTP.
- [x] `go test ./...`, `go vet ./...` y `gofmt -l .` limpios al 2026-12-01.
