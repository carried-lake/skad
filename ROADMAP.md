# ROADMAP: api-noticias-y-cves

Documento de scope a futuro. Define hacia dónde va el proyecto y en qué orden,
sin fechas ni estimaciones. El detalle de ejecución de cada fase se resuelve al
planificarla, con `DESIGN.md` y, si toca código, con OpenSpec.

## North star

**"¿Qué de lo que tengo expuesto está en riesgo hoy, alguien lo está
explotando, y dónde?"** El producto es un escáner local en Go con TUI: descubre
lo que corre y escucha en la máquina, detecta CVEs por versión exacta, marca
explotación activa (KEV, EPSS, noticias) con contexto de país (Chile primero) y
revisa brechas de configuración que no tienen CVE (Telnet, SSH sin uso,
servicios en todas las interfaces). El resultado son dos listas: **Actuar
ahora** y **Revisar después**.

El panel web con watchlist sigue en el roadmap, pero pasa a ser el segundo
binario (`cmd/server`) y se alimenta del escaneo: la watchlist deja de ser solo
manual.

### Cambio de dirección (2026-12-03)

La versión anterior de este north star era "un panel local que responde ¿qué
CVEs afectan mi stack?", con watchlist manual. Se mantiene como Track A, pero la
primera demo usable sale del Track C (escáner local). La decisión se tomó tras
estudiar tres proyectos de referencia:

| Proyecto | Qué se toma | Qué no |
| --- | --- | --- |
| Vuls | Bases locales sincronizadas aparte; detección separada del enriquecimiento; una opinión por fuente; confianza por método; diff entre escaneos; un JSON como contrato | Escaneo por SSH a muchas máquinas; su TUI y VulsRepo |
| OpenCVE | Proyecto por máquina; suscripciones reemplazadas en cada escaneo; historial de cambios; alertas inmediatas vs resumen diario; triage con estados | Organizaciones y multiusuario; dashboards web; resúmenes con IA (por ahora); Airflow |
| Trivy | trivy-db para paquetes, librerías e imágenes; patrón cliente/servidor; salida JSON | Su escáner de misconfig (no revisa el host). Ojo: v0.69.4–0.69.6 fueron maliciosas (GHSA-69fq-xp46-6x23); fijar por digest |

## Estado actual

- `GET /api/noticias` con cursor, filtros por categoría, fuente y rango de fechas.
- `GET /api/cves` con cursor, filtros por severidad, producto y rango de fechas.
- `POST /api/noticias`, `POST /api/cves`, `POST /api/noticias/sync`,
  `POST /api/cves/sync`.
- Sync de HN por categorías con rate limit y workers; sync de NVD por ventana de
  días.
- Auth Bearer solo para métodos que mutan estado; GET público.
- P0 de correctitud cerrado: paginación con fechas nulas, escaneo de `NULL`,
  lotes de sync transaccionales, drenaje de schedulers, sync exclusivo por tipo,
  auth 503/401, fechas y severidad normalizadas, e índices de cursor alineados
  con el orden keyset.
- Logs JSON a stdout y archivo diario; apagado ordenado básico.
- Tests unitarios verdes; `go vet` y `gofmt` limpios.
- README con setup, migraciones, endpoints y límites conocidos.
- CI de GitLab con tests, vet, gofmt y build.
- `/health` hace ping a la base y responde 503 si no está disponible.
- Configuración validada al arranque y timeouts/límite de body en el servidor.
- P2 cerrado: vendor/product, todos los CPE y CVSS score/vector se guardan;
  `backfill-cves` enriquece filas viejas.
- Demo de inventario local cerrada (`go run ./cmd/tui` e `inventory --json`):
  systemd, dpkg, podman y `ss`, cruzados contra un catálogo offline del Debian
  Security Tracker (snapshot 2026-12-03, 12 productos curados en
  `demo/mapping.json`).
- C0 cerrado: `cmd/tui` y `cmd/server` separados, lógica en `internal/` e
  historial local en SQLite (`internal/store`) con `--db`, sin CGO y sin
  Postgres. La implementación Postgres de `store.Store` sigue pendiente: F2/F3 usan el store de watchlist.
- C1 cerrado: cada puerto lleva `listening` con `port`, `scope` y `addresses`;
  `ports` se conserva por compatibilidad y la TUI muestra `80 (todas)` o
  `631 (loopback)`.
- C2 cerrado: `internal/detect` ejecuta Trivy 0.77.0 (checksum fijado) sobre el
  host y cada contenedor, traduce CVE/paquete/versión instalada/versión que
  corrige/severidad por fuente y reemplaza el catálogo fijo. `--fixtures` y el
  catálogo JSON siguen como respaldo offline; `compras-mysql8` ya muestra sus
  hallazgos.
- C3 cerrado: `internal/enrich` descarga KEV y EPSS, los cachea en SQLite con
  refresco diario y expone la fecha de cada fuente; la TUI marca `KEV` y EPSS.
- C4 cerrado: `internal/exposure` revisa Telnet, SSH sin uso y servicios en
  todas las interfaces; `inventory --json` agrega `findings` y la TUI los
  muestra junto a los CVEs.
- C5 cerrado: cada escaneo se guarda en SQLite; `inventory --json` agrega
  `changes` con los hallazgos nuevos, resueltos y cambiados, y el primer
  escaneo informa "sin escaneo anterior".
- C6 cerrado: la TUI abre en **Actuar ahora** / **Revisar después**, con filtro
  de severidad, línea de ocultos, detalle por fuente y vista de novedades.
- C7 cerrado: las CVEs alertadas por el CSIRT Nacional se marcan con `CL` y
  suben a "Actuar ahora" cuando además están expuestas.
- F2 cerrado: `internal/watchlist` resuelve el store normalizado y el matching
  `exact`/`vendor`/`alias`, con seed de PHP, Apache y PostgreSQL. La
  alimentación automática de la watchlist desde el escaneo queda pendiente.
- F3 cerrado: panel server-rendered en loopback con alta/baja de watchlist,
  filtros, detalle, paginación por cursor propio y frescura desde `sync_runs`.
  Sin auth todavía (F4).
- Límites que siguen abiertos: el catálogo offline de `--fixtures` es una foto
  fija del Debian Security Tracker y solo para Debian trixie; la detección real
  depende de Trivy y de su base; las noticias de Hacker News no están ligadas a
  ningún CVE; no hay comprobación de firewall/NAT/IP pública. El ámbito `todas`
  es una señal, no una prueba de exposición a internet. C7, F2 y F3 están
  cerrados; C8 (SIEM) también quedó cerrado y F4 (auth) sigue después.

## Principios

- **Un repo, un módulo Go, binarios en `cmd/`.** `cmd/tui` (escáner + TUI) y
  `cmd/server` (API + panel); la lógica compartida vive en `internal/`. Sin
  microservicios ni repos separados mientras haya un solo equipo y un solo
  ritmo de versiones. Todo en Go: el módulo de análisis en Rust se evaluó y
  quedó fuera.
- **SQLite para la TUI, Postgres para el servidor.** Una interfaz `store.Store`
  con dos implementaciones. `cmd/tui` no importa el driver de Postgres y no
  exige levantar una base en la máquina escaneada. En Postgres, migraciones
  aditivas e idempotentes; nunca destructivas sin una fase de transición.
- **Detección por versión exacta.** Se compara la versión instalada contra la
  que corrige (distro, trivy-db), no el nombre del producto contra NVD.
- **Contexto antes que volumen.** Lo que sube a "Actuar ahora" está expuesto, es
  alto o crítico y tiene explotación activa; el país (Chile) sube la prioridad.
  El resto va al resumen.
- **Una opinión por fuente.** NVD, la distro, KEV y el CSIRT se guardan por
  separado y se muestran por separado; no se fusionan en un solo número.
- **Server-rendered.** Sin toolchain JS para el panel. HTML, formularios y
  redirects alcanzan.
- **Matching explicable.** Vendor, product y alias normalizados. Sin ML ni score
  inventado.
- **Local-first.** El panel corre en loopback. Auth entra antes de exponerlo.
- **Tests y CI desde la base.** Un cambio sin test no está terminado.
- **Proyecto de aprendizaje.** Prima lo idiomático de Go y lo simple de operar.

## Cómo leer este roadmap

- Fases ordenadas, sin fechas. Cada una con objetivo, alcance, fuera de alcance,
  criterio de salida, prerrequisitos y riesgos.
- Tres tracks: **A (Panel y watchlist)**, **B (Calidad / deuda técnica)** y
  **C (Escáner local)**. B es transversal y se intercala. C va primero: de él
  sale la primera demo usable.
- El roadmap describe hacia dónde va el proyecto; no amplía el scope de la fase
  en curso.

## Track A: Panel y watchlist

### F0 · Base verificable

- **Objetivo:** que el repo sea fácil de correr, entender y verificar antes de
  agregar el panel.
- **Alcance:**
  - Cerrar los bugs P0 de `TODO.md`: paginación con fechas nulas, escaneo de
    `NULL` en `fecha_publicacion`, errores de batch ignorados y drenaje de
    schedulers en el apagado.
  - README con setup, `.env`, migraciones, endpoints y cómo correr tests.
  - CI de GitLab: `go test ./...`, `go vet ./...`, `gofmt` sobre archivos
    versionados y `go build ./...`.
  - `/health` con ping a la base y 503 si no responde.
  - Validación de configuración al arranque, no solo `DATABASE_URL`.
- **Fuera:** enriquecimiento de CVEs, watchlist y panel.
- **Criterio de salida:** pipeline verde; health distingue vivo de listo; cada
  bug P0 tiene un test que falla antes y pasa después; README permite correr el
  proyecto desde cero.
- **Prerrequisitos:** ninguno.
- **Riesgos:** tests de integración en CI. Mitigación: unitarios por defecto e
  integración opcional con `TEST_DATABASE_URL`.

### F1 · Enriquecimiento de CVEs

- **Objetivo:** guardar los datos que hacen posible un match explicable y un
  orden defendible.
- **Alcance:**
  - Migración aditiva con `vendor`, `product`, `cvss_score`, `cvss_vector`,
    `updated_at` y la tabla `cve_products`.
  - Parseo de todos los CPE de NVD, no solo el primero.
  - CVSS score y vector con prioridad v3.1, v4.0, v3.0, v2.
  - Upsert transaccional de CVE y productos; errores de batch registrados.
  - Backfill opcional por `cve_id` para filas viejas.
- **Fuera:** EPSS, CISA KEV, scoring compuesto, alertas.
- **Criterio de salida:** una CVE reciente de NVD guarda vendor, product, score
  y vector; `cve_products` tiene una fila por vendor/product; tests de parseo y
  de upsert verdes.
- **Prerrequisitos:** F0.
- **Riesgos:** rate limits de NVD; CPE sucios o ausentes; CVEs sin vendor.
  Mitigación: match por alias y contador de "sin producto".

### F2 · Watchlist y matching

- **Estado:** cerrado 2026-12-04 (store, matching y seed). Falta la
  alimentación automática de la watchlist desde el escaneo.
- **Objetivo:** que el sistema sepa qué tecnologías vigilás y encuentre las CVEs
  que las afectan sin duplicados.
- **Alcance:**
  - Tablas `watchlist_items` y `watchlist_aliases`.
  - Match modes `exact`, `vendor` y `alias`.
  - Normalización de texto y funciones de match con tests.
  - Consulta de panel agrupada por CVE, con etiquetas que explican el match.
  - CRUD de watchlist a nivel de store, sin HTML todavía.
- **Fuera:** panel HTML, auth, notificaciones.
- **Criterio de salida:** con PHP, Apache y PostgreSQL cargados, al menos una CVE
  real matchea; una CVE con varios productos aparece una vez; exact, vendor y
  alias tienen tests; quitar una etiqueta quita sus matches.
- **Prerrequisitos:** F1.
- **Riesgos:** vendors y products inconsistentes ("apache" vs "http_server");
  aliases mal cargados. Mitigación: seed mínimo y tests con datos reales.
- **Relación con el Track C (decidido 2026-12-03):** el escaneo complementa la
  watchlist, no la reemplaza. Cada servicio detectado crea o actualiza una
  entrada `exact` de la máquina, y esas entradas se reemplazan en cada escaneo
  (como el `PUT` de suscripciones de la API v2 de OpenCVE). La watchlist manual
  queda para lo que el escaneo no ve (SaaS, appliances, software de otras
  máquinas).

### F3 · Panel local

- **Estado:** hecho 2026-12-04. `internal/handlers/panel.go` sirve el panel con
  templates embebidos, filtros, alta/baja, detalle, frescura desde `sync_runs` y
  paginación por cursor propio. Sigue sin auth y solo en loopback.
- **Objetivo:** ver y editar la watchlist desde el navegador, sin SQL.
- **Alcance:**
  - `PANEL_ENABLED=false` por defecto; al activarlo, bind loopback obligatorio.
  - `GET /` con dos columnas: "Tu stack" y "CVEs que te afectan".
  - Formularios POST para alta y baja de watchlist.
  - Filtros de severidad y rango de fechas; detalle `GET /cves/{cve_id}`.
  - Estados vacíos, error de base y contador de CVEs sin producto.
  - Tests `httptest` con store falso.
- **Fuera:** notificaciones, login, multiusuario, deploy público.
- **Criterio de salida:** agregar una etiqueta cambia la tabla sin tocar SQL;
  quitarla la quita; el panel carga en menos de 1 segundo con 1.000 CVEs y 20
  etiquetas; `PANEL_ENABLED=false` no monta rutas de panel.
- **Prerrequisitos:** F2.
- **Riesgos:** exponer el panel por accidente; HTML acoplado a Go; join lento.
  Mitigación: bind loopback, límite de 100 filas y tests de performance.
- **Implementación (2026-12-04):** `internal/handlers/panel.go` con templates y
  CSS en `internal/handlers/templates|static` (por `//go:embed`). Rutas:
  `GET /`, `POST /watchlist`, `GET|POST /watchlist/{id}/delete`,
  `GET /cves/{cve_id}`, `POST /panel/sync` y `GET /static/panel.css`. La
  paginación usa un cursor propio `(ranking, fecha, cve_id)` en vez de `hasta`.
  El sync del panel es síncrono con `TryLock`; la ventana por defecto de 30 días
  no se implementó y `desde`/`hasta` son filtros opcionales. `PANEL_SINCE`
  inserta la fila divisoria sin guardar estado de lectura. Sigue sin auth.

### F4 · Endurecer y desplegar (opcional)

- **Objetivo:** sacar el panel de localhost solo si aporta y con una barrera de
  acceso real.
- **Alcance:** auth por API key con cookie HttpOnly y CSRF, o reverse proxy con
  basic auth; rate limit; security headers; Dockerfile; systemd; backup de
  Supabase; métricas básicas.
- **Fuera:** multiusuario, billing, roles.
- **Criterio de salida:** el panel no responde sin credencial; los logs no
  filtran secretos; un deploy se puede reproducir desde el README.
- **Prerrequisitos:** F3.
- **Riesgos:** auth casera, CORS, sesión. Mitigación: preferir reverse proxy
  antes que inventar un sistema de cuentas.

### F5 · Alertas (futuro)

- **Objetivo:** avisar cuando aparece una CVE que matchea la watchlist.
- **Alcance:** email o webhook; cola de envío; dedupe; preferencias; plantillas;
  historial de entregas.
- **Fuera:** dashboard multiusuario.
- **Criterio de salida:** una CVE nueva genera un aviso, sin duplicados, y el
  usuario puede ver qué se envió.
- **Prerrequisitos:** F2 y F3.
- **Riesgos:** deliverability, spam, idempotencia. Mitigación: empezar por
  webhook y agregar email después.

### F6 · Noticias y CVEs (absorbida por C7)

- **Cambio:** el cruce noticias–CVEs pasa al Track C como **C7**. El enfoque
  cambia: en vez de extraer tecnologías de los títulos de Hacker News (NLP,
  falsos positivos), se parte del CVE y se buscan boletines y noticias que lo
  mencionen por su id, con país. Hacker News queda como fuente secundaria.
- **Lo que se conserva de la versión anterior:** reglas y alias primero, LLM
  solo si hace falta; sin análisis de sentimiento.

## Track C: Escáner local (primera demo usable)

Objetivo del track: que `cmd/tui`, copiado a una VM, responda en una pantalla
qué está expuesto, qué tiene CVEs con explotación activa y qué está mal
configurado, y qué cambió desde el último escaneo. **C0 a C6 forman la primera
demo usable**; C0 a C8, F2 y F3 ya están cerrados.

### C0 · Estructura de repo y almacenamiento local

- **Objetivo:** separar binarios sin romper lo que existe.
- **Estado:** hecho 2026-12-04. La implementación Postgres de `store.Store`
  sigue pendiente, para cuando `cmd/server` persista escaneos.
- **Alcance:** `cmd/tui` y `cmd/server`; paquetes compartidos en `internal/`
  (`discovery` y `store` hoy; `detect`, `enrich`, `exposure` y `news` llegan en
  C2-C7); interfaz `store.Store` con implementación SQLite (driver sin CGO,
  para un binario estático). El catálogo Postgres existente vive en
  `internal/catalog/postgres`.
- **Fuera:** cambiar la API HTTP o sus rutas.
- **Criterio de salida:** `go build ./cmd/tui` y `go build ./cmd/server` pasan;
  `go list -deps ./cmd/tui` no incluye `pgx`; `go test ./...` sigue verde; CI
  compila ambos binarios.
- **Prerrequisitos:** ninguno.
- **Riesgos:** un movimiento grande de archivos rompe imports y el historial de
  `git blame`. Mitigación: un MR solo de movimiento, sin cambios de lógica.

### C1 · Exposición en el descubrimiento

- **Estado:** hecho 2026-12-04.
- **Objetivo:** saber en qué dirección escucha cada servicio.
- **Alcance:** `parseListening` devuelve dirección y puerto; cada puerto lleva un
  ámbito: `loopback`, `red` (IP concreta no loopback) o `todas` (`0.0.0.0`,
  `::`, `*`). `inventory --json` conserva `ports` y agrega `listening` con
  `{port, scope, addresses}`; la TUI muestra el ámbito en el detalle.
- **Fuera:** saber si el puerto es alcanzable desde internet (firewall, NAT, IP
  pública). Queda como mejora: el ámbito "todas" es una señal, no una prueba.
- **Criterio de salida:** tests con `0.0.0.0:23`, `127.0.0.1:5432`, `[::]:22`,
  `*:80`, `[::1]:631`, una IP de LAN y duplicados IPv4/IPv6; la TUI muestra el
  ámbito.
- **Prerrequisitos:** C0.
- **Riesgos:** formato de `ss` distinto entre versiones. Mitigación: fixtures
  reales de más de una distro.

### C2 · Detección con Trivy

- **Estado:** hecho 2026-12-04.
- **Objetivo:** reemplazar el catálogo fijo por detección en cada escaneo.
- **Alcance:** `internal/detect` llama a Trivy (`rootfs` para el host, `image`
  por contenedor) y traduce su JSON al modelo propio, con la misma interfaz que
  `internal/catalog`. Binario de Trivy fijado por versión y checksum.
  `scripts/gen-demo-catalog.sh` queda como respaldo offline y para `--fixtures`.
- **Fuera:** leer trivy-db directamente desde Go (evaluar después si hace falta
  más velocidad).
- **Criterio de salida:** el contenedor mysql deja de mostrar "—"; un test
  parsea un JSON de Trivy de fixture; la TUI muestra la versión que corrige.
- **Prerrequisitos:** C0.
- **Riesgos:** cadena de suministro de Trivy (incidente de marzo de 2026);
  descarga de la base sin red. Mitigación: versión fijada, checksum, caché de
  la base y aviso claro cuando está vieja.

### C3 · Enriquecimiento: KEV y EPSS

- **Objetivo:** marcar qué CVEs se explotan de verdad.
- **Estado:** hecho 2026-12-04. `internal/enrich` parsea KEV y EPSS, cachea en
  `source_cache` (SQLite) con refresco diario y conserva la fecha de cada fuente;
  un formato inesperado o la falta de red sin caché devuelven error explícito.
- **Alcance:** `internal/enrich` descarga el catálogo KEV de CISA y el CSV de
  EPSS de FIRST una vez al día a un caché local; cada CVE lleva `kev` y
  `epss`.
- **Fuera:** scoring compuesto propio.
- **Criterio de salida:** con fixtures, un CVE del KEV queda marcado; sin red se
  usa el caché y la TUI dice de qué fecha es.
- **Prerrequisitos:** C2.
- **Riesgos:** cambios de formato de las fuentes. Mitigación: tests con
  fixtures y error explícito, nunca un "sin explotación" silencioso.

### C4 · Revisiones de exposición del host

- **Objetivo:** detectar brechas sin CVE.
- **Estado:** hecho 2026-12-04. `internal/exposure` reporta Telnet, SSH sin uso
  y servicios en todas las interfaces; `inventory --json` agrega `findings` y la
  TUI los muestra junto a los CVEs.
- **Alcance:** `internal/exposure` con tres revisiones para la demo: Telnet en
  TCP 23 (alta si escucha en todas las interfaces, media si solo interna),
  accesos SSH sin uso en mucho tiempo (`authorized_keys` + registro de últimos
  accesos; umbral configurable, 2 años por defecto; severidad media) y servicios
  que escuchan en todas las interfaces (media). Cada hallazgo lleva id,
  severidad y la evidencia que lo sostiene.
- **Fuera (siguiente iteración):** FTP, rlogin, SNMP con comunidad pública,
  SMBv1, bases de datos y APIs de administración expuestas, TLS vencido o
  antiguo, software fuera de soporte, secretos y `.git` en rutas web, cuentas
  locales inactivas y reinicios pendientes.
- **Criterio de salida:** tests con fixtures por revisión; la TUI los muestra
  junto a los CVEs.
- **Prerrequisitos:** C1.
- **Riesgos:** `lastlog` no existe en todas las distros. Mitigación: probar
  `lastlog`, `lastlog2` y `wtmp`, y decir cuál se usó.

### C5 · Historial y diff de escaneos

- **Objetivo:** responder "¿qué cambió desde el último escaneo?".
- **Estado:** hecho 2026-12-04. `internal/history` compara por clave los
  hallazgos guardados y expone `new`, `resolved` y `changed`; `inventory.Load`
  lee el escaneo anterior y publica el diff en `inventory --json` como
  `changes`. Solo entran al historial los CVEs con estado `afecta` y las
  revisiones de exposición. La vista de novedades llegó con C6.
- **Alcance:** cada escaneo se guarda en SQLite con fecha; el diff marca nuevo,
  resuelto y cambiado (por ejemplo, un CVE que entra al KEV).
- **Criterio de salida:** dos escaneos de fixture producen el diff esperado.
- **Prerrequisitos:** C0, C2.

### C6 · TUI priorizada

- **Objetivo:** que la pantalla principal sea la respuesta, no el inventario.
- **Estado:** hecho 2026-12-04. `internal/priority` concentra la regla D6 y el
  filtro; la TUI abre en Actuar ahora / Revisar después, `v` vuelve al
  inventario, `s` rota la severidad y `n` muestra el diff. El detalle muestra la
  severidad por fuente de Trivy, KEV, EPSS y la versión que corrige.
- **Alcance:** dos listas, **Actuar ahora** (expuesto + alta o crítica +
  explotación activa por KEV, EPSS sobre un umbral configurable o noticia) y
  **Revisar después** (el resto); detalle con la opinión de cada fuente por
  separado y la versión que corrige; vista de novedades del diff. Además,
  filtro de severidad configurable (ALTA por defecto, flag, variable y tecla
  `s`), con línea de ocultos y la excepción de KEV. Reutiliza `model.go`,
  `update.go` y `view.go`.
- **Criterio de salida:** golden test 100x30; `inventory --json` y la TUI
  muestran lo mismo; con todo al día la pantalla lo dice sin quedar vacía.
- **Prerrequisitos:** C1 a C5.

### C7 · Noticias por CVE con contexto de país (después de la demo)

- **Estado:** hecho 2026-12-04. `internal/news` usa la API v1 del CSIRT con
  caché diaria; la marca `CL` llega a la prioridad, al JSON y a la TUI. Hacker
  News y otros países quedan para una iteración posterior.
- **Objetivo:** el diferenciador: saber si un CVE se está explotando y dónde.
- **Alcance:** alertas del CSIRT Nacional de Chile (bajo la ANCI) que mencionen
  el CVE, como marca "alertado en Chile"; luego otras fuentes y países. Hacker
  News queda como fuente secundaria.
- **Criterio de salida:** un CVE alertado por el CSIRT aparece marcado y sube a
  "Actuar ahora" si además está expuesto.
- **Prerrequisitos:** C3, C6.
- **Riesgos:** páginas o API que cambian de formato. Mitigación: lector aislado
  con tests de fixture, error explícito y aviso cuando falla.

### C8 · Ejecución continua e integración con el SIEM (después de la demo)

- **Estado:** hecho 2026-12-06 con el change `add-continuous-watch`. Se
  adelantó a F4 por decisión del 2026-12-06: el escáner ya tenía lo necesario
  (C5, C6) y el panel podía esperar su auth.
- **Objetivo:** que el escáner vigile solo y avise.
- **Alcance:** modo en segundo plano con tareas periódicas (sincronizar
  fuentes, escanear, comparar, avisar); dos niveles de aviso (alerta inmediata y
  resumen diario); salida por webhook o syslog hacia Wazuh; estados de triage
  (nuevo, en revisión, mitigado, riesgo aceptado).
- **Prerrequisitos:** C5, C6.
- **Riesgos:** ruido. Mitigación: solo "Actuar ahora" genera alerta inmediata.

## Track B: Calidad / deuda técnica (transversal)

- **B1 · Paginación y NULLs.** Corregir el cursor cuando `fecha_publicacion` es
  nula y evitar escanear `NULL` en `time.Time`. Criterio: tests de cursor y de
  filas sin fecha.
- **B2 · Ingesta idempotente.** Propagar errores de batch, usar transacciones y
  no contar como éxito lo que falló. Criterio: un batch con una fila mala no
  miente.
- **B3 · Schedulers y shutdown.** Single-flight para que sync manual y
  programado no se pisen; `WaitGroup` para drenar antes de cerrar el pool.
  Criterio: dos syncs simultáneos no duplican trabajo; el proceso termina limpio.
- **B4 · Observabilidad.** Request ID, logs de sync con conteos y errores,
  retención de logs, health con latencia de base. Criterio: un fallo se puede
  rastrear desde el log.
- **B5 · Tests y CI.** Unitarios de handlers y matching, integración opcional,
  pipeline de GitLab. Criterio: cada PR corre tests, vet, gofmt y build.
- **B6 · Seguridad.** Bind por defecto seguro, límite de body, timeouts de
  servidor, headers, revisión de CORS. Criterio: el panel no se expone sin
  querer.
- **B7 · Documentación.** README, referencia de API, guía de migraciones y
  ejemplo de seed. Criterio: alguien que no conoce el repo lo corre en menos de
  10 minutos.
- **B8 · Performance.** Índices que acompañen el `ORDER BY`, paginación del
  panel, `EXPLAIN ANALYZE` de la consulta de matching. Criterio: panel bajo 1
  segundo con 1.000 CVEs.

## Secuenciación

| Orden | Trabajo | Enfoque |
| --- | --- | --- |
| Hecho | F0, F1 | Base verificable y enriquecimiento de CVEs (P0 a P2). |
| Hecho | Demo de inventario local | `add-local-inventory-tui`: systemd, dpkg, podman, `ss`, catálogo offline y TUI. |
| Hecho | C0 | Separar `cmd/tui` y `cmd/server`; `store.Store` con SQLite. |
| Hecho | C1 | Ámbito de escucha de cada puerto. |
| Hecho | C2 | Detección con Trivy en vez del catálogo fijo. |
| Hecho | C3 | KEV y EPSS. |
| Hecho | C4 | Telnet, SSH sin uso y servicios en todas las interfaces. |
| Hecho | C5 | Historial y diff de escaneos. |
| Hecho | C6 | TUI priorizada. **Primera demo usable.** |
| Hecho | C7 | Noticias por CVE con contexto de país (CSIRT Nacional). |
| Parcial | F2 | Store, matching y seed de watchlist; falta la alimentación desde el escaneo. |
| Hecho | F3 | Panel local server-rendered (`cmd/server`), con watchlist, filtros, detalle y frescura. |
| Hecho | C8 | Ejecución continua, avisos y envío a Wazuh. |
| 5 | F4, F5 | Endurecer y desplegar si aporta; alertas por email o webhook. |
| Transversal | B1 a B8 | Deuda técnica según necesidad real. |

B1 a B8 pueden adelantarse si desbloquean una fase. La tabla es una secuencia de
dependencias, no una obligación rígida.

## Fuera de alcance

- Multiusuario, SaaS, billing y roles.
- Notificaciones push o apps móviles.
- Microservicios, multi-región y workspaces.
- Scoring con ML o modelos de riesgo propietarios.
- Deploy público del panel sin auth.
- Integraciones con Jira, Slack o Discord en este MVP (Wazuh por webhook o
  syslog entra en C8).
- Módulos en otros lenguajes (se evaluó Rust para el análisis rápido; todo
  queda en Go).
- Organizaciones, dashboards web configurables y resúmenes con IA al estilo
  OpenCVE, al menos hasta después de C8.
- Escaneo remoto de muchas máquinas por SSH al estilo Vuls: el binario corre en
  cada máquina.

## Referencias

- [`DESIGN.md`](DESIGN.md): diseño del panel (Track A), con modelo de datos,
  matching, UI y criterios de éxito.
- [`docs/reviews/`](docs/reviews/README.md): revisiones de diseño e ingeniería
  del panel (histórico, 2026-12-01).
- [`TODO.md`](TODO.md): lista accionable por prioridad, con archivos y criterios.
- `feed-api/docs/designs/visibility-policy-engine.md`: diseño previo del mismo
  problema en otro repo. Se reusan las ideas de stack, match modes y dos
  columnas, no el alcance de reglas y ledger.
- Documento "Vuls a fondo y API CVE Noticias" (Claude Docs, 2026-12-03):
  fuentes y JSON de Vuls, módulos de OpenCVE y Trivy, revisiones de exposición,
  arquitectura y estructura del repo.
- [Vuls](https://github.com/future-architect/vuls),
  [OpenCVE](https://docs.opencve.io/), [Trivy](https://trivy.dev/) y el
  [aviso de seguridad de Trivy de marzo de 2026](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23).
