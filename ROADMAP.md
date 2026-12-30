# ROADMAP: skad

Documento de scope a futuro. Define hacia dónde va el proyecto y en qué orden,
sin fechas ni estimaciones. El detalle de ejecución de cada fase se resuelve al
planificarla, con `DESIGN.md` y, si toca código, con OpenSpec.

## North star

El centro del proyecto es la transparencia y sinceridad.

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
| Trivy | Detección por versión exacta separada del enriquecimiento; salida JSON | Su binario y cadena de suministro (v0.69.4–0.69.6 maliciosas, GHSA-69fq-xp46-6x23); retirado en 2026-12-06 por OSV y el tracker de Arch |

## Estado actual

El estado por fase (hecho, parcial, pendiente) vive en la
[Secuenciación](#secuenciación) y en la sección de cada fase. Acá queda qué hay
operativo y qué límites siguen abiertos.

- **API:** `GET`/`POST /api/noticias` y `/api/cves`, sync de HN y NVD, auth
  Bearer para mutaciones, paginación keyset, `/health` con ping a Postgres, logs
  JSON y CI de GitLab.
- **Panel (`cmd/server`):** watchlist con matching `exact`/`vendor`/`alias`,
  filtros, detalle, frescura desde `sync_runs`, actividad reciente y refresco en
  vivo por SSE, login con `API_KEY`, CSRF, rate limit y headers.
  `PANEL_ENABLED=false` por defecto.
- **Despliegue del servidor:** unit `systemd`, proxy HTTPS de referencia con
  Caddy, backup/restore probado de Postgres y `/metrics` Prometheus autenticado;
  guía en [`docs/despliegue.md`](docs/despliegue.md). Dockerfile quedó fuera de
  alcance.
- **Escáner (`cmd/tui`):** descubrimiento systemd/dpkg/pacman/podman/`ss`,
  detección nativa (OSV en Debian/Ubuntu, tracker de Arch y MSRC en Windows),
  KEV/EPSS, exposición del host, historial y diff, TUI priorizada, alertas del
  CSIRT, vigilancia continua con webhook/syslog y triage. En Windows descubre
  servicios, software y puertos de forma nativa.
- **Límites abiertos:** el catálogo offline es una foto del Debian trixie; la
  detección real depende de la cobertura de OSV/Arch, del mapping curado y de
  que el contenedor declare una familia soportada; los contenedores RPM/Oracle
  Linux quedan sin conteos. En Windows las CVEs dependen de la cobertura de MSRC
  y del mapping curado; las noticias de HN no están ligadas a ningún CVE; no hay
  comprobación de firewall/NAT/IP pública y el ámbito `todas` es una señal, no
  una prueba. `API_KEY` es única para API y panel; el rate limit usa
  `RemoteAddr`; la watchlist local y la central están aisladas por diseño (sin
  sincronización). F8 quedó parcial: push de escaneos hecho, sync de watchlist
  descartado. La aceptación manual de C10 en una VM Windows se cerró el
  2026-12-29; ver [`docs/done/2026-12-29-c10-vm-windows.md`](docs/done/2026-12-29-c10-vm-windows.md).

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
  que corrige (distro, OSV, tracker de Arch), no el nombre del producto contra
  NVD.
- **Contexto antes que volumen.** Lo que sube a "Actuar ahora" está expuesto, es
  alto o crítico y tiene explotación activa; el país (Chile) sube la prioridad.
  El resto va al resumen.
- **Una opinión por fuente.** NVD, la distro, KEV y el CSIRT se guardan por
  separado y se muestran por separado; no se fusionan en un solo número.
- **Server-rendered.** Sin toolchain JS para el panel. HTML, formularios y
  redirects alcanzan.
- **Matching explicable.** Vendor, product y alias normalizados. Sin ML ni score
  inventado.
- **Local-first.** El panel corre en loopback por defecto; para exponerlo exige
  auth y TLS delante.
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

- **Estado:** hecho 2026-12-06. Store, matching y seed cerrados; F7 cerró la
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
  alias tienen tests; quitar una etiqueta quita sus matches. La ingestión desde
  el escaneo quedó cubierta por F7.
- **Prerrequisitos:** F1.
- **Riesgos:** vendors y products inconsistentes ("apache" vs "http_server");
  aliases mal cargados. Mitigación: seed mínimo y tests con datos reales.
- **Relación con el Track C (decidido 2026-12-03):** el escaneo complementa la
  watchlist, no la reemplaza. Cada servicio detectado crea o actualiza una
  entrada `exact` de la máquina, y esas entradas se reemplazan en cada escaneo
  (como el `PUT` de suscripciones de la API v2 de OpenCVE). La watchlist manual
  queda para lo que el escaneo no ve (SaaS, appliances, software de otras
  máquinas). La implementación quedó en F7.

### F3 · Panel local

- **Estado:** hecho 2026-12-04. `internal/handlers/panel.go` sirve el panel con
  templates embebidos, filtros, alta/baja, detalle, frescura desde `sync_runs` y
  paginación por cursor propio. F4 agregó login, CSRF, rate limit y headers.
- **Objetivo:** ver y editar la watchlist desde el navegador, sin SQL.
- **Alcance:**
  - `PANEL_ENABLED=false` por defecto; bind loopback por defecto y público solo
    con auth (F4).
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
  Mitigación: loopback por defecto, auth para público, límite de 100 filas y
  tests de performance.
- **Implementación (2026-12-04):** `internal/handlers/panel.go` con templates y
  CSS en `internal/handlers/templates|static` (por `//go:embed`). Rutas:
  `GET /`, `POST /watchlist`, `GET|POST /watchlist/{id}/delete`,
  `GET /cves/{cve_id}`, `POST /panel/sync` y `GET /static/panel.css`. La
  paginación usa un cursor propio `(ranking, fecha, cve_id)` en vez de `hasta`.
  El sync del panel es síncrono con `TryLock`; la ventana por defecto de 30 días
  no se implementó y `desde`/`hasta` son filtros opcionales. `PANEL_SINCE`
  inserta la fila divisoria sin guardar estado de lectura. F4 agregó la capa de
  auth sin cambiar estas rutas. T13 (ocultar detalle de error con bind público)
  quedó cerrado con `add-server-deploy`; la verificación manual de T11 sigue en
  `TODO.md`.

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
- **Estado:** hecho 2026-12-30 con `add-server-deploy` (auth desde 2026-12-06
  con `add-panel-auth`). Auth: `API_KEY` como credencial, sesión en memoria de
  12 h con cookie HttpOnly/SameSite, CSRF por formulario, 5 logins y 120 requests
  por minuto por IP, y headers CSP, `nosniff`, `X-Frame-Options`,
  `Referrer-Policy` y `no-store`. `add-server-deploy` sumó unit `systemd` del
  servidor, proxy HTTPS de referencia con Caddy, backup/restore de Postgres,
  `/metrics` Prometheus autenticado y el cierre de T13; la guía está en
  [`docs/despliegue.md`](docs/despliegue.md). Dockerfile quedó fuera de alcance
  (alternativa descartada en el design) y no bloquea F5.

### F5 · Alertas por email (futuro)

- **Objetivo:** avisar por email cuando una CVE nueva matchea la watchlist.
- **Alcance:** canal email sobre el outbox, dedupe y triage que ya existen en
  C8; preferencias por etiqueta y severidad; plantillas; historial de entregas
  visible. Webhook y syslog ya están hechos y no se reimplementan.
- **Fuera:** canales Slack, Discord o Teams; dashboard multiusuario.
- **Criterio de salida:** una CVE nueva que matchea genera un email, sin
  duplicados, y el historial muestra qué se envió y cuándo.
- **Prerrequisitos:** F2 (cerrada por F7), F3 y C8.
- **Riesgos:** deliverability, spam, idempotencia. Mitigación: reutilizar el
  outbox de C8 y empezar por un único destinatario.

### F6 · Noticias y CVEs (absorbida por C7)

- **Cambio:** el cruce noticias–CVEs pasa al Track C como **C7**. El enfoque
  cambia: en vez de extraer tecnologías de los títulos de Hacker News (NLP,
  falsos positivos), se parte del CVE y se buscan boletines y noticias que lo
  mencionen por su id, con país. Hacker News queda como fuente secundaria.
- **Lo que se conserva de la versión anterior:** reglas y alias primero, LLM
  solo si hace falta; sin análisis de sentimiento.

### F7 · Ingestión de escaneos en el servidor

- **Estado:** hecho 2026-12-06. Change `add-scan-ingestion`.
- **Objetivo:** que el panel se alimente del escaneo y no solo de la watchlist
  manual.
- **Alcance implementado:**
  - `internal/ingest/postgres` como adaptador de ingestión sobre Postgres;
    persiste escaneos y fuentes sin portar todo `store.Store`.
  - `POST /api/scans` autenticado con el Bearer existente, contrato
    `contract_version=1`, límite de 8 MiB y mapeo de errores a 400/409/413.
  - CPE curado en `demo/mapping.json` y expuesto por servicio; la watchlist
    `exact` usa la etiqueta `<host>/<servicio>` y origen `scan`.
  - Reemplazo atómico por host, rechazo de escaneos retrocedidos, idempotencia
    por `scanned_at` y error tipado ante colisión con un ítem manual.
  - Frescura por host en el panel (último escaneo, mapeados/sin mapear y fechas
    de fuentes), separada de la sync global de CVEs.
  - Tests de contrato entre `inventory --json` y `ingest.Decode`, y tests de
    integración de migración, ingesta y lecturas del panel.
- **Fuera:** port completo de `store.Store` a Postgres, escaneo remoto por SSH,
  multiusuario, borrar/editar entradas `scan` desde el panel y retención del
  historial de escaneos.
- **Criterio de salida:** cumplido. Un `inventory --json` ingerido aparece como
  watchlist `exact` del host; dos ingestas seguidas no duplican entradas y el
  panel muestra la frescura del último escaneo.
- **Prerrequisitos:** C5, C8 y F3.

### F8 · Colector central de escaneos (agente -> servidor)

- **Estado:** parcial. El primer change (`add-agent-scan-push`, 2026-12-15)
  implementó el push de escaneos, `agent_id`, tokens por agente y soft-delete.
  El segundo (sync de watchlist) quedó **descartado** por
  `define-watchlist-sync-boundary` (2026-12-24): la watchlist local y la central
  están aisladas por diseño y no se sincronizan.
- **Objetivo:** que varias máquinas empujen su escaneo a un `skad-server`
  central y que el panel concentre inventario, frescura y watchlist sin depender
  de `curl` manual.
- **Alcance:** cliente HTTP chico en `internal/`; `inventory --push` manual y
  `watch` con push automático best-effort cuando hay URL configurada (warning y
  timeout acotado, sin abortar el ciclo ni la outbox local); env propias
  (`SKAD_SERVER_URL`, `SKAD_API_KEY`, `SKAD_HOST`) validadas al arrancar;
  contrato v2 con `agent_id` persistente en SQLite local y `host` explícito
  obligatorio, con `409` si un host aparece con otro `agent_id`; tokens por
  agente con hash y host vinculado (revocación individual, separados de la
  credencial del panel); payload acotado al contrato; soft-delete con
  `deleted_at` en watchlist e historial de escaneos, con retención explícita.
- **Segundo change (descartado por `define-watchlist-sync-boundary`):** bloque
  `watchlist` dentro del payload del scan (atómico e idempotente), origen
  `agent` con host, ítems locales `{label, aliases}` en
  modo `alias` incluyendo label, precedencia de la máquina, uno por máquina
  (revisar la unicidad global de `label`) y soft-delete solo de lo del host.
- **Gestión de procesos:** documentar unidades `systemd` y Windows Service para
  agente y servidor. `kardianos/service` queda como opción futura para un
  `skad service install` (servicio en Linux/systemd, Windows Service Manager y
  macOS/launchd); es una dependencia nueva y no entra en el primer change. No
  usar PM2 para un binario Go.
- **Fuera de alcance:** port completo de `store.Store` a Postgres, multiusuario,
  dashboards configurables, escaneo remoto por SSH, retención histórica completa
  en Postgres y sincronización en tiempo real.
- **Criterio de salida:** un agente configurado empuja el escaneo y el panel lo
  muestra; un servidor caído no interrumpe `watch` ni sus alertas locales; clones
  con el mismo hostname se detectan con `409`; revocar un token no afecta a los
  demás; las bajas de watchlist y escaneos son lógicas y las lecturas las
  excluyen.
- **Prerrequisitos:** F7, F3 y C8.
- **Riesgos:** colisiones de hostname, reparto y fuga de tokens, deriva del
  contrato JSON, conflictos de watchlist entre hosts y borrado accidental. Mitigación:
  `agent_id` + `host` obligatorio, tokens por agente con hash, tests de contrato,
  precedencia explícita y soft-delete con retención.

## Track C: Escáner local (primera demo usable)

Objetivo del track: que `cmd/tui`, copiado a una VM, responda en una pantalla
qué está expuesto, qué tiene CVEs con explotación activa y qué está mal
configurado, y qué cambió desde el último escaneo. **C0 a C6 forman la primera
demo usable**; C0 a C9 están cerrados. De F2 y F3, el store, el matching, el
panel y la ingestión de escaneos están hechos.

### C0 · Estructura de repo y almacenamiento local

- **Objetivo:** separar binarios sin romper lo que existe.
- **Estado:** hecho 2026-12-04. F7 resolvió la persistencia de escaneos en
  Postgres con un adaptador de ingestión; el port completo de `store.Store`
  sigue fuera de alcance.
- **Alcance:** `cmd/tui` y `cmd/server`; paquetes compartidos en `internal/`
  (`discovery` y `store` hoy; `detect`, `enrich`, `exposure` y `news` llegan en
  C2-C7); interfaz `store.Store` con implementación SQLite (driver sin CGO,
  para un binario estático). El backend Postgres legado del catálogo fue
  retirado; el catálogo vigente se sirve por las tablas y flujos de
  sincronización actuales.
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

### C2 · Detección nativa de CVEs

- **Estado:** hecho 2026-12-04 con Trivy; reemplazado 2026-12-06 por
  `remove-trivy-native-detection` (OSV en Debian/Ubuntu, tracker de Arch y
  MSRC en Windows).
- **Objetivo:** detectar CVEs por versión exacta sin depender de un binario
  externo.
- **Alcance:** `internal/detect` consulta OSV y el tracker de Arch, traduce la
  respuesta al modelo propio y mantiene la misma interfaz que
  `internal/catalog`. `scripts/gen-demo-catalog.sh` sigue como respaldo offline
  y para `--fixtures`. La caché vive en SQLite.
- **Fuera:** detección en imágenes RPM/Oracle Linux, NVD/CPE como fuente local y
  escaneo de sistemas de archivos.
- **Criterio de salida:** un host Debian/Ubuntu y un host Arch muestran CVEs con
  versión que corrige; un test parsea fixtures de OSV y Arch; la TUI muestra la
  fuente y la fecha.
- **Prerrequisitos:** C0.
- **Riesgos:** cobertura y latencia de OSV/Arch, semántica de `vercmp` y
  contenedores RPM. Mitigación: caché diaria, degradación a `—` con aviso y
  tests de comparación.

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
  severidad por fuente nativa (OSV/Arch/MSRC), KEV, EPSS y la versión que
  corrige.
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
- **Criterio de salida:** `tui watch --once` guarda el escaneo, encola solo los
  hallazgos nuevos o cambiados de "Actuar ahora", los entrega por webhook o
  syslog y no los repite tras un reinicio; tests de ciclo, outbox, dedupe y
  resumen verdes.
- **Fuera:** email, preferencias, plantillas e historial de entregas (van a
  F5); canales Slack, Discord o Teams.
- **Prerrequisitos:** C5, C6.
- **Riesgos:** ruido. Mitigación: solo "Actuar ahora" genera alerta inmediata.

### C9 · Descubrimiento nativo en Arch (`pacman`)

- **Estado:** hecho 2026-12-06 con el change `add-arch-support`.
- **Objetivo:** descubrir paquetes y servicios en Arch y derivadas sin depender
  de dpkg ni del catálogo Debian.
- **Alcance:** detección de familia por `/etc/os-release` con override
  `--distro`/`DISTRO`; backend `pacman` (`-Q`, `-Qo`); aliases Arch en
  `demo/mapping.json`; fixtures deterministas en `demo/host-fixtures.json`;
  `skad --run` usa el backend nativo y `skad --demo` es la única vía de
  fixtures.
- **Fuera:** otras familias (rpm, apk); versiones de AUR.
- **Criterio de salida:** en CachyOS `inventory --json` devuelve
  `distro=arch`, `package_backend=pacman` y `package_source=os-release`;
  `inventory --fixtures --json` es reproducible; tests de descubrimiento,
  inventario y TUI verdes.
- **Prerrequisitos:** C0.
- **Riesgos:** formato de `pacman` distinto entre versiones y paquetes sin
  mapeo. Mitigación: fixtures reales, aliases y salida `—` cuando no hay match.

### C10 · Escáner nativo en Windows

- **Estado:** cerrado 2026-12-29 con el change `add-windows-scanner`, builds
  cruzados verdes y demo determinista en CI. La aceptación manual en una VM
  Windows 11 amd64, con y sin administrador, quedó PASS; evidencia en
  [`docs/done/2026-12-29-c10-vm-windows.md`](docs/done/2026-12-29-c10-vm-windows.md).
  Los defectos de la primera corrida se corrigieron en
  `openspec/changes/archive/2026-12-29-fix-windows-scanner-findings/`.
- **Objetivo:** paridad C1–C6 en Windows: qué está expuesto, qué CVEs explotables
  tiene y qué cambió desde el último escaneo, sin escaneo remoto.
- **Alcance:** familia `windows` por `GOOS` y override; descubrimiento nativo de
  servicios Win32 (SCM), software (registro de 64/32 bits y usuario), puertos TCP
  (`GetExtendedTcpTable`) y producto host; mapping con CPE; detección de CVEs
  con MSRC por build (caché diaria); exposición Win32 y SSH con `4624`;
  `package_backend=registry`; historial en `%LocalAppData%`; fixtures
  `demo/windows-fixtures.json` y `demo/msrc-fixtures.json`; TUI con
  `windows/registry` y la fuente MSRC; CI de compilación cruzada amd64/arm64.
- **Fuera de alcance:** portar `cmd/server`/Postgres a Windows; escaneo
  remoto/WinRM; detección nativa de Linux sobre el host Windows; NVD/CPE como
  fuente de detección; Windows Containers, WSL y subsistemas Linux; CVEs de
  software no-Microsoft o de Office/M365 (MSRC publica una URL, no un build
  numérico); Windows 7/8/8.1 y x86 de 32 bits; prueba de firewall/NAT/IP
  pública.
- **Criterio de salida:** en Windows 11 amd64, `inventory --json` descubre
  servicios y puertos con `distro=windows` y `package_backend=registry`, MSRC
  cuenta CVEs revisadas/afectadas por build y la TUI muestra la fuente; con y
  sin administrador el inventario sigue y declara las revisiones incompletas;
  `inventory --fixtures --distro=windows --json` es determinista en Linux/CI;
  `go test ./... -race`, `go vet ./...`, `gofmt` y los builds cruzados Windows
  amd64/arm64 pasan.
- **Prerrequisitos:** C0, C9.
- **Riesgos:** cobertura y formato de MSRC, permisos variables del SCM/registro,
  mapping de software incompleto y `wevtutil` localizado. Mitigación: fixtures,
  caché, degradación con avisos, parsers puros y la unidad de aceptación en VM.

## Track B: Calidad / deuda técnica (transversal)

- **B1 · Paginación y NULLs.** **Cerrado** con P0: cursor con fechas nulas y
  escaneo de `NULL` con tests.
- **B2 · Ingesta idempotente.** **Cerrado** con P0: batches transaccionales y
  errores propagados.
- **B3 · Schedulers y shutdown.** **Cerrado** con P0: single-flight, drenaje y
  apagado ordenado.
- **B4 · Observabilidad.** **Parcial:** logs JSON, `/health` con ping y gauge de
  latencia y `/metrics` Prometheus autenticado; faltan request ID, conteos de
  sync en el log y retención explícita.
- **B5 · Tests y CI.** **Cerrado:** pipeline de GitLab con tests, vet, gofmt y
  build.
- **B6 · Seguridad.** **Cerrado** con P1/F4: bind seguro, límite de body,
  timeouts, headers, auth y CSRF.
- **B7 · Documentación.** **Parcial:** README, API, migraciones, seed y guía de
  despliegue; falta medir el arranque desde cero en menos de 10 minutos.
- **B8 · Performance.** **Cerrado** con F3: panel bajo 1 s medido con 1.000
  CVEs y 20 etiquetas.

## Secuenciación

| Orden | Trabajo | Enfoque |
| --- | --- | --- |
| Hecho | F0, F1 | Base verificable y enriquecimiento de CVEs (P0 a P2). |
| Hecho | Demo de inventario local | `add-local-inventory-tui`: systemd, dpkg, podman, `ss`, catálogo offline y TUI. |
| Hecho | C0 | Separar `cmd/tui` y `cmd/server`; `store.Store` con SQLite. |
| Hecho | C1 | Ámbito de escucha de cada puerto. |
| Hecho | C2 | Detección nativa (OSV/tracker de Arch/MSRC) en vez del catálogo fijo. |
| Hecho | C3 | KEV y EPSS. |
| Hecho | C4 | Telnet, SSH sin uso y servicios en todas las interfaces. |
| Hecho | C5 | Historial y diff de escaneos. |
| Hecho | C6 | TUI priorizada. **Primera demo usable.** |
| Hecho | C7 | Noticias por CVE con contexto de país (CSIRT Nacional). |
| Hecho | F2 | Store, matching, seed de watchlist e ingestión de escaneos (cerrada por F7). |
| Hecho | F3 | Panel local server-rendered (`cmd/server`), con watchlist, filtros, detalle y frescura. |
| Hecho | C8 | Ejecución continua, avisos y envío a Wazuh. |
| Hecho | C9 | Descubrimiento nativo en Arch (`pacman`) y demo determinista. |
| Hecho | C10 | Escáner nativo en Windows, MSRC y demo con fixtures; aceptación manual en VM Windows 11 PASS (2026-12-29). |
| Hecho | F4 | Auth, CSRF, rate limit y headers; systemd, proxy TLS, backup y métricas; T13 cerrado. Dockerfile fuera de alcance. |
| Hecho | F7 | Ingestión de escaneos en el servidor (Postgres) y alimentación de la watchlist; cerró F2. |
| Parcial | F8 | Push de escaneos del agente hecho; sync de watchlist descartado (watchlists local y central aisladas). |
| Después | F5 | Alertas por email sobre el outbox de C8. |
| Transversal | B1 a B8 | Solo B4 y B7 siguen parciales; B1, B2, B3, B5, B6 y B8 cerrados. |

B4 y B7 pueden adelantarse si desbloquean una fase. La tabla es una secuencia de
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
- Portar `cmd/server`, Postgres, el panel o su deploy a Windows; Windows
  Containers, WSL y subsistemas Linux.

## Referencias

- [`DESIGN.md`](DESIGN.md): diseño del panel (Track A), con modelo de datos,
  matching, UI y criterios de éxito.
- [`docs/reviews/`](docs/reviews/README.md): revisiones de diseño e ingeniería
  del panel (histórico, 2026-12-01).
- [`TODO.md`](TODO.md): lista accionable con solo lo pendiente.
- [`docs/done/`](docs/done/README.md): historial de ítems cerrados con su
  evidencia.
- `feed-api/docs/designs/visibility-policy-engine.md`: diseño previo del mismo
  problema en otro repo. Se reusan las ideas de stack, match modes y dos
  columnas, no el alcance de reglas y ledger.
- Documento "Vuls a fondo y API CVE Noticias" (Claude Docs, 2026-12-03):
  fuentes y JSON de Vuls, módulos de OpenCVE y Trivy (evaluado y luego
  retirado), revisiones de exposición, arquitectura y estructura del repo.
- [Vuls](https://github.com/future-architect/vuls),
  [OpenCVE](https://docs.opencve.io/), [OSV](https://osv.dev/),
  [Arch Security Tracker](https://security.archlinux.org/) y el
  [aviso de seguridad de Trivy de marzo de 2026](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23)
  (histórico).
