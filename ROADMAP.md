# ROADMAP: api-noticias-y-cves

Documento de scope a futuro. Define hacia dónde va el proyecto y en qué orden,
sin fechas ni estimaciones. El detalle de ejecución de cada fase se resuelve al
planificarla, con `DESIGN.md` y, si toca código, con OpenSpec.

## North star

**Un panel local que responde "¿qué CVEs afectan mi stack?"** Hoy el API agrega
noticias de Hacker News y CVEs de NVD, pero no cruza esos datos con las
tecnologías que usa una persona. El producto futuro es un recorte personal:
watchlist, CVEs que matchean, explicación del match y, más adelante, un aviso
cuando aparece algo nuevo.

La dirección elegida en esta sesión es el panel local, sin notificaciones y sin
login. Las alertas y el multiusuario quedan como fases posteriores, no como
requisitos del MVP.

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
- Sin panel, sin watchlist, sin vendor/CPE normalizado y sin CVSS score.

## Principios

- **Monolito Go, un binario.** Sin capas ceremoniales ni microservicios.
- **Postgres/Supabase.** Migraciones aditivas e idempotentes; nunca destructivas
  sin una fase de transición.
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
- Dos tracks: **A (Producto)** y **B (Calidad / deuda técnica)**. B es
  transversal y se intercala.
- El roadmap describe hacia dónde va el proyecto; no amplía el scope de la fase
  en curso.

## Track A: Producto

### F0 · Base verificable

- **Objetivo:** que el repo sea fácil de correr, entender y verificar antes de
  agregar el panel.
- **Alcance:**
  - Cerrar los bugs P0 de `TODO.md`: paginación con fechas nulas, escaneo de
    `NULL` en `fecha_publicacion`, errores de batch ignorados y drenaje de
    schedulers en el apagado.
  - README con setup, `.env`, migraciones, endpoints y cómo correr tests.
  - CI de GitLab: `go test ./...`, `go vet ./...`, `gofmt -l .`, `go build ./...`.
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

### F3 · Panel local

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

### F6 · Noticias y CVEs (futuro)

- **Objetivo:** cruzar lo que se habla en Hacker News con las CVEs y tecnologías
  que aparecen en el panel.
- **Alcance:** extracción de tecnologías de títulos y texto; matching contra
  `cve_products`; ranking; enlace noticia-CVE.
- **Fuera:** resumen generado por LLM, análisis de sentimiento.
- **Criterio de salida:** una noticia relevante enlaza al menos una CVE con
  precisión aceptable en una muestra manual.
- **Prerrequisitos:** F1 y F2.
- **Riesgos:** falsos positivos y costo de NLP. Mitigación: reglas y alias
  primero, LLM solo si hace falta.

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
| 1 | F0 | Cerrar la base verificable y los bugs P0. |
| 2 | F1 | Enriquecer CVEs con vendor, product y CVSS. |
| 3 | F2 | Watchlist y matching determinista. |
| 4 | F3 | Panel local server-rendered. |
| 5 | F4 | Endurecer y desplegar si aporta. |
| 6 | F5 | Alertas por email o webhook. |
| 7 | F6 | Cruce noticias-CVEs. |
| Transversal | B1 a B8 | Deuda técnica según necesidad real. |

B1 a B8 pueden adelantarse si desbloquean una fase. La tabla es una secuencia de
dependencias, no una obligación rígida.

## Fuera de alcance

- Multiusuario, SaaS, billing y roles.
- Notificaciones push o apps móviles.
- Microservicios, multi-región y workspaces.
- Scoring con ML o modelos de riesgo propietarios.
- Deploy público del panel sin auth.
- Integraciones con Jira, Slack o Discord en este MVP.

## Referencias

- [`DESIGN.md`](DESIGN.md): diseño aprobado en esta sesión, con modelo de datos,
  matching, UI y criterios de éxito.
- [`TODO.md`](TODO.md): lista accionable por prioridad, con archivos y criterios.
- `feed-api/docs/designs/visibility-policy-engine.md`: diseño previo del mismo
  problema en otro repo. Se reusan las ideas de stack, match modes y dos
  columnas, no el alcance de reglas y ledger.
