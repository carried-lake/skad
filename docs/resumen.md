# Resumen funcional: skad

Documento de visión de conjunto. El setup, la configuración, los contratos de la
API y los detalles de operación están en [`../README.md`](../README.md); la demo
local en [`demo/README.md`](demo/README.md).

## Qué es

El centro del proyecto es la transparencia y sinceridad.

Un proyecto en Go con dos binarios que comparten lógica en `internal/`:

- **`cmd/server`**: API HTTP, syncs de noticias y CVEs, panel web de watchlist e
  ingestión de escaneos. Usa Postgres.
- **`cmd/tui`**: escáner local, inventario, TUI priorizada, historial, vigilancia
  continua y triage. Usa SQLite y no depende de Postgres.

El objetivo del escáner es responder: **“¿qué de lo que tengo expuesto está en
riesgo hoy, alguien lo está explotando y dónde?”**, sin escaneo remoto. La
detección de CVEs es nativa, por versión exacta y sin binarios externos
obligatorios.

## Servidor y API

### Noticias y CVEs

- `GET /api/noticias` y `GET /api/cves`: listados JSON con paginación keyset por
  cursor (`limit` 1–200, default 50), filtros por tipo, fuente, severidad,
  producto y rango de fechas.
- `POST /api/noticias` y `POST /api/cves`: altas autenticadas con Bearer.
- `GET /health`: liveness y readiness; hace `ping` a Postgres y responde `503`
  si la base no está disponible.
- `POST /api/noticias/sync` y `POST /api/cves/sync`: disparan un sync manual. Un
  segundo sync concurrente devuelve `409`.

### Sync y enriquecimiento

- **Hacker News**: sincroniza `top`, `new` y `best` con concurrencia y rate
  limit configurables (`HN_WORKERS`, `HN_RPS`, `HN_MAX_ITEMS`).
- **NVD**: sincroniza una ventana de `CVE_SYNC_DAYS` días, respeta el rate limit
  de NVD y guarda `vendor`, `product`, `cvss_score`, `cvss_vector`,
  `updated_at` y todos los CPE en `cve_products`.
- **Backfill**: `backfill-cves` completa las CVEs viejas que no tienen
  vendor/product, consultando NVD por identificador y completando productos CNA
  desde CVE.org o la cadena de respaldo.
- **Frescura**: cada corrida del sync de CVEs deja una fila en `sync_runs` con
  estado, ítems y error.

### Panel local y watchlist

- Server-rendered, sin toolchain JavaScript.
- Apagado por defecto (`PANEL_ENABLED=false`). Al activarlo exige `API_KEY`,
  sesión HttpOnly, CSRF, rate limit por IP y headers de seguridad.
- Watchlist con tres modos de matching: `exact` (vendor + product), `vendor` y
  `alias`. Permite alta y baja manual, filtros por severidad y fechas, detalle
  de CVE con CVSS/CPE y una fila divisoria “Nuevas desde…”.
- La frescura se muestra por separado: última sync global de CVEs (`sync_runs`)
  y último escaneo por host (`scans`).
- **Actividad reciente y refresco en vivo:** bloque con últimos escaneos y
  cambios de triaje (`triage_history`), más SSE en `GET /panel/events` que
  recarga la página ante un escaneo nuevo (script propio `/static/panel-live.js`).
- Puede escuchar fuera de loopback, pero solo debe exponerse detrás de TLS con
  `PANEL_COOKIE_SECURE=true`; con bind no loopback omite el detalle técnico crudo.
- Operación: `GET /metrics` Prometheus autenticado con Bearer, unit `systemd`,
  proxy HTTPS de referencia y backup/restore en [`despliegue.md`](despliegue.md).

### Ingestión de escaneos

- `POST /api/scans` recibe el JSON versionado de `inventory --json`
  (`contract_version=2`), valida host, `agent_id` y fecha, y reemplaza en una transacción
  las entradas `scan` de ese host.
- Alimenta la watchlist `exact` por host y el bloque de frescura del panel.
- Acepta hasta 8 MiB (el resto de los `POST`, 1 MiB).

## Escáner local (`cmd/tui`)

### Descubrimiento

- **Servicios**: unidades systemd en ejecución y contenedores activos de podman.
- **Paquetes**: `dpkg-query` en Debian/Ubuntu, `pacman` en Arch/CachyOS/Manjaro/
  EndeavourOS/Artix. La familia se detecta por `--distro`/`DISTRO`,
  `/etc/os-release` o probe de `dpkg-query`/`pacman`.
- **Puertos**: sockets TCP en escucha con ámbito `loopback`, `red` o `todas`, y
  asociación al servicio que los publica según el mapping.
- **Windows**: servicios Win32 desde SCM, software desde el registro (64 bits,
  `WOW6432Node` y `HKCU`), sockets con `GetExtendedTcpTable` y producto host con
  build y arquitectura. No hay escaneo remoto.
- **Mapping curado** (`demo/mapping.json`): resuelve producto, CPE, puertos,
  unidades, imágenes y aliases de Debian, Arch y Windows.

### Detección nativa de CVEs

- **Debian/Ubuntu**: OSV.dev por paquete fuente y versión instalada; el
  ecosistema sale de `/etc/os-release` (`Debian:13`, `Ubuntu:24.04` y
  derivadas).
- **Arch**: Arch Linux Security Tracker (`security.archlinux.org`), filtrado por
  los paquetes del mapping y comparado con `vercmp` de ALPM.
- **Windows**: MSRC Security Update Guide por línea de producto, arquitectura y
  build; la consulta se cachea 24 horas.
- **Contenedores**: los activos se inspeccionan con `podman exec` para leer su
  familia y versiones. Solo Debian/Ubuntu/Arch aportan conteos; las imágenes RPM
  u Oracle Linux (por ejemplo `mysql:8`) quedan en `—` con aviso.
- **Caché**: OSV y el tracker de Arch viven en `source_cache` (SQLite) con
  refresco diario. Sin red se usa el caché y se muestra su fecha; sin caché los
  conteos quedan en `—`, nunca en `0`.
- **Metadatos**: severidad, CVSS y CPE se completan con la cadena
  `cve-sources` (CIRCL → NVD con key → EUVD). La procedencia queda por campo y
  las fuentes caídas se declaran en `sources`; el resultado se cachea por CVE en
  `cve_source_cache` (24 h) y nunca se presenta caché vencida como fresca.
- **Sin Trivy**: no hay binario externo, checksum ni base de Trivy. `--fixtures`
  sigue usando `demo/catalog.json`; `--catalog` permite un catálogo explícito.
  Con `--fixtures` los metadatos salen de `demo/circl-fixtures.json` y
  `demo/euvd-fixtures.json`, sin red.

### Exposición sin CVE

`internal/exposure` revisa tres brechas que no dependen de una vulnerabilidad:

- Telnet en TCP 23 (`alta` si escucha en `todas`, `media` en `red` o `loopback`).
- Accesos SSH con `authorized_keys` sin uso en más de dos años (`media`).
- Servicios escuchando en todas las interfaces (`media`).

Si no hay permisos o no existe una fuente de últimos accesos, la revisión queda
marcada como incompleta con un aviso; nunca se presenta como “sin hallazgos”.

### Priorización y TUI

- Pantalla principal: **Actuar ahora** y **Revisar después**.
- Actuar ahora: expuesto en `todas`/`red`, severidad alta o crítica y
  explotación activa (KEV, noticia de explotación, alerta del CSIRT o EPSS sobre
  0.5); una exposición alta por configuración también entra. Una CVE limitada
  explícitamente a musl libc no se acciona en hosts Debian/Arch (glibc), queda
  en Revisar y el detalle/popup explican el motivo; las CVEs aplicables
  explotadas siguen la regla normal.
- Nivel mínimo ALTA por defecto, configurable con `--min-severity` o
  `TUI_MIN_SEVERITY`; la tecla `s` rota el nivel en caliente.
- KEV, EPSS y alertas del CSIRT se muestran por separado; las CVEs explotadas se
  muestran aunque estén bajo el umbral.
- Teclas principales: `v` inventario, `n` diff, `r` recargar, `/` filtrar, `?`
  ayuda.
- Solo las CVEs `afecta` entran en Prioridad (y en `priority` de
  `inventory --json`); las `no_afecta` quedan fuera y conservan su estado real
  en detalle y popup.
- Solución no propone actualizar a una versión anterior: si la versión
  instalada es igual o posterior a la corregida, indica que ya cubre el
  hallazgo.
- En Inventario, relevantes incluye los servicios mapeados y los que tienen
  algún hallazgo en Prioridad (por nombre, producto, etiqueta o puerto); `a`
  alterna con todas las unidades no internas.
- La vista priorizada reparte la fila inferior en dos paneles siempre visibles:
  **Solución** a la izquierda y **Contexto** a la derecha, sin mover el foco. Los
  comandos de Solución son de referencia: la TUI no ejecuta nada ni edita
  archivos del sistema.
- La cabecera de triage muestra la familia/backend y el entorno de ejecución:
  `debian/dpkg · host`, `windows/registry · host` o
  `debian/dpkg · contenedor podman`. En modo fixtures el entorno se fuerza a
  `host` y el detalle marca `(contenedor)` cuando el servicio vive en un
  contenedor, con su nombre o imagen.
- El panel **Noticias** muestra primero la voz determinista del CVE seleccionado:
  afirmaciones propias con tipo (hecho local, hecho, oficial, señal o
  comunidad), estado (`sí`, `no`, `sin datos` o `dato antiguo`), fuente y fecha.
  Deriva `Expuesto en este host` y `Actualización disponible` del inventario,
  `En KEV`, `Alerta CSIRT` y `Referencia del proveedor` de las fuentes oficiales,
  `EPSS` como señal y `Mencionado en HN` al final como comunidad. Una versión
  corregida vacía o un EPSS ausente quedan en `sin datos`, nunca en `no`; una
  alerta CSIRT es una alerta oficial y no confirma explotación; la ausencia de
  menciones en Hacker News no implica ausencia de riesgo. El color y el símbolo
  indican el significado: `▲` rojo riesgo, `✔`/`○` verde a favor, `◆` ámbar
  señal, `●` violeta comunidad, `?` gris sin datos, azul para lo oficial, cian
  para lo local y enlaces azul subrayado; la guía visual vive en
  [`docs/designs/`](designs/).
- Debajo de la voz, el panel muestra hasta tres referencias de **NVD** y al final
  hasta tres titulares de **Hacker News** con sus enlaces, puntos, comentarios y
  fecha. El estado de cada fuente (vigente, respaldo o caída) viene de datos
  estructurados y no del texto de una advertencia: un respaldo queda como `dato
  antiguo` con su fecha, y una caída sin caché como `sin datos` o "no
  disponible". Con el foco en Solución o Noticias, `enter` abre sus pasos o
  noticias completas en un popup desplazable con la misma composición. Se carga
  en segundo plano, ignora respuestas de una selección anterior y reutiliza la
  caché. Los hallazgos sin CVE indican "sin contexto externo", y los resultados
  se pueden refrescar con `r`.
- La guía cubre CVEs con versión corregida en Debian/Ubuntu (`apt update`,
  actualización del paquete y reinicio de las unidades detectadas del producto),
  Arch (`pacman -Syu`, actualización completa) y Windows/MSRC (KB o build y Windows Update), CVEs sin
  versión publicada (aviso del proveedor y mitigación) y los hallazgos de
  Telnet, SSH sin uso y servicios en todas las interfaces.
- Los planes dependen del entorno: en Windows la exposición usa PowerShell
  (`Get-NetTCPConnection`, `New-NetFirewallRule`, `Disable-LocalUser`); para un
  servicio contenedor la CVE propone actualizar o reconstruir la imagen y
  recrear el contenedor, y la exposición ajusta la publicación de puertos. Si
  skad corre dentro de un contenedor, evita `ufw`, `systemd` y reinicios del
  host, y remite a la imagen o al despliegue. El título de Solución declara el
  contexto aplicado (`debian/dpkg · host`).
- Con el foco en el detalle, `tab` + `j`/`k`, `pgup`/`pgdown`, `home` o `end`
  desplazan su contenido cuando no cabe completo. El footer muestra
  `j/k desplazar` cuando el foco está en el detalle.

### Historial y diff

- Cada corrida guarda un escaneo en SQLite
  (`~/.local/share/skad/scans.db` o `$XDG_DATA_HOME/...`); en una instalación
  migrada puede seguir en `~/.local/share/api-noticias-y-cves/scans.db`.
- `inventory --json` expone `changes` con `new`, `resolved` y `changed` contra
  el escaneo anterior.
- Un hallazgo cambia cuando cambia su severidad, su prioridad o su marca de
  explotación.

### Vigilancia continua y SIEM

- `skad watch` ejecuta un ciclo al arrancar y luego cada `WATCH_INTERVAL`.
- Solo alerta lo nuevo o cambiado que cae en Actuar ahora; el primer escaneo no
  alerta.
- La outbox SQLite evita duplicados entre corridas y reintenta entregas
  fallidas.
- Canales: webhook HTTP (Wazuh) y syslog RFC 5424 (`udp://` o `tcp://`).
- Resumen diario a partir de `WATCH_SUMMARY_HOUR`, aunque no haya hallazgos.
- Contrato de evento `scanner.event/v1`; ver [`wazuh.md`](wazuh.md).

### Triage

- Estados: `nuevo`, `en_revision`, `mitigado` y `riesgo_aceptado`.
- `nuevo` alerta; `en_revision` solo aparece en el resumen; `mitigado` y
  `riesgo_aceptado` silencian.
- La nota y el estado se guardan en el SQLite local y se muestran en el detalle.
- La pantalla de hallazgos priorizados indica el entorno de ejecución (`host` o
  `contenedor <runtime>`) junto a la familia/backend de paquetes.

## Fuentes de datos y cachés

| Fuente | Uso | Caché |
| --- | --- | --- |
| Hacker News | Noticias `top`, `new`, `best` y búsqueda por CVE | `source_cache`, 24 h para el contexto por CVE |
| NVD | CVEs, CPE, CVSS, backfill y referencias de contexto | Postgres; `source_cache`, 24 h para el contexto por CVE |
| CIRCL | Metadatos de CVE (descripción, CVSS, productos) y listado de respaldo | `cve_source_cache`, 24 h |
| EUVD (ENISA) | Respaldo de metadatos cuando CIRCL/NVD fallan | `cve_source_cache`, 24 h |
| OSV.dev | Detección en Debian/Ubuntu | `source_cache`, 24 h |
| Arch Security Tracker | Detección en Arch | `source_cache`, 24 h |
| MSRC | Detección en Windows | `source_cache`, 24 h |
| CISA KEV | Explotación activa | `source_cache`, 24 h |
| FIRST EPSS | Probabilidad de explotación | `source_cache`, 24 h |
| CSIRT Nacional | Alertas con CVE para Chile | `source_cache`, 24 h |

## Persistencia

- **Postgres** (`cmd/server`): noticias, CVEs, `cve_products`, watchlist,
  aliases, `sync_runs`, `scans`, `scan_sources`, `triage_history`. Migraciones
  aditivas con `sqlx`.
- **SQLite** (`cmd/tui`): escaneos, hallazgos, fuentes, cachés, triage y outbox.
  Driver sin CGO; el binario no importa `pgx`.
- **Fixtures**: `demo/` contiene host Debian y Windows sintéticos, catálogo,
  mapping, KEV/EPSS/CSIRT/MSRC recortados y respuestas de ejemplo.

## Comandos rápidos

```bash
# Servidor
go run ./cmd/server

# Escáner y TUI
skad
skad inventory --json
skad inventory --fixtures --json

# Vigilancia y triage
skad watch --once --fixtures --webhook http://127.0.0.1:9000/hook
skad triage --json

# Backfill de CVEs viejas
go run ./cmd/server backfill-cves --limit 100
```

`skad` es el binario instalado (`./scripts/install`); en desarrollo,
`./scripts/run` ejecuta los mismos subcomandos con `go run`. Alias disponibles:
`skad --run`, `skad --demo`, `skad --inventory --json`, `skad --watch --once` y
`skad --triage --json`.

## Seguridad

- `API_KEY` es el Bearer de los `POST` y `/metrics`, y la credencial del panel.
  Si está vacía, los `POST` responden `503`; con el panel activo el arranque
  falla.
- Panel: sesión HttpOnly de 12 h, CSRF por formulario, rate limit de login y de
  panel, CSP estricta con script propio same-origin (`script-src 'self'` y
  `connect-src 'self'` para SSE), `nosniff`, `X-Frame-Options`,
  `Referrer-Policy`, `Permissions-Policy` y `Cache-Control: no-store`.
- Límite de body de 1 MiB (8 MiB en `/api/scans`), timeouts HTTP y drenaje
  ordenado al apagar.
- Los tokens y credenciales no se escriben en logs ni en el HTML.
- La `API_KEY` no se rota por separado: invalida API y panel a la vez.

## Estado y límites

- **Operativo:** API, syncs, enriquecimiento, watchlist, panel con refresco en
  vivo y actividad reciente, ingestión de escaneos, deploy del servidor
  (systemd, proxy TLS, backup/restore y métricas), escáner Debian/Arch,
  Windows con aceptación manual PASS (C10), detección nativa, exposición,
  historial, watch/SIEM y triage.
- **Pendiente:** alertas por email (F5); verificación manual de accesibilidad
  (T11); observabilidad con request ID y conteos de sync (B4); medición del
  arranque desde cero (B7); `cvelistV5` como registro base local.
- **Límites:** OSV puede no cubrir algún CVE sin fix o llegar con retraso; los
  contenedores RPM/Oracle Linux no tienen detección; el ámbito `todas` es una
  señal local, no una prueba de firewall/NAT/IP pública; las sesiones del panel
  viven en memoria y no hay multi-instancia ni roles; el sync es exclusivo por
  proceso; NVD cubre una ventana y las CVEs viejas se completan con backfill;
  los `GET` son públicos y sin rate limit; la watchlist local y la central están
  aisladas por diseño (no hay sincronización entre ambas).

## Dónde seguir

- [`../README.md`](../README.md): setup, configuración, API, migraciones,
  panel, watch y problemas comunes.
- [`../ROADMAP.md`](../ROADMAP.md): dirección, fases y secuenciación.
- [`../TODO.md`](../TODO.md): solo trabajo pendiente.
- [`despliegue.md`](despliegue.md): operación del servidor, proxy TLS, backup y
  métricas.
- [`../DESIGN.md`](../DESIGN.md): decisiones del panel y la watchlist.
- [`demo/README.md`](demo/README.md): demo local, flags y lectura de datos.
- [`wazuh.md`](wazuh.md): integración con el SIEM.
- [`done/README.md`](done/README.md) y [`reviews/README.md`](reviews/README.md):
  historial de cierres y revisiones.
