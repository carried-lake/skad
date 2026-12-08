# skad

API HTTP en Go que agrega dos fuentes y las sirve como JSON paginado:

- **Noticias de Hacker News** (`top`, `new`, `best`) con título, autor,
  puntuación, URL y categorías.
- **CVEs de NVD** (`services.nvd.nist.gov`) con severidad, producto, fecha de
  publicación y, en la base, vendor, todos los CPE y CVSS score/vector.

Incluye sincronización programada, sync manual autenticado, paginación por
cursor, backfill de CVEs viejas y dos comandos de demo local (`inventory` y
`tui`) que cruzan los servicios de la máquina contra CVEs y revisan exposición
del host (Telnet, SSH sin uso y servicios en todas las interfaces). La detección
de CVEs es nativa y no requiere binarios externos: OSV.dev en Debian/Ubuntu, el
Arch Linux Security Tracker en Arch y MSRC en Windows, con caché local y
degradación a `—` cuando una fuente no está disponible. El catálogo JSON de
`demo/` se usa con `--fixtures` o con `--catalog` explícito. El descubrimiento
de paquetes es nativo en Debian (`dpkg`), Arch (`pacman`) y Windows (registro y
SCM), con detección de la familia, override `--distro=auto|debian|arch|windows`
y `DISTRO`. El inventario local distingue el ámbito de escucha de cada puerto
(`loopback`, `red` o `todas`).

El proyecto está operativo en local: la API, los syncs, el enriquecimiento de
CVEs, el matching de la watchlist, el panel local (F3), la ingestión de escaneos
(F7), el escáner con TUI y la vigilancia continua (C8) funcionan. Quedan
pendientes la aceptación en VM Windows (C10), el deploy operativo opcional
(F4), las alertas por email (F5), la verificación manual de accesibilidad (T11)
y el ocultamiento del detalle técnico (T13). El panel permite ver y editar la
watchlist desde el navegador, filtrar, abrir el detalle de un CVE y ver la
frescura del último sync. Desde F4 exige login con la `API_KEY` (sesión HttpOnly,
CSRF, rate limit y headers de seguridad); puede escuchar fuera de loopback
siempre que se ponga detrás de TLS (ver [Panel local](#panel-local)).

El detalle funcional por área y las fuentes de datos están en
[`docs/resumen.md`](docs/resumen.md).

## Instalación

El release publica `skad` y `skad-server` para linux/amd64, linux/arm64 y
windows/amd64 desde el pipeline del tag (`vX.Y.Z`), junto a `SHA256SUMS`. El
binario no necesita Go, bash ni el repositorio en la máquina destino: lleva el
mapping curado embebido.

### Linux

Descargá `skad_<versión>_linux_amd64.tar.gz` (o `arm64`) y `SHA256SUMS` de los
artefactos del pipeline del tag:

```bash
sha256sum -c --ignore-missing SHA256SUMS
tar -xzf skad_<versión>_linux_amd64.tar.gz
install -m 0755 skad skad-server ~/.local/bin/
export PATH="$HOME/.local/bin:$PATH"
skad --version
```

`skad` guarda su historial en `$XDG_DATA_HOME/skad/scans.db` o,
sin esa variable, en `~/.local/share/skad/scans.db`.
`skad-server` sigue exigiendo `DATABASE_URL` con Postgres.

La demo (`--demo` y `--fixtures`) sigue leyendo `demo/`: ejecutala desde el
repo o copiá esa carpeta junto al binario. El resto de los comandos no necesita
el repositorio.

### Windows (experimental)

El soporte de Windows es **experimental** hasta completar la aceptación en
hardware real (C10). No hay instalador: descomprimí
`skad_<versión>_windows_amd64.zip` en una carpeta, agregala al `PATH` e invocá
`skad.exe` (el mapping ya viaja dentro del binario).

```powershell
Expand-Archive skad_<versión>_windows_amd64.zip -DestinationPath "$env:LOCALAPPDATA\skad"
$env:PATH = "$env:LOCALAPPDATA\skad;$env:PATH"
skad.exe --version
```

### Desde el código (desarrollo)

```bash
./scripts/install              # compila y copia a ~/.local/bin
./scripts/install /usr/local/bin --force
SKAD_BIN_DIR=/opt/skad ./scripts/install
```

`./scripts/install [directorio] [--force]` compila `skad` y `skad-server` al
directorio indicado, a `SKAD_BIN_DIR` o a `~/.local/bin`, en ese orden, y
rechaza pisar un binario existente sin `--force`. Para ejecutar sin instalar,
`./scripts/run` corre la TUI con `go run` y acepta los mismos subcomandos.

## Arranque rápido

Requisitos: **Go 1.26 o superior** y un **Postgres** accesible (probado con
Postgres 16 y Supabase). Para las migraciones hace falta `sqlx-cli` o `psql`.

```bash
# 1. Variables de entorno
cp .env.example .env
# Editar .env y completar DATABASE_URL y API_KEY

# 2. Aplicar migraciones (una sola vez)
sqlx migrate run

# 3. Arrancar la API
go run ./cmd/server

# 4. Comprobar que responde
curl http://127.0.0.1:8080/health
# {"status":"ok"}
```

`.env` mínimo para arrancar:

```dotenv
DATABASE_URL=postgresql://usuario:password@127.0.0.1:5432/api_noticias?sslmode=disable
API_KEY=cambiame-por-un-token-largo
SERVER_BIND=127.0.0.1
```

Generar una API key:

```bash
openssl rand -hex 32
```

Si `API_KEY` queda vacía, la API arranca y los `GET` siguen públicos, pero todo
`POST` responde `503` para no confundir un servidor mal configurado con un token
inválido. Con `PANEL_ENABLED=true`, en cambio, `API_KEY` es obligatoria porque es
la credencial del panel: sin ella el arranque falla.

## Requisitos

| Requisito | Detalle |
| --- | --- |
| Go | 1.26+ (`go.mod` fija `go 1.26.0`). Verificar con `go version`. |
| Postgres | 14+; probado con 16. La migración inicial crea la extensión `pgcrypto`, así que el usuario necesita permiso para `CREATE EXTENSION` (o la extensión ya instalada). |
| `sqlx-cli` | Opcional pero recomendado para migraciones: `cargo install sqlx-cli --no-default-features --features postgres`. Alternativa: `psql`. |
| Red (escáner) | Opcional. La detección consulta OSV (Debian/Ubuntu) y el tracker de Arch; con el caché local de SQLite funciona sin conexión. |
| `dpkg` o `pacman` | Opcional. El inventario detecta Debian o Arch y lee paquetes/versiones; sin backend sigue con systemd, puertos y contenedores. |
| NVD API key | Opcional. Sin key, NVD limita a ~5 requests cada 30 s y el cliente espera 6 s entre páginas. Con key, 1 s. |

En Debian/Ubuntu el paquete `golang` puede instalar un `gccgo` viejo que no
entiende `go 1.26.0`. Si `go version` muestra menos de 1.26, instalá el
toolchain oficial desde <https://go.dev/dl/>.

## Configuración

La aplicación carga `.env` del directorio actual (con `godotenv`) y luego lee el
entorno del proceso. Las variables de entorno tienen prioridad sobre `.env`.

| Variable | Default | Descripción |
| --- | --- | --- |
| `DATABASE_URL` | — | **Obligatoria** para `run` y `backfill-cves`. Cadena de conexión de Postgres/Supabase. `tui` e `inventory` no la usan. |
| `SERVER_PORT` | `8080` | Puerto HTTP. |
| `SERVER_BIND` | vacío (todas las interfaces) | Interfaz de escucha. `.env.example` usa `127.0.0.1`; vacío escucha en todas. |
| `API_KEY` | vacío | Token Bearer para `POST` y credencial del panel. Si está vacío, los `POST` responden `503`; con `PANEL_ENABLED=true` el arranque falla. |
| `PANEL_ENABLED` | `false` | Activa el panel local. Exige `API_KEY`; puede escuchar en cualquier bind, pero debe ir detrás de TLS si se expone. |
| `PANEL_COOKIE_SECURE` | `false` | Marca la cookie de sesión del panel como `Secure`. Ponelo en `true` con HTTPS (directo o reverse proxy). |
| `PANEL_SINCE` | vacío | Fecha `YYYY-MM-DD` para la fila divisoria "Nuevas desde…". Vacío desactiva la divisoria. |
| `TZ` | `America/Santiago` | Zona horaria con la que el panel muestra y filtra fechas. Una zona IANA inválida impide arrancar. |
| `SHUTDOWN_TIMEOUT` | `10s` | Presupuesto máximo para drenar HTTP y syncs al recibir SIGTERM/SIGINT. Un valor inválido o no positivo impide arrancar. |
| `HN_MAX_ITEMS` | `50` | Noticias máximas por categoría en cada sync. |
| `HN_WORKERS` | `8` | Workers concurrentes del sync de HN. |
| `HN_RPS` | `5` | Requests por segundo contra Hacker News. |
| `SYNC_INTERVAL` | `1h` | Intervalo del sync programado de HN. Vacío desactiva el scheduler. |
| `NVD_API_KEY` | vacío | API key de NVD (opcional, sube el rate limit). |
| `CVE_SYNC_INTERVAL` | `6h` | Intervalo del sync programado de CVEs. Vacío desactiva el scheduler. |
| `CVE_SYNC_DAYS` | `7` | Ventana de días hacia atrás que pide el sync de NVD. |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn` o `error`. Un valor desconocido impide arrancar. |
| `LOG_DIR` | `logs` | Carpeta de logs rotados por día. |
| `TUI_MIN_SEVERITY` | `alta` | Nivel mínimo de la TUI (`critica`, `alta`, `media`, `baja`, `todas`). `--min-severity` gana. |
| `WATCH_INTERVAL` | `1h` | Intervalo entre ciclos de `skad watch`. Una duración inválida o no positiva impide arrancar. |
| `WATCH_SUMMARY_HOUR` | `8` | Hora local (0–23) del resumen diario. |
| `WATCH_SHUTDOWN_TIMEOUT` | `10s` | Espera máxima del ciclo en curso al recibir SIGTERM/SIGINT. |
| `WATCH_MAX_DELIVERIES` | `100` | Eventos pendientes que intenta entregar cada ciclo. |
| `WATCH_WEBHOOK_URL` | vacío | URL `http(s)` del webhook de Wazuh. `--webhook` gana. |
| `WATCH_WEBHOOK_TOKEN` | vacío | Token Bearer opcional del webhook. Se envía en `Authorization` y no se loguea. |
| `WATCH_SYSLOG_ADDR` | vacío | Syslog del SIEM: `udp://host:puerto` o `tcp://host:puerto`. `--syslog` gana. |

Al arrancar la API, `config.Load` valida `DATABASE_URL`, `SERVER_PORT`,
`HN_MAX_ITEMS`, `HN_WORKERS`, `HN_RPS`, `CVE_SYNC_DAYS`, `PANEL_SINCE`, `TZ`,
`PANEL_COOKIE_SECURE`, `API_KEY` (cuando el panel está activo) y las duraciones
de los schedulers. Un valor inválido impide arrancar con un error que nombra la
variable; no se reemplaza en silencio por el default. Los comandos de demo usan
`config.LoadOptional`, que no exige `DATABASE_URL` pero también rechaza valores
con formato inválido.

`PANEL_ENABLED=true` exige `API_KEY` no vacía: el panel siempre pide login. El
bind ya no está limitado a loopback, pero si el panel va a escuchar fuera de la
máquina usá TLS (proxy inverso o terminación TLS) y `PANEL_COOKIE_SECURE=true`.

## Migraciones

Los archivos viven en `migrations/` con el formato de `sqlx`:
`000001_init.up.sql`, `000001_init.down.sql`, etc. `sqlx` registra lo aplicado
en la tabla `_sqlx_migrations`.

```bash
# Aplicar todas las pendientes
sqlx migrate run

# Ver el estado
sqlx migrate info

# Revertir la última
sqlx migrate revert
```

Si no querés instalar `sqlx`, aplicá los `.up.sql` en orden con `psql`:

```bash
for f in migrations/*.up.sql; do
  psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f "$f"
done
```

Notas:

- Las migraciones son aditivas; para cambios nuevos agregá `000007_...` en vez de
  editar una ya aplicada.
- `000004_cursor_indexes` recrea los índices de cursor para que coincidan con
  `ORDER BY fecha_publicacion DESC NULLS LAST, id DESC`. Sus `.down.sql`
  restauran el orden anterior.
- `000005_watchlist_panel` agrega `cves.vendor/product/cvss_score/cvss_vector/
  updated_at`, las tablas `cve_products`, `watchlist_items`, `watchlist_aliases`
  y `sync_runs`, y un índice de backfill. Es reversible con
  `sqlx migrate revert` y conserva `cves.producto`.
- `000006_scan_ingestion` agrega `origin` y `host` a `watchlist_items` y las
  tablas `scans`/`scan_sources`. Es idempotente; las filas existentes quedan con
  `origin='manual'` y `host NULL`.
- Contra Supabase, si el pooler rechaza DDL, usá la conexión directa para las
  migraciones y el pooler session (puerto 5432) para la API.

### Seed de watchlist

F2 incluye un seed mínimo con PHP, Apache HTTP Server y PostgreSQL, sus
`vendor`/`product` y aliases conocidos. No es una migración: se aplica a mano y
es idempotente.

```bash
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/seed_watchlist.sql
```

Verificación rápida de que hay matches (el panel ya los muestra en `/`):

```sql
SELECT c.cve_id, w.label
FROM cves c
JOIN cve_products cp ON cp.cve_id = c.cve_id
JOIN watchlist_items w ON (
     (w.match_mode = 'exact'  AND cp.vendor = w.vendor AND cp.product = w.product)
  OR (w.match_mode = 'vendor' AND cp.vendor = w.vendor)
  OR EXISTS (
       SELECT 1 FROM watchlist_aliases a
       WHERE a.watchlist_item_id = w.id
         AND a.alias IN (cp.vendor, cp.product)
     )
)
ORDER BY c.cve_id, w.label
LIMIT 20;
```

Para revertir el seed alcanza con borrar sus etiquetas; los aliases caen por
`ON DELETE CASCADE`:

```sql
DELETE FROM watchlist_items
WHERE label IN ('php', 'apache http server', 'postgresql');
```

## Ejecutar

```bash
# API + schedulers (comando por defecto)
go run ./cmd/server

# Binario del servidor
go build -o api ./cmd/server
./api

# Comandos de demo sin base de datos (skad instalado; en desarrollo usá ./scripts/run)
skad inventory --fixtures
skad --fixtures
skad --demo
skad help

# Detección nativa (host + contenedores soportados)
skad inventory
skad

# Historial local del escáner en un archivo explícito (opcional)
skad inventory --fixtures --db /tmp/scan.db

# Vigilancia continua: un ciclo con fixtures y webhook local
skad watch --once --fixtures \
  --webhook http://127.0.0.1:9000/hook --log /tmp/watch.log

# Clasificar un hallazgo para que deje de alertar
skad triage --set cve:apache2:CVE-2026-0001 \
  --state mitigado --note "parche pendiente"
skad triage --json

# Enriquecer CVEs viejas (requiere DATABASE_URL y usa NVD_API_KEY si existe)
go run ./cmd/server backfill-cves --limit 100
```

En desarrollo, `./scripts/run` reemplaza a `skad` y ejecuta desde el código con
`go run`: `./scripts/run inventory --fixtures`, `./scripts/run --demo`,
`./scripts/run watch --once`. No se enlaza en el `PATH`.

Schedulers:

- Se disparan **después** del primer intervalo, no al arrancar. Para forzar una
  ingesta inmediata usá los endpoints `POST .../sync`.
- Un solo sync por tipo a la vez. Si el scheduler y un `POST` coinciden, el
  segundo recibe `409` (o el scheduler omite la corrida y lo registra en el log).
- Al apagar, se dejan de programar ticks y se espera a que terminen los syncs en
  curso hasta `SHUTDOWN_TIMEOUT`. Recién después se cierra el pool.

### Descubrimiento por distribución

Antes de leer paquetes, el inventario detecta la familia en este orden:

1. Override explícito `--distro=debian|arch|windows` o
   `DISTRO=debian|arch|windows`. El flag gana sobre la variable.
2. `GOOS`: si el binario corre en Windows, la familia es `windows` y el backend
   es el registro (`package_backend=registry`).
3. `/etc/os-release`: `ID` e `ID_LIKE`. Se reconocen Debian/Ubuntu/Linux Mint y
   Arch/CachyOS/Manjaro/EndeavourOS/Artix.
4. Probe de `dpkg-query --version` y luego `pacman --version`.
5. Si nada responde, la familia queda `unknown`: el inventario sigue con
   systemd, puertos y contenedores, sin versiones y con un aviso.

Debian se lee con `dpkg-query -W`/`-S` (sin cambios). Arch se lee con `pacman
-Q`; los dueños de cada `ExecStart` se resuelven en una sola llamada a `pacman
-Qo`, tolerando rutas sin dueño. `demo/mapping.json` agrega los nombres reales
de Arch (`apache`, `httpd`, `sshd`, `smbd`, `cupsd`, `mariadbd`, etc.) sin
duplicar productos ni CVEs.

`inventory --json` agrega `distro`, `package_backend` y `package_source`
(`os-release`, `goos`, `override`, `probe` o `fixtures`) sin quitar campos. La
cabecera de la TUI muestra `arch/pacman`, `debian/dpkg`, `windows/registry` o
sus variantes de fixtures.

Con `--fixtures` el inventario es determinista: usa el host Debian sintético de
`demo/host-fixtures.json` (unidades, sistema, paquetes, dueños, sockets y
contenedores) y no ejecuta comandos de descubrimiento del host real, sin
importar el SO. `skad --demo` es la única vía que fuerza fixtures; `skad --run`
usa siempre el backend nativo.

### Windows nativo

El escáner (`cmd/tui`) corre en Windows 10 22H2, Windows 11 y Windows Server 2019/2022/2025
(x64 y ARM64) sin CGO. El descubrimiento es nativo, no remoto:

- servicios Win32 en ejecución desde el Service Control Manager (SCM), con
  nombre, estado, ejecutable y PID; se excluyen drivers y servicios detenidos;
- software instalado desde las claves `Uninstall` de `HKLM` de 64 bits,
  `WOW6432Node` y `HKCU`, que resuelve versiones y aliases del mapping;
- sockets TCP en escucha IPv4/IPv6 con `GetExtendedTcpTable` y PID dueño;
- producto host `windows` con versión, build (`CurrentBuildNumber` + `UBR`),
  arquitectura y CPE.

Compilación y ejecución en una máquina Windows:

```powershell
go build -o skad.exe ./cmd/tui
.\skad.exe inventory --json
.\skad.exe inventory --distro=windows
.\skad.exe
```

Permisos: servicios, software y puertos funcionan como usuario estándar en la
medida en que el sistema permita leerlos. Si el SCM, el registro o una clave no
se pueden leer, el inventario continúa y agrega un aviso. La revisión de “SSH
sin uso” necesita leer `authorized_keys` de OpenSSH for Windows y el registro de
seguridad (evento 4624); sin administrador o sin auditoría de inicio de sesión
queda incompleta y no se reportan usuarios como inactivos.

CVEs: el host y su build se evalúan con **MSRC Security Update Guide**, no con
la detección nativa de Linux ni con el catálogo Debian. La consulta se cachea en
SQLite durante 24
horas (`msrc:meta:v1` y `msrc:affected:<línea>:<arquitectura>:v1`). Sin red se
usa el caché, aunque esté vencido, y la TUI muestra la fecha usada; sin red ni
caché los conteos quedan en `—` con un aviso y nunca en `0`. El software que no
es de Microsoft, o cuyo fix MSRC no es un build numérico (Office/M365), se
inventaría y muestra `—`; no se inventan conteos.

Demo determinista en Linux/CI, sin comandos del host ni red:

```bash
./scripts/run inventory --fixtures --distro=windows --json
./scripts/run --fixtures --distro=windows
```

Usa `demo/windows-fixtures.json` y `demo/msrc-fixtures.json` con un host Windows
11 24H2, OpenSSH y un listener en `todas`. El ámbito `todas` es una señal de
exposición, no una prueba de firewall/NAT.

### Detección nativa de CVEs

Sin `--fixtures`, `inventory` y `tui` detectan por versión exacta y sin binarios
externos:

- **Debian/Ubuntu**: consultan OSV.dev por el paquete fuente y la versión
  instalada. El ecosistema sale de `/etc/os-release` (`Debian:13`,
  `Ubuntu:24.04` y derivadas vía `UBUNTU_CODENAME`).
- **Arch**: consultan el Arch Linux Security Tracker (`issues/all.json`),
  filtran por los paquetes del mapping y comparan con `vercmp` de ALPM.
- **Windows**: usan MSRC, como se describe arriba.
- **Contenedores**: para cada contenedor activo se ejecuta `podman exec` para
  leer su `/etc/os-release` y las versiones de los paquetes del mapping. Solo
  Debian/Ubuntu/Arch aportan conteos; una imagen RPM/Oracle Linux, como
  `mysql:8`, queda en `—` con un aviso que nombra la familia.

Las respuestas se cachean en el SQLite local (`source_cache`) con refresco
máximo diario. Sin red se usa el caché y la cabecera muestra su fecha; sin caché
los conteos quedan en `—`, nunca en `0`. Un formato inesperado es un error
explícito. La fuente de cada hallazgo se conserva por separado (`osv`,
`arch-asa`, `msrc`, KEV, EPSS y CSIRT).

`--fixtures` sigue usando `demo/host-fixtures.json` y `demo/catalog.json`, y
`demo/catalog.json` se mantiene como respaldo offline generado por
`scripts/gen-demo-catalog.sh`. Un `--catalog` explícito se respeta en cualquier
familia y se marca con origen `catalog`; en Debian, si la fuente nativa falla,
se usa el catálogo JSON con un aviso.

### KEV y EPSS

Cada CVE del inventario se marca con el catálogo KEV de CISA (y su fecha de
alta) y con el score EPSS de FIRST. El enriquecimiento vive en
`internal/enrich` y usa la tabla `source_cache` del SQLite local (`--db`) como
caché: se actualiza como máximo una vez al día y, sin red, se reutiliza
mostrando la fecha de la fuente. Si una fuente responde un formato inesperado,
el error aparece como aviso y no se afirma que la CVE no se explota.

Con `--fixtures` se usan `demo/kev.json` y `demo/epss.csv`, recortes reales del
catálogo del 2026-12-03 y de los scores del 2026-12-04. La cabecera y el detalle
de la TUI muestran `KEV` y `EPSS` con su fecha; una CVE marcada lleva `KEV` en
la lista y el popup muestra la fecha de alta, el score y el percentil.

### Alertas del CSIRT Nacional

`internal/news` consulta la API pública v1 del CSIRT
(`https://csirt.gob.cl/api/v1/alerts/`) con una ventana de 90 días y pagina de
a 100. La API no pide autenticación y declara un límite de 10 peticiones por
minuto; el cliente lo respeta y cachea la respuesta en `source_cache` (nombre
`csirt`) durante 24 horas. El cruce usa solo el identificador CVE que declara
la alerta, nunca el texto libre.

Una CVE que aparece en una alerta queda marcada como **alertado en Chile** con
el código, la fecha, el título y la URL de la alerta más reciente. En la TUI la
fila lleva `CL`, el detalle agrega `CSIRT Chile` y el popup muestra el título y
la URL. En `inventory --json` los candidatos agregan `alerted` y `alerts`, y el
arreglo `sources` incluye `csirt` con su fecha.

Con `--fixtures` se usa `demo/csirt-alerts.json`, una respuesta real recortada
de la API (incluye la alerta `AVC26-00739`, que menciona `CVE-2026-93546` del
catálogo de demo) y no se hace ninguna llamada de red. Sin red, si hay caché, se
usa con un aviso y su fecha; sin caché la fuente queda como no disponible y no
se presenta la ausencia de marcas como "sin alertas".

```bash
./scripts/run inventory --fixtures --json \
  | jq '.priority.actuar[] | select(.alerted) | {cve_id, alerts}'
```

### Enriquecimiento de CVEs

Cada lote del sync guarda en `cves` las columnas históricas y las nuevas
(`vendor`, `product`, `cvss_score`, `cvss_vector`, `updated_at`), y reemplaza
`cve_products` del CVE con todos los CPE de NVD. El score y el vector usan la
primera métrica disponible con prioridad v3.1, v4.0, v3.0, v2. `producto`
conserva el primer producto para no romper `GET /api/cves`.

Las CVEs guardadas antes de `000005` no tienen vendor/product. El comando
`backfill-cves` selecciona esas filas, consulta NVD por `cveId` respetando el
rate limit y las enriquece sin tocar las que ya están completas:

```bash
DATABASE_URL=... go run ./cmd/server backfill-cves --limit 100
```

Cada corrida imprime `CVEs enriquecidas: N`. Si alguna consulta o escritura
falla, la fila queda sin cambios, el error se registra y el comando termina con
código 1 después de procesar el resto. Cada corrida del sync de CVEs deja una fila en
`sync_runs` (estado, ítems y error) que el panel usa para mostrar la frescura.

## API

Base local: `http://127.0.0.1:8080`. Todas las respuestas son JSON excepto los
errores, que usan `text/plain` mediante `http.Error`.

### Autenticación

| Situación | Respuesta |
| --- | --- |
| `GET`, `HEAD`, `OPTIONS` | Públicos, sin token. |
| `POST` con `Authorization: Bearer <API_KEY>` correcta | Continúa. |
| `POST` sin token o con token inválido | `401` + `WWW-Authenticate: Bearer realm="api"`. |
| `POST` con `API_KEY` vacía en el servidor | `503` (`API_KEY no configurada`). |

### Endpoints

| Método | Ruta | Auth | Descripción |
| --- | --- | --- | --- |
| `GET` | `/health` | No | Liveness + readiness. Hace `pool.Ping` con timeout de 2 s: `200 {"status":"ok"}` si la base responde, `503 {"status":"unavailable"}` si no. |
| `GET` | `/api/noticias` | No | Lista noticias con cursor y filtros. |
| `POST` | `/api/noticias` | Bearer | Crea una noticia por `hn_id` (`409` si ya existe). |
| `GET` | `/api/cves` | No | Lista CVEs con cursor y filtros. |
| `POST` | `/api/cves` | Bearer | Crea un CVE por `cve_id` (`409` si ya existe). |
| `POST` | `/api/noticias/sync` | Bearer | Ejecuta un sync de HN y devuelve el resumen. |
| `POST` | `/api/cves/sync` | Bearer | Ejecuta un sync de NVD y devuelve `{"sincronizados":N}`. |
| `POST` | `/api/scans` | Bearer | Ingiere un `inventory --json` y reemplaza la watchlist `exact` del host. |

Códigos habituales: `200`, `201`, `400` (JSON o fecha inválida), `401`, `405`,
`409` (registro o sync ya existente), `413` (body demasiado grande), `500`,
`503` (falta `API_KEY` o base caída en `/health`).

Los `POST` que leen cuerpo aceptan hasta **1 MiB**; un body mayor devuelve
`413`. `POST /api/scans` es la excepción: acepta hasta **8 MiB** porque un
escaneo completo pesa más que una noticia o un CVE. El servidor HTTP usa
`ReadHeaderTimeout=5s`, `ReadTimeout=30s`, `WriteTimeout=5m` e
`IdleTimeout=60s`. El timeout de escritura es amplio a propósito: los syncs
manuales corren dentro del handler y NVD puede paginar con rate limit.

### Ingesta de escaneos

`POST /api/scans` recibe el JSON versionado de `inventory --json`
(`contract_version=1`), valida host y fecha, y reemplaza en una transacción las
entradas `scan` de ese host. Exige el mismo Bearer que las otras mutaciones y
está disponible aunque `PANEL_ENABLED=false`.

```bash
skad inventory --json --host=ci-web-01 > scan.json
curl -sS -X POST http://127.0.0.1:8080/api/scans \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  --data @scan.json
```

Respuesta `200`:

```json
{
  "host": "ci-web-01",
  "scanned_at": "2026-12-06T18:00:00Z",
  "services": 10,
  "mapped": 7,
  "unmapped": 3,
  "replaced": 7,
  "warnings": ["servicio duplicado: ci-web-01/nginx"]
}
```

- `400`: JSON inválido, `contract_version` desconocida, `host` fuera de
  `[A-Za-z0-9._-]`, `scanned_at` ausente o servicio sin nombre/CPE válido.
- `401`/`503`: Bearer faltante o incorrecto, o `API_KEY` sin configurar.
- `409`: escaneo más antiguo que el último aceptado o etiqueta en conflicto con
  un ítem manual. No se reemplaza nada.
- `413`: cuerpo mayor a 8 MiB.

Los servicios sin `cpe` no generan entradas y se informan en `unmapped`. La
misma ingesta repetida no duplica la watchlist y deja el mismo conjunto.

### Paginación

Ambos listados devuelven:

```json
{
  "data": [],
  "next_cursor": null
}
```

- `limit`: 1–200, default 50. Valores inválidos o fuera de rango caen al default
  o al máximo.
- `cursor`: cadena opaca que devuelve `next_cursor`. No se construye a mano.
- Orden: `fecha_publicacion DESC NULLS LAST, id DESC`.
- Las filas sin fecha van al final. El cursor maneja ese caso: una página puede
  terminar en una fila sin fecha y la siguiente continúa por `id`, sin perder ni
  repetir filas.
- Cuando no hay más páginas, `next_cursor` es `null`.

Ejemplo de recorrido completo:

```bash
cursor=""
while :; do
  url="http://127.0.0.1:8080/api/cves?limit=100"
  [ -n "$cursor" ] && url="$url&cursor=$cursor"
  page=$(curl -s "$url")
  echo "$page" | jq -r '.data[].cve_id'
  cursor=$(echo "$page" | jq -r '.next_cursor // empty')
  [ -z "$cursor" ] && break
done
```

### Filtros

`GET /api/noticias`:

| Parámetro | Ejemplo | Efecto |
| --- | --- | --- |
| `tipo` | `top` | Categoría (`top`, `new`, `best`). |
| `fuente` | `Hacker News` | Igualdad exacta con `fuente`. |
| `desde` | `2026-12-01` | `fecha_publicacion >= desde`. |
| `hasta` | `2026-12-31T23:59:59Z` | `fecha_publicacion <= hasta`. |
| `limit`, `cursor` | | Paginación. |

`GET /api/cves`:

| Parámetro | Ejemplo | Efecto |
| --- | --- | --- |
| `severidad` | `HIGH` | Compara sin distinguir mayúsculas ni espacios (`high` también vale). |
| `producto` | `php` | Igualdad exacta con `producto`. |
| `desde`, `hasta` | | Rango de `fecha_publicacion`. |
| `limit`, `cursor` | | Paginación. |

Formatos de fecha aceptados en body y query:

- `2006-01-02` → `2026-12-01`
- RFC3339 → `2026-12-01T10:00:00Z`
- RFC3339Nano → `2026-12-01T10:00:00.123456Z`
- Sin zona → `2026-12-01T10:00:00`
- Con espacio → `2026-12-01 10:00:00`

Se interpretan y devuelven como instantes; el JSON puede mostrar el offset local
del servidor. Una fecha vacía en el body significa `NULL`.

### Ejemplos

Listar CVEs:

```bash
curl 'http://127.0.0.1:8080/api/cves?severidad=HIGH&limit=20'
```

Crear un CVE (sin fecha):

```bash
curl -X POST http://127.0.0.1:8080/api/cves \
  -H "Authorization: Bearer $API_KEY" \
  -H 'Content-Type: application/json' \
  -d '{
    "cve_id": "CVE-2026-0001",
    "descripcion": "Ejemplo",
    "severidad": "high",
    "producto": "php"
  }'
```

Respuesta `201`:

```json
{
  "id": "99cce9d6-3434-430d-bf96-9114626d9eba",
  "cve_id": "cve-2026-0001",
  "descripcion": "Ejemplo",
  "severidad": "HIGH",
  "producto": "php",
  "fecha_publicacion": null,
  "creado_en": "2026-12-03T15:09:27-03:00"
}
```

`cve_id` se guarda en minúsculas y `severidad` en mayúsculas. Un `cve_id`
repetido devuelve `409`.

Crear una noticia:

```bash
curl -X POST http://127.0.0.1:8080/api/noticias \
  -H "Authorization: Bearer $API_KEY" \
  -H 'Content-Type: application/json' \
  -d '{
    "hn_id": 424242,
    "titulo": "Ejemplo",
    "url": "https://example.com",
    "autor": "alguien",
    "puntuacion": 10,
    "fecha_publicacion": "2026-12-01T10:00:00Z",
    "categorias": ["top", "new"]
  }'
```

`hn_id` y `titulo` son obligatorios. Un `hn_id` repetido devuelve `409`.

Sync manual:

```bash
curl -X POST http://127.0.0.1:8080/api/noticias/sync \
  -H "Authorization: Bearer $API_KEY"

curl -X POST http://127.0.0.1:8080/api/cves/sync \
  -H "Authorization: Bearer $API_KEY"
```

El sync de CVEs puede tardar minutos la primera vez: NVD devuelve hasta 2000
resultados por página y el cliente respeta el rate limit. Un segundo `POST`
mientras corre devuelve `409`.

## Panel local

El panel web llega **apagado**. Para verlo, editá `.env` y reiniciá:

```bash
PANEL_ENABLED=true
API_KEY=cambiame-por-un-token-largo   # obligatoria: es la clave del panel
PANEL_COOKIE_SECURE=false             # true si lo servís por HTTPS
SERVER_BIND=127.0.0.1
TZ=America/Santiago
# opcional: fila divisoria "Nuevas desde…"
PANEL_SINCE=2026-11-01
```

`PANEL_ENABLED=true` exige `API_KEY` no vacía: sin credencial el arranque falla.
El panel puede escuchar fuera de loopback, pero **no lo expongas sin TLS**:
ponelo detrás de un reverse proxy HTTPS (Caddy, nginx, Traefik) y activá
`PANEL_COOKIE_SECURE=true`.

### Login y sesión

1. Abrí `/`; sin sesión te redirige a `/login`.
2. Pegá la `API_KEY` en el formulario. Se compara en tiempo constante.
3. La sesión viaja en una cookie `panel_session` `HttpOnly`, `SameSite=Strict`,
   `Path=/`, `Secure` si `PANEL_COOKIE_SECURE=true` y dura 12 horas.
4. `Salir` (en la cabecera) invalida la sesión y borra la cookie.

La sesión vive en memoria: reiniciar el servidor cierra todas las sesiones y no
hay soporte multi-instancia. La `API_KEY` no se escribe en logs ni se repite en
el HTML.

Todo `POST` del panel exige un token CSRF ligado a la sesión; sin token o con el
token de otra sesión responde `403`. Los formularios de alta, baja, sync y
logout ya lo incluyen.

### Rate limit y headers

- Login: 5 intentos por minuto por IP. Al excederse responde `429` con
  `Retry-After`.
- Panel: 120 requests por minuto por IP, también `429`.
- La IP sale de `RemoteAddr`. Detrás de un proxy todos los clientes comparten la
  IP del proxy salvo que este reescriba el origen; el límite de login sigue
  protegiendo.
- Todas las respuestas del panel llevan CSP sin JavaScript, `nosniff`,
  `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`,
  `Permissions-Policy` y `Cache-Control: no-store`.

### Watchlist manual y escaneos

La watchlist distingue el origen de cada entrada: las creadas a mano muestran
`manual` y conservan el enlace **Quitar** con confirmación; las que llegan por
`POST /api/scans` muestran `scan · <host>` y no ofrecen baja desde el panel. El
store también rechaza la baja manual de una entrada `scan`.

El bloque **Escaneos** de la barra lateral muestra la frescura por host: el
último escaneo aceptado, hace cuánto fue, cuántos servicios quedaron mapeados y
sin mapear, y la fecha de cada fuente informada por el escáner (`osv`,
`kev`, `epss`, `csirt`). Si todavía no se ingirió ningún escaneo, el bloque dice
**Sin escaneos**.

La frescura por host es distinta de la sync global de CVEs del veredicto
principal: la primera describe cuándo se escaneó cada máquina y qué fuentes
trajo ese escaneo; la segunda describe la última corrida de NVD registrada en
`sync_runs`. Un host puede tener un escaneo reciente y una sync de CVEs vieja, o
al revés; el panel muestra ambos datos por separado.

Rutas (solo con el panel activo):

| Método | Ruta | Auth | Qué hace |
| --- | --- | --- | --- |
| `GET` | `/login` | pública | Formulario de login. |
| `POST` | `/login` | pública (rate limit) | Valida `API_KEY`, crea sesión y `303` a `return_to`. |
| `POST` | `/logout` | sesión + CSRF | Cierra la sesión y `303` a `/login`. |
| `GET` | `/` | sesión | Veredicto, watchlist, alta y tabla de CVEs. |
| `POST` | `/watchlist` | sesión + CSRF | Alta de etiqueta; responde `303` a `return_to`. |
| `GET` | `/watchlist/{id}/delete` | sesión | Confirmación con el conteo de CVEs afectadas. |
| `POST` | `/watchlist/{id}/delete` | sesión + CSRF | Baja y `303` a `return_to`. |
| `GET` | `/cves/{cve_id}` | sesión | Detalle con CVSS, productos y explicación del match. |
| `POST` | `/panel/sync` | sesión + CSRF | Sync manual de CVEs; hereda el `409` si ya hay una en curso. |
| `GET` | `/static/panel.css` | pública | Hoja de estilos embebida (`no-store`). |

Sin sesión, un `GET` responde `303` a `/login?return_to=...` y un `POST`
responde `303` a `/login` sin ejecutar la acción. `/login` y el CSS son públicos
para poder autenticarse.

Filtros de `GET /`: `?severidad=CRITICAL|HIGH|MEDIUM|LOW`, `?desde=YYYY-MM-DD`
y `?hasta=YYYY-MM-DD`. Se combinan con `AND` y se aplican al veredicto y a la
tabla. Una fecha sin hora cubre el día completo en `TZ`.

La tabla muestra como máximo **100 filas** con `Mostrando N de M`. Cuando hay
más, `Ver más` usa un cursor propio con el ranking de severidad, la fecha y el
`cve_id`: no usa `hasta`, para no omitir CVEs de severidad menor publicadas
después. La frescura sale de `sync_runs` (`Nunca se sincronizó`, última sync
correcta o última fallida). Con `PANEL_SINCE` aparece una fila divisoria de
novedades; el estado de lectura no se guarda.

Con el panel apagado, `/` y cualquier ruta no-API responden `404` con la página
que explica cómo activarlo. Los endpoints de `/api/*` y `/health` no cambian.

## Vigilancia continua y Wazuh

`skad watch` corre el escáner en segundo plano. Hace un ciclo al arrancar y luego
uno cada `WATCH_INTERVAL`. Cada ciclo guarda el escaneo en SQLite, compara con
el anterior y avisa al SIEM; `--once` ejecuta un solo ciclo y sale.

```bash
skad watch --once --fixtures --webhook http://127.0.0.1:9000/hook

# Servicio continuo con syslog hacia Wazuh
skad watch --syslog udp://wazuh.local:514
```

Reglas de aviso:

- Solo se alerta lo **nuevo o cambiado** que cae en "Actuar ahora". El primer
  escaneo no alerta (`sin escaneo anterior`) y lo de "Revisar después" queda
  para el resumen.
- Cada evento se guarda en la outbox `alert_outbox` por canal con la clave
  `alerta:<hallazgo>:<scan_id>`; la unicidad `(clave, canal)` evita duplicados
  entre corridas y reinicios. Un envío fallido queda pendiente y se reintenta
  en el ciclo siguiente (hasta `WATCH_MAX_DELIVERIES`).
- El resumen diario sale una vez por fecha local a partir de
  `WATCH_SUMMARY_HOUR`, aunque no haya hallazgos. Incluye conteos de actuar,
  revisar y silenciados.
- Si el escaneo no se pudo guardar, el ciclo no encola nada: nunca se avisa
  sobre un estado que no quedó persistido.
- Al recibir SIGTERM/SIGINT deja de programar, espera el ciclo en curso hasta
  `WATCH_SHUTDOWN_TIMEOUT` y sale limpio.

Los eventos usan el contrato `scanner.event/v1`:

```json
{
  "schema": "scanner.event/v1",
  "id": "alerta:cve:apache2:CVE-2026-0001:42",
  "tipo": "alerta",
  "ocurrido_en": "2026-12-06T12:00:00Z",
  "host": "vm-scan-01",
  "triage": "nuevo",
  "sources": [{"name": "osv", "updated_at": "2026-12-06T08:00:00Z"}],
  "hallazgo": {
    "key": "cve:apache2:CVE-2026-0001",
    "kind": "cve",
    "service": "apache2",
    "port": "80 (todas)",
    "cve_id": "CVE-2026-0001",
    "severity": "ALTA",
    "exposed": true,
    "kev": true,
    "epss": 0.91,
    "fixed_version": "2.4.66-1",
    "evidence": "escucha en 0.0.0.0:80",
    "source": "osv"
  }
}
```

Webhook: `POST` con `Content-Type: application/json`, timeout de 10 s y
`Authorization: Bearer` si hay token; solo un 2xx cuenta como entregado. Syslog:
RFC 5424 sobre `udp://` o `tcp://`, aplicación `scanner`, msgid `CVE_ACTUAR` o
`RESUMEN` y el JSON como mensaje. La integración con el manager está en
[`docs/wazuh.md`](docs/wazuh.md) y el ejemplo de servicio en
[`deploy/systemd/skad-watch.service`](deploy/systemd/skad-watch.service).

Si ya tenías instalada la unidad con el nombre anterior, pará el servicio y mové
sus datos antes de reinstalarlo:

```bash
sudo systemctl stop skad-watch
sudo mv /var/lib/api-noticias-y-cves /var/lib/skad
sudo mkdir -p /etc/skad
sudo cp -a /etc/api-noticias-y-cves/. /etc/skad/
```

Si `/var/lib/skad` ya existe, mové el contenido con
`sudo cp -a /var/lib/api-noticias-y-cves/. /var/lib/skad/` en vez de `mv`, para
no anidar el directorio. El historial del usuario está en
`~/.local/share/api-noticias-y-cves/scans.db` o `~/.local/share/skad/scans.db`;
mientras no exista la ruta nueva, `skad` sigue usando la vieja (lectura y
escritura). Los comandos de diagnóstico de más abajo usan la ruta nueva: en una
instalación migrada la base activa sigue siendo la vieja. Para completar la
migración del servicio, pará la unidad y llevá la base a la ruta canónica
`/var/lib/skad/skad/scans.db` (creá el directorio con el dueño de `scanner`),
verificá el `triage` y recién entonces borrá la copia vieja.

### Triage

`skad triage` lista y cambia el estado de un hallazgo. Los estados son `nuevo`,
`en_revision`, `mitigado` y `riesgo_aceptado`; se aceptan mayúsculas, espacios y
guiones bajos.

```bash
skad triage
skad triage --set telnet-23 --state riesgo_aceptado --note "red interna"
skad triage --json
```

`nuevo` alerta de inmediato y aparece en el resumen; `en_revision` solo aparece
en el resumen; `mitigado` y `riesgo_aceptado` no generan avisos y se cuentan
como silenciados. El detalle de la TUI muestra el estado y la nota.

## Tests y checks

No hace falta base de datos: los handlers usan `pgxmock` y clientes falsos.

```bash
go test ./...
go test ./... -race
go vet ./...
git ls-files -z '*.go' | xargs -0 gofmt -l   # no debe imprimir nada
go build ./cmd/tui ./cmd/server
```

### Integración opcional con Postgres

Los tests de integración validan el SQL real del upsert, del backfill, de la
paginación del panel, de la migración `000006`, de la ingesta de escaneos y sus
lecturas. Se saltan si `TEST_DATABASE_URL` no está definida; apuntala a una base
descartable con las migraciones aplicadas:

```bash
TEST_DATABASE_URL='postgresql://postgres:postgres@127.0.0.1:5432/cvetest?sslmode=disable' \
  go test -p 1 -tags integration ./... -v
```

Usá `-p 1`: los paquetes comparten el esquema `public` y algunos tests aíslan
tablas completas, así que correrlos en paralelo puede pisar datos de otro
paquete.

### CI

`.gitlab-ci.yml` corre en merge requests y en la rama por defecto con la imagen
`golang:1.26`. Cachea `.go/pkg/mod` y ejecuta, en orden:

```bash
go test ./... -count=1
go vet ./...
git ls-files -z '*.go' | xargs -0 gofmt -l   # el job falla si imprime archivos
go build ./cmd/tui ./cmd/server
CGO_ENABLED=0 go build -o /tmp/tui-static ./cmd/tui
go list -deps ./cmd/tui | grep 'jackc/pgx'   # el job falla si aparece
```

El job se llama `checks`. Un archivo sin `gofmt` hace fallar el pipeline, y
`cmd/tui` no debe depender de `pgx`.

## Logs

- La API escribe JSON a **stdout** y a `LOG_DIR/app-YYYY-MM-DD.log`.
- La TUI escribe solo a `LOG_DIR/tui.log` para no romper la interfaz.
- `skad watch` escribe a `logs/watch.log` (o `--log`) para no mezclar los ciclos
  con la salida estándar.
- Cada request se registra con método, ruta, status y duración.

## Estructura

```
cmd/server/                 API, schedulers, rutas y backfill-cves
cmd/tui/                    TUI e inventario local
internal/config/            carga y defaults de variables de entorno
internal/handlers/          endpoints HTTP, auth, paginación, syncs
internal/hackernews/        cliente de Hacker News con rate limit
internal/nvd/               cliente de NVD y mapeo de CVEs
internal/cvecontext/        contexto externo por CVE: HN y referencias NVD con caché local
internal/models/            modelos JSON/DB
internal/supabase/          pool de pgx
internal/log/               slog JSON con rotación diaria
internal/inventory/         orquestación del inventario local (demo)
internal/history/           diff de escaneos: nuevo, resuelto y cambiado (demo)
internal/store/             contrato de persistencia (escaneos, cachés, triage y outbox)
internal/store/sqlite/      implementación SQLite sin CGO del historial local
internal/triage/            estados de triage de un hallazgo (demo)
internal/watch/             ciclo de vigilancia: plan, resumen y outbox (demo)
internal/alert/             contrato de evento y canales webhook/syslog (demo)
internal/discovery/         descubrimiento de servicios y ámbito de puertos (demo)
internal/detect/            detección nativa: OSV, tracker de Arch y caché local (demo)
internal/enrich/            KEV y EPSS con caché local (demo)
internal/news/              alertas del CSIRT y cruce por CVE (demo)
internal/exposure/          Telnet, SSH sin uso y servicios expuestos (demo)
internal/catalog/           catálogo JSON de CVEs (demo)
internal/catalog/postgres/  backend Postgres del catálogo (servidor)
internal/tui/               interfaz de terminal (demo)
migrations/                 esquema sqlx (up/down)
deploy/systemd/             unidad de ejemplo para `skad watch`
scripts/                    run (go run en desarrollo) e install (compila e instala)
docs/                       demo, Wazuh, revisiones e historial de cerrados
```

## Demo local (inventario + TUI)

### Lanzador `skad`

`skad` es el binario instalado; en desarrollo, `./scripts/run` ejecuta el mismo
código con `go run`. Para instalar (ver [Instalación](#instalación)):

```bash
./scripts/install          # compila skad y skad-server en ~/.local/bin
```

Uso con el binario instalado:

```bash
skad --run                 # TUI con el backend nativo (dpkg o pacman)
skad --demo                # TUI con el host Debian de fixtures
skad --inventory --json    # inventario JSON
skad --watch --once        # una corrida de vigilancia (requiere webhook/syslog)
skad --triage --json       # estados de triage
skad --version             # versión inyectada en el build (dev sin tag)
```

En desarrollo, reemplazá `skad` por `./scripts/run`: acepta los mismos
subcomandos y flags, pero no se enlaza en el `PATH` con el nombre `skad`.

Tutorial paso a paso, de la demo al triage y la vigilancia:
[`docs/tutorial-skad.md`](docs/tutorial-skad.md).

`skad --run` detecta la familia y usa el backend nativo: `dpkg` en Debian,
`pacman` en Arch/CachyOS y derivadas. Ya no hay fallback automático a la demo:
si el backend falla, la TUI sigue con systemd, puertos y contenedores, muestra
un aviso y deja las versiones vacías. `skad --demo` es la única forma de pedir
el host sintético y solo agrega `--fixtures`; ya no se necesitan stubs en el
`PATH` ni `scripts/demo-stubs`. En desarrollo, `./scripts/run` ejecuta desde el
código con `go run`, con `--distro=debian|arch` si querés forzar la familia.

Con `--fixtures` no necesita base de datos ni red, y el resultado es idéntico
en Arch, Debian o macOS:

```bash
skad --fixtures
skad inventory --fixtures
```

La demo descubre servicios `systemd` y contenedores, los cruza contra
`demo/catalog.json` y muestra cuántas CVEs revisadas los afectan. Cada servicio
lleva `ports` (números) y `listening` (puerto, ámbito y direcciones), para
distinguir `80 (todas)` de `631 (loopback)`. Detalle, teclas y guion en
[`docs/demo/README.md`](docs/demo/README.md).

Además, `internal/exposure` revisa tres brechas sin CVE y las agrega a
`inventory --json` como `findings` y al detalle de la TUI junto a los CVEs:
Telnet en TCP 23 (alta en `todas`, media en `loopback` o `red`), usuarios con
`authorized_keys` sin conexión en más de 2 años (media, con la fuente
`lastlog`, `lastlog2` o `wtmp`) y servicios escuchando en todas las interfaces
(media). Si no hay permisos para leer un `authorized_keys` o ninguna fuente de
últimos accesos, la revisión queda marcada como incompleta con un aviso; nunca
se reporta como "sin hallazgos".

Sin `--fixtures`, el catálogo se reemplaza por detección nativa: los paquetes
del host se consultan en OSV (Debian/Ubuntu) o en el tracker de Arch, y los
contenedores de familias soportadas se inspeccionan con `podman exec`. Los
contenedores RPM/Oracle Linux muestran `—` con un aviso. La columna muestra
afectan/revisadas de la fuente y el detalle conserva la versión que corrige y la
severidad. El snapshot de la cabecera es la fecha de la fuente usada.

Cada corrida de `inventory` o de la TUI guarda el escaneo en SQLite
(`~/.local/share/skad/scans.db`, o `$XDG_DATA_HOME/...` si está
definido). El flag `--db` cambia el archivo. El binario usa un driver SQLite sin
CGO y no necesita Postgres; si el historial no se puede escribir, la demo sigue
funcionando y muestra un aviso.

`inventory --json` agrega `changes`, el diff contra el escaneo anterior, con
`has_previous`, `previous_scan_id`, `previous_scanned_at`, `new`, `resolved` y
`changed`. El primer escaneo devuelve `{"has_previous":false,"message":"sin
escaneo anterior"}` en vez de marcar todo como nuevo. Un hallazgo se marca
`cambiado` cuando cambia su severidad, su prioridad o su marca de explotación.
La TUI muestra ese diff con `n`.

### Prioridad y filtro de severidad

La pantalla principal de la TUI ya no es el inventario: muestra **Actuar ahora**
y **Revisar después**, y el inventario por servicio queda en `v`. Un hallazgo va
a Actuar ahora si el servicio escucha en `todas` o `red`, la severidad es alta o
crítica y hay explotación activa (KEV, noticia de explotación, alerta del CSIRT
o EPSS sobre 0.5); una exposición alta por configuración (Telnet en `todas`)
también entra. Todo lo demás va a Revisar después.

El nivel mínimo es ALTA por defecto. Se cambia con `--min-severity=<nivel>` en
`tui` e `inventory`, o con `TUI_MIN_SEVERITY`; el flag gana. Niveles válidos:
`critica`, `alta`, `media`, `baja` y `todas` (un valor inválido impide arrancar).
La tecla `s` rota el nivel en caliente y la cabecera muestra el nivel activo.
Cada lista termina con una línea de ocultos por severidad, por ejemplo
`12 medias · 30 bajas · 5 sin severidad ocultas (s para cambiar)`. Las CVEs en
KEV, con noticia de explotación o alertadas por el CSIRT se muestran siempre,
aunque estén bajo el umbral, con su marca; los hallazgos sin severidad solo
aparecen en `todas`.

`inventory --json` acepta el mismo flag y agrega `priority` (`min_severity`,
listas `actuar`/`revisar` y `hidden_actuar`/`hidden_revisar`) y un `hidden` total.
La línea de ocultos de la TUI y esos conteos salen de la misma función
`internal/priority`, así que coinciden.

## Límites conocidos

- **Panel con auth en memoria.** F4 agregó login con `API_KEY`, cookie HttpOnly,
  CSRF, rate limit por IP y headers. Las sesiones viven en el proceso: reiniciar
  cierra sesiones y no hay multi-instancia ni roles. Deploy fuera de localhost
  exige TLS y `PANEL_COOKIE_SECURE=true`.
- **Paginación del panel por cursor propio.** No reutiliza el keyset de la API
  porque el orden empieza por severidad; el cursor combina ranking, fecha y
  `cve_id`.
- **Panel sin ventana por defecto.** `desde` y `hasta` son filtros opcionales; F3
  no aplica los 30 días que mencionaba el diseño. El sync del panel es síncrono
  con `TryLock`.
- **Ingestión de escaneos acotada.** F7 persiste escaneos y alimenta la
  watchlist `exact` por host. No porta caches, triage ni outbox a Postgres, no
  escanea máquinas remotas y no permite editar ni borrar entradas `scan` desde
  el panel. El historial de `scans` no se compacta.
- **Sync exclusivo por proceso.** El mutex evita dos syncs en la misma
  instancia, pero no coordina varias instancias contra la misma base.
- **NVD cubre una ventana.** Cada sync pide `CVE_SYNC_DAYS` días; las CVEs
  anteriores se completan con `backfill-cves`, que consulta NVD por id y respeta
  el rate limit.
- **GET públicos.** No hay rate limit ni auth para lectura; si se expone fuera
  de loopback, conviene poner un reverse proxy.
- **La detección nativa cuenta hallazgos.** `afectan/revisadas` cuenta las CVEs
  que la fuente reportó para el producto, no todos los paquetes auditados. OSV
  cubre Debian/Ubuntu; Arch usa su tracker; en contenedores solo se soportan
  familias con fuente nativa (RPM/Oracle Linux queda en `—`). El diff de
  escaneos viaja en `inventory --json` como `changes` y la TUI lo muestra con
  `n`.
- **Exposición local, no alcance desde internet.** `todas` significa que el
  socket escucha en `0.0.0.0`, `::` o `*`; no prueba que sea alcanzable desde
  fuera (firewall, NAT o IP pública). La revisión de SSH sin uso depende de
  permisos y de que exista `lastlog`, `lastlog2` o `wtmp`; si no, queda
  incompleta con un aviso.
- **Dockerfile y deploy opcionales.** El alcance actual es local. Dockerfile,
  systemd del panel, backup y métricas quedan como trabajo opcional de F4.
- **Una sola `API_KEY`.** Es el Bearer de la API y la contraseña del panel;
  rotarla invalida ambas credenciales.
- **Detalle de error del panel.** Hoy el `<details>Detalle técnico</details>` se
  muestra siempre; con bind público debería ocultarse (T13).
- **Schedulers con primer tick diferido.** No sincronizan al arrancar; usá el
  endpoint manual si necesitás datos de inmediato.

## Problemas comunes

| Síntoma | Causa / solución |
| --- | --- |
| `invalid go version '1.26.0'` | El `go` instalado es viejo (a veces `gccgo`). Instalá Go 1.26+. |
| `config: ... inválido` al arrancar | Revisá la variable que nombra el error. `SERVER_PORT` debe ser 1–65535, `HN_MAX_ITEMS`/`HN_WORKERS`/`CVE_SYNC_DAYS` mayores que 0, `HN_RPS` un número positivo y los intervalos duraciones de Go (`1h`, `30m`). Vaciar `SYNC_INTERVAL` o `CVE_SYNC_INTERVAL` desactiva ese scheduler. |
| `PANEL_ENABLED=true exige API_KEY no vacía` | Definí `API_KEY` (por ejemplo `openssl rand -hex 32`) o dejá `PANEL_ENABLED=false`. |
| `429 Demasiados intentos de login` | Esperá el `Retry-After` (hasta 60 s); el límite es 5 intentos por minuto por IP. |
| `403 CSRF inválido` | Recargá el formulario; el token está ligado a la sesión y no sobrevive a un reinicio. |
| `config: PANEL_COOKIE_SECURE debe ser true o false` | Usá un booleano estricto; vacío usa `false`. |
| `Error conectando a Supabase` | `DATABASE_URL` incorrecta, base caída o pooler mal elegido. Probá la conexión directa. |
| `permission denied to create extension "pgcrypto"` | El usuario no puede ejecutar `CREATE EXTENSION`. Usá un rol con permisos o instalá la extensión antes. |
| `503 Servicio no disponible: API_KEY no configurada` | Falta `API_KEY` en `.env` o en el entorno del proceso. |
| `/health` responde `503 {"status":"unavailable"}` | La API está viva pero el `pool.Ping` contra Postgres falló: revisá `DATABASE_URL`, que la base esté arriba y la red. |
| `401 No autorizado` | El header debe ser exactamente `Authorization: Bearer <API_KEY>`. |
| `409 Ya hay una sincronización ... en curso` | Esperá a que termine el sync actual; el scheduler y los `POST` comparten el lock. |
| `--min-severity: valor inválido` | Usá `critica`, `alta`, `media`, `baja` o `todas`; el mensaje también lo indica. `--min-severity` gana sobre `TUI_MIN_SEVERITY`. |
| `413 Cuerpo de la petición demasiado grande` | El body supera 1 MiB. Mandá solo los campos del registro, no adjuntos ni descripciones enormes. |
| `detección nativa no disponible` | Revisá la red y el caché local. En Debian/Ubuntu la fuente es OSV; en Arch, `security.archlinux.org`. Sin caché, los conteos quedan en `—`; usá `--fixtures` o `--catalog` para la demo. |
| El panel no aparece en `/` | Con `PANEL_ENABLED=false` es correcto. Con el panel activo, sin sesión `/` redirige a `/login`; entrá con la `API_KEY`. |
