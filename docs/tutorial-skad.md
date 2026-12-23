# Tutorial: de cero a la primera vigilancia con `skad`

En unos 15 minutos vas a instalar `skad`, recorrer la TUI con datos fijos,
leer el inventario de tu máquina, clasificar un hallazgo y dejar una corrida de
vigilancia entregando eventos. Cada paso trae el comando, qué mirar y qué te
llevás.

El escáner no necesita Postgres: usa un SQLite local para el historial y el
triage. Solo el servidor del paso 8 pide una base Postgres.

## Antes de empezar

- Go 1.26 o superior si vas a compilar desde el código.
- El repo clonado, porque la demo lee `demo/`.
- Una terminal interactiva para la TUI y otra para el receptor de syslog.

Si no quieres instalar nada, reemplaza `skad` por `./scripts/run` en todos los
comandos: ejecuta el mismo código con `go run`, acepta los mismos subcomandos y
no deja un binario en el `PATH`.

Para que las pruebas no ensucien tu historial real, trabaja con una base
aparte:

```bash
export SKAD_HOST=/tmp/opencode/skad-host.db
export SKAD_PRACTICA=/tmp/opencode/skad-practica.db
```

Sin `--db`, el historial vive en
`~/.local/share/skad/scans.db` (o `$XDG_DATA_HOME/...`). En una instalación
migrada, mientras no exista la ruta nueva se usa
`~/.local/share/api-noticias-y-cves/scans.db`. Las
prácticas con fixtures usan `$SKAD_PRACTICA` y las lecturas de tu host usan
`$SKAD_HOST`, para que los diffs de uno y otro no se mezclen.

### Subcomandos y alias

| Subcomando | Alias equivalente |
| --- | --- |
| `skad tui` | `skad`, `skad --run` |
| `skad demo` | `skad --demo` |
| `skad inventory` | `skad --inventory` |
| `skad triage` | `skad --triage` |
| `skad watch` | `skad --watch` |
| `skad version` | `skad --version` |
| `skad help` | `skad --help` |

Los ejemplos usan los subcomandos porque se leen mejor; los alias hacen lo
mismo.

## 1. Instalar `skad`

```bash
./scripts/install
skad version
skad help
```

Salida esperada de la instalación:

```text
instalado skad <versión> en /home/<usuario>/.local/bin
```

La versión sale de `git describe`; sin tags aparece `skad dev`. El instalador
compila `skad` y `skad-server` con CGO desactivado y los copia al directorio
que le pases; si no indicás ninguno, usa `SKAD_BIN_DIR` y, si tampoco está
definido, `~/.local/bin`. Si el destino no está en el `PATH`, lo avisa. Si ya
hay un binario con ese nombre, se niega a pisarlo salvo que agregues `--force`:

```bash
./scripts/install /usr/local/bin --force
SKAD_BIN_DIR=/opt/skad ./scripts/install
```

`skad help` imprime los subcomandos y los flags principales. `skad version`
sirve para confirmar que estás ejecutando el binario recién instalado y no otro
del `PATH`. Si `~/.local/bin/skad` era un symlink viejo o roto, `--force` lo
reemplaza por el binario compilado.

## 2. Ver la demo sin tocar tu host

```bash
cd /ruta/al/repo
skad demo --db "$SKAD_PRACTICA"
```

La demo usa el host sintético de `demo/` y el catálogo de fixtures. No toca
systemd, no ejecuta `dpkg` ni `pacman`, no consulta la red y no abre Postgres.
Tampoco lee archivos reales del host en la revisión de exposición
(`authorized_keys`, `lastlog`, `lastlog2`, `wtmp`): usa fuentes desactivadas y
datos del fixture, sin avisos de permisos ajenos. Las CVEs sin severidad que
están en KEV o tienen EPSS se priorizan en la cadena de metadatos; en fixtures
`CVE-2020-1472` recibe severidad desde `demo/circl-fixtures.json` y registra su
procedencia.
La cabecera debería parecerse a esto:

```text
INVENTARIO LOCAL  ·  <tu-host>
1 actuar · 12 revisar · severidad ≥ ALTA · 4 exposición
snapshot 2026-12-03 (fixtures) · fixtures/debian
Fuentes: KEV 2026-12-03 · EPSS 2026-12-04 · CSIRT 2026-12-01
```

Sobre la lista priorizada, `v` cambia al inventario por servicio y la cabecera
pasa a mostrar `4/5 relevantes · 0 afectan · 576 revisadas`. Ahí vas a ver
`apache2` en `0/261` y `ssh` en `—`: el primero tiene 261 CVEs revisadas y
ninguna afecta la versión instalada; el segundo no tiene catálogo para su
producto, así que no se inventa un cero.

Teclas que vas a usar:

| Tecla | Acción |
| --- | --- |
| `j` / `k` o flechas | moverte en el panel activo; con el foco en el detalle, desplazar el contenido |
| `pgup` / `pgdown`, `home` / `end` | desplazar el detalle cuando tiene el foco |
| `tab` | recorrer Hallazgos, Detalle, Solución y Contexto en Prioridad; en Inventario y Tecnologías alterna lista y detalle |
| `enter` | abrir el popup del panel enfocado: hallazgo/CVE, pasos de Solución o Noticias con enlaces |
| `esc` | cerrar el popup, volver al panel o limpiar el filtro; en la encuesta descarta |
| `/` | filtrar por nombre o producto (solo Inventario) |
| `a` | ver todas las unidades al alternar relevantes (solo Inventario) |
| `s` | rotar severidad mínima CRÍTICA → ALTA → MEDIA → BAJA → TODAS (solo Prioridad) |
| `v` | alternar hallazgos priorizados e inventario por servicio (alias) |
| `n` | ver las novedades del último diff (alias) |
| `r` | volver a descubrir, recargar el catálogo y refrescar el contexto |
| `?` | ayuda |
| `q` | salir |

El pie contextual solo muestra los botones que funcionan en la pestaña activa:
Prioridad (`mover`, `panel`, `abrir`, `severidad`, `ayuda`, `salir`), Inventario
(`mover`, `panel`, `abrir`, `filtrar`, `ver todas`, `ayuda`, `salir`), Cambios
(`recargar`, `volver`, `ayuda`, `salir`), Tecnologías (`mover`, `panel`,
`abrir`, `editar`, `ayuda`, `salir`) y Agente (`ayuda`, `salir`). `v` y `n`
siguen como alias de teclado, pero no se dibujan en el pie. `enter`/`abrir`
abre el popup del panel enfocado: detalle para cualquier hallazgo (CVE o
exposición sin CVE), pasos completos en Solución y noticias con sus enlaces en
Noticias; si Inventario o Tecnologías no tienen CVE, muestra un aviso `Sin CVEs`,
y en Cambios y Agentes no hace nada.

La ayuda recuerda la leyenda importante: `0/N` significa «0 afectan de N
revisadas en este catálogo», no «servicio seguro». Un `—` significa que no hay
catálogo o fuente para ese servicio.

El detalle del hallazgo seleccionado muestra su resumen y, debajo de la lista y
el detalle, dos paneles con el mismo alto: **Solución** a la izquierda con los
pasos de remediación y comandos de referencia según la familia del host, y
**Contexto** a la derecha con las menciones de Hacker News (título, enlace,
puntos, comentarios y fecha) y las referencias de NVD (enlace, origen y
etiquetas) de la CVE. Ambos están
siempre visibles: no hace falta mover el foco ni desplazar nada. El contexto se
carga en segundo plano y se guarda 24 horas en el SQLite local; si la red falla,
la TUI muestra la copia guardada con su fecha y un aviso, o "no disponible" si no
hay caché. Los hallazgos sin CVE indican "sin contexto externo", y `r` vuelve a
consultar la selección actual. La demo lee `demo/cve-context.json`, así que el
contenido aparece incluso sin red. Si el detalle no cabe completo, pasa el foco
con `tab` y usa `j`/`k` o `pgup`/`pgdown` para desplazarlo; el footer cambia a
`j/k desplazar` cuando el detalle tiene el foco.

La cabecera de la vista de hallazgos muestra el entorno junto a la
familia/backend (`fixtures/debian · host`, `debian/dpkg · contenedor podman`) y
el detalle marca `(contenedor)` con el nombre o la imagen del servicio. La guía
de Solución se adapta al entorno: en Debian incluye `sudo apt update`, la
actualización del paquete y `sudo systemctl restart` con las unidades detectadas
en el inventario (por ejemplo `smbd nmbd` para Samba, no el nombre del producto);
en Windows la exposición usa PowerShell (`Get-NetTCPConnection`, `New-NetFirewallRule`), una
CVE de contenedor propone actualizar o reconstruir la imagen y recrear el
contenedor, y la exposición de un contenedor ajusta la publicación de puertos. Si skad corre dentro de un
contenedor no propone `ufw` ni `systemd`: remite a la imagen o al despliegue.
Los comandos siguen siendo de referencia y no se ejecutan automáticamente.

Al arrancar sin `--no-survey` se muestra la encuesta `WATCHLIST` con las
tecnologías detectadas y la watchlist local. Los cambios viven en un borrador:
`alt+e`/`g` guardan ("Datos enviados") y `esc`/`q` descartan. Si hay altas o
bajas pendientes, descartar pide confirmación (`enter descartar`, `esc volver`);
sin cambios descarta directo y muestra "Sin cambios en la watchlist".

La ayuda (`?`) envuelve el texto sin truncarlo, muestra todas las pestañas y
severidades y se desplaza con `j`/`k` y `pgup`/`pgdown` si no cabe; `esc`, `?`
o `q` la cierran. En los paneles y popups, `j`/`k` y `pgup`/`pgdown` desplazan
el contenido enfocado. El mouse funciona con clic izquierdo sobre pestañas,
filas visibles de listas y botones del pie, también en `ttyd` dentro del
navegador; un clic en bordes, títulos o zonas vacías no cambia el estado.

**Aprendido:** `skad demo` es la forma corta de abrir la TUI con fixtures
(equivale a `skad tui --fixtures`); ya no hace falta preparar stubs ni
variables de entorno. La demo lee `demo/`, así que ejecútala desde la raíz del
repo o desde una carpeta que contenga `demo/`.

## 3. Abrir la TUI contra tu máquina

```bash
skad tui --db "$SKAD_HOST"   # o simplemente skad
```

`skad` sin argumentos equivale a `skad tui`. Detecta la familia y elige el
backend nativo: `dpkg` en Debian/Ubuntu, `pacman` en Arch y derivadas, registro
y SCM en Windows (experimental). El descubrimiento incluye systemd, puertos en
escucha y contenedores activos.

La primera carga puede tardar unos segundos porque consulta la fuente de CVEs.
Ping va mostrando la etapa y las fuentes que consulta (OSV, Arch, KEV, EPSS,
CSIRT, CIRCL, NVD o EUVD) con su estado y el tiempo de espera; al recargar con
`r`, el avance aparece compacto en la cabecera. Las respuestas se cachean 24
horas en el SQLite local; sin red se usa el caché aunque esté vencido. Si
tampoco hay caché, los conteos quedan en `—` con un aviso, nunca en `0`.

Si quieres forzar otra familia sobre el mismo host:

```bash
skad tui --distro=debian --db "$SKAD_HOST"
skad tui --distro=arch --db "$SKAD_HOST"
```

Si el backend de paquetes falla, la TUI no cae a la demo: sigue con systemd,
puertos y contenedores, deja las versiones vacías y muestra el aviso. Eso es
deliberado, para no confundir tu máquina con el host de mentira.

**Aprendido:** `skad tui` muestra tu host; `skad demo` muestra el host de
fixtures. Nunca se mezclan.

## 4. Leer el mismo inventario como texto

```bash
skad inventory --db "$SKAD_HOST"
```

La salida tiene cinco bloques: la tabla de servicios, los totales, las
revisiones de exposición, la prioridad y las novedades del diff. Para practicar
sin depender de tu máquina, corré la versión determinista:

```bash
skad inventory --fixtures --db "$SKAD_PRACTICA"
```

Salida esperada (los avisos de SSH van a `stderr` y pueden variar):

```text
SNAPSHOT  2026-12-03 (fixtures)
SERVICIO  TIPO     VERSIÓN       PRODUCTO  PUERTOS                  AFECTAN/REVISADAS
apache2   systemd  2.4.71        apache2   80 (todas)               0/261
cups      systemd  2.4.10        cups      631 (loopback)           0/109
smbd      systemd  4.22.11+dfsg  samba     139 (todas),445 (todas)  0/206
ssh       systemd  9.9p1         openssh   22 (todas)               —

servicios=4 todas=5 mapeadas=4 revisadas=576 afectan=0

EXPOSICIÓN (4)
ALTA   telnet           tcp/23  —  ss: 0.0.0.0:23 (todas)
...

PRIORIDAD (severidad >= ALTA)
ACTUAR AHORA (1)
  ALTA  telnet  tcp/23  ss: 0.0.0.0:23 (todas)
REVISAR DESPUÉS (12)
  ALTA  CVE-2002-2196  samba
...
ocultos: 29 medias · 81 bajas · 457 sin severidad ocultas
```

Cómo leerlo:

- `AFECTAN/REVISADAS` es la cuenta del catálogo para ese producto y versión;
  `—` indica que no hay catálogo.
- `PUERTOS` muestra el ámbito: `(todas)`, `(loopback)` o `(red)`.
- `servicios` cuenta los servicios relevantes y `todas` incluye las unidades
  que no están en el mapping curado.
- `EXPOSICIÓN` revisa Telnet, SSH sin uso y servicios escuchando en todas las
  interfaces. Es una señal local, no una prueba de firewall.
- `ACTUAR AHORA` y `REVISAR DESPUÉS` son la lista priorizada según severidad,
  KEV, EPSS, exposición y novedades. `TUI_MIN_SEVERITY` o `--min-severity`
  deciden el umbral.

Si repetís el comando con la misma `--db`, la sección `NOVEDADES` muestra el
diff:

```text
NOVEDADES
nuevos=0 resueltos=0 cambiados=0
```

**Aprendido:** el inventario de texto es la vista humana de lo mismo que ves en
la TUI, con el diff y la prioridad ya calculados.

## 5. Llevar el inventario a JSON y extraer claves

El contrato estable para scripts es `--json`:

```bash
skad inventory --fixtures --json --db "$SKAD_PRACTICA" \
  > /tmp/opencode/inventario.json

jq '{snapshot, totals, min_severity: .priority.min_severity, hidden}' \
  /tmp/opencode/inventario.json
```

Salida esperada:

```json
{
  "snapshot": "2026-12-03",
  "totals": {
    "services": 4,
    "all": 5,
    "mapped": 4,
    "reviewed": 576,
    "affecting": 0
  },
  "min_severity": "ALTA",
  "hidden": {
    "critica": 0,
    "alta": 0,
    "media": 29,
    "baja": 81,
    "sin_severidad": 457
  }
}
```

El JSON trae `services`, `findings`, `priority.actuar`, `priority.revisar`,
`hidden`, `changes` y `sources`. Cada hallazgo priorizado tiene una clave con
una de estas formas:

- `cve:<CVE>:<producto>`, por ejemplo `cve:CVE-2021-41773:apache2`.
- `exposure:<tipo>:<valor>`, por ejemplo `exposure:telnet:tcp/23`,
  `exposure:all-interfaces:apache2` o `exposure:ssh-unused:<usuario>`.

Para listar las primeras claves:

```bash
jq -r '.priority.actuar[], .priority.revisar[] | [.key, .severity] | @tsv' \
  /tmp/opencode/inventario.json | head -5
```

Salida esperada (recortada):

```text
exposure:telnet:tcp/23	alta
cve:CVE-2002-2196:samba	ALTA
cve:CVE-2007-2446:samba	ALTA
```

Con el umbral por defecto (`ALTA`) la lista priorizada esconde lo que queda por
debajo; `hidden` resume cuánto estás ocultando. Algunos hallazgos sin severidad
pueden aparecer igual si KEV o EPSS los promueven. Para ver todo agrega
`--min-severity todas`.

**Aprendido:** la clave no se inventa. Siempre sale del inventario y es la que
usan el triage y la vigilancia para referirse al mismo hallazgo.

## 6. Clasificar un hallazgo

El triage guarda una nota por clave y evita que el mismo hallazgo aparezca en
cada resumen. Los estados válidos son `nuevo`, `en_revision`, `mitigado` y
`riesgo_aceptado`; se aceptan mayúsculas, espacios y guiones.

```bash
skad triage --db "$SKAD_PRACTICA" \
  --set cve:CVE-2021-41773:apache2 \
  --state en_revision \
  --note "revisando con el equipo"
```

Salida esperada:

```text
cve:CVE-2021-41773:apache2	EN REVISIÓN	revisando con el equipo
```

Para listar todo lo clasificado:

```bash
skad triage --db "$SKAD_PRACTICA"
skad triage --db "$SKAD_PRACTICA" --json
```

```text
CLAVE                       ESTADO       NOTA                     ACTUALIZADO
cve:CVE-2021-41773:apache2  EN REVISIÓN  revisando con el equipo  2026-12-07T12:07:49Z
```

Qué hace cada estado en la vigilancia:

| Estado | Alerta inmediata | Resumen diario | Efecto |
| --- | --- | --- | --- |
| `nuevo` | sí | sí | comportamiento por defecto |
| `en_revision` | no | sí | queda visible en el resumen |
| `mitigado` | no | no | se cuenta como silenciado |
| `riesgo_aceptado` | no | no | se cuenta como silenciado |

El estado vive en el mismo SQLite que el historial. `--db` sirve para aislar
una prueba; sin ese flag se escribe en el archivo por defecto. El triage no
valida la clave contra el inventario: si copiás mal un nombre, el estado se
guarda igual y no silencia nada. Saca la clave del JSON o del detalle de la TUI.

**Aprendido:** el triage es una nota persistente por clave, no una edición del
inventario ni del catálogo.

## 7. Una corrida de vigilancia

`watch` no arranca sin un canal de entrega: webhook o syslog. Para probar sin
SIEM, escuchá un syslog local en una segunda terminal:

```bash
python3 -c "
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(('127.0.0.1', 5514))
while True:
    print(s.recvfrom(65535)[0].decode())
"
```

En la primera terminal, ejecuta un solo ciclo con una base propia para la
vigilancia:

```bash
export SKAD_VIGILANCIA=/tmp/opencode/skad-vigilancia.db

skad watch --once --fixtures --syslog udp://127.0.0.1:5514 \
  --db "$SKAD_VIGILANCIA" --summary-hour 0 \
  --log /tmp/opencode/watch.log
tail -1 /tmp/opencode/watch.log
```

La terminal del emisor no imprime nada: el ciclo escribe al log una línea JSON.
Salida esperada (resumida):

```json
{"time":"...","level":"INFO","msg":"Ciclo de vigilancia completado","scan_id":1,
 "alertas":0,"encolados":1,"entregados":1,"fallidos":0,"pendientes":0,
 "resumen":true,"silenciados":0}
```

El receptor del syslog muestra el evento `scanner.event/v1` con `msgid
RESUMEN`. `--summary-hour 0` fuerza el resumen del día en cualquier horario; sin
ese flag se envía recién a partir de la hora configurada (8 por defecto), así
que una corrida temprana puede no encolar nada.

Repetí el mismo comando con la misma `--db` y compará las dos líneas del log: el
resumen ya enviado no se reenvía, así que `entregados` baja a `0` aunque
`encolados` siga en `1`. `alertas` cuenta los hallazgos nuevos o cambiados que
caen en «Actuar ahora»; en fixtures sin cambios se mantiene en `0`, y el primer
escaneo nunca alerta porque no hay uno anterior con el que comparar.

Reglas que conviene retener:

- Solo «Actuar ahora» genera alerta inmediata, y solo si el hallazgo es nuevo o
  cambió respecto del escaneo anterior.
- El resumen diario sale una vez por fecha local, aunque no haya hallazgos.
- La outbox `alert_outbox` evita duplicados entre corridas y reinicios; un envío
  fallido queda pendiente y se reintenta en el ciclo siguiente.
- `mitigado` y `riesgo_aceptado` no generan avisos; `en_revision` solo aparece
  en el resumen.

Para ver el efecto del triage, usa una base nueva con el hallazgo ya
silenciado:

```bash
export SKAD_SILENCIO=/tmp/opencode/skad-silencio.db

skad triage --db "$SKAD_SILENCIO" --set exposure:telnet:tcp/23 \
  --state riesgo_aceptado --note "telnet cerrado en el firewall"

skad watch --once --fixtures --syslog udp://127.0.0.1:5514 \
  --db "$SKAD_SILENCIO" --summary-hour 0 \
  --log /tmp/opencode/watch.log
```

En el evento `RESUMEN` que muestra el receptor, el bloque `resumen` pasa a
`"actuar":0,"silenciados":1` porque Telnet era el único hallazgo de «Actuar
ahora» y quedó silenciado. El campo `silenciados` de la línea de log cuenta
otra cosa: alertas inmediatas descartadas por el triage.

Sin `--once`, la vigilancia hace un ciclo al arrancar y luego uno cada
`--interval` (una hora por defecto) hasta `Ctrl+C`:

```bash
skad watch --fixtures --syslog udp://127.0.0.1:5514 \
  --db "$SKAD_VIGILANCIA" --interval 5m \
  --log /tmp/opencode/watch.log
```

Al recibir `SIGINT` o `SIGTERM` deja de programar, espera el ciclo en curso
hasta `WATCH_SHUTDOWN_TIMEOUT` (10 s por defecto) y sale limpio. También puedes
entregar por webhook:

```bash
skad watch --once --fixtures \
  --webhook http://127.0.0.1:9000/hook \
  --webhook-token "$TOKEN" \
  --db "$SKAD_VIGILANCIA" --log /tmp/opencode/watch.log
```

**Aprendido:** `--once` hace un ciclo y sale; sin `--once` la vigilancia se
repite sola. El resumen y la outbox hacen que reintentar no duplique eventos.

## 8. Arrancar el servidor (opcional)

Este paso no hace falta para el escáner. `skad-server` es la API con panel y
exige Postgres y las migraciones aplicadas.

```bash
export DATABASE_URL='postgres://usuario:clave@127.0.0.1:5432/api?sslmode=disable'
export API_KEY="$(openssl rand -hex 32)"
skad-server
```

Comprobación rápida:

```bash
curl http://127.0.0.1:8080/health
```

El panel web está apagado por defecto. Para probarlo en local:

```bash
PANEL_ENABLED=true skad-server
```

Con `PANEL_ENABLED=true`, `API_KEY` es obligatoria y `/` pide login. Si vas a
exponerlo fuera de loopback, ponelo detrás de TLS y activá
`PANEL_COOKIE_SECURE=true`.

**Aprendido:** el escáner y el servidor son binarios distintos; puedes usar
`skad` durante semanas sin levantar la API.

## Limpiar lo que dejó la práctica

```bash
rm -f /tmp/opencode/skad-host.db /tmp/opencode/skad-practica.db \
  /tmp/opencode/skad-vigilancia.db /tmp/opencode/skad-silencio.db \
  /tmp/opencode/inventario.json /tmp/opencode/watch.log
```

Si en algún momento corriste comandos sin `--db`, el historial real quedó en
`~/.local/share/skad/scans.db` (o `$XDG_DATA_HOME/...`); en una instalación
migrada puede seguir en `~/.local/share/api-noticias-y-cves/scans.db`.
Bórralo solo si quieres perder también el diff y el triage de tu máquina.

## Problemas comunes

| Síntoma | Causa y salida |
| --- | --- |
| `skad: orden no encontrada` o `command not found` | `~/.local/bin` no está en el `PATH`, o hay un symlink roto en el destino; comprueba `command -v skad` y reinstala con `./scripts/install --force` |
| `comando desconocido: bogus` | El subcomando no existe; imprime la ayuda y sale con código 2 |
| `install: … ya existe; usa --force para reemplazarlo` | Hay otro binario en el destino; agrega `--force` o instala en otro directorio |
| `error: config: watch necesita WATCH_WEBHOOK_URL o WATCH_SYSLOG_ADDR` | Falta `--webhook` o `--syslog` |
| `error: triage: estado inválido "..."` | Usá `nuevo`, `en_revision`, `mitigado` o `riesgo_aceptado` |
| `error: discovery: leer fixtures demo/host-fixtures.json: ...` | Ejecutá desde la raíz del repo o desde una carpeta con `demo/` |
| `invalid go version '1.26.0'` | Hay un `go` viejo en el `PATH` (a veces `gccgo`); instala Go 1.26+ |
| `error: bubbletea: ... /dev/tty` | No hay TTY; en CI usa `skad inventory --json` |
| `aviso: SSH: no se pudo leer .../authorized_keys` | Solo en el host real (sin `--fixtures`): corré como el usuario dueño o aceptá la revisión de SSH incompleta. La demo con fixtures no lee `authorized_keys` reales. |
| `exit status 1` después de un error de `skad` | El mensaje real está en la línea anterior; `./scripts/run` además propaga el código de `go run` |

## Siguiente lectura

- [`docs/demo/GUION.md`](demo/GUION.md): la demo de 90 segundos.
- [`docs/wazuh.md`](wazuh.md): qué recibe el SIEM y con qué esquema.
- [`README.md`](../README.md): referencia de flags y límites.
- [`docs/escaner.md`](escaner.md) y [`docs/desarrollo.md`](desarrollo.md): detección, fuentes de metadatos y demo local.
