# Demo: inventario local y CVEs en la TUI

Spike de demo sobre `skad`. Descubre los servicios systemd y los
contenedores de la máquina, busca su versión y cruza el resultado contra CVEs.
También revisa tres brechas de configuración sin CVE (Telnet, SSH sin uso y
servicios en todas las interfaces) y las muestra como hallazgos de exposición.
Con `--fixtures` usa un host Debian sintético determinista
(`demo/host-fixtures.json`) y el catálogo JSON curado de Debian (snapshot
`2026-12-03`); el JSON informa `os_name=Debian` y `os_version=13`, y no ejecuta
comandos de descubrimiento del host real, así que el resultado es el mismo en
Arch, Debian o macOS. En modo demo la revisión de
exposición no lee archivos reales (`authorized_keys`, `lastlog`, `lastlog2`,
`wtmp`): usa fuentes desactivadas y datos del fixture, sin avisos de permisos
del host. Sin ese flag usa detección nativa del host y de cada imagen soportada:
OSV en Debian/Ubuntu y el tracker de Arch, leyendo paquetes con `dpkg` o
`pacman`; no requiere binarios externos.

La demo de respaldo es honesta por diseño: con `--fixtures` la máquina está al
día, así que el resultado esperado es **0 CVEs con parche pendiente** y **831
revisadas**. La detección nativa muestra lo que reportan OSV o el tracker de Arch
para la versión instalada; los contenedores RPM/Oracle Linux, como `mysql:8`,
quedan en `—` hasta que exista una fuente RPM.

## Arranque

```bash
# TUI con el catálogo JSON de fixtures (no necesita base de datos)
go run ./cmd/tui --fixtures

# Igual, pero sin colores
go run ./cmd/tui --fixtures --no-color
NO_COLOR=1 go run ./cmd/tui --fixtures

# Inventario en texto o JSON, para comparar con la TUI
go run ./cmd/tui inventory
go run ./cmd/tui inventory --fixtures --json

# Cambiar el nivel mínimo (default ALTA)
go run ./cmd/tui --fixtures --min-severity=media
go run ./cmd/tui inventory --fixtures --json --min-severity=media
```

`tui` e `inventory` usan `demo/host-fixtures.json` y `demo/catalog.json` cuando
reciben `--fixtures`. Sin `--fixtures` ejecutan detección nativa: OSV para el
host Debian/Ubuntu, el tracker de Arch para Arch y `podman exec` para los
contenedores soportados.
La base Postgres queda para `cmd/server`. Cada corrida guarda el escaneo en
SQLite (`~/.local/share/skad/scans.db`, o `$XDG_DATA_HOME/...`; en una
instalación migrada puede seguir en `~/.local/share/api-noticias-y-cves/scans.db`):
no hace falta Postgres y el binario usa un driver sin CGO.

## Progreso de carga

Mientras corre la carga inicial, la pantalla de Ping muestra la etapa real y las
fuentes consultadas. Las frases acompañan el avance: «Ping está buscando en la
máquina…», «Ping está consultando con los profesionales (OSV)…», «Ping encontró
la respuesta de CIRCL, va por el siguiente…», «Ping tenía guardada la respuesta
de EPSS…» o «Ping no obtuvo respuesta de EUVD, pero sigue con el siguiente…».

Debajo aparecen la fase o fuente activa, el avance `actual/total` cuando existe y
la espera transcurrida. La lista de fuentes usa estados en texto (`consultando…`,
`listo`, `caché`, `sin respuesta`, `omitida`) y funciona igual con `--no-color`.
Al recargar con `r` y datos ya visibles, el mismo progreso aparece de forma
compacta en la cabecera sin reemplazar los paneles.

## Distribuciones soportadas

El inventario detecta la familia antes de leer paquetes: `--distro` o `DISTRO`
primero, luego `/etc/os-release` (`ID`/`ID_LIKE`) y por último el probe de
`dpkg-query`/`pacman`. Soporta Debian/Ubuntu y Arch/CachyOS/Manjaro/EndeavourOS/
Artix.

| Familia | Paquetes | Dueños de `ExecStart` | Backend |
| --- | --- | --- | --- |
| Debian | `dpkg-query -W` | `dpkg-query -S` | `debian/dpkg` |
| Arch | `pacman -Q` | `pacman -Qo` en una sola llamada | `arch/pacman` |
| Desconocida | sin versiones | — | aviso y sigue con systemd/ss/podman |

`inventory --json` expone `os_name` y `os_version` del sistema (en los fixtures
Windows: `Windows 11 Pro` / `24H2`, más `os_build=26100.1500` y
`os_architecture=x64`). Los names documentados coinciden con
`internal/inventory/output_distro_test.go` y `internal/inventory/windows_test.go`.

`--distro=auto` es el default; `--distro=debian|arch` fuerza el backend (útil
para probar un host con el otro backend). Un valor inválido impide arrancar y
el error nombra `--distro` y `DISTRO`. En Arch el catálogo Debian no se aplica
implícitamente: sin fuente nativa los conteos quedan en `—` con un aviso, salvo
`--catalog` explícito, que se marca con origen `catalog`.

## Detección nativa de CVEs

```bash
go run ./cmd/tui inventory          # host + contenedores soportados
go run ./cmd/tui                    # la misma detección en la TUI
```

- En Debian/Ubuntu se consulta OSV.dev por paquete fuente y versión; el
  ecosistema sale de `/etc/os-release` (`Debian:13`, `Ubuntu:24.04` y
  derivadas).
- En Arch se consulta el Arch Linux Security Tracker (`issues/all.json`),
  filtrado por los paquetes del mapping y comparado con `vercmp` de ALPM.
- En Windows se usa MSRC (ver el README principal).
- Los contenedores activos se inspeccionan con `podman exec`: leen su
  `/etc/os-release` y las versiones de los paquetes del mapping. Solo
  Debian/Ubuntu/Arch aportan conteos; las imágenes RPM/Oracle Linux, como
  `mysql:8`, quedan en `—` con un aviso.
- La cabecera muestra la fecha de la fuente (`snapshot`). Si no hay red pero el
  caché existe, se usa con un aviso; si no hay caché, los conteos quedan en `—`.
- Si la fuente falla, el inventario sigue visible: en Debian se usa el catálogo
  JSON de respaldo; en Arch los conteos quedan en `—` y un warning accionable
  pide red, caché o `--catalog`; no se inventa un cero.
- `--fixtures` sigue usando el catálogo JSON y no toca la red. Los fixtures de
  OSV y Arch viven en `demo/` para los tests.

## Exposición del host

Además de las CVEs, `internal/exposure` ejecuta tres revisiones que no dependen
de una vulnerabilidad concreta:

| Revisión | Severidad | Evidencia |
| --- | --- | --- |
| Telnet en TCP 23 | `alta` si escucha en `todas`; `media` en `red` o `loopback` | Direcciones y puerto de `ss`. |
| SSH sin uso | `media` | Usuario, fecha del último acceso y fuente (`lastlog`, `lastlog2` o `wtmp`). |
| Servicios en todas las interfaces | `media` | Puertos y direcciones; se agrupa por producto y excluye TCP 23. |

Cada hallazgo lleva `id`, `kind`, `severity`, `service`, `evidence` y, en SSH,
`source`. `inventory --json` los expone en el arreglo `findings`:

```bash
go run ./cmd/tui inventory --fixtures --json \
  | jq '.findings[] | {severity, kind, service, evidence, source}'
```

En la vista de inventario (`v`) el detalle muestra **Exposición (N)** antes de
la lista de CVEs. Los hallazgos de SSH sin uso son del host y aparecen en
cualquier servicio; los de Telnet y de interfaces se asocian al servicio o
producto correspondiente. En la pantalla priorizada cada hallazgo aparece en
Actuar ahora o Revisar después según su severidad y explotación.

La revisión de SSH es conservadora: si no puede leer un `authorized_keys` o no
encuentra ninguna fuente de últimos accesos, deja un aviso de **revisión
incompleta** y no marca usuarios como inactivos. Esto es habitual al correr sin
root o en un host sin `lastlog`/`lastlog2`.

## Prioridad y filtro

La pantalla principal abre en **Actuar ahora** (expuesto + alta o crítica +
KEV, noticia de explotación, alerta del CSIRT o EPSS sobre 0.5) y **Revisar
después**; una CVE cuyo resumen la limite a musl libc queda en Revisar en las
distros soportadas (glibc) y muestra `Motivo` en detalle y ficha. La tecla `v`
alterna al inventario por servicio; `s` rota el nivel mínimo de severidad
(CRÍTICA, ALTA, MEDIA, BAJA, TODAS) y `n` muestra las novedades del diff. `r`
recarga sin perder la selección; las pestañas conservan su foco al volver.

El nivel inicial es ALTA y se configura con `--min-severity=<nivel>` o
`TUI_MIN_SEVERITY` (el flag gana). Un valor inválido impide arrancar. Cada lista
termina con una línea de ocultos por severidad; las CVEs en KEV, con noticia o
alertadas por el CSIRT se muestran siempre y los hallazgos sin severidad solo
aparecen en TODAS.

Si una CVE no trae severidad y está en KEV o tiene EPSS, la cadena de metadatos
la consulta antes de agotar el límite y completa la severidad desde CIRCL/NVD/
EUVD registrando la procedencia; sin fuente se conserva `sin dato`. Con
`--fixtures`, `CVE-2020-1472` obtiene `CRÍTICA` desde
`demo/circl-fixtures.json` sin red.

Solo las CVEs con estado `afecta` entran en Prioridad y en `priority` de
`inventory --json`; las `no_afecta` no generan candidato y el detalle y el popup
muestran el estado real del catálogo. En Solución, si la versión instalada es
igual o posterior a la corregida, el plan indica que ya cubre el hallazgo y no
recomienda actualizar a una versión anterior. En Inventario, relevantes incluye
los servicios mapeados y los servicios con algún hallazgo en Prioridad
(vinculados por nombre, producto, etiqueta o puerto escuchado); `a` sigue
alternando con todas las unidades no internas.

En Prioridad, la fila superior ocupa cerca del 65 % del cuerpo y la inferior
cerca del 35 %, sin depender del contenido. `tab` recorre Hallazgos, Detalle,
Solución y Contexto (y `esc` vuelve a Hallazgos); `j`/`k`, flechas y
`pgup`/`pgdn` desplazan el panel enfocado y al cambiar de hallazgo los offsets
vuelven al inicio. Las filas muestran el ID completo de la CVE aunque la
terminal sea angosta: primero se acortan u omiten servicio o puerto, nunca el
ID, la severidad ni las marcas. `pgdown`/`pgup` usan una página derivada del
alto fijo y son reversibles. Al redimensionar se conserva la selección visible;
si el alto no soporta la fila inferior, Solución y Contexto se ocultan con el
aviso `Solución y Contexto ocultos: agrandá la terminal` y el foco pasa a un
panel visible.

`inventory --json` acepta el mismo flag y agrega `priority` y `hidden`, con los
mismos conteos que la línea de ocultos de la TUI:

```bash
go run ./cmd/tui inventory --fixtures --json --min-severity=media \
  | jq '{priority: .priority.min_severity, hidden: .hidden}'
```

## Tecnologías y encuesta de inicio

La TUI tiene cinco pestañas: Prioridad, Inventario, Cambios, Tecnologías y
Agente. Las teclas `1`–`5` cambian de pestaña; `v` y `n` siguen funcionando como
alias. Agente aparece con la marca `en trabajo` y solo muestra un placeholder.

Tecnologías (`4`) usa la watchlist local de SQLite: cruza etiquetas y aliases
con los productos del catálogo, muestra las CVEs que las afectan y distingue
`producto fuera de catálogo` (ausente del snapshot) de `0 CVEs`. `enter` abre el popup
de la CVE, o un aviso `Sin CVEs` si el producto no tiene ninguna; `e` reabre la encuesta.

La encuesta se titula `WATCHLIST` y aparece en cada arranque mostrando las
tecnologías detectadas y los ítems ya seguidos. Permite añadir una etiqueta con
aliases y borrar una seguida en un borrador. `alt+e` o `g` guardan el borrador
en SQLite; `esc` o `q` descartan con confirmación si hay cambios pendientes y
directo si no hay cambios. Después se muestra "Datos enviados" o "Sin cambios
en la watchlist" según el caso. `--no-survey` la omite en arranques automatizados:

```bash
go run ./cmd/tui --fixtures --no-survey
```

## Alertas del CSIRT

`internal/news` consulta la API v1 del CSIRT Nacional
(`https://csirt.gob.cl/api/v1/alerts/`) con una ventana de 90 días, pagina de a
100 y respeta el límite de 10 peticiones por minuto. La respuesta se cachea 24
horas en el SQLite del historial (`source_cache`, nombre `csirt`). El cruce usa
solo `vulnerabilities[].code`: una alerta que menciona el CVE en prosa no
cuenta.

Una CVE alertada se marca `CL` en la lista priorizada. El detalle muestra
`CSIRT Chile: sí · <código>`, la fecha y el título de la alerta, y el popup
agrega la URL. Si la fuente no está cargada, el detalle dice `sin datos` en vez
de afirmar que no hay alertas.

```bash
# Con fixture real: AVC26-00739 menciona CVE-2026-93546 (apache2)
go run ./cmd/tui inventory --fixtures --json \
  | jq '.priority.revisar[] , .priority.actuar[] | select(.alerted) | {cve_id, alerted, alerts}'
```

`--fixtures` usa `demo/csirt-alerts.json` y no toca la red. Sin `--fixtures`, si
la descarga falla y hay caché se usa con un aviso y su fecha; sin caché, la
fuente queda no disponible y el inventario sigue funcionando.

## Historial y diff

Cada corrida guarda un escaneo nuevo con fecha, inventario, hallazgos y fuentes.
`inventory --json` compara el escaneo actual con el anterior y expone el
resultado en `changes`:

```bash
go run ./cmd/tui inventory --fixtures --json | jq '.changes'
```

- `new`: hallazgo que aparece en el escaneo actual.
- `resolved`: hallazgo que estaba en el anterior y ya no está.
- `changed`: mismo hallazgo con otra severidad, prioridad o marca de
  explotación (por ejemplo, una CVE que entra al KEV).
- El primer escaneo devuelve `has_previous: false` y el mensaje "sin escaneo
  anterior"; no marca todo como nuevo.

Solo se guardan en el historial como hallazgos los CVEs con estado `afecta`;
las CVEs revisadas del catálogo no generan ruido en el diff. La TUI muestra ese
diff con `n`, incluidos los campos que cambiaron.

## Guion y grabación

- [`GUION.md`](GUION.md) — guion de 90 s con tiempos, teclas y contingencias.
- [`demo-respaldo.mp4`](demo-respaldo.mp4) — grabación real de 61 s en una
  terminal de 120x32, por si falla la demo en vivo.

## Flags

| Flag | Efecto |
| --- | --- |
| `--fixtures` | Usa el host Debian de `demo/host-fixtures.json` y el catálogo JSON; no toca el host real. |
| `--distro` | Familia de paquetes: `auto` (default), `debian` o `arch`; `DISTRO` hace lo mismo y el flag gana. |
| `--no-color` | Fuerza el perfil ASCII: elimina color, conserva texto y negritas. |
| `--no-survey` | Omite la encuesta de inicio; la watchlist sigue disponible en la pestaña Tecnologías. |
| `--mapping` | Ruta alternativa para `demo/mapping.json`. |
| `--catalog` | Ruta alternativa para `demo/catalog.json`. |
| `--db` | Archivo SQLite del historial; vacío usa el directorio de datos del usuario. |
| `--min-severity` | Nivel mínimo visible: `critica`, `alta`, `media`, `baja` o `todas` (default ALTA). |

`NO_COLOR=1` también desactiva los colores, de acuerdo con la convención de
[no-color.org](https://no-color.org/).

## Teclas

El pie es contextual y solo muestra los botones que funcionan en la pestaña
activa:

| Pestaña | Botones del pie |
| --- | --- |
| Prioridad | `mover`, `panel`, `abrir`, `severidad`, `ayuda`, `salir` |
| Inventario | `mover`, `panel`, `abrir`, `filtrar`, `ver todas`, `ayuda`, `salir` |
| Cambios | `recargar`, `volver`, `ayuda`, `salir` |
| Tecnologías | `mover`, `panel`, `abrir`, `editar`, `ayuda`, `salir` |
| Agente | `ayuda`, `salir` |

| Tecla | Acción |
| --- | --- |
| `j` / `k`, `↑` / `↓` | Mover en la lista o desplazar el panel de texto activo. |
| `pgup` / `pgdown` | Avanzar por páginas en la lista o el panel de texto. |
| `home` / `end` | Ir al inicio o al final de la lista o panel priorizado. |
| `tab` | Recorrer lista, detalle, Solución y Contexto en Prioridad; en Inventario y Tecnologías alterna lista y detalle. |
| `enter` | Abrir (`abrir`) el popup del panel enfocado: hallazgo/CVE, pasos completos de Solución o Noticias con enlaces; en Cambios y Agente no hace nada. |
| `esc` | Cerrar popup, volver al panel o lista, limpiar el filtro o descartar la encuesta. |
| `/` | Filtrar por nombre o producto (solo pestaña Inventario). |
| `a` | Ver todas las unidades al alternar relevantes (solo pestaña Inventario). |
| `s` | Rotar severidad mínima CRÍTICA → ALTA → MEDIA → BAJA → TODAS (solo Prioridad). |
| `v` | Alternar hallazgos priorizados e inventario por servicio (alias, fuera del pie). |
| `n` | Ver las novedades del último diff (alias, fuera del pie). |
| `1`–`5` | Cambiar de pestaña: Prioridad, Inventario, Cambios, Tecnologías y Agente. |
| `e` | Editar la WATCHLIST y reabrir la encuesta desde Tecnologías. |
| `r` | Volver a descubrir y recargar el catálogo. |
| `?` | Mostrar u ocultar la ayuda. |
| `q` | Salir. |

En la encuesta de inicio (`WATCHLIST`), `alt+e` o `g` guardan el borrador; `esc`
o `q` descartan con confirmación si hay cambios pendientes (o directo si no hay
cambios). Dentro de los campos Etiqueta o Aliases, `g` y `q` se escriben como
texto. Al terminar se muestra "Datos enviados" o "Sin cambios en la watchlist".

El popup de `enter`/`abrir` sirve para cualquier hallazgo: una CVE muestra su
descripción, y Telnet, SSH sin uso o servicios expuestos muestran tipo, servicio
o puerto, severidad, evidencia, fuente, acción y triage. Con el foco en Solución
abre los pasos y comandos completos; con el foco en Noticias abre las menciones
de Hacker News y referencias de NVD con sus enlaces. En todos, `j`/`k` y
`pgup`/`pgdown` desplazan el contenido y `esc` cierra conservando selección,
foco y desplazamiento.
El footer reparte las teclas en varias líneas cuando la terminal es angosta, en
vez de truncar atajos.

La ayuda (`?`) envuelve las descripciones largas sin truncarlas, lista todas las
pestañas y niveles de severidad y se desplaza con `j`/`k`, `pgup`/`pgdown`,
`home`/`end` cuando no cabe; `esc`, `?` o `q` la cierran.

Con el mouse habilitado (`MouseModeCellMotion`), el clic izquierdo cambia de
pestaña en la barra, selecciona una fila visible de una lista (y enfoca su
lista), enfoca Detalle, Solución o Noticias al hacer clic en su contenido y
ejecuta el botón del pie donde se haga clic (`ayuda`, `abrir`, `severidad`,
`salir`, `volver`, etc.). Un clic en un borde, un título o una zona vacía se
ignora. Funciona en terminales con soporte de mouse y también en `ttyd`
dentro del navegador; el teclado sigue igual y `--no-color` no cambia la
respuesta al mouse.

## Lectura de los números

- `0/261` significa **0 afectan de 261 revisadas** en este catálogo; no
  significa que el servicio sea seguro.
- Con `--fixtures`, el catálogo contiene CVEs con parche publicado en Debian
  trixie, snapshot `2026-12-03`; la severidad es la de Debian y el estado se
  calculó al generar el snapshot con `dpkg --compare-versions`.
- Sin `--fixtures`, `afectan/revisadas` cuenta los hallazgos que la fuente
  nativa reportó para el producto. La severidad conserva la fuente (`osv`,
  `arch-asa` o `msrc`) y la fecha del snapshot es la de la fuente usada.
- Los contenedores muestran imagen y tag. Con `--fixtures` no tienen catálogo y
  muestran `—`, nunca `0`; con detección nativa muestran los hallazgos de su
  imagen solo si la familia está soportada. Una imagen RPM/Oracle Linux, como
  `compras-mysql8` con `mysql:8`, muestra `—` con un aviso.
- Cada puerto lleva su ámbito: `todas` (`0.0.0.0`, `::`, `*`), `red` (IP
  concreta no loopback) o `loopback`; en texto se ve como `80 (todas)`.
- En `inventory --json`, `ports` sigue siendo la lista numérica y `listening`
  agrega `{port, scope, addresses}` por puerto.
- Los hallazgos de exposición viajan en `findings`; `severity` usa `alta` y
  `media`, y `evidence` contiene el dato que sostiene el hallazgo (por ejemplo,
  `ss: 0.0.0.0:23 (todas)`). En SSH, `source` dice qué registro de accesos se
  pudo leer. Cada hallazgo lleva `priority` (`actuar` o `revisar`).
- `priority` repite las listas priorizadas con `action`, `exposed`, `kev`,
  `epss` y `severity_by_source` cuando la fuente conoce la severidad de varias
  fuentes; `hidden_actuar` y `hidden_revisar` cuadran con la línea de ocultos.
- La demo con `--fixtures` no hace llamadas de red; la detección nativa consulta
  OSV o el tracker de Arch y usa el caché local según haya conexión.

## Contrato de escaneo

`inventory --json` agrega `contract_version` (`1`), `host` y `scanned_at` en el
nivel superior. `host` sale de `os.Hostname` y se puede forzar con `--host`;
`scanned_at` es la fecha del escaneo en RFC 3339 UTC. Cada servicio mapeado
incluye su `cpe` curado (`vendor` y `product` NVD); los servicios sin producto
curado o sin CPE no lo incluyen.

```bash
go run ./cmd/tui inventory --fixtures --json --host=ci-web-01 \
  | jq '{contract_version, host, scanned_at, services: [.services[] | {name, cpe}]}'
```

```json
{
  "contract_version": 1,
  "host": "ci-web-01",
  "scanned_at": "2026-12-06T18:00:00Z",
  "services": [
    {"name": "apache2", "cpe": {"vendor": "apache", "product": "http_server"}}
  ]
}
```

Ese JSON es el que consume `POST /api/scans` (ver el README principal); una
versión desconocida o un `host` con caracteres fuera de `[A-Za-z0-9._-]` se
rechazan sin tocar la watchlist.

## Verificación

```bash
go test ./... -count=1
go vet ./...
git ls-files -z '*.go' | xargs -0 gofmt -l
```

La TUI y `inventory --json` comparten el mismo inventario, catálogo y hallazgos
de exposición. El detalle de las tareas y la evidencia de cada bloque están en
[`TODO-DEMO.md`](TODO-DEMO.md).
