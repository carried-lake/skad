# Escáner (`skad`)

`skad` descubre los servicios de la máquina, los cruza contra CVEs y revisa la
exposición del host. No necesita base de datos ni binarios externos de escaneo.

```bash
skad inventory --json        # inventario y hallazgos en JSON
skad inventory --fixtures    # host Debian sintético, sin red
skad                         # TUI con el host real
skad --demo                  # TUI con fixtures (desde el repo)
```

En desarrollo, reemplazá `skad` por `./scripts/run`. El tutorial paso a paso
está en [tutorial-skad.md](tutorial-skad.md) y las teclas en
[demo/README.md](demo/README.md).

## Descubrimiento por distribución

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

Debian se lee con `dpkg-query -W`/`-S`. Cada comando del descubrimiento que
agota su timeout (5 s) se reintenta una vez antes de degradar el escaneo, para
no perder servicios en arranques fríos. Arch se lee con `pacman -Q`; los dueños
de cada `ExecStart` se resuelven en una sola llamada a `pacman -Qo`, tolerando
rutas sin dueño. `demo/mapping.json` agrega los nombres reales de Arch
(`apache`, `httpd`, `sshd`, `smbd`, `cupsd`, `mariadbd`, etc.) sin duplicar
productos ni CVEs.

`inventory --json` agrega `distro`, `os_name`, `os_version`, `package_backend`
y `package_source` (`os-release`, `goos`, `override`, `probe` o `fixtures`) sin
quitar campos. Los metadatos de SO salen de `/etc/os-release` (`NAME` y
`VERSION_ID`, con respaldo en `ID` y el codename); en Windows se agregan además
`os_build` y `os_architecture` desde el registro. La cabecera de la TUI muestra
`arch/pacman`, `debian/dpkg`, `windows/registry` o sus variantes de fixtures.

El contrato de salida es `contract_version=2` e incluye `agent_id`, un UUID v4
persistente guardado en SQLite local (`agent_identity`) que identifica al
agente entre corridas. Una base local distinta genera otro `agent_id`. La
versión `contract_version=1` está rota a propósito: el servidor la rechaza con
`400` y ambos lados se actualizan juntos. El `agent_id` y `host` forman la
identidad del escaneo en `POST /api/scans`.

Con `--fixtures` el inventario es determinista: usa el host Debian sintético de
`demo/host-fixtures.json` (unidades, sistema, paquetes, dueños, sockets y
contenedores), informa `os_name=Debian` y `os_version=13`, y no ejecuta
comandos del host real. `skad --demo` es la única vía que fuerza fixtures;
`skad --run` usa siempre el backend nativo.

## Windows nativo

El escáner corre en Windows 10 22H2, Windows 11 y Windows Server
2019/2022/2025 (x64 y ARM64) sin CGO. El descubrimiento es nativo, no remoto:

- servicios Win32 en ejecución desde el Service Control Manager (SCM), con
  nombre, estado, ejecutable y PID; se excluyen drivers y servicios detenidos;
- software instalado desde las claves `Uninstall` de `HKLM` de 64 bits,
  `WOW6432Node` y `HKCU`, que resuelve versiones y aliases del mapping;
- sockets TCP en escucha IPv4/IPv6 con `GetExtendedTcpTable` y PID dueño;
- producto host `windows` con versión, build (`CurrentBuildNumber` + `UBR`),
  arquitectura y CPE. El nombre legado `Windows 10` del registro se reporta
  como `Windows 11` cuando el build es `>= 22000`.

```powershell
go build -o skad.exe ./cmd/tui
.\skad.exe inventory --json
.\skad.exe inventory --distro=windows
.\skad.exe
```

Con `distro=windows`, `inventory --json` agrega el objeto `"windows"` con
`host`, `services` (incluye `pid`), `software` del registro y `listeners`
(`port`, `address`, `scope`, `pid`). El resto del contrato y
`contract_version=2` no cambian.

Permisos: servicios, software y puertos funcionan como usuario estándar en la
medida en que el sistema permita leerlos. Si el SCM, el registro o una clave no
se pueden leer, el inventario continúa y agrega un aviso. La revisión de “SSH
sin uso” necesita leer `authorized_keys` de OpenSSH for Windows y el registro de
seguridad (evento 4624); sin administrador o sin auditoría de inicio de sesión
queda incompleta y no se reportan usuarios como inactivos.

CVEs: el host y su build se evalúan con **MSRC Security Update Guide**, no con
la detección nativa de Linux ni con el catálogo Debian. La consulta del índice
de vulnerabilidades no envía `$select` (la API responde HTTP 403 con ese
parámetro). La consulta se cachea en
SQLite durante 24 horas (`msrc:meta:v1` y
`msrc:affected:<línea>:<arquitectura>:v1`). Sin red se usa el caché, aunque esté
vencido, y la TUI muestra la fecha usada; sin red ni caché los conteos quedan en
`—` con un aviso y nunca en `0`. El software que no es de Microsoft, o cuyo fix
MSRC no es un build numérico (Office/M365), se inventaría y muestra `—`.

Demo determinista en Linux/CI, sin comandos del host ni red:

```bash
./scripts/run inventory --fixtures --distro=windows --json
./scripts/run --fixtures --distro=windows
```

Usa `demo/windows-fixtures.json` y `demo/msrc-fixtures.json` con un host Windows
11 24H2, OpenSSH y un listener en `todas`. El fixture expone `os_name=Windows 11
Pro`, `os_version=24H2`, `os_build=26100.1500` y `os_architecture=x64`. El
ámbito `todas` es una señal de exposición, no una prueba de firewall/NAT.

## Detección nativa de CVEs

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
`arch-asa`, `msrc`, KEV, EPSS y CSIRT). Los resúmenes de OSV y metadatos se
conservan completos; la TUI los envuelve en detalle y ficha en vez de truncarlos
al detectar.

`--fixtures` sigue usando `demo/host-fixtures.json` y `demo/catalog.json`, y
`demo/catalog.json` se mantiene como respaldo offline generado por
`scripts/gen-demo-catalog.sh`. Un `--catalog` explícito se respeta en cualquier
familia y se marca con origen `catalog`; en Debian, si la fuente nativa falla,
se usa el catálogo JSON con un aviso.

## Fuentes de metadatos de CVE

Además de la detección por versión exacta, cada CVE se resuelve con una cadena
de fuentes que registra qué aportó cada campo:

1. **CIRCL** (`https://cve.circl.lu`) es la primera consulta: API rápida y sin
   límites duros que ya sirve registros CVE 5.x.
2. **NVD** se consulta solo para completar CPE y CVSS cuando existe
   `NVD_API_KEY`; sin key se omite y la omisión queda declarada. El cliente
   conserva el rate limit de NVD (6 s sin key, 1 s con key).
3. **EUVD** (ENISA) es el respaldo cuando CIRCL o NVD no responden. Solo se
   acepta el ítem cuyo campo `aliases` contiene el CVE exacto.

`CVE_SOURCE_ORDER` cambia el orden. El resultado se cachea por CVE en SQLite
(`cve_source_cache`) durante `CVE_SOURCE_CACHE_TTL`; si todas las fuentes fallan
se usa el caché marcado como vencido, nunca como dato fresco. La TUI resuelve
hasta 200 CVEs por corrida (priorizando severidad) y declara las fuentes
degradadas en `sources` del JSON. El servidor expone `fuentes` y `degradado` en
la respuesta de `POST /api/cves/sync`.

El registro base local (`cvelistV5`) todavía no está implementado: el
decodificador CVE 5.x queda listo para sumarlo como fuente de disco en un
change posterior. Con `--fixtures` se usan `demo/circl-fixtures.json` y
`demo/euvd-fixtures.json`, sin red.

Si una CVE llega sin severidad (vacía o `sin dato`) pero está en KEV o tiene
EPSS, la selección de metadatos la prioriza antes de agotar el límite de 200
para que la fuente configurada la complete y registre la procedencia en
`severity_by_source`; si ninguna fuente la aporta, se conserva `sin dato` y no
se deduce desde KEV o EPSS. Con `--fixtures`, `CVE-2020-1472` recibe severidad
`CRÍTICA` desde `demo/circl-fixtures.json` de forma determinista.

## KEV y EPSS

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

## Alertas del CSIRT Nacional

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

## Prioridad y filtro de severidad

La pantalla principal de la TUI no es el inventario: muestra **Actuar ahora** y
**Revisar después**, y el inventario por servicio queda en `v`. Un hallazgo va
a Actuar ahora si el servicio escucha en `todas` o `red`, la severidad es alta o
crítica y hay explotación activa (KEV, noticia de explotación, alerta del CSIRT
o EPSS sobre 0.5); una exposición alta por configuración (Telnet en `todas`)
también entra. Todo lo demás va a Revisar después. Una CVE cuyo resumen la limite
explícitamente a musl libc queda en Revisar en las distros soportadas (Debian y
Arch usan glibc), y el detalle y la ficha muestran el campo `Motivo` con esa
explicación. La regla solo aplica a resúmenes que restringen la CVE a musl; una
CVE explotada y aplicable con severidad alta o crítica sigue yendo a Actuar. La
tecla `r` recarga sin perder la fila seleccionada.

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

Solo las CVEs con estado `afecta` entran en Prioridad y en `priority` de
`inventory --json`; una CVE `no_afecta` no genera candidato y el detalle y el
popup muestran el estado real del catálogo. En Solución, si la versión instalada
es igual o posterior a la versión corregida, o la CVE no afecta, el plan indica
que la versión instalada ya cubre el hallazgo y no propone actualizar a una
versión anterior. En la pestaña Inventario, la lista de relevantes incluye los
servicios mapeados y los servicios con algún hallazgo en Prioridad, vinculados
por nombre, producto, etiqueta o puerto escuchado; `a` sigue alternando con
todas las unidades no internas.

## Exposición sin CVE

`internal/exposure` revisa tres brechas sin CVE y las agrega a `inventory --json`
como `findings` y al detalle de la TUI junto a los CVEs:

- Telnet en TCP 23 (alta en `todas`, media en `loopback` o `red`);
- usuarios con `authorized_keys` sin conexión en más de 2 años (media, con la
  fuente `lastlog`, `lastlog2` o `wtmp`);
- servicios escuchando en todas las interfaces (media).

Si no hay permisos para leer un `authorized_keys` o ninguna fuente de últimos
accesos, la revisión queda marcada como incompleta con un aviso; nunca se
reporta como "sin hallazgos". Con `--fixtures` o `--demo`, la revisión usa solo
datos de ejemplo y fuentes desactivadas: no lee `authorized_keys`, `lastlog`,
`lastlog2` ni `wtmp` reales del host y no emite avisos de permisos ajenos; los
hallazgos de Telnet y de servicios en todas las interfaces salen del fixture.

## Push al servidor central

`skad inventory --push` guarda el escaneo local y luego lo envía a
`POST /api/scans` con `contract_version=3`, `agent_id`, `host`, `scanned_at`,
`services`, `sources`, el snapshot enriquecido de `findings` (KEV, EPSS,
prioridad, exposición y explicación) y `triage` con los estados locales. Exige
`SKAD_SERVER_URL`, `SKAD_API_KEY` y host explícito (`--host` o `SKAD_HOST`,
nunca cae al hostname). Devuelve código 0 solo si el servidor responde 200; con
`--json` stdout queda solo con el JSON del inventario y los avisos/resultado
del push van a stderr.

```bash
SKAD_SERVER_URL=http://127.0.0.1:8080 SKAD_API_KEY=skad_agent_... \
  skad inventory --json --push --host ci-web-01 > scan.json
```

El cliente HTTP usa timeout de 10 s, sin reintentos, y reporta status y mensaje
del servidor ante 401/403/409/413/5xx. El token del agente se emite con
`skad-server agent-token issue --host <host>` y se guarda solo como hash en el
servidor. El `agent_id` del JSON es el UUID v4 persistente de la base SQLite
local; no clones esa base entre máquinas.

## Historial y diff

Cada corrida de `inventory` o de la TUI guarda el escaneo en SQLite
(`~/.local/share/skad/scans.db`, o `$XDG_DATA_HOME/...` si está definido; en una
instalación migrada puede seguir en `~/.local/share/api-noticias-y-cves/scans.db`).
El flag `--db` cambia el archivo. El binario usa un driver SQLite sin
CGO y no necesita Postgres; si el historial no se puede escribir, la demo sigue
funcionando y muestra un aviso.

`inventory --json` agrega `changes`, el diff contra el escaneo anterior, con
`has_previous`, `previous_scan_id`, `previous_scanned_at`, `new`, `resolved` y
`changed`. El primer escaneo devuelve `{"has_previous":false,"message":"sin
escaneo anterior"}` en vez de marcar todo como nuevo. Un hallazgo se marca
`cambiado` cuando cambia su severidad, su prioridad o su marca de explotación.
La TUI muestra ese diff con `n`.

## Evidencia auditable y brief

Cada escaneo local guarda observaciones y evaluaciones versionadas con hash
encadenado, y `skad brief` emite un brief autocontenido por evaluación en
`no cumple` o `sin datos`. Ver [auditoria.md](auditoria.md) para uso, modelo de
integridad, límites y alcance del catálogo curado.
