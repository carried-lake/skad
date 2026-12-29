# local-inventory Specification

## Purpose

Descubre los servicios y contenedores de la máquina local, resuelve su producto
curado y cruza sus versiones contra un catálogo de CVEs para producir un
inventario verificable por CLI y JSON.

## Requirements

### Requirement: Descubre servicios locales

El sistema SHALL descubrir los servicios systemd en ejecución, los contenedores
activos y los sockets TCP a la escucha de la máquina local, con dirección y
puerto, y SHALL asociar cada puerto al servicio que lo publica cuando el mapping
lo declare. Cada puerto SHALL llevar un ámbito: `loopback` (`127.0.0.0/8`,
`::1`), `red` (una IP concreta no loopback) o `todas` (`0.0.0.0`, `::`, `*`).
Si un puerto escucha en más de un ámbito, SHALL reportarse el más amplio.

#### Scenario: Descubrimiento con systemd y contenedores

- **WHEN** se ejecuta el inventario en una máquina con unidades systemd y contenedores activos
- **THEN** el resultado incluye las unidades no internas, los contenedores y los puertos mapeados
- **AND** los servicios internos como `systemd-*`, `dbus` o `polkit` no aparecen en la lista "todas"

#### Scenario: Comando de descubrimiento sin salida

- **WHEN** un comando externo falla pero devuelve salida parcial
- **THEN** el descubrimiento conserva la salida disponible y continúa con el resto de las fuentes

#### Scenario: Puerto en todas las interfaces

- **WHEN** `ss -ltnH` muestra `0.0.0.0:23`, `[::]:22` o `*:80`
- **THEN** ese puerto queda con ámbito `todas`

#### Scenario: Puerto solo local

- **WHEN** `ss -ltnH` muestra `127.0.0.1:5432` o `[::1]:631`
- **THEN** ese puerto queda con ámbito `loopback`

#### Scenario: Mismo puerto en dos ámbitos

- **WHEN** un puerto escucha en `127.0.0.1` y en `0.0.0.0`
- **THEN** se reporta una sola vez con ámbito `todas`

### Requirement: Resuelve el producto curado

El sistema SHALL mapear cada servicio a un producto del catálogo usando la
unidad, el `ExecStart`, el paquete de la distribución (`dpkg` en Debian,
`pacman` en Arch), el repositorio de la imagen o el nombre de la unidad como
respaldo. Cuando el mapping declare un CPE para el producto, el servicio SHALL
exponer `vendor` y `product` NVD normalizados. Un servicio sin coincidencia
SHALL marcarse como no mapeado y no recibirá CPE.

#### Scenario: Unidad systemd con paquete Debian

- **WHEN** una unidad ejecuta un binario propiedad de un paquete del mapping
- **THEN** el servicio queda asociado al producto curado y muestra su versión instalada

#### Scenario: Contenedor por repositorio de imagen

- **WHEN** un contenedor usa una imagen cuyo repositorio está en el mapping
- **THEN** el servicio se asocia al producto correspondiente y conserva imagen y tag

#### Scenario: Producto con CPE curado

- **WHEN** el mapping declara `cpe={vendor:"apache", product:"http_server"}`
  para el producto de un servicio
- **THEN** el servicio expone ese CPE en el inventario

#### Scenario: Servicio sin coincidencia

- **WHEN** ni la unidad, ni el binario, ni la imagen pertenecen al mapping
- **THEN** el servicio se reporta como no mapeado y no recibe conteos de catálogo
- **AND** no expone CPE

### Requirement: Resolución del mapping curado

El mapping SHALL resolverse en este orden: ruta de `--mapping`, archivo por
defecto `demo/mapping.json` y mapping embebido en el binario. Una ruta explícita
que falle SHALL propagar el error y SHALL NOT usar el respaldo. El mapping
embebido SHALL ser una copia del archivo por defecto y un test SHALL verificar
que ambos coinciden.

#### Scenario: Binario instalado fuera del repo

- **WHEN** se ejecuta `skad inventory --fixtures --json` desde un directorio sin
  `demo/mapping.json`
- **THEN** el inventario se resuelve con el mapping embebido
- **AND** los productos mapeados y sus conteos coinciden con los del repo

#### Scenario: Ruta explícita inválida

- **WHEN** se ejecuta `inventory --mapping=/ruta/inexistente.json`
- **THEN** el comando falla con el error del archivo
- **AND** no se usa el mapping embebido

#### Scenario: Archivo por defecto disponible

- **WHEN** existe `demo/mapping.json` en el directorio actual
- **THEN** se usa ese archivo antes que la copia embebida

### Requirement: Cruza contra el catálogo de CVEs

El sistema SHALL obtener las CVEs de cada servicio desde la detección nativa por
versión exacta (`vuln-detection`) y SHALL calcular por producto cuántas CVEs
afectan a la versión instalada. Cada fuente de detección usada SHALL registrarse
con su nombre y fecha (`osv`, `arch-asa` o `msrc`). Los metadatos de cada CVE
SHALL resolverse por la cadena de fuentes, registrando aparte la procedencia de
severidad, CVSS y CPE sin alterar la fuente de detección. El catálogo JSON curado
SHALL seguir disponible como respaldo offline en Debian, como demo con
`--fixtures` y como `--catalog` explícito; SHALL NOT usarse implícitamente como
catálogo de un host Arch ni de un contenedor RPM/Oracle Linux.

#### Scenario: Producto con CVEs revisadas

- **WHEN** un servicio tiene paquetes con CVEs según la fuente nativa
- **THEN** el inventario muestra cuántas afectan y la fecha de la fuente usada

#### Scenario: Producto sin catálogo

- **WHEN** no hay fuente nativa ni catálogo para el producto de un servicio
- **THEN** el sistema muestra "sin datos" o `—`, nunca un `0` que sugiera
  seguridad

#### Scenario: Catálogo sin CVEs para el producto

- **WHEN** la fuente nativa corrió y no encontró CVEs para ese producto
- **THEN** el inventario reporta cero CVEs y la fecha de la fuente, sin inventar
  datos

#### Scenario: Metadatos de CVE enriquecidos

- **WHEN** OSV detecta una CVE y CIRCL o NVD aportan severidad, CVSS o CPE
- **THEN** el hallazgo muestra esos metadatos con su fuente
- **AND** la fuente de detección sigue siendo `osv`

#### Scenario: Contenedor de familia soportada

- **WHEN** un contenedor activo declara Debian, Ubuntu o Arch y tiene un paquete
  del mapping
- **THEN** el inventario muestra los conteos de su fuente nativa y la fecha
  usada

#### Scenario: Contenedor de familia no soportada

- **WHEN** un contenedor activo declara una familia sin fuente nativa, como
  Oracle Linux
- **THEN** el contenedor muestra `—` y un aviso
- **AND** no se usa el catálogo Debian como sustituto

### Requirement: Carga el catálogo desde JSON o Postgres

El sistema SHALL poder cargar el catálogo desde un archivo JSON o desde
Postgres, y `cmd/server` SHALL preferir Postgres cuando haya `DATABASE_URL`,
degradando al JSON con un aviso si la base no responde. El binario `cmd/tui`
SHALL funcionar sin Postgres: SHALL guardar escaneos y cachés en SQLite local y
SHALL usar el catálogo JSON como respaldo offline en Debian, con `--fixtures`
o con `--catalog` explícito. `cmd/tui` SHALL NOT importar el driver de Postgres.

#### Scenario: Base de datos disponible

- **WHEN** `cmd/server` corre con `DATABASE_URL` y la tabla del catálogo responde
- **THEN** usa el origen `postgres` y su snapshot

#### Scenario: Base de datos caída

- **WHEN** `cmd/server` tiene `DATABASE_URL` pero Postgres no responde
- **THEN** usa el catálogo JSON y expone un aviso de degradación

#### Scenario: Ejecución sin base de datos

- **WHEN** se ejecuta `cmd/tui` en una máquina sin Postgres ni `DATABASE_URL`
- **THEN** el inventario funciona y guarda su estado en el archivo SQLite local

#### Scenario: Dependencias del binario

- **WHEN** se ejecuta `go list -deps ./cmd/tui`
- **THEN** la salida no incluye `github.com/jackc/pgx`

### Requirement: Demo determinista con fixtures

Con `--fixtures`, el inventario SHALL ser determinista y SHALL elegir el host
sintético según la familia: `demo/host-fixtures.json` para Debian y
`demo/windows-fixtures.json` para Windows, cada uno con su catálogo de
fixtures. SHALL NOT ejecutar comandos de descubrimiento del host ni hacer
llamadas de red. En Linux, `--fixtures` sin `--distro=windows` conserva el host
Debian. La revisión de exposición con `--fixtures` o `--demo` SHALL usar solo
datos de ejemplo o fuentes desactivadas: SHALL NOT leer `authorized_keys`,
`lastlog`, `lastlog2`, `wtmp` ni otros archivos del host real, y SHALL NOT
emitir avisos de permisos de archivos reales.

#### Scenario: Ejecución con fixtures

- **WHEN** se pasa `--fixtures`
- **THEN** el sistema usa exclusivamente el host y los fixtures Debian de `demo/`
- **AND** no ejecuta comandos de descubrimiento del host ni hace llamadas de red

#### Scenario: Ejecución con fixtures Windows

- **WHEN** se pasa `--fixtures --distro=windows`
- **THEN** el sistema usa exclusivamente `demo/windows-fixtures.json` y `demo/msrc-fixtures.json`
- **AND** no ejecuta comandos del host ni hace llamadas de red

#### Scenario: Fixtures deterministas entre sistemas

- **WHEN** se ejecuta la misma demo Windows en Linux, macOS o Windows
- **THEN** el inventario y el JSON son equivalentes
- **AND** la salida se marca con origen `fixtures`

#### Scenario: La demo no lee archivos reales del host

- **WHEN** se ejecuta `skad --demo` o con `--fixtures` en un host donde el usuario no puede leer `/root/.ssh/authorized_keys`
- **THEN** no se lee ese archivo ni `lastlog`, `lastlog2` o `wtmp` reales
- **AND** no aparece un aviso de permiso denegado del host real

#### Scenario: Exposición derivada de fixtures

- **WHEN** el fixture contiene un socket Telnet en `0.0.0.0:23` y servicios en todas las interfaces
- **THEN** los hallazgos de exposición se derivan solo del inventario de fixtures
- **AND** la salida es igual en distintas máquinas y usuarios

### Requirement: Expone el inventario por CLI

El sistema SHALL ofrecer `inventory` en `cmd/tui` con salida de texto y
`--json`, sin exigir `DATABASE_URL`, con rutas configurables por `--mapping` y
`--catalog`. El JSON SHALL conservar los campos actuales y agregar puertos,
exposición, prioridad, alertas CSIRT, familia/backend, metadatos de SO y los
datos de contrato del escaneo: versión, host y fecha. Cada servicio mapeado
SHALL incluir su CPE.

#### Scenario: Inventario JSON

- **WHEN** se ejecuta `inventory --fixtures --json`
- **THEN** la salida es un JSON con snapshot, servicios y totales
- **AND** cada servicio incluye nombre, tipo, versión, producto, puertos, CVEs y revisadas
- **AND** cada puerto incluye su ámbito y cada hallazgo su prioridad
- **AND** el nivel superior incluye `distro`, `package_backend` y `package_source`

#### Scenario: Metadatos de SO en el JSON

- **WHEN** se ejecuta `inventory --fixtures --json` o `inventory --fixtures --distro=windows --json`
- **THEN** el nivel superior incluye `os_name` y `os_version` deterministas del fixture
- **AND** en Windows incluye además `os_build` y `os_architecture`
- **AND** un host sin datos de SO no inventa nombre ni versión

#### Scenario: Contrato de escaneo

- **WHEN** se ejecuta `inventory --json`
- **THEN** el nivel superior incluye `contract_version`, `host` y `scanned_at`
- **AND** `scanned_at` es una fecha RFC 3339 en UTC
- **AND** cada servicio mapeado incluye `cpe` con `vendor` y `product`

#### Scenario: Servicio sin CPE

- **WHEN** un servicio no tiene producto curado o su producto no declara CPE
- **THEN** el servicio no incluye el campo `cpe`
- **AND** el resto del JSON no cambia

#### Scenario: Host por defecto y override

- **WHEN** se ejecuta `inventory --json` sin `--host`
- **THEN** `host` es el hostname de la máquina
- **AND** con `--host=ci-web-01` el JSON usa ese valor
- **AND** un `--host` inválido impide la ejecución

#### Scenario: CVE alertada en Chile

- **WHEN** una CVE del inventario aparece en una alerta del CSIRT
- **THEN** su entrada incluye el código, título, fecha y URL de la alerta
- **AND** la fuente `csirt` aparece con la fecha de la consulta usada

#### Scenario: Inventario sin base de datos

- **WHEN** se ejecuta `inventory` sin `DATABASE_URL`
- **THEN** el comando termina correctamente

### Requirement: Declara los límites de la demo

El sistema SHALL declarar la fecha de cada fuente (`osv`, `arch-asa`, `msrc`,
`circl`, `euvd`, `nvd`, KEV, EPSS y CSIRT), SHALL decir "escucha en todas las
interfaces" en vez de "expuesto a internet" y SHALL dejar claro que cero CVEs
detectadas no significa que el servicio sea seguro. SHALL NOT presentar la
ausencia de una fuente como ausencia de CVEs.

#### Scenario: Lectura de un conteo cero

- **WHEN** un producto muestra cero CVEs
- **THEN** la interfaz explica que no se detectaron CVEs con la fuente de la
  fecha indicada y no que el servicio sea seguro

#### Scenario: Fuente desactualizada

- **WHEN** la fuente nativa, KEV, EPSS o CSIRT tiene más de un día
- **THEN** la interfaz muestra su fecha junto al resultado y, si se usó el
  caché, lo indica

#### Scenario: Metadatos degradados

- **WHEN** CIRCL, NVD y EUVD no responden y no hay caché de metadatos
- **THEN** el inventario conserva servicios, versiones, CVEs detectadas y puertos
- **AND** indica que severidad y CVSS no están disponibles, nombrando las fuentes

#### Scenario: CSIRT no disponible

- **WHEN** las alertas del CSIRT no se pudieron cargar ni hay caché
- **THEN** el inventario informa que la fuente no está disponible y no presenta
  la ausencia de marcas como "sin alertas"

#### Scenario: Contenedor sin catálogo

- **WHEN** un contenedor mapeado no tiene producto en la detección
- **THEN** el inventario muestra `—` y "sin datos", sin inferir que está libre de
  CVEs

#### Scenario: Fuente nativa no disponible

- **WHEN** OSV o el tracker de Arch no responden y no hay caché
- **THEN** el inventario conserva servicios, versiones y puertos
- **AND** los conteos quedan en `—` con un warning que nombra la fuente

### Requirement: Identidad de agente en el inventario JSON

El JSON de `inventory --json` SHALL declarar `contract_version=2` e incluir un
`agent_id` persistente del agente además de `host` y `scanned_at`. El mismo
agente sobre la misma base local SHALL conservar el `agent_id` entre corridas y
una base local distinta SHALL generar un `agent_id` diferente.

#### Scenario: Inventario con contrato v2

- **WHEN** se ejecuta `inventory --fixtures --json`
- **THEN** el nivel superior incluye `contract_version=2` y `agent_id`
- **AND** `agent_id` es un UUID v4 válido
- **AND** el resto del contrato de inventario y servicios se conserva

#### Scenario: Identidad estable

- **WHEN** se ejecuta `inventory --json` dos veces con el mismo `--db`
- **THEN** ambos JSON devuelven el mismo `agent_id`

#### Scenario: Base local distinta

- **WHEN** se ejecuta `inventory --json` con dos archivos `--db` distintos
- **THEN** cada JSON devuelve un `agent_id` distinto

### Requirement: Bloque Windows en el inventario JSON

Cuando `distro=windows`, `inventory --json` SHALL incluir un objeto `windows`
con `host`, `services` Win32 en ejecución (nombre, display, estado, ejecutable y
`pid`), `software` del registro (nombre, versión, editor y ubicación) y
`listeners` (puerto, dirección, ámbito y `pid`). SHALL conservar
`contract_version=2` y los campos existentes, y SHALL omitir el bloque fuera de
Windows.

#### Scenario: JSON Windows con servicios, software y listeners

- **WHEN** se ejecuta `inventory --fixtures --distro=windows --json`
- **THEN** el JSON conserva `contract_version=2` y `services` curado
- **AND** `windows.host` incluye build y arquitectura
- **AND** `windows.services` incluye `sshd` con `pid`
- **AND** `windows.software` incluye `OpenSSH for Windows`
- **AND** `windows.listeners` incluye el puerto con ámbito `todas`

#### Scenario: JSON no Windows sin bloque windows

- **WHEN** se ejecuta `inventory --fixtures --json` en Linux
- **THEN** el JSON no incluye el campo `windows`

#### Scenario: Bloque Windows sin datos inventados

- **WHEN** el colector Windows no puede leer servicios, software o listeners
- **THEN** el bloque conserva los datos disponibles y los warnings del inventario
- **AND** no completa colecciones con entradas inventadas
