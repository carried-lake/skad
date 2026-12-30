# panel-machines Specification

## Purpose

Vistas server-rendered del panel centradas en las máquinas escaneadas: listado
de hosts reportados y detalle de una sola máquina con su sistema operativo,
tecnologías detectadas, frescura del escaneo y CVEs acotadas a ese host.

## Requirements

### Requirement: Listado de máquinas escaneadas

`GET /maquinas` SHALL mostrar una fila por cada host con al menos un escaneo
aceptado, usando el último escaneo de cada host. Cada fila SHALL mostrar host,
resumen de SO, último escaneo, conteo de servicios mapeados/sin mapear y CVEs
de esa máquina, y SHALL enlazar a su detalle. El orden SHALL ser escaneo más
reciente primero y host ascendente como desempate.

#### Scenario: Lista con dos hosts

- **WHEN** existen escaneos aceptados de `ci-web-01` y `ci-db-01`
- **THEN** `/maquinas` muestra una fila por host con su SO, último escaneo y conteos
- **AND** cada fila enlaza a `/maquinas/{host}`

#### Scenario: Un host con historial

- **WHEN** `ci-web-01` tiene dos escaneos aceptados en fechas distintas
- **THEN** el listado muestra una sola fila para `ci-web-01`
- **AND** los datos corresponden al escaneo más reciente

#### Scenario: Hosts ordenados por frescura

- **WHEN** `ci-db-01` se escaneó después que `ci-web-01`
- **THEN** `ci-db-01` aparece antes que `ci-web-01`

#### Scenario: Sin máquinas escaneadas

- **WHEN** no hay escaneos aceptados
- **THEN** `/maquinas` responde 200 con un estado vacío que explica cómo enviar un escaneo
- **AND** no muestra una tabla vacía ni enlaces a hosts inexistentes

### Requirement: CVEs acotadas por máquina

El listado y el detalle SHALL contar y listar solo las CVEs que coinciden con
entradas activas de watchlist de origen `scan` de ese host. Las entradas
manuales y las entradas de otros hosts SHALL NOT sumar en los conteos ni en la
tabla de una máquina.

#### Scenario: Solo CVEs del host

- **WHEN** `ci-web-01` tiene una entrada `scan` que coincide con `CVE-2026-1` y una entrada manual que coincide con `CVE-2026-2`
- **THEN** los conteos de `ci-web-01` incluyen solo `CVE-2026-1`
- **AND** la tabla de la máquina no muestra `CVE-2026-2`

#### Scenario: Otro host no contamina

- **WHEN** `ci-db-01` tiene una entrada `scan` que coincide con `CVE-2026-3`
- **THEN** los conteos y la tabla de `ci-web-01` no incluyen `CVE-2026-3`
- **AND** los conteos y la tabla de `ci-db-01` sí lo incluyen

### Requirement: Detalle de una sola máquina

`GET /maquinas/{host}` SHALL renderizar una página dedicada a esa máquina, con
el host como titular principal y un enlace para volver a `/maquinas`. El host
SHALL normalizarse a minúsculas y validarse con el mismo patrón que la ingesta;
un host inválido o sin escaneos SHALL responder 404 con una página en español y
enlace a `/maquinas`, sin consultar matches de otros hosts.

#### Scenario: Detalle de host existente

- **WHEN** se pide `GET /maquinas/ci-web-01` con sesión válida
- **THEN** la página muestra `ci-web-01` como titular
- **AND** incluye enlace `← Volver a máquinas` apuntando a `/maquinas`

#### Scenario: Host equivalente en mayúsculas

- **WHEN** se pide `GET /maquinas/CI-WEB-01` con sesión válida
- **THEN** la página muestra la máquina `ci-web-01`

#### Scenario: Host inexistente

- **WHEN** se pide `GET /maquinas/no-existe` con sesión válida
- **THEN** la respuesta es 404 con un mensaje en español
- **AND** ofrece un enlace a `/maquinas`

#### Scenario: Host con caracteres inválidos

- **WHEN** se pide `GET /maquinas/ci%2Fweb` o un host que no cumple `[a-z0-9._-]`
- **THEN** la respuesta es 404 sin consultar el store

### Requirement: Sistema operativo de la máquina

El detalle SHALL mostrar el sistema operativo del último escaneo con su nombre y
versión, y la familia/backend de paquetes cuando estén informados. Si el
escaneo no trae metadatos de SO, SHALL mostrar `SO no informado` sin inventar
datos y mantener visibles tecnologías y CVEs.

#### Scenario: SO informado

- **WHEN** el último escaneo de `ci-web-01` informa `distro=debian`, `os_name=Ubuntu`, `os_version=24.04` y `package_backend=dpkg`
- **THEN** el detalle muestra `Ubuntu 24.04`
- **AND** muestra la familia/backend `debian/dpkg`

#### Scenario: SO ausente en un escaneo antiguo

- **WHEN** el último escaneo de `ci-web-01` no tiene campos de SO
- **THEN** el detalle muestra `SO no informado`
- **AND** las tecnologías y CVEs de la máquina siguen visibles

#### Scenario: Escaneo nuevo actualiza el SO

- **WHEN** un host tiene un escaneo anterior con SO Debian y uno nuevo con SO Windows
- **THEN** el detalle muestra solo los datos del escaneo más reciente

### Requirement: Tecnologías de la máquina

El detalle SHALL listar todos los servicios del último escaneo del host con
nombre, tipo, versión, producto y CPE cuando existan. Los servicios con CPE
SHALL mostrarse como mapeados y los servicios sin CPE como `Sin mapear`, sin
ocultarlos; la ausencia de versión o producto SHALL mostrarse como `—`.

#### Scenario: Tecnologías mapeadas y sin mapear

- **WHEN** el último escaneo incluye `apache2` con CPE `apache/http_server` y `cron` sin CPE
- **THEN** la tabla de tecnologías muestra ambas filas
- **AND** `apache2` muestra su versión y CPE
- **AND** `cron` se muestra como `Sin mapear`

#### Scenario: Escaneo sin servicios

- **WHEN** el último escaneo de la máquina no tiene servicios
- **THEN** la página muestra un estado vacío para las tecnologías
- **AND** conserva la identidad del host y su SO

#### Scenario: Nota de cruce por producto

- **WHEN** se muestra la tabla de tecnologías
- **THEN** la página aclara que el cruce de CVEs es por producto/CPE y no compara la versión instalada

### Requirement: Frescura del último escaneo

El detalle SHALL mostrar la fecha del último escaneo en la zona horaria del
panel, hace cuánto fue, los servicios mapeados/sin mapear y la fecha de cada
fuente informada. Si el escaneo no informa fuentes, SHALL decirlo sin inventar
fechas.

#### Scenario: Escaneo con fuentes

- **WHEN** el último escaneo de `ci-web-01` ocurrió hace 2 horas con 7 servicios mapeados y 3 sin mapear
- **THEN** el detalle muestra hace cuánto fue el escaneo, los conteos y las fechas de sus fuentes

#### Scenario: Escaneo sin fuentes

- **WHEN** el último escaneo no tiene fuentes asociadas
- **THEN** el detalle muestra `Sin fuentes informadas`
- **AND** no muestra fechas inventadas

### Requirement: CVEs de la máquina con paginación

El detalle SHALL mostrar una tabla de CVEs que afectan solo a esa máquina,
ordenada por severidad descendente, fecha descendente con nulos al final y
`cve_id` ascendente, con páginas de hasta 25 filas, contador
`Mostrando N de M` y enlaces `Anterior`/`Siguiente` que preserven el host y el
cursor. Cada CVE SHALL enlazar a su detalle con `return_to` de vuelta a la
máquina. Si no hay CVEs, SHALL mostrar un estado vacío.

#### Scenario: Tabla y enlace a la CVE

- **WHEN** una CVE coincide con una entrada `scan` de `ci-web-01`
- **THEN** la fila muestra la CVE y su enlace apunta a `/cves/{cve_id}` con `return_to` a `/maquinas/ci-web-01`

#### Scenario: Paginación de CVEs de la máquina

- **WHEN** la máquina tiene 30 CVEs que coinciden
- **THEN** la primera página muestra 25 filas y `Mostrando 25 de 30`
- **AND** `Siguiente` conserva el host y el cursor
- **AND** la segunda página no repite ni omite filas

#### Scenario: Máquina sin CVEs

- **WHEN** ninguna CVE coincide con las entradas `scan` del host
- **THEN** la página muestra un estado vacío en español
- **AND** conserva la tabla de tecnologías y la identidad de la máquina

### Requirement: Errores, navegación y accesibilidad de máquinas

Las vistas de máquinas SHALL seguir la protección de sesión del panel, la CSP
estricta de solo recursos propios y sin estilos inline, y `DESIGN.md`. La
cabecera SHALL ofrecer navegación a `Panel` y `Máquinas` con `aria-current` en
la sección activa; los errores de store SHALL responder 500 con banner
`role="alert"` y detalle técnico expandible solo con bind loopback (T13), y las
tablas SHALL tener `caption` accesible y `th scope`.

#### Scenario: Rutas de máquinas sin sesión

- **WHEN** se pide `GET /maquinas` o `GET /maquinas/ci-web-01` sin cookie
- **THEN** cada respuesta es 303 a `/login` con `return_to`
- **AND** no se consulta el store

#### Scenario: Error de base de datos en máquinas

- **WHEN** el store falla al cargar el listado o el detalle de una máquina
- **THEN** la respuesta es 500 con un banner en español con `role="alert"`
- **AND** con `SERVER_BIND` loopback el detalle técnico queda dentro de un
  elemento expandible
- **AND** con `SERVER_BIND` público el HTML no contiene el detalle crudo

#### Scenario: Estructura accesible sin JavaScript

- **WHEN** se pide `GET /maquinas/ci-web-01` con sesión válida
- **THEN** la página tiene un único `h1`, tablas con `caption` y `th scope`, y enlace de vuelta a `/maquinas`
- **AND** no contiene scripts inline ni atributos `style` inline
- **AND** solo admite como script externo `/static/panel-live.js`
- **AND** `Máquinas` es la sección activa en la cabecera
