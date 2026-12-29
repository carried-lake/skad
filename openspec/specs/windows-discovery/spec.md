# windows-discovery Specification

## Purpose

Descubrir de forma nativa los servicios, el software instalado y los puertos TCP
de una máquina Windows, resolver sus productos curados y alimentar el mismo
inventario, prioridad e historial que usa el escáner en Linux.

## Requirements

### Requirement: Descubrimiento de servicios Windows

El sistema SHALL enumerar los servicios Win32 en ejecución mediante el Service
Control Manager, con nombre, estado, ruta del ejecutable y PID. SHALL excluir
drivers y servicios detenidos, y SHALL resolver el producto por nombre de
servicio o por el ejecutable. Una enumeración denegada SHALL degradar con aviso
sin abortar el inventario.

#### Scenario: Servicio en ejecución mapeado

- **WHEN** el servicio `sshd` ejecuta `C:\Program Files\OpenSSH\sshd.exe` y el mapping declara ese servicio o ejecutable
- **THEN** aparece como servicio Windows mapeado al producto `openssh`
- **AND** muestra la versión resuelta del software instalado

#### Scenario: Servicio sin mapping

- **WHEN** un servicio en ejecución no coincide por nombre ni ejecutable
- **THEN** se reporta como no mapeado, sin CPE y con conteos `—`

#### Scenario: Drivers y servicios detenidos

- **WHEN** la enumeración incluye un driver de kernel o un servicio detenido
- **THEN** no aparece en la lista de servicios del inventario

#### Scenario: SCM sin permiso

- **WHEN** el usuario no puede enumerar el SCM
- **THEN** el inventario continúa con software y puertos si están disponibles
- **AND** agrega un aviso que nombra el permiso faltante

### Requirement: Software instalada desde el registro

El sistema SHALL leer las claves de desinstalación de `HKLM` de 64 y 32 bits y
de `HKCU`, y SHALL usar `DisplayName`, `DisplayVersion`, `Publisher` e
`InstallLocation` para resolver la versión y el producto de un servicio. SHALL
deduplicar por nombre y versión y SHALL excluir componentes del sistema y
actualizaciones.

#### Scenario: Versión resuelta por ruta instalada

- **WHEN** el ejecutable de un servicio está dentro del `InstallLocation` de un programa del registro
- **THEN** el servicio usa la `DisplayVersion` de ese programa como versión

#### Scenario: Aplicación de 32 bits

- **WHEN** el programa está registrado en `WOW6432Node`
- **THEN** se lee igual que una aplicación de 64 bits

#### Scenario: Componente del sistema o actualización

- **WHEN** una entrada tiene `SystemComponent=1`, `ParentKeyName` o nombre de KB
- **THEN** no se presenta como software instalado del inventario

#### Scenario: Clave sin permiso

- **WHEN** una clave del registro no se puede leer
- **THEN** se omite con un aviso y el resto de las claves se conserva

### Requirement: Puertos TCP y propietario

El sistema SHALL listar los sockets TCP en escucha IPv4 e IPv6 con puerto,
dirección y PID dueño, SHALL asignar ámbito `loopback`, `red` o `todas` con la
misma regla que Linux y SHALL asociar cada puerto al servicio cuyo PID
coincida. Un puerto sin servicio SHALL quedar como `tcp/<puerto>`.

#### Scenario: Ámbito de escucha

- **WHEN** un socket escucha en `0.0.0.0:445`, `127.0.0.1:5432` o en una IP de LAN
- **THEN** su ámbito es `todas`, `loopback` o `red`, respectivamente

#### Scenario: Mismo puerto en dos ámbitos

- **WHEN** un puerto escucha en loopback y en todas las interfaces
- **THEN** se reporta una sola vez con ámbito `todas`

#### Scenario: Puerto con dueño conocido

- **WHEN** el PID del socket coincide con un servicio Windows
- **THEN** el puerto se asocia a ese servicio

#### Scenario: Puerto sin servicio

- **WHEN** el PID no corresponde a un servicio enumerado
- **THEN** el socket queda como `tcp/<puerto>` y no se inventa un producto

### Requirement: Producto del sistema operativo y exposición

El sistema SHALL agregar un servicio host `windows` con nombre de producto,
versión de display, build completo (`CurrentBuildNumber` más `UBR`),
arquitectura, producto curado y CPE. SHALL considerarlo expuesto cuando exista
al menos un puerto en ámbito `red` o `todas`.

#### Scenario: Windows 11 24H2

- **WHEN** el registro reporta `Windows 11` con display `24H2` y build `26100.9974`
- **THEN** el inventario incluye el host `windows` con esa versión y su CPE

#### Scenario: Host expuesto

- **WHEN** el host tiene al menos un puerto en `todas` o `red`
- **THEN** el producto `windows` queda marcado como expuesto con el puerto más amplio como evidencia

#### Scenario: Host solo loopback

- **WHEN** todos los puertos escuchan en loopback
- **THEN** el producto `windows` no se marca como expuesto

#### Scenario: Edición no reconocida

- **WHEN** el nombre de producto o la versión de display no se pueden derivar a una línea MSRC
- **THEN** se agrega un aviso y no se inventan conteos de CVEs

### Requirement: Mapping y CPE de Windows

El mapping curado SHALL aceptar listas de servicios, ejecutables y software de
Windows además de las listas existentes, SHALL resolver en orden servicio,
ejecutable y software, y SHALL exponer el CPE del producto. Un producto sin CPE
SHALL NOT exponer ese campo.

#### Scenario: Servicio OpenSSH

- **WHEN** el mapping declara el servicio o ejecutable de OpenSSH for Windows
- **THEN** el servicio resuelve el producto `openssh` y su CPE

#### Scenario: Alias de software

- **WHEN** un programa del registro coincide con un alias de software del mapping
- **THEN** el servicio asociado usa ese producto y su CPE

#### Scenario: Producto sin CPE

- **WHEN** el producto resuelto no declara CPE en el mapping
- **THEN** el servicio se muestra mapeado pero sin campo `cpe`

### Requirement: Demo determinista de Windows

Con `--fixtures --distro=windows`, el sistema SHALL usar el host sintético
`demo/windows-fixtures.json` y el catálogo MSRC de `demo/msrc-fixtures.json`,
SHALL producir el mismo inventario y JSON en cualquier sistema operativo y
SHALL NOT ejecutar comandos del host ni acceder a la red. Un descubrimiento
Windows real en un sistema que no es Windows SHALL fallar con un error
accionable salvo que se pidan fixtures.

#### Scenario: Demo Windows en Linux

- **WHEN** se ejecuta `inventory --fixtures --distro=windows --json` en Linux
- **THEN** la salida es el inventario Windows de fixtures con `distro=windows`
- **AND** el origen es `fixtures`

#### Scenario: Windows real fuera de Windows

- **WHEN** se ejecuta `--distro=windows` sin fixtures en Linux
- **THEN** el comando falla con un error que explica que el descubrimiento nativo requiere Windows

#### Scenario: Fixtures sin familia Windows

- **WHEN** se ejecuta `--fixtures` con `--distro=auto` en Linux
- **THEN** se conserva el host Debian de fixtures

### Requirement: Degradación y límites de cobertura

El sistema SHALL declarar como “sin datos” el software sin fuente de CVEs, SHALL
marcar las revisiones incompletas por permisos en vez de presentarlas sin
hallazgos y SHALL NOT reportar cero CVEs cuando no hay fuente disponible. Los
servicios, el software y los puertos SHALL funcionar sin privilegios de
administrador; solo las revisiones que lo requieran SHALL declararlo.

#### Scenario: Software de terceros sin fuente

- **WHEN** un servicio se mapea a un producto no-Microsoft o a una aplicación Microsoft sin build fijo numérico
- **THEN** sus conteos quedan en `—` y se agrega un aviso de fuente no disponible

#### Scenario: Ejecución sin administrador

- **WHEN** el escáner corre como usuario estándar
- **THEN** descubre servicios, software y puertos que el sistema permita leer
- **AND** la revisión de SSH sin uso queda incompleta si no puede leer el registro de seguridad

#### Scenario: Versión de Windows no soportada

- **WHEN** la versión de Windows no corresponde a una línea soportada por MSRC
- **THEN** el inventario conserva servicios y puertos con un aviso
- **AND** no muestra cero CVEs como si el host estuviera evaluado

### Requirement: Nombre de Windows 11 derivado del build

El sistema SHALL reemplazar el nombre legado `Windows 10` del registro por
`Windows 11` cuando el build sea `>= 22000`, y SHALL usar ese nombre en
`os_name`, el host y la línea de producto MSRC.

#### Scenario: Windows 11 25H2 con nombre legado en el registro

- **WHEN** el registro reporta `ProductName=Windows 10 Pro`, `DisplayVersion=25H2` y build `26200.8037`
- **THEN** el inventario reporta `os_name=Windows 11 Pro` y versión `25H2`
- **AND** el host `windows` y la línea MSRC usan Windows 11

#### Scenario: Windows 10 real conserva su nombre

- **WHEN** el registro reporta `ProductName=Windows 10 Pro` con build `19045.3803`
- **THEN** el inventario conserva `os_name=Windows 10 Pro`

### Requirement: Datos nativos Windows disponibles para el contrato

El sistema SHALL conservar, para el inventario Windows, el host, los servicios
Win32 con PID, el software del registro y los listeners con su ámbito, además
del inventario curado que ya devuelve.

#### Scenario: Inventario conserva datos crudos con PID y software

- **WHEN** se descubre un host Windows con servicios, software y listeners
- **THEN** el inventario dispone del servicio Win32 con su PID y del software con su versión
- **AND** cada listener tiene ámbito `loopback`, `red` o `todas`
