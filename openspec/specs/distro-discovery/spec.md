# distro-discovery Specification

## Purpose
Descubrir paquetes, versiones y dueños en distribuciones basadas en Arch sin
perder el soporte Debian, sin mezclar el catálogo Debian con hosts Arch y con
una demo de fixtures determinista.

## Requirements

### Requirement: Detección de familia

El sistema SHALL detectar la familia antes de leer paquetes, en este orden:
override, plataforma de ejecución (`GOOS`), `/etc/os-release`
(`ID`/`ID_LIKE`) y probe de `dpkg-query`/`pacman`. Las familias soportadas
SHALL ser `debian`, `arch` y `windows`. Un host no reconocido SHALL quedar como
`unknown` sin abortar el inventario.

#### Scenario: Host Debian

- **WHEN** `/etc/os-release` tiene `ID=debian` o `ID_LIKE=debian`
- **THEN** la familia es `debian`
- **AND** el backend es `dpkg`

#### Scenario: Host basado en Arch

- **WHEN** `/etc/os-release` tiene `ID=cachyos` e `ID_LIKE=arch`
- **THEN** la familia es `arch`
- **AND** el backend es `pacman`

#### Scenario: Host Windows

- **WHEN** el binario se ejecuta con `GOOS=windows`
- **THEN** la familia es `windows`
- **AND** el backend de software es el registro de Windows

#### Scenario: Probe cuando os-release no alcanza

- **WHEN** `os-release` no declara una familia conocida
- **THEN** se prueba `dpkg-query --version` y luego `pacman --version`
- **AND** el primero que responde define la familia

#### Scenario: Familia desconocida

- **WHEN** `os-release` no coincide y ningún comando de paquetes responde
- **THEN** la familia es `unknown`
- **AND** el inventario sigue mostrando systemd, puertos y contenedores con un warning

### Requirement: Override de distribución

`--distro=auto|debian|arch|windows` y `DISTRO` SHALL permitir forzar la familia;
el flag SHALL ganar sobre la variable y `auto` SHALL ser el default. Un valor
inválido SHALL impedir el arranque con un mensaje que nombre el flag y la
variable.

#### Scenario: Override explícito

- **WHEN** se pasa `--distro=debian` en un host Arch
- **THEN** se usa el backend `dpkg`
- **AND** el origen de la selección queda como `override`

#### Scenario: Override Windows con fixtures

- **WHEN** se pasa `--distro=windows --fixtures` en cualquier sistema operativo
- **THEN** se usa el host Windows de fixtures y el catálogo MSRC de fixtures
- **AND** el origen de la selección queda como `fixtures`

#### Scenario: Valor inválido

- **WHEN** se pasa `--distro=fedora`
- **THEN** `inventory`, `skad` y `watch` no arrancan
- **AND** el error nombra `--distro` y `DISTRO` con los valores válidos

### Requirement: Lectura de paquetes Arch

El backend Arch SHALL leer los paquetes instalados con `pacman -Q`. Cada
paquete SHALL aportar nombre y versión; el nombre SHALL usarse también como
paquete fuente. Sin `dpkg-query` ni `pacman`, el inventario SHALL continuar sin
versiones con el warning `sin backend de paquetes (dpkg/pacman)`.

#### Scenario: Lista de paquetes Arch

- **WHEN** `pacman -Q` devuelve `apache 2.4.62-1` y `openssh 10.6p2-1.1`
- **THEN** hay dos paquetes con nombre, fuente y versión
- **AND** el paquete `apache` resuelve la fuente `apache`

#### Scenario: Formato de pacman inválido

- **WHEN** una línea de `pacman -Q` no tiene nombre y versión
- **THEN** el backend devuelve un error que nombra la línea
- **AND** no se inventan paquetes

#### Scenario: Backend ausente

- **WHEN** no existe ni `dpkg-query` ni `pacman`
- **THEN** el inventario continúa sin versiones
- **AND** agrega el warning `sin backend de paquetes (dpkg/pacman)`

### Requirement: Dueños de rutas Arch

El backend Arch SHALL resolver el dueño de las rutas de `ExecStart` con
`pacman -Qo` en una sola invocación. Si el comando sale con código distinto de
cero pero devuelve líneas válidas, SHALL usar esas líneas. Una ruta sin dueño
SHALL omitirse sin abortar.

#### Scenario: Dueño de una ruta Arch

- **WHEN** `pacman -Qo /usr/bin/httpd` devuelve
  `/usr/bin/httpd is owned by apache 2.4.62-1`
- **THEN** la ruta `/usr/bin/httpd` queda asociada al paquete `apache`

#### Scenario: Ruta sin dueño

- **WHEN** `pacman -Qo` no reconoce una de las rutas
- **THEN** esa ruta se omite
- **AND** las rutas reconocidas se conservan
- **AND** el inventario no aborta

#### Scenario: Exit distinto de cero con salida válida

- **WHEN** `pacman -Qo` devuelve líneas válidas y sale con código 1
- **THEN** el backend usa las líneas reconocidas
- **AND** no falla el descubrimiento completo

### Requirement: Resolución de productos Arch

El mapping SHALL reconocer paquetes y unidades Arch y resolverlos al producto
estable del catálogo (`apache`/`httpd` → `apache2`, `sshd` → `openssh`,
`smbd` → `samba`, `cupsd` → `cups`, `mariadbd` → `mariadb`, etc.). El orden de
resolución SHALL ser dueño del `ExecStart`, fuente del paquete y unidad.

#### Scenario: Apache en Arch

- **WHEN** la unidad `httpd.service` ejecuta `/usr/bin/httpd`, propiedad del paquete `apache`
- **THEN** el servicio queda asociado al producto `apache2`
- **AND** muestra la versión instalada de `apache`

#### Scenario: OpenSSH en Arch

- **WHEN** la unidad `sshd.service` ejecuta `/usr/bin/sshd`, propiedad de `openssh`
- **THEN** el servicio queda asociado al producto `openssh`

#### Scenario: Samba en Arch

- **WHEN** la unidad `smbd.service` ejecuta `/usr/bin/smbd`, propiedad de `samba`
- **THEN** el servicio queda asociado al producto `samba`

#### Scenario: Unidad Arch sin mapping

- **WHEN** una unidad Arch no coincide por paquete, fuente ni nombre
- **THEN** el servicio se reporta como no mapeado
- **AND** no recibe conteos de catálogo

### Requirement: Fuente de detección según familia

En un escaneo real (`--fixtures` apagado), el sistema SHALL usar OSV.dev en
Debian/Ubuntu y el Arch Linux Security Tracker en Arch. SHALL NOT ejecutar
Trivy. Windows SHALL usar MSRC. Un `--catalog` explícito SHALL respetarse en
cualquier familia y SHALL marcarse con origen `catalog`.

#### Scenario: Fuente nativa disponible

- **WHEN** OSV responde en Debian/Ubuntu o el tracker responde en Arch
- **THEN** los conteos y la fecha salen de esa fuente (`osv` o `arch-asa`)
- **AND** no se usa el catálogo JSON

#### Scenario: Catálogo explícito en Arch

- **WHEN** se pasa `--catalog /ruta/catalog.json` en Arch
- **THEN** se usa ese catálogo
- **AND** la salida lo marca con origen `catalog`

#### Scenario: Catálogo explícito en Windows

- **WHEN** se pasa `--catalog /ruta/catalog.json` en Windows
- **THEN** se usa ese catálogo
- **AND** la salida lo marca con origen `catalog`

### Requirement: Degradación por familia sin fuente nativa

Si la fuente de la familia falla y no hay caché, el sistema SHALL degradar con
un warning. En Debian SHALL usar el catálogo JSON de respaldo. En Arch, Windows
o familia desconocida SHALL NOT cargar el catálogo Debian implícitamente y los
conteos SHALL quedar en `—`/“sin datos”.

#### Scenario: Arch sin fuente nativa

- **WHEN** se ejecuta `inventory` en Arch sin red, sin caché del tracker y sin
  `--catalog`
- **THEN** los servicios muestran versión y producto
- **AND** los conteos quedan en `—`
- **AND** el warning explica que el tracker de Arch no está disponible y que el
  catálogo Debian no aplica

#### Scenario: Debian sin fuente nativa

- **WHEN** se ejecuta `inventory` en Debian sin OSV, sin caché y sin `--catalog`
- **THEN** se usa el catálogo JSON como respaldo
- **AND** se conserva el warning de degradación

#### Scenario: Windows sin MSRC

- **WHEN** se ejecuta `inventory` en Windows sin red y sin caché MSRC
- **THEN** los servicios muestran versión y producto
- **AND** los conteos quedan en `—`/“sin datos”
- **AND** el warning nombra MSRC y no carga el catálogo Debian

### Requirement: Release de la distribución para la fuente nativa

El sistema SHALL exponer la release de `/etc/os-release` necesaria para elegir
el ecosistema de la fuente nativa: `ID`, `VERSION_ID`, `VERSION_CODENAME` y
`UBUNTU_CODENAME` cuando existan. Debian/Ubuntu SHALL construir el ecosistema
`Debian:<VERSION_ID>` o `Ubuntu:<VERSION_ID>`. Una release desconocida SHALL
producir un warning y dejar los conteos en `—`, sin asumir un ecosistema.

#### Scenario: Debian con release

- **WHEN** `/etc/os-release` declara `ID=debian` y `VERSION_ID=13`
- **THEN** la fuente OSV usa el ecosistema `Debian:13`

#### Scenario: Ubuntu con release

- **WHEN** `/etc/os-release` declara `ID=ubuntu` y `VERSION_ID=24.04`
- **THEN** la fuente OSV usa el ecosistema `Ubuntu:24.04`

#### Scenario: Derivada de Ubuntu

- **WHEN** `/etc/os-release` declara `ID=linuxmint` y `UBUNTU_CODENAME=noble`
- **THEN** la fuente OSV usa el ecosistema de Ubuntu correspondiente
- **AND** el inventario conserva la familia `debian`

#### Scenario: Release desconocida

- **WHEN** `/etc/os-release` no permite construir un ecosistema soportado
- **THEN** la detección queda en `—` con un warning que nombra la release

#### Scenario: Arch

- **WHEN** la familia es `arch`
- **THEN** la release no se usa para OSV y la detección va al tracker de Arch

### Requirement: Observabilidad de la familia y backend

`inventory --json` SHALL agregar `distro`, `package_backend` y
`package_source` sin quitar ni renombrar campos existentes. La TUI SHALL
mostrar la familia y el backend usados, y SHALL distinguir los fixtures de un
escaneo real. En Windows, `package_backend` SHALL ser `registry` y
`package_source` SHALL ser `goos`, `override` o `fixtures`.

#### Scenario: JSON en Arch

- **WHEN** se ejecuta `inventory --json` en CachyOS con `pacman`
- **THEN** la salida incluye `"distro":"arch"`, `"package_backend":"pacman"` y
  `"package_source":"os-release"`

#### Scenario: JSON en Windows

- **WHEN** se ejecuta `inventory --json` en Windows
- **THEN** la salida incluye `"distro":"windows"`,
  `"package_backend":"registry"` y `"package_source":"goos"`

#### Scenario: JSON con fixtures

- **WHEN** se ejecuta `inventory --fixtures --json`
- **THEN** la salida incluye `"distro":"debian"`, `"package_backend":"dpkg"` y
  `"package_source":"fixtures"`

#### Scenario: JSON con fixtures Windows

- **WHEN** se ejecuta `inventory --fixtures --distro=windows --json`
- **THEN** la salida incluye `"distro":"windows"`,
  `"package_backend":"registry"` y `"package_source":"fixtures"`

#### Scenario: Cabecera de la TUI

- **WHEN** la TUI carga un inventario Arch o Windows real
- **THEN** la cabecera o el detalle muestran `arch/pacman` o
  `windows/registry`
- **AND** no muestran los fixtures Debian

### Requirement: Lanzador skad alineado

`skad` SHALL ser el binario instalado y SHALL aceptar los subcomandos
`inventory`, `watch`, `triage` y `demo`, además de los alias `--inventory`,
`--watch`, `--triage`, `--demo` y `--run`. `skad --run` SHALL ejecutar el
descubrimiento nativo y SHALL NOT agregar `--fixtures` automáticamente.
`skad --demo` SHALL ser la única forma de pedir la demo Debian y SHALL hacerlo
solo con `--fixtures`.

#### Scenario: `skad --run` en Arch

- **WHEN** se ejecuta `skad --run` en CachyOS con `pacman`
- **THEN** la TUI muestra los servicios reales de la máquina
- **AND** no aparece el aviso de stubs ni se usa el catálogo Debian

#### Scenario: `skad --demo` en Arch

- **WHEN** se ejecuta `skad --demo` en CachyOS
- **THEN** la TUI muestra el host Debian de fixtures
- **AND** queda claro que es una demo

#### Scenario: Forma con subcomando y con guion

- **WHEN** se ejecuta `skad inventory --fixtures --json` y luego
  `skad --inventory --fixtures --json`
- **THEN** ambas invocaciones producen el mismo inventario

### Requirement: Versión del binario

`skad --version` SHALL imprimir el nombre del programa y la versión inyectada
en el build, o `dev` cuando el binario no proviene de un tag.

#### Scenario: Versión en el binario

- **WHEN** se ejecuta `skad --version`
- **THEN** imprime `skad` y la versión del build
- **AND** sin tag imprime `dev`

### Requirement: Desarrollo desde el código

El repositorio SHALL ofrecer `scripts/run` para ejecutar la TUI desde el código
con `go run`. `scripts/run` SHALL NOT publicarse en el `PATH` con el nombre
`skad`.

#### Scenario: Desarrollo sin binario

- **WHEN** se ejecuta `./scripts/run inventory --fixtures --json`
- **THEN** corre desde el código con `go run`
- **AND** no requiere que `skad` esté instalado en el `PATH`

### Requirement: Entorno de ejecución host o contenedor

El descubrimiento SHALL determinar si el proceso corre en un host o en un
contenedor y, cuando sea posible, el runtime (`podman`, `docker`), a partir de
variables del entorno y marcadores del sistema. La detección SHALL ser
inyectable en pruebas, SHALL NOT agregar campos al JSON de inventario y, sin
evidencia, SHALL declarar host en Linux y Windows.

#### Scenario: Contenedor podman

- **WHEN** el entorno declara `container=podman` o existe
  `/run/.containerenv`
- **THEN** el entorno de ejecución es `contenedor podman`

#### Scenario: Contenedor docker

- **WHEN** existe `/.dockerenv` o el cgroup de PID 1 nombra `docker`
- **THEN** el entorno de ejecución es `contenedor docker`

#### Scenario: Sin evidencia de contenedor

- **WHEN** no hay variables ni marcadores de contenedor
- **THEN** el entorno de ejecución es `host`

#### Scenario: Windows

- **WHEN** el binario corre con `GOOS=windows` y no hay marcadores de
  contenedor
- **THEN** el entorno de ejecución es `host windows`

#### Scenario: Fixtures

- **WHEN** se ejecuta con `--fixtures`
- **THEN** el entorno de ejecución es `host` y queda marcado como fixtures
- **AND** no depende de si la prueba corre dentro de un contenedor real
