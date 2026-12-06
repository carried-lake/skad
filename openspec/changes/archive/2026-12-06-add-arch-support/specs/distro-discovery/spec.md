# Spec Delta: distro-discovery

## Purpose

Descubrir paquetes, versiones y dueños en distribuciones basadas en Arch sin
perder el soporte Debian, sin mezclar el catálogo Debian con hosts Arch y con
una demo de fixtures determinista.

## ADDED Requirements

### Requirement: Detección de familia

El sistema SHALL detectar la familia antes de leer paquetes, en este orden:
override, `/etc/os-release` (`ID`/`ID_LIKE`) y probe de `dpkg-query`/`pacman`.
Las familias soportadas SHALL ser `debian` y `arch`. Un host no reconocido
SHALL quedar como `unknown` sin abortar el inventario.

#### Scenario: Host Debian

- **WHEN** `/etc/os-release` tiene `ID=debian` o `ID_LIKE=debian`
- **THEN** la familia es `debian`
- **AND** el backend es `dpkg`

#### Scenario: Host basado en Arch

- **WHEN** `/etc/os-release` tiene `ID=cachyos` e `ID_LIKE=arch`
- **THEN** la familia es `arch`
- **AND** el backend es `pacman`

#### Scenario: Probe cuando os-release no alcanza

- **WHEN** `os-release` no declara una familia conocida
- **THEN** se prueba `dpkg-query --version` y luego `pacman --version`
- **AND** el primero que responde define la familia

#### Scenario: Familia desconocida

- **WHEN** `os-release` no coincide y ningún comando de paquetes responde
- **THEN** la familia es `unknown`
- **AND** el inventario sigue mostrando systemd, puertos y contenedores con un warning

### Requirement: Override de distribución

`--distro=auto|debian|arch` y `DISTRO` SHALL permitir forzar la familia; el flag
SHALL ganar sobre la variable y `auto` SHALL ser el default. Un valor inválido
SHALL impedir el arranque con un mensaje que nombre el flag y la variable.

#### Scenario: Override explícito

- **WHEN** se pasa `--distro=debian` en un host Arch
- **THEN** se usa el backend `dpkg`
- **AND** el origen de la selección queda como `override`

#### Scenario: Valor inválido

- **WHEN** se pasa `--distro=fedora`
- **THEN** `inventory`, `tui` y `watch` no arrancan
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

### Requirement: Catálogo según familia

En un escaneo real (`--fixtures` apagado), el sistema SHALL usar Trivy cuando
esté disponible. Si Trivy falla:

- En Debian SHALL mantener el fallback al catálogo JSON con warning.
- En Arch o familia desconocida SHALL NOT cargar el catálogo JSON Debian por
  defecto; los conteos quedan en `—`/`sin datos` con un warning accionable.

Un `--catalog` explícito SHALL respetarse en cualquier familia y SHALL marcarse
con origen `catalog`, advirtiendo que puede no corresponder a la distro.

#### Scenario: Arch sin Trivy

- **WHEN** se ejecuta `inventory` en Arch sin Trivy ni `--catalog`
- **THEN** los servicios muestran versión y producto
- **AND** los conteos quedan en `—`
- **AND** el warning explica que el catálogo Debian no aplica

#### Scenario: Debian sin Trivy

- **WHEN** se ejecuta `inventory` en Debian sin Trivy
- **THEN** se usa el catálogo JSON como hoy
- **AND** se conserva el warning de degradación

#### Scenario: Catálogo explícito en Arch

- **WHEN** se pasa `--catalog /ruta/catalog.json` en Arch
- **THEN** se usa ese catálogo
- **AND** la salida lo marca con origen `catalog`

#### Scenario: Trivy disponible

- **WHEN** Trivy responde en Arch o Debian
- **THEN** los conteos y la fecha salen de Trivy
- **AND** no se usa el catálogo JSON

### Requirement: Observabilidad de la familia y backend

`inventory --json` SHALL agregar `distro`, `package_backend` y
`package_source` sin quitar ni renombrar campos existentes. La TUI SHALL
mostrar la familia y el backend usados, y SHALL distinguir `fixtures/debian` de
un escaneo real.

#### Scenario: JSON en Arch

- **WHEN** se ejecuta `inventory --json` en CachyOS con `pacman`
- **THEN** la salida incluye `"distro":"arch"`, `"package_backend":"pacman"` y
  `"package_source":"os-release"`

#### Scenario: JSON con fixtures

- **WHEN** se ejecuta `inventory --fixtures --json`
- **THEN** la salida incluye `"distro":"debian"`, `"package_backend":"dpkg"` y
  `"package_source":"fixtures"`

#### Scenario: Cabecera de la TUI

- **WHEN** la TUI carga un inventario Arch real
- **THEN** la cabecera o el detalle muestran `arch/pacman`
- **AND** no muestran `fixtures/debian`

### Requirement: Lanzador skad alineado

`skad --run` SHALL ejecutar el descubrimiento nativo y SHALL NOT agregar
`--fixtures` automáticamente en hosts Arch. `skad --demo` SHALL ser la única
forma de pedir la demo Debian y SHALL hacerlo solo con `--fixtures`.

#### Scenario: `skad --run` en Arch

- **WHEN** se ejecuta `skad --run` en CachyOS con `pacman`
- **THEN** la TUI muestra los servicios reales de la máquina
- **AND** no aparece el aviso de stubs ni se usa el catálogo Debian

#### Scenario: `skad --demo` en Arch

- **WHEN** se ejecuta `skad --demo` en CachyOS
- **THEN** la TUI muestra el host Debian de fixtures
- **AND** queda claro que es una demo
