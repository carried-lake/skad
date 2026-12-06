# Spec Delta: distro-discovery

## MODIFIED Requirements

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
- **THEN** `inventory`, `tui` y `watch` no arrancan
- **AND** el error nombra `--distro` y `DISTRO` con los valores válidos

### Requirement: Catálogo según familia

En un escaneo real (`--fixtures` apagado), el sistema SHALL usar Trivy cuando
esté disponible en Linux. Si Trivy falla:

- En Debian SHALL mantener el fallback al catálogo JSON con warning.
- En Arch o familia desconocida SHALL NOT cargar el catálogo JSON Debian por
  defecto; los conteos quedan en `—`/`sin datos` con un warning accionable.
- En Windows SHALL usar MSRC como fuente de detección; si MSRC no está
  disponible ni hay caché, los conteos quedan en `—`/`sin datos` con un warning
  accionable y SHALL NOT usar el catálogo Debian.

Un `--catalog` explícito SHALL respetarse en cualquier familia y SHALL marcarse
con origen `catalog`, advirtiendo que puede no corresponder a la plataforma.

#### Scenario: Arch sin Trivy

- **WHEN** se ejecuta `inventory` en Arch sin Trivy ni `--catalog`
- **THEN** los servicios muestran versión y producto
- **AND** los conteos quedan en `—`
- **AND** el warning explica que el catálogo Debian no aplica

#### Scenario: Debian sin Trivy

- **WHEN** se ejecuta `inventory` en Debian sin Trivy
- **THEN** se usa el catálogo JSON como hoy
- **AND** se conserva el warning de degradación

#### Scenario: Windows sin MSRC

- **WHEN** se ejecuta `inventory` en Windows sin red y sin caché MSRC
- **THEN** los servicios muestran versión y producto
- **AND** los conteos quedan en `—`/“sin datos”
- **AND** el warning nombra MSRC y no carga el catálogo Debian

#### Scenario: Catálogo explícito en Arch

- **WHEN** se pasa `--catalog /ruta/catalog.json` en Arch
- **THEN** se usa ese catálogo
- **AND** la salida lo marca con origen `catalog`

#### Scenario: Catálogo explícito en Windows

- **WHEN** se pasa `--catalog /ruta/catalog.json` en Windows
- **THEN** se usa ese catálogo
- **AND** la salida lo marca con origen `catalog`

#### Scenario: Trivy disponible

- **WHEN** Trivy responde en Arch o Debian
- **THEN** los conteos y la fecha salen de Trivy
- **AND** no se usa el catálogo JSON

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
