# Spec Delta: distro-discovery

## REMOVED Requirements

### Requirement: Catálogo según familia

**Reason**: La elección deja de ser “Trivy o catálogo JSON” y pasa a ser una
fuente nativa por familia (OSV, tracker de Arch o MSRC). El catálogo JSON deja
de ser el respaldo universal y solo se usa en Debian, con `--fixtures` o con
`--catalog` explícito.

**Migration**: La selección de fuente se implementa en
`remove-trivy-native-detection`; no hay migración de datos. Los hosts Arch,
Windows y familias desconocidas no cargan el catálogo Debian implícitamente.

## ADDED Requirements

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
