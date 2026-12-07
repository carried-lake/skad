# Spec Delta: distro-discovery

## Purpose

Un solo ejecutable llamado `skad` para quien usa el escáner, con los mismos
comandos desde el binario instalado y desde el código en desarrollo, sin dos
programas homónimos.

## MODIFIED Requirements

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

## ADDED Requirements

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
