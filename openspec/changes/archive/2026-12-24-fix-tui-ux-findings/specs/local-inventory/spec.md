# Spec Delta

## MODIFIED Requirements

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
