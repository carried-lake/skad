# Spec Delta: local-inventory

## MODIFIED Requirements

### Requirement: Demo determinista con fixtures

Con `--fixtures`, el inventario SHALL ser determinista y SHALL elegir el host
sintético según la familia: `demo/host-fixtures.json` para Debian y
`demo/windows-fixtures.json` para Windows, cada uno con su catálogo de
fixtures. SHALL NOT ejecutar comandos de descubrimiento del host ni hacer
llamadas de red. En Linux, `--fixtures` sin `--distro=windows` conserva el host
Debian.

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
