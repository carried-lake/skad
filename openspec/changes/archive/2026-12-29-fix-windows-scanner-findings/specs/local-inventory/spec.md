# Spec Delta

## ADDED Requirements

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
