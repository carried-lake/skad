# Spec Delta

## MODIFIED Requirements

### Requirement: Payload de push v2 acotado

El push SHALL enviar a `POST /api/scans` un JSON con `contract_version=2`,
`host`, `agent_id`, `scanned_at`, `services` y `sources`, más metadatos
opcionales de SO (`distro`, `os_name`, `os_version`, `os_build`,
`os_architecture`, `package_backend`, `package_source`). SHALL omitir
`findings`, `priority`, `changes` y `warnings`. Cada servicio SHALL llevar
nombre, tipo, versión, producto y CPE opcional; `services` SHALL incluir todos
los servicios no internos, con o sin CPE, y `scanned_at` SHALL ir en RFC 3339
UTC.

#### Scenario: Payload mínimo

- **WHEN** se arma el push de un inventario con hallazgos y prioridad
- **THEN** el JSON enviado contiene solo los campos del contrato v2 y los metadatos de SO disponibles
- **AND** no incluye `findings`, `priority`, `changes` ni `warnings`

#### Scenario: Servicios con y sin CPE

- **WHEN** el inventario tiene un servicio no interno con CPE y otro sin CPE
- **THEN** el payload conserva el CPE del primero
- **AND** el segundo se envía sin `cpe`
- **AND** se conservan nombre, tipo, versión y producto de ambos

#### Scenario: Servicios internos excluidos

- **WHEN** el inventario contiene unidades internas como `systemd-*` o `dbus`
- **THEN** el payload no las incluye en `services`
- **AND** los servicios no internos restantes sí se envían

#### Scenario: Metadatos de SO en el payload

- **WHEN** el inventario de Debian o Windows informa `distro`, `os_name`, `os_version` o `package_backend`
- **THEN** el payload de push los incluye en el nivel superior
- **AND** si un metadato no existe, su campo se omite

#### Scenario: Fecha del escaneo

- **WHEN** el inventario tiene `scanned_at` en otra zona horaria
- **THEN** el payload lo envía como RFC 3339 en UTC
