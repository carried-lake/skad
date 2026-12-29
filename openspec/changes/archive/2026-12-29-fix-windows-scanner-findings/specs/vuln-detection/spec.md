# Spec Delta

## ADDED Requirements

### Requirement: Consulta MSRC sin `$select`

El sistema SHALL consultar el índice de vulnerabilidades MSRC sin el parámetro
`$select`, que provoca HTTP 403; SHALL conservar la paginación, la caché y la
degradación sin datos ante error.

#### Scenario: Consulta MSRC exitosa sin `$select`

- **WHEN** la API MSRC devuelve 200 para el índice de vulnerabilidades
- **THEN** la descarga conserva las vulnerabilidades y su paginación
- **AND** la consulta no envía `$select`

#### Scenario: MSRC responde 403

- **WHEN** MSRC responde HTTP 403 o HTML de error
- **THEN** el host queda sin conteos MSRC con un aviso accionable
- **AND** no se muestran `0` CVEs revisadas

### Requirement: Línea MSRC para Windows 11

El sistema SHALL derivar la línea `Windows 11 Version <DisplayVersion>` cuando
el host es Windows 11, incluido 25H2, y SHALL NOT consultar la línea `Windows 10
Version <DisplayVersion>` para un host Windows 11.

#### Scenario: Windows 11 25H2

- **WHEN** el host reporta Windows 11 con `DisplayVersion=25H2` y arquitectura `x64`
- **THEN** la consulta de afectados filtra `Windows 11 Version 25H2` y `x64`
- **AND** la fuente de detección es `msrc`
