# Spec Delta

## ADDED Requirements

### Requirement: Nombre de Windows 11 derivado del build

El sistema SHALL reemplazar el nombre legado `Windows 10` del registro por
`Windows 11` cuando el build sea `>= 22000`, y SHALL usar ese nombre en
`os_name`, el host y la línea de producto MSRC.

#### Scenario: Windows 11 25H2 con nombre legado en el registro

- **WHEN** el registro reporta `ProductName=Windows 10 Pro`, `DisplayVersion=25H2` y build `26200.8037`
- **THEN** el inventario reporta `os_name=Windows 11 Pro` y versión `25H2`
- **AND** el host `windows` y la línea MSRC usan Windows 11

#### Scenario: Windows 10 real conserva su nombre

- **WHEN** el registro reporta `ProductName=Windows 10 Pro` con build `19045.3803`
- **THEN** el inventario conserva `os_name=Windows 10 Pro`

### Requirement: Datos nativos Windows disponibles para el contrato

El sistema SHALL conservar, para el inventario Windows, el host, los servicios
Win32 con PID, el software del registro y los listeners con su ámbito, además
del inventario curado que ya devuelve.

#### Scenario: Inventario conserva datos crudos con PID y software

- **WHEN** se descubre un host Windows con servicios, software y listeners
- **THEN** el inventario dispone del servicio Win32 con su PID y del software con su versión
- **AND** cada listener tiene ámbito `loopback`, `red` o `todas`
