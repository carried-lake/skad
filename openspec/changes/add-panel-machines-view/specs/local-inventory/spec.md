# Spec Delta

## MODIFIED Requirements

### Requirement: Expone el inventario por CLI

El sistema SHALL ofrecer `inventory` en `cmd/tui` con salida de texto y
`--json`, sin exigir `DATABASE_URL`, con rutas configurables por `--mapping` y
`--catalog`. El JSON SHALL conservar los campos actuales y agregar puertos,
exposición, prioridad, alertas CSIRT, familia/backend, metadatos de SO y los
datos de contrato del escaneo: versión, host y fecha. Cada servicio mapeado
SHALL incluir su CPE.

#### Scenario: Inventario JSON

- **WHEN** se ejecuta `inventory --fixtures --json`
- **THEN** la salida es un JSON con snapshot, servicios y totales
- **AND** cada servicio incluye nombre, tipo, versión, producto, puertos, CVEs y revisadas
- **AND** cada puerto incluye su ámbito y cada hallazgo su prioridad
- **AND** el nivel superior incluye `distro`, `package_backend` y `package_source`

#### Scenario: Metadatos de SO en el JSON

- **WHEN** se ejecuta `inventory --fixtures --json` o `inventory --fixtures --distro=windows --json`
- **THEN** el nivel superior incluye `os_name` y `os_version` deterministas del fixture
- **AND** en Windows incluye además `os_build` y `os_architecture`
- **AND** un host sin datos de SO no inventa nombre ni versión

#### Scenario: Contrato de escaneo

- **WHEN** se ejecuta `inventory --json`
- **THEN** el nivel superior incluye `contract_version`, `host` y `scanned_at`
- **AND** `scanned_at` es una fecha RFC 3339 en UTC
- **AND** cada servicio mapeado incluye `cpe` con `vendor` y `product`

#### Scenario: Servicio sin CPE

- **WHEN** un servicio no tiene producto curado o su producto no declara CPE
- **THEN** el servicio no incluye el campo `cpe`
- **AND** el resto del JSON no cambia

#### Scenario: Host por defecto y override

- **WHEN** se ejecuta `inventory --json` sin `--host`
- **THEN** `host` es el hostname de la máquina
- **AND** con `--host=ci-web-01` el JSON usa ese valor
- **AND** un `--host` inválido impide la ejecución

#### Scenario: CVE alertada en Chile

- **WHEN** una CVE del inventario aparece en una alerta del CSIRT
- **THEN** su entrada incluye el código, título, fecha y URL de la alerta
- **AND** la fuente `csirt` aparece con la fecha de la consulta usada

#### Scenario: Inventario sin base de datos

- **WHEN** se ejecuta `inventory` sin `DATABASE_URL`
- **THEN** el comando termina correctamente
