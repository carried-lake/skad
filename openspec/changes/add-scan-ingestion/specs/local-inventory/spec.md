# Spec Delta: local-inventory

## MODIFIED Requirements

### Requirement: Resuelve el producto curado

El sistema SHALL mapear cada servicio a un producto del catálogo usando la
unidad, el `ExecStart`, el paquete de la distribución (`dpkg` en Debian,
`pacman` en Arch), el repositorio de la imagen o el nombre de la unidad como
respaldo. Cuando el mapping declare un CPE para el producto, el servicio SHALL
exponer `vendor` y `product` NVD normalizados. Un servicio sin coincidencia
SHALL marcarse como no mapeado y no recibirá CPE.

#### Scenario: Unidad systemd con paquete Debian

- **WHEN** una unidad ejecuta un binario propiedad de un paquete del mapping
- **THEN** el servicio queda asociado al producto curado y muestra su versión instalada

#### Scenario: Contenedor por repositorio de imagen

- **WHEN** un contenedor usa una imagen cuyo repositorio está en el mapping
- **THEN** el servicio se asocia al producto correspondiente y conserva imagen y tag

#### Scenario: Producto con CPE curado

- **WHEN** el mapping declara `cpe={vendor:"apache", product:"http_server"}`
  para el producto de un servicio
- **THEN** el servicio expone ese CPE en el inventario

#### Scenario: Servicio sin coincidencia

- **WHEN** ni la unidad, ni el binario, ni la imagen pertenecen al mapping
- **THEN** el servicio se reporta como no mapeado y no recibe conteos de catálogo
- **AND** no expone CPE

### Requirement: Expone el inventario por CLI

El sistema SHALL ofrecer un comando `inventory` en `cmd/tui` con salida de
texto y `--json`, sin exigir `DATABASE_URL`, y SHALL permitir cambiar las rutas
de mapping y catálogo con `--mapping` y `--catalog`. El JSON SHALL conservar
los campos actuales y SHALL agregar el ámbito de cada puerto, los hallazgos de
exposición, la clasificación de prioridad, la alerta del CSIRT que menciona
cada CVE, la familia/backend de paquetes usados y los datos de contrato del
escaneo: versión, host y fecha. Cada servicio SHALL incluir su CPE cuando exista.

#### Scenario: Inventario JSON

- **WHEN** se ejecuta `inventory --fixtures --json`
- **THEN** la salida es un JSON con snapshot, servicios y totales
- **AND** cada servicio incluye nombre, tipo, versión, producto, puertos, CVEs y revisadas
- **AND** cada puerto incluye su ámbito y cada hallazgo su prioridad
- **AND** el nivel superior incluye `distro`, `package_backend` y `package_source`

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
