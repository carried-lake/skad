# Spec Delta

## ADDED Requirements

### Requirement: Metadatos opcionales de sistema operativo

El contrato de escaneo v2 SHALL aceptar de forma opcional en el nivel superior
`distro`, `os_name`, `os_version`, `os_build`, `os_architecture`,
`package_backend` y `package_source`. La ausencia total o parcial de esos campos
SHALL ser válida para escaneos antiguos; un valor con caracteres de control o de
más de 200 caracteres SHALL rechazarse con 400 nombrando el campo, sin escribir
datos.

#### Scenario: Escaneo con metadatos de SO

- **WHEN** se envía un escaneo v2 con `distro=debian`, `os_name=Ubuntu`, `os_version=24.04`, `package_backend=dpkg` y `package_source=os-release`
- **THEN** la ingesta lo acepta y persiste los metadatos junto al escaneo

#### Scenario: Escaneo antiguo sin SO

- **WHEN** se envía un escaneo v2 con solo los campos existentes de host, agente, fecha, servicios y fuentes
- **THEN** la ingesta lo acepta sin error
- **AND** los metadatos de SO quedan vacíos para ese escaneo

#### Scenario: Metadato de SO inválido

- **WHEN** un campo de SO contiene un carácter de control o supera 200 caracteres
- **THEN** la ingesta responde 400 nombrando el campo inválido
- **AND** no se inserta el escaneo ni se reemplaza la watchlist del host

### Requirement: Persistencia de SO en el último escaneo por host

La ingesta SHALL persistir los metadatos de SO por escaneo de forma aditiva y el
resumen del último escaneo de cada host SHALL exponerlos. Un escaneo nuevo SHALL
reemplazar los metadatos del anterior, no mezclarlos; los escaneos previos sin
esos campos SHALL conservar el SO vacío.

#### Scenario: Resumen del host con SO

- **WHEN** `ci-web-01` tiene un escaneo aceptado con `os_name=Ubuntu` y `os_version=24.04`
- **THEN** el resumen del último escaneo de `ci-web-01` devuelve esos valores

#### Scenario: Escaneo nuevo reemplaza el SO

- **WHEN** se ingiere un escaneo más nuevo del mismo host con otro SO
- **THEN** el resumen del host devuelve el SO del escaneo nuevo
- **AND** no conserva valores del escaneo anterior

#### Scenario: Escaneo previo sin SO

- **WHEN** el último escaneo de un host se ingirió antes de existir los metadatos de SO
- **THEN** el resumen del host devuelve los campos de SO vacíos
- **AND** el escaneo sigue siendo legible

### Requirement: Lectura del último escaneo por host

El servidor SHALL exponer al panel el último escaneo aceptado de un host con su
resumen, metadatos de SO y todos los servicios del payload, incluidos los que no
tienen CPE. Un host sin escaneos SHALL informarse como no encontrado.

#### Scenario: Detalle con servicios mapeados y sin mapear

- **WHEN** el último escaneo de `ci-web-01` incluye un servicio con CPE y otro sin CPE
- **THEN** la lectura de detalle del host devuelve ambos servicios
- **AND** conserva nombre, tipo, versión y producto de cada uno

#### Scenario: Host sin escaneos

- **WHEN** se consulta el detalle de un host que no tiene escaneos aceptados
- **THEN** el store informa que el host no existe
- **AND** no devuelve servicios ni metadatos inventados

#### Scenario: Escaneo antiguo sin SO en el detalle

- **WHEN** el último escaneo de un host es un escaneo v2 previo a los metadatos de SO
- **THEN** el detalle devuelve sus servicios y fuentes
- **AND** los metadatos de SO quedan vacíos
