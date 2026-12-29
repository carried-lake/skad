# vuln-detection Specification

## Purpose

Detectar CVEs por versión exacta en el host y en los contenedores, y marcar
cuáles se explotan en la práctica, guardando la opinión de cada fuente por
separado.

## Requirements

### Requirement: Detección nativa por versión exacta

El sistema SHALL detectar CVEs de hosts Linux comparando la versión instalada
del paquete fuente contra la fuente nativa de la familia: OSV.dev para
Debian/Ubuntu y el Arch Linux Security Tracker para Arch. SHALL NOT ejecutar ni
requerir Trivy ni otro escáner binario externo. Cada hallazgo SHALL incluir CVE,
producto, paquete, versión instalada, versión que corrige y severidad con la
fuente que la declara. En Windows, el host SHALL evaluarse con MSRC.

#### Scenario: Host Debian con paquete vulnerable

- **WHEN** OSV devuelve una CVE para el paquete fuente y la versión instalada
- **THEN** el hallazgo queda asociado al producto curado e incluye la versión
  que corrige
- **AND** la fuente del hallazgo es `osv`

#### Scenario: Host Arch con paquete vulnerable

- **WHEN** el tracker de Arch reporta un grupo cuyo `affected`/`fixed` cubre la
  versión instalada
- **THEN** el hallazgo incluye la CVE, la severidad del grupo y la versión que
  corrige
- **AND** la fuente del hallazgo es `arch-asa`

#### Scenario: Producto sin CVEs

- **WHEN** la fuente responde sin CVEs para un paquete instalado
- **THEN** el producto muestra 0 afectan y la fecha de la fuente usada

#### Scenario: Fuente nativa no disponible

- **WHEN** la fuente no responde y no hay caché
- **THEN** los conteos quedan en `—`/“sin datos” con un warning accionable
- **AND** el inventario conserva servicios, versiones y puertos
- **AND** no se presenta el producto como libre de CVEs

#### Scenario: Windows

- **WHEN** el host es Windows
- **THEN** la detección usa MSRC y no las fuentes Linux

#### Scenario: Opinión por fuente

- **WHEN** una CVE detectada por OSV o el tracker de Arch también está en KEV o
  tiene EPSS
- **THEN** la severidad de la distro, la marca KEV y el score EPSS se conservan
  por separado

### Requirement: Detección nativa en contenedores soportados

El sistema SHALL inspeccionar cada contenedor activo para leer su familia y las
versiones de los paquetes del mapping, y SHALL aplicar la misma fuente nativa de
la familia. Solo las familias con fuente soportada (Debian, Ubuntu y Arch)
SHALL aportar conteos. Una familia no soportada SHALL quedar en `—` con un
warning que la nombre, sin inventar `0`.

#### Scenario: Contenedor Debian o Ubuntu

- **WHEN** un contenedor activo declara una familia Debian/Ubuntu y tiene un
  paquete del mapping
- **THEN** sus CVEs se consultan en OSV y se asocian al producto del contenedor

#### Scenario: Contenedor Arch

- **WHEN** un contenedor activo declara una familia Arch y tiene un paquete del
  mapping
- **THEN** sus CVEs se consultan en el tracker de Arch

#### Scenario: Contenedor RPM u Oracle Linux

- **WHEN** un contenedor activo declara una familia sin fuente nativa
- **THEN** sus conteos quedan en `—`
- **AND** el warning nombra la familia no soportada
- **AND** el resto del inventario continúa

#### Scenario: Contenedor sin herramientas de paquetes

- **WHEN** no se puede leer `/etc/os-release` o el comando de paquetes falla
- **THEN** el contenedor conserva imagen, tag y puertos
- **AND** sus conteos quedan en `—` con un warning

### Requirement: Caché y degradación de fuentes nativas

El sistema SHALL cachear localmente las respuestas de OSV y del tracker de Arch
con refresco máximo diario. Sin red SHALL usar el caché e informar su fecha; sin
caché SHALL devolver un warning y SHALL NOT reportar cero CVEs. Un formato
inesperado SHALL ser un error explícito.

#### Scenario: Caché vigente

- **WHEN** la fuente se consultó hace menos de 24 horas
- **THEN** no se descarga otra vez y se usa el caché

#### Scenario: Sin red con caché

- **WHEN** la fuente no responde y existe un caché vigente o anterior
- **THEN** se usa el caché y la fuente muestra la fecha de la última descarga

#### Scenario: Sin red ni caché

- **WHEN** la fuente no responde y no existe caché
- **THEN** los conteos quedan en `—` con un warning accionable

#### Scenario: Formato inesperado

- **WHEN** la fuente responde con un JSON que no se puede interpretar
- **THEN** la detección falla con un error explícito
- **AND** no se presenta el producto como libre de CVEs

### Requirement: Detección de Windows con MSRC

El sistema SHALL detectar CVEs del sistema operativo Windows consultando MSRC
Security Update Guide para la línea de producto y arquitectura del host, y
SHALL comparar el build instalado con `fixedBuildNumber`. SHALL contar CVEs
únicas revisadas y afectadas, y SHALL guardar severidad, resumen y versión que
corrige con origen `msrc`.

#### Scenario: Build anterior al fix

- **WHEN** el build instalado es menor que el `fixedBuildNumber` numérico de una CVE
- **THEN** la CVE se cuenta como afectada e incluye el KB y el build que corrige

#### Scenario: Build igual o posterior al fix

- **WHEN** el build instalado es igual o mayor que el `fixedBuildNumber`
- **THEN** la CVE se cuenta como revisada pero no afectada

#### Scenario: Varias filas para la misma CVE

- **WHEN** MSRC devuelve varias filas numéricas para la misma CVE, producto y arquitectura
- **THEN** la CVE se cuenta una sola vez y se usa el menor build que corrige como referencia

#### Scenario: Línea de producto no reconocida

- **WHEN** el nombre de producto o la versión de display no permiten consultar MSRC
- **THEN** no se marcan CVEs como revisadas y se agrega un aviso accionable

#### Scenario: Opinión por fuente

- **WHEN** una CVE de Windows también está en KEV o tiene EPSS
- **THEN** la severidad de MSRC, la marca KEV y el score EPSS se conservan por separado

### Requirement: Caché y degradación de MSRC

El sistema SHALL cachear localmente la metadata de MSRC y los productos
afectados de la línea del host, con refresco máximo diario. Sin red SHALL usar
el caché e informar su fecha; sin caché SHALL devolver un error explícito y
SHALL NOT reportar cero CVEs. Un formato inesperado SHALL ser un error.

#### Scenario: Sin red con caché

- **WHEN** MSRC no responde y existe un caché vigente o anterior
- **THEN** se usa el caché y la fuente muestra la fecha de la última descarga

#### Scenario: Sin red ni caché

- **WHEN** MSRC no responde y no existe caché
- **THEN** la detección de Windows queda sin datos con un warning
- **AND** el inventario conserva servicios, software y puertos

#### Scenario: Formato inesperado

- **WHEN** MSRC responde con un JSON que no se puede interpretar
- **THEN** la detección falla con un error explícito
- **AND** no se presenta el host como libre de CVEs

#### Scenario: Refresco diario

- **WHEN** el caché tiene menos de 24 horas
- **THEN** no se descarga MSRC otra vez

### Requirement: Marcas de explotación con KEV y EPSS

El sistema SHALL marcar cada CVE con su presencia en el catálogo KEV de CISA
(y su fecha de alta) y con su puntaje EPSS de FIRST, usando un caché local que
se actualiza como máximo una vez al día.

#### Scenario: CVE en KEV

- **WHEN** un CVE detectado está en el catálogo KEV
- **THEN** el hallazgo queda marcado como explotado activamente con la fecha de alta

#### Scenario: Sin red

- **WHEN** no hay conexión y existe un caché
- **THEN** se usa el caché y se informa su fecha

#### Scenario: Formato inesperado

- **WHEN** la fuente responde con un formato que no se puede leer
- **THEN** el sistema informa el error y no marca el CVE como "sin explotación"

### Requirement: Una opinión por fuente

El sistema SHALL guardar la severidad y los datos de cada fuente por separado,
sin fusionarlos en un solo valor.

#### Scenario: Fuentes que discrepan

- **WHEN** la distro califica un CVE como medio y NVD como alto
- **THEN** ambos valores quedan guardados y visibles en el detalle

### Requirement: Severidad faltante completada por metadatos

Cuando una CVE detectada o del catálogo no tenga severidad (vacía o `sin dato`),
el sistema SHALL consultarla a las fuentes de metadatos configuradas (CIRCL,
NVD o EUVD según el orden disponible) y usar la primera severidad obtenida,
registrando la fuente. La selección de CVEs a resolver SHALL priorizar las que
no tienen severidad y están en KEV o tienen EPSS, para que el límite de
metadatos no las omita. Si ninguna fuente la aporta, SHALL conservar `sin dato`
sin inventarla.

#### Scenario: CVE en KEV sin severidad en el catálogo

- **WHEN** CVE-2020-1472 está en KEV con EPSS y el catálogo la trae con severidad `sin dato`
- **THEN** la fuente de metadatos disponible aporta su severidad
- **AND** el catálogo actualizado muestra esa severidad con la procedencia registrada en `severity_by_source`
- **AND** la fila conserva KEV y EPSS

#### Scenario: Límite de metadatos prioriza las faltantes

- **WHEN** hay más CVEs que el límite de metadatos y una CVE sin severidad está en KEV o tiene EPSS
- **THEN** esa CVE queda incluida entre los IDs consultados antes de agotar el límite
- **AND** su severidad se completa si la fuente responde

#### Scenario: Ninguna fuente aporta severidad

- **WHEN** las fuentes de metadatos no devuelven severidad para una CVE faltante
- **THEN** la CVE conserva `sin dato`
- **AND** no se infiere severidad desde KEV o EPSS

#### Scenario: Fixtures sin red

- **WHEN** se ejecuta con `--fixtures`
- **THEN** los metadatos salen de los archivos de fixtures sin llamadas de red
- **AND** CVE-2020-1472 recibe la severidad de ejemplo de forma determinista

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
