# vuln-detection Specification

## Purpose

Detectar CVEs por versión exacta en el host y en los contenedores, y marcar
cuáles se explotan en la práctica, guardando la opinión de cada fuente por
separado.

## Requirements

### Requirement: Detección por versión exacta con Trivy

El sistema SHALL ejecutar Trivy sobre el sistema de archivos de hosts Linux y
sobre la imagen de cada contenedor activo, y SHALL traducir su salida JSON a un
modelo propio con CVE, paquete, versión instalada, versión que corrige y
severidad por fuente. La versión de Trivy SHALL estar fijada y verificada por
checksum. En Windows, el host SHALL evaluarse con MSRC y no con Trivy.

#### Scenario: Host con paquete vulnerable

- **WHEN** Trivy reporta un CVE para un paquete instalado
- **THEN** el hallazgo incluye la versión instalada y la versión que corrige

#### Scenario: Contenedor con imagen vulnerable

- **WHEN** un contenedor usa una imagen con CVEs según Trivy
- **THEN** el hallazgo queda asociado a ese contenedor y no muestra `—`

#### Scenario: Trivy no disponible

- **WHEN** falta el binario de Trivy o su base en Linux
- **THEN** el sistema muestra un error claro y conserva el resto del inventario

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
