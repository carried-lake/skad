# vuln-detection Specification

## Purpose

Detectar CVEs por versión exacta en el host y en los contenedores, y marcar
cuáles se explotan en la práctica, guardando la opinión de cada fuente por
separado.

## Requirements

### Requirement: Detección por versión exacta con Trivy

El sistema SHALL ejecutar Trivy sobre el sistema de archivos del host y sobre
la imagen de cada contenedor activo, y SHALL traducir su salida JSON a un modelo
propio con CVE, paquete, versión instalada, versión que corrige y severidad por
fuente. La versión de Trivy SHALL estar fijada y verificada por checksum.

#### Scenario: Host con paquete vulnerable

- **WHEN** Trivy reporta un CVE para un paquete instalado
- **THEN** el hallazgo incluye la versión instalada y la versión que corrige

#### Scenario: Contenedor con imagen vulnerable

- **WHEN** un contenedor usa una imagen con CVEs según Trivy
- **THEN** el hallazgo queda asociado a ese contenedor y no muestra `—`

#### Scenario: Trivy no disponible

- **WHEN** falta el binario de Trivy o su base
- **THEN** el sistema muestra un error claro y conserva el resto del inventario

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
