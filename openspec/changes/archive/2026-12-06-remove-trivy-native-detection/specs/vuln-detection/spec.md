# Spec Delta: vuln-detection

## REMOVED Requirements

### Requirement: Detección por versión exacta con Trivy

**Reason**: Trivy deja de ser una dependencia del proyecto. El binario externo,
su base, su checksum y su cadena de suministro se reemplazan por fuentes
nativas consultadas desde Go.

**Migration**: La detección Linux pasa a OSV.dev en Debian/Ubuntu y al Arch
Linux Security Tracker en Arch, con caché local en SQLite. Windows conserva
MSRC. No hay migración de datos.

## ADDED Requirements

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
