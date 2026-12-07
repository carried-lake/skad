# Spec Delta: local-inventory

## MODIFIED Requirements

### Requirement: Cruza contra el catálogo de CVEs

El sistema SHALL obtener las CVEs de cada servicio desde la detección nativa por
versión exacta (`vuln-detection`) y SHALL calcular por producto cuántas CVEs
afectan a la versión instalada. Cada fuente usada SHALL registrarse con su
nombre y fecha (`osv`, `arch-asa` o `msrc`). El catálogo JSON curado SHALL
seguir disponible como respaldo offline en Debian, como demo con `--fixtures` y
como `--catalog` explícito; SHALL NOT usarse implícitamente como catálogo de un
host Arch ni de un contenedor RPM/Oracle Linux.

#### Scenario: Producto con CVEs revisadas

- **WHEN** un servicio tiene paquetes con CVEs según la fuente nativa
- **THEN** el inventario muestra cuántas afectan y la fecha de la fuente usada

#### Scenario: Producto sin catálogo

- **WHEN** no hay fuente nativa ni catálogo para el producto de un servicio
- **THEN** el sistema muestra "sin datos" o `—`, nunca un `0` que sugiera
  seguridad

#### Scenario: Catálogo sin CVEs para el producto

- **WHEN** la fuente nativa corrió y no encontró CVEs para ese producto
- **THEN** el inventario reporta cero CVEs y la fecha de la fuente, sin inventar
  datos

#### Scenario: Contenedor de familia soportada

- **WHEN** un contenedor activo declara Debian, Ubuntu o Arch y tiene un paquete
  del mapping
- **THEN** el inventario muestra los conteos de su fuente nativa y la fecha
  usada

#### Scenario: Contenedor de familia no soportada

- **WHEN** un contenedor activo declara una familia sin fuente nativa, como
  Oracle Linux
- **THEN** el contenedor muestra `—` y un aviso
- **AND** no se usa el catálogo Debian como sustituto

### Requirement: Declara los límites de la demo

El sistema SHALL declarar la fecha de cada fuente (`osv`, `arch-asa`, `msrc`,
KEV, EPSS y CSIRT), SHALL decir "escucha en todas las interfaces" en vez de
"expuesto a internet" y SHALL dejar claro que cero CVEs detectadas no significa
que el servicio sea seguro. SHALL NOT presentar la ausencia de una fuente como
ausencia de CVEs.

#### Scenario: Lectura de un conteo cero

- **WHEN** un producto muestra cero CVEs
- **THEN** la interfaz explica que no se detectaron CVEs con la fuente de la
  fecha indicada y no que el servicio sea seguro

#### Scenario: Fuente desactualizada

- **WHEN** la fuente nativa, KEV, EPSS o CSIRT tiene más de un día
- **THEN** la interfaz muestra su fecha junto al resultado y, si se usó el
  caché, lo indica

#### Scenario: CSIRT no disponible

- **WHEN** las alertas del CSIRT no se pudieron cargar ni hay caché
- **THEN** el inventario informa que la fuente no está disponible y no presenta
  la ausencia de marcas como "sin alertas"

#### Scenario: Contenedor sin catálogo

- **WHEN** un contenedor mapeado no tiene producto en la detección
- **THEN** el inventario muestra `—` y "sin datos", sin inferir que está libre de
  CVEs

#### Scenario: Fuente nativa no disponible

- **WHEN** OSV o el tracker de Arch no responden y no hay caché
- **THEN** el inventario conserva servicios, versiones y puertos
- **AND** los conteos quedan en `—` con un warning que nombra la fuente
