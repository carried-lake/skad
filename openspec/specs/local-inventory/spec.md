# local-inventory Specification

## Purpose

Descubre los servicios y contenedores de la máquina local, resuelve su producto
curado y cruza sus versiones contra un catálogo de CVEs para producir un
inventario verificable por CLI y JSON.

## Requirements

### Requirement: Descubre servicios locales

El sistema SHALL descubrir los servicios systemd en ejecución, los contenedores
activos y los puertos TCP a la escucha de la máquina local, y SHALL asociar cada
puerto al servicio que lo publica cuando el mapping lo declare.

#### Scenario: Descubrimiento con systemd y contenedores

- **WHEN** se ejecuta el inventario en una máquina con unidades systemd y contenedores activos
- **THEN** el resultado incluye las unidades no internas, los contenedores y los puertos mapeados
- **AND** los servicios internos como `systemd-*`, `dbus` o `polkit` no aparecen en la lista "todas"

#### Scenario: Comando de descubrimiento sin salida

- **WHEN** un comando externo falla pero devuelve salida parcial
- **THEN** el descubrimiento conserva la salida disponible y continúa con el resto de las fuentes

### Requirement: Resuelve el producto curado

El sistema SHALL mapear cada servicio a un producto del catálogo usando la
unidad, el `ExecStart`, el paquete `dpkg`, el repositorio de la imagen o el
nombre de la unidad como respaldo. Un servicio sin coincidencia SHALL marcarse
como no mapeado.

#### Scenario: Unidad systemd con paquete Debian

- **WHEN** una unidad ejecuta un binario propiedad de un paquete del mapping
- **THEN** el servicio queda asociado al producto curado y muestra su versión instalada

#### Scenario: Contenedor por repositorio de imagen

- **WHEN** un contenedor usa una imagen cuyo repositorio está en el mapping
- **THEN** el servicio se asocia al producto correspondiente y conserva imagen y tag

#### Scenario: Servicio sin coincidencia

- **WHEN** ni la unidad, ni el binario, ni la imagen pertenecen al mapping
- **THEN** el servicio se reporta como no mapeado y no recibe conteos de catálogo

### Requirement: Cruza contra el catálogo de CVEs

El sistema SHALL cargar un catálogo con snapshot, severidad, versión corregida
y estado de cada CVE, y SHALL calcular por producto cuántas CVEs fueron
revisadas y cuántas afectan a la versión instalada.

#### Scenario: Producto con CVEs revisadas

- **WHEN** un servicio mapeado tiene un producto presente en el catálogo
- **THEN** el inventario muestra el conteo `afectan/revisadas` y el snapshot usado

#### Scenario: Producto sin catálogo

- **WHEN** un servicio está mapeado pero su producto no tiene CVEs en el catálogo
- **THEN** el sistema muestra "sin catálogo" o `—`, nunca un `0` que sugiera seguridad

#### Scenario: Catálogo sin CVEs para el producto

- **WHEN** el catálogo existe pero no contiene CVEs para ese producto
- **THEN** el inventario reporta el producto como revisado con cero CVEs, sin inventar datos

### Requirement: Carga el catálogo desde JSON o Postgres

El sistema SHALL poder cargar el catálogo desde un archivo JSON o desde
Postgres y SHALL preferir Postgres cuando haya `DATABASE_URL`, degradando al
JSON con un aviso si la base no responde o no tiene el catálogo.

#### Scenario: Base de datos disponible

- **WHEN** `DATABASE_URL` apunta a Postgres y la tabla del catálogo responde
- **THEN** el inventario usa el origen `postgres` y su snapshot

#### Scenario: Base de datos caída

- **WHEN** `DATABASE_URL` está definida pero Postgres no responde
- **THEN** el inventario usa el catálogo JSON, conserva los conteos y expone un aviso de degradación

#### Scenario: Ejecución con fixtures

- **WHEN** se pasa `--fixtures`
- **THEN** el sistema ignora `DATABASE_URL` y usa exclusivamente `demo/catalog.json`

### Requirement: Expone el inventario por CLI

El sistema SHALL ofrecer un comando `inventory` con salida de texto y `--json`,
sin exigir `DATABASE_URL`, y SHALL permitir cambiar las rutas de mapping y
catálogo con `--mapping` y `--catalog`.

#### Scenario: Inventario JSON

- **WHEN** se ejecuta `inventory --fixtures --json`
- **THEN** la salida es un JSON con snapshot, servicios y totales
- **AND** cada servicio incluye nombre, tipo, versión, producto, puertos, CVEs y revisadas

#### Scenario: Inventario sin base de datos

- **WHEN** se ejecuta `inventory` sin `DATABASE_URL`
- **THEN** el comando termina correctamente usando el catálogo JSON disponible

### Requirement: Declara los límites de la demo

El sistema SHALL presentar los conteos como "afectan de revisadas" y SHALL
declarar que el catálogo corresponde a un snapshot de Debian trixie, que la
severidad es la urgencia de Debian y que no hay sincronización en vivo.

#### Scenario: Lectura de un conteo cero

- **WHEN** un producto muestra `0/261`
- **THEN** la interfaz explica que significa 0 afectan de 261 revisadas y no que el servicio sea seguro

#### Scenario: Contenedor sin catálogo

- **WHEN** un contenedor mapeado no tiene producto en el catálogo
- **THEN** el inventario muestra `—` y "sin catálogo", sin inferir que está libre de CVEs
