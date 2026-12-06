# Spec Delta: local-inventory

## MODIFIED Requirements

### Requirement: Resuelve el producto curado

El sistema SHALL mapear cada servicio a un producto del catálogo usando la
unidad, el `ExecStart`, el paquete de la distribución (`dpkg` en Debian,
`pacman` en Arch), el repositorio de la imagen o el nombre de la unidad como
respaldo. Un servicio sin coincidencia SHALL marcarse como no mapeado.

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

El sistema SHALL obtener las CVEs de cada servicio desde la detección por
versión exacta (`vuln-detection`) y SHALL calcular por producto cuántas CVEs
afectan a la versión instalada. El catálogo JSON curado SHALL seguir
disponible como respaldo offline en Debian, como demo con `--fixtures` y como
`--catalog` explícito; SHALL NOT usarse implícitamente como catálogo de un host
Arch.

#### Scenario: Producto con CVEs revisadas

- **WHEN** un servicio tiene paquetes con CVEs según la detección
- **THEN** el inventario muestra cuántas afectan y la fecha de la base usada

#### Scenario: Producto sin catálogo

- **WHEN** no hay detección ni catálogo para el producto de un servicio
- **THEN** el sistema muestra "sin datos" o `—`, nunca un `0` que sugiera seguridad

#### Scenario: Catálogo sin CVEs para el producto

- **WHEN** la detección corrió y no encontró CVEs para ese producto
- **THEN** el inventario reporta cero CVEs y la fecha de la base, sin inventar datos

### Requirement: Carga el catálogo desde JSON o Postgres

El sistema SHALL poder cargar el catálogo desde un archivo JSON o desde
Postgres, y `cmd/server` SHALL preferir Postgres cuando haya `DATABASE_URL`,
degradando al JSON con un aviso si la base no responde. El binario `cmd/tui`
SHALL funcionar sin Postgres: SHALL guardar escaneos y cachés en SQLite local y
SHALL usar el catálogo JSON como respaldo offline en Debian, con `--fixtures`
o con `--catalog` explícito. `cmd/tui` SHALL NOT importar el driver de Postgres.
Con `--fixtures`, el inventario SHALL ser determinista: host Debian de
`demo/host-fixtures.json` más catálogo JSON, sin comandos de descubrimiento del
host real.

#### Scenario: Base de datos disponible

- **WHEN** `cmd/server` corre con `DATABASE_URL` y la tabla del catálogo responde
- **THEN** usa el origen `postgres` y su snapshot

#### Scenario: Base de datos caída

- **WHEN** `cmd/server` tiene `DATABASE_URL` pero Postgres no responde
- **THEN** usa el catálogo JSON y expone un aviso de degradación

#### Scenario: Ejecución sin base de datos

- **WHEN** se ejecuta `cmd/tui` en una máquina sin Postgres ni `DATABASE_URL`
- **THEN** el inventario funciona y guarda su estado en el archivo SQLite local

#### Scenario: Ejecución con fixtures

- **WHEN** se pasa `--fixtures`
- **THEN** el sistema usa exclusivamente el host y los fixtures de `demo/`
- **AND** no ejecuta comandos de descubrimiento del host ni hace llamadas de red

#### Scenario: Dependencias del binario

- **WHEN** se ejecuta `go list -deps ./cmd/tui`
- **THEN** la salida no incluye `github.com/jackc/pgx`

### Requirement: Expone el inventario por CLI

El sistema SHALL ofrecer un comando `inventory` en `cmd/tui` con salida de
texto y `--json`, sin exigir `DATABASE_URL`, y SHALL permitir cambiar las rutas
de mapping y catálogo con `--mapping` y `--catalog`. El JSON SHALL conservar
los campos actuales y SHALL agregar el ámbito de cada puerto, los hallazgos de
exposición, la clasificación de prioridad, la alerta del CSIRT que menciona
cada CVE y la familia/backend de paquetes usados.

#### Scenario: Inventario JSON

- **WHEN** se ejecuta `inventory --fixtures --json`
- **THEN** la salida es un JSON con snapshot, servicios y totales
- **AND** cada servicio incluye nombre, tipo, versión, producto, puertos, CVEs y revisadas
- **AND** cada puerto incluye su ámbito y cada hallazgo su prioridad
- **AND** el nivel superior incluye `distro`, `package_backend` y `package_source`

#### Scenario: CVE alertada en Chile

- **WHEN** una CVE del inventario aparece en una alerta del CSIRT
- **THEN** su entrada incluye el código, título, fecha y URL de la alerta
- **AND** la fuente `csirt` aparece con la fecha de la consulta usada

#### Scenario: Inventario sin base de datos

- **WHEN** se ejecuta `inventory` sin `DATABASE_URL`
- **THEN** el comando termina correctamente
