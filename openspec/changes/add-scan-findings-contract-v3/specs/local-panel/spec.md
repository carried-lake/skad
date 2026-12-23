# Spec Delta: local-panel

## ADDED Requirements

### Requirement: Hallazgos v3 en la vista de máquinas

Para un host con último escaneo v3, `/maquinas` y `/maquinas/{host}` SHALL usar
los hallazgos persistidos del host en vez del matching por producto. El detalle
SHALL mostrar CVE, servicio, versión instalada, versión corregida, severidad y
evidencia; un host con último escaneo v2 SHALL conservar el matching por
producto y CPE.

#### Scenario: Host v3 con hallazgos

- **WHEN** el último escaneo de `ci-web-01` es v3 con dos hallazgos, uno de
  `apache2` en versión `2.4.62-1` con `fixed_version=2.4.66-1`, severidad `ALTA`
  y evidencia `escucha en 0.0.0.0:80`
- **THEN** `/maquinas/ci-web-01` muestra los dos hallazgos con CVE, servicio,
  versión instalada, versión corregida, severidad y evidencia
- **AND** no muestra CVEs obtenidas del matching por producto de la watchlist
- **AND** `/maquinas` cuenta los hallazgos de ese host y no los matches de
  producto

#### Scenario: Host v3 sin hallazgos

- **WHEN** el último escaneo de `ci-web-01` es v3 con `findings` vacío y el
  catálogo global tiene CVEs del producto `apache/http_server`
- **THEN** el detalle muestra un estado vacío de hallazgos
- **AND** no cae al matching por producto ni inventa CVEs
- **AND** el listado muestra cero hallazgos para ese host

#### Scenario: Host v2 conserva el fallback

- **WHEN** el último escaneo de `ci-srv-v2` declara `contract_version=2`
- **THEN** el detalle mantiene la tabla de CVEs acotada al matching por
  producto de la watchlist
- **AND** el listado conserva el conteo de CVEs por host

#### Scenario: Un escaneo v3 nuevo actualiza la vista

- **WHEN** `ci-web-01` tenía hallazgos de un escaneo v3 anterior y se ingiere
  un escaneo v3 nuevo con otros hallazgos
- **THEN** `/maquinas/ci-web-01` muestra solo los hallazgos del escaneo nuevo
- **AND** el listado refleja los conteos nuevos

#### Scenario: Hallazgos de otro host no contaminan

- **WHEN** `ci-db-01` tiene hallazgos v3 y se consulta `ci-web-01`
- **THEN** la vista de `ci-web-01` muestra solo sus hallazgos
- **AND** los conteos de la lista no suman hallazgos de otros hosts

#### Scenario: Nota de origen según la versión

- **WHEN** el detalle muestra un host v3
- **THEN** indica que los hallazgos fueron reportados por el agente con su
  versión instalada
- **AND** un host v2 conserva la nota de que el cruce es por producto/CPE y no
  compara la versión

#### Scenario: Estructura accesible de hallazgos

- **WHEN** se renderiza la tabla de hallazgos v3
- **THEN** la tabla tiene `caption`, encabezados con `scope="col"` y filas con
  `scope="row"`
- **AND** la página no incluye `<script>` ni atributos `style` inline
- **AND** un `fixed_version` vacío se muestra como `—` sin inventar una versión
