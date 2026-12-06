# Spec Delta: scan-ingestion

## Purpose

Permite que el servidor reciba el JSON de un escaneo local, lo valide y lo
convierta en la watchlist `exact` del host, reemplazando el estado anterior de
forma atómica y exponiendo la frescura de cada escaneo.

## ADDED Requirements

### Requirement: Contrato de escaneo versionado

El JSON ingerido SHALL declarar `contract_version`, `host` y `scanned_at` en el
nivel superior, además de `services` y, opcionalmente, `sources`. La versión
soportada SHALL ser explícita; una versión desconocida, un `host` con caracteres
fuera de `[A-Za-z0-9._-]` o un `scanned_at` ausente SHALL rechazar la ingesta
sin escribir nada.

#### Scenario: Payload válido

- **WHEN** se envía un escaneo con `contract_version=1`, `host=ci-web-01` y
  `scanned_at` en RFC 3339
- **THEN** el escaneo se acepta y se persisten host, fecha y servicios

#### Scenario: Versión desconocida

- **WHEN** se envía `contract_version=99`
- **THEN** la ingesta responde 400 con un mensaje que nombra la versión recibida
- **AND** no se modifican escaneos ni watchlist

#### Scenario: Host inválido

- **WHEN** el `host` viene vacío o contiene `/` o espacios
- **THEN** la ingesta responde 400 con un mensaje que nombra `host`
- **AND** no se modifican escaneos ni watchlist

#### Scenario: Fecha de escaneo ausente

- **WHEN** el payload no incluye `scanned_at` o no es RFC 3339
- **THEN** la ingesta responde 400 con un mensaje que nombra `scanned_at`

### Requirement: Entradas de watchlist derivadas de servicios

Cada servicio del escaneo con `cpe.vendor` y `cpe.product` SHALL convertirse en
un ítem de watchlist de modo `exact`, origen `scan`, host del escaneo y etiqueta
normalizada `<host>/<servicio>`. Un servicio sin `cpe` SHALL omitirse y contarse
como sin mapear; dos servicios que produzcan la misma etiqueta SHALL deduplicarse
y reportarse como aviso.

#### Scenario: Servicio con CPE

- **WHEN** el escaneo incluye el servicio `apache2` con
  `cpe={vendor:"apache", product:"http_server"}`
- **THEN** la watchlist del host contiene un ítem `exact` con esa etiqueta y
  ese vendor/product

#### Scenario: Servicio sin CPE

- **WHEN** un servicio no trae `cpe`
- **THEN** no se crea ítem para ese servicio
- **AND** la respuesta informa cuántos servicios quedaron sin mapear

#### Scenario: Etiqueta duplicada en el mismo escaneo

- **WHEN** dos servicios del payload producen la etiqueta `ci-web-01/nginx`
- **THEN** se guarda un solo ítem
- **AND** la respuesta incluye un aviso de duplicado

### Requirement: Reemplazo atómico por host

La ingesta SHALL reemplazar en una sola transacción las entradas de origen
`scan` del host y sus fuentes, sin tocar las entradas manuales ni las de otros
hosts. Un fallo en cualquier paso SHALL revertir el escaneo completo.

#### Scenario: Dos hosts distintos

- **WHEN** se ingiere un escaneo de `ci-web-01` y luego uno de `ci-db-01`
- **THEN** la watchlist conserva las entradas de ambos hosts
- **AND** cada entrada muestra su host

#### Scenario: Escaneo con menos servicios

- **WHEN** el segundo escaneo de un host ya no incluye un servicio del primero
- **THEN** la entrada de ese servicio desaparece de la watchlist
- **AND** los servicios restantes se conservan

#### Scenario: Fallo a mitad de la ingesta

- **WHEN** una inserción falla después de borrar las entradas anteriores
- **THEN** la transacción se revierte
- **AND** la watchlist y el último escaneo quedan como estaban

#### Scenario: Colisión con una entrada manual

- **WHEN** el escaneo produce la etiqueta `ci-web-01/nginx` y ya existe un ítem
  manual con esa misma etiqueta
- **THEN** la ingesta responde 409 con un mensaje que nombra la etiqueta
- **AND** no se reemplaza nada

### Requirement: Idempotencia y rechazo de escaneos retrocedidos

Repetir la ingesta del mismo `host` y `scanned_at` SHALL dejar el mismo estado
sin duplicar entradas. Un escaneo con `scanned_at` anterior al último aceptado
para ese host SHALL rechazarse con 409 sin modificar la watchlist.

#### Scenario: Misma ingesta dos veces

- **WHEN** se ingiere dos veces el mismo payload
- **THEN** la segunda respuesta informa el mismo conjunto de servicios
- **AND** la watchlist no duplica entradas

#### Scenario: Escaneo más antiguo

- **WHEN** el host ya tiene un escaneo de las 12:00 y se ingiere uno de las
  11:00
- **THEN** la ingesta responde 409
- **AND** la watchlist y la frescura siguen mostrando el escaneo de las 12:00

### Requirement: Frescura por host y respuesta de la ingesta

La ingesta SHALL persistir el escaneo con su fecha, sus fuentes y los conteos de
servicios, mapeados y sin mapear. La respuesta SHALL devolver host,
`scanned_at`, servicios, mapeados, sin mapear, entradas reemplazadas y avisos,
para que el operador pueda verificar qué se ingirió.

#### Scenario: Respuesta con conteos

- **WHEN** un escaneo trae 10 servicios, 7 con CPE y 3 sin CPE
- **THEN** la respuesta informa 10 servicios, 7 mapeados y 3 sin mapear
- **AND** informa cuántas entradas de watchlist se reemplazaron

#### Scenario: Frescura consultable

- **WHEN** el panel consulta el host después de una ingesta
- **THEN** muestra la fecha del último escaneo y la fecha de cada fuente
  informada por el escáner
