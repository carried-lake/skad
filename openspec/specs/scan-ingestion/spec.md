# scan-ingestion Specification

## Purpose

Permite que el servidor reciba el JSON de un escaneo local, lo valide y lo
convierta en la watchlist `exact` del host, reemplazando el estado anterior de
forma atómica y exponiendo la frescura de cada escaneo.

## Requirements

### Requirement: Contrato de escaneo versionado

El JSON ingerido SHALL declarar `contract_version=2`, `host`, `agent_id` y
`scanned_at` en el nivel superior, además de `services` y, opcionalmente,
`sources`. Una versión distinta de 2, un `host` o `agent_id` con caracteres
fuera de `[A-Za-z0-9._-]`, un `agent_id` vacío o un `scanned_at` ausente SHALL
rechazar la ingesta con 400 sin escribir nada.

#### Scenario: Payload válido

- **WHEN** se envía un escaneo con `contract_version=2`, `host=ci-web-01`,
  `agent_id=0b0e7c2d-3d5a-4d6e-9b0f-8f5f4a1c2d3e` y `scanned_at` en RFC 3339
- **THEN** el escaneo se acepta y se persisten host, agente, fecha y servicios

#### Scenario: Versión desconocida

- **WHEN** se envía `contract_version=99` o `contract_version=1`
- **THEN** la ingesta responde 400 con un mensaje que nombra la versión recibida
- **AND** no se modifican escaneos ni watchlist

#### Scenario: Host inválido

- **WHEN** el `host` viene vacío o contiene `/` o espacios
- **THEN** la ingesta responde 400 con un mensaje que nombra `host`
- **AND** no se modifican escaneos ni watchlist

#### Scenario: Agent ID ausente o inválido

- **WHEN** el payload no incluye `agent_id` o contiene caracteres fuera de
  `[A-Za-z0-9._-]`
- **THEN** la ingesta responde 400 con un mensaje que nombra `agent_id`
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

La ingesta SHALL marcar `deleted_at` en una sola transacción las entradas
activas de origen `scan` del host e insertar las nuevas, sin tocar las entradas
manuales ni las de otros hosts. Un fallo en cualquier paso SHALL revertir el
escaneo completo y dejar intacto el estado anterior.

#### Scenario: Dos hosts distintos

- **WHEN** se ingiere un escaneo de `ci-web-01` y luego uno de `ci-db-01`
- **THEN** la watchlist activa conserva las entradas de ambos hosts
- **AND** cada entrada muestra su host

#### Scenario: Escaneo con menos servicios

- **WHEN** el segundo escaneo de un host ya no incluye un servicio del primero
- **THEN** la entrada de ese servicio queda con `deleted_at` y desaparece de la
  watchlist activa
- **AND** los servicios restantes se conservan activos

#### Scenario: Fallo a mitad de la ingesta

- **WHEN** una inserción falla después de marcar las entradas anteriores
- **THEN** la transacción se revierte
- **AND** la watchlist activa y el último escaneo quedan como estaban

#### Scenario: Colisión con una entrada manual

- **WHEN** el escaneo produce la etiqueta `ci-web-01/nginx` y existe un ítem
  manual activo con esa misma etiqueta
- **THEN** la ingesta responde 409 con un mensaje que nombra la etiqueta
- **AND** no se reemplaza nada

#### Scenario: Ítem manual borrado no bloquea

- **WHEN** existe un ítem manual con la etiqueta `ci-web-01/nginx` y tiene
  `deleted_at` definido
- **THEN** el escaneo puede crear una entrada activa con esa etiqueta
- **AND** el ítem manual borrado no aparece en la watchlist activa

### Requirement: Idempotencia y rechazo de escaneos retrocedidos

Repetir la ingesta del mismo `host` y `scanned_at` SHALL dejar el mismo
conjunto de entradas activas sin duplicar entradas activas; las filas
reemplazadas MAY conservarse con `deleted_at` para auditoría. Un escaneo con
`scanned_at` anterior al último aceptado para ese host SHALL rechazarse con 409
sin modificar la watchlist activa.

#### Scenario: Misma ingesta dos veces

- **WHEN** se ingiere dos veces el mismo payload
- **THEN** la segunda respuesta informa el mismo conjunto de servicios
- **AND** la watchlist activa no duplica entradas

#### Scenario: Escaneo más antiguo

- **WHEN** el host ya tiene un escaneo de las 12:00 y se ingiere uno de las
  11:00
- **THEN** la ingesta responde 409
- **AND** la watchlist activa y la frescura siguen mostrando el escaneo de las 12:00

### Requirement: Conflicto de identidad host y agent_id

La ingesta SHALL rechazar con 409 y sin escribir cuando el host ya tiene un
último escaneo con otro `agent_id`, o cuando el `agent_id` recibido ya está
asociado a otro host en escaneos previos. La misma pareja host/`agent_id` SHALL
seguir aceptándose.

#### Scenario: Clon con mismo host

- **WHEN** `ci-web-01` ya fue escaneado con un `agent_id` y llega otro escaneo
  del mismo host con un `agent_id` distinto
- **THEN** la ingesta responde 409 con un mensaje que explica la colisión
- **AND** no se modifican escaneos ni watchlist

#### Scenario: Mismo agente en otro host

- **WHEN** un `agent_id` ya asociado a `ci-web-01` llega en un escaneo con
  `host=ci-db-01`
- **THEN** la ingesta responde 409
- **AND** no se modifican escaneos ni watchlist

#### Scenario: Misma pareja repetida

- **WHEN** llega un escaneo nuevo de `ci-web-01` con el mismo `agent_id` ya
  aceptado para ese host
- **THEN** la ingesta continúa normalmente y valida fecha y etiquetas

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

### Requirement: Hallazgos CVE enriquecidos en la ingesta

La ingesta SHALL aceptar en cada hallazgo v3 `kind` (vacío equivale a `cve`),
`priority` (vacío, `actuar` o `revisar`), `exposed`, `kev`, `kev_added`, `epss` y
`epss_percentile`, y SHALL persistirlos en `findings`. Para `kind=cve` SHALL exigir
`cve_id` y `version` no vacíos. Un `epss` o percentil fuera de [0,1] o un `priority`
desconocido SHALL responder 400 sin escribir.

#### Scenario: CVE enriquecida persistida

- **WHEN** llega un hallazgo v3 con `kind=cve`, `priority=actuar`, `exposed=true`, `kev=true` y `epss=0.91`
- **THEN** la ingesta lo guarda en `findings` con esos campos y responde 200
- **AND** el detalle de la máquina lo devuelve con los mismos valores

#### Scenario: Payload v3 anterior sin campos nuevos

- **WHEN** llega un payload v3 de un agente previo sin `kind`, `priority` ni métricas KEV/EPSS
- **THEN** la ingesta lo acepta y persiste el hallazgo con `kind=cve`, prioridad vacía y métricas nulas

#### Scenario: Métrica o prioridad inválida

- **WHEN** un hallazgo trae `epss=1.5` o `priority=urgente`
- **THEN** la ingesta responde 400 con un mensaje que nombra el hallazgo inválido
- **AND** no modifica escaneos, hallazgos ni triage

### Requirement: Hallazgos de exposición en la ingesta

La ingesta SHALL aceptar los `kind` de exposición `telnet`, `ssh-unused` y
`all-interfaces`, con `cve_id` y `version` vacíos, y SHALL persistirlos en `findings`
junto con severidad, servicio, evidencia, fuente y prioridad. Un `kind` fuera del
conjunto permitido SHALL responder 400 sin escribir.

#### Scenario: Hallazgo de exposición persistido

- **WHEN** llega un hallazgo v3 con `kind=telnet`, `cve_id=""`, `version=""`, severidad alta y prioridad `actuar`
- **THEN** la ingesta lo guarda en `findings` con `cve_id` y `version` nulos o vacíos
- **AND** reemplaza los hallazgos anteriores del host dentro de la misma transacción

#### Scenario: Tipo de hallazgo inválido

- **WHEN** llega un hallazgo v3 con `kind=desconocido`
- **THEN** la ingesta responde 400 con un mensaje que nombra el hallazgo inválido
- **AND** no modifica los hallazgos del host

### Requirement: Reflejo atómico del snapshot de triage

Si un payload v3 incluye el campo `triage`, la ingesta SHALL validar `key` no vacía y
única, un estado de los cuatro válidos, nota acotada y `updated_at` RFC 3339, y SHALL
reemplazar en la misma transacción todas las filas de `triage_states` de ese host por
el snapshot recibido. Un snapshot vacío SHALL borrar solo las filas del host. Si el
campo `triage` no viene, SHALL conservar las filas existentes del host.

#### Scenario: Snapshot con estado y nota

- **WHEN** llega un payload v3 con `triage` que incluye `cve:CVE-2026-0001:apache2`, estado `mitigado` y nota `parche pendiente`
- **THEN** `triage_states` queda con esa fila para el host, estado y nota
- **AND** otra clave previa del mismo host que no está en el snapshot desaparece

#### Scenario: Snapshot vacío de un host

- **WHEN** llega un payload v3 con `triage=[]` del host `ci-web-01`
- **THEN** se borran las filas de triage de `ci-web-01`
- **AND** las filas de `ci-db-01` se conservan

#### Scenario: Estado de triage inválido

- **WHEN** el snapshot incluye `state=ignorado` o una clave duplicada
- **THEN** la ingesta responde 400
- **AND** no se modifican escaneos, hallazgos ni filas de triage

#### Scenario: Push previo sin triage

- **WHEN** un payload v3 válido no trae el campo `triage`
- **THEN** la ingesta se completa normalmente
- **AND** las filas de triage existentes del host no cambian

### Requirement: Persistencia y lectura de último contacto por host

El servidor SHALL mantener `host_status(host, last_seen)` con una fila por host. La
migración SHALL crear la tabla de forma aditiva e idempotente y completar `last_seen` con
`max(received_at)` de los escaneos existentes. Las lecturas de últimos escaneos y del
detalle de máquina SHALL exponer `last_seen` del host además de `scanned_at`.

#### Scenario: Backfill de hosts existentes

- **WHEN** la migración corre sobre una base con escaneos previos de `ci-web-01`
- **THEN** `host_status` tiene una fila para `ci-web-01` con el mayor `received_at` de sus escaneos
- **AND** aplicarla dos veces no duplica filas ni falla

#### Scenario: Último contacto posterior al escaneo

- **WHEN** un contacto autenticado actualiza `last_seen` sin que se acepte un escaneo nuevo
- **THEN** el último escaneo conserva su fecha anterior
- **AND** la lectura del host devuelve `last_seen` más reciente que `scanned_at`
