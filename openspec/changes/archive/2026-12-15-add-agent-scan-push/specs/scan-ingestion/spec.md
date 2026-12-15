# Spec Delta

## MODIFIED Requirements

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

## ADDED Requirements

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
