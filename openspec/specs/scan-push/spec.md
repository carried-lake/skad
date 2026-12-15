# scan-push Specification

## Purpose

Define el comportamiento del agente local que empuja escaneos al servidor
central: identidad persistente, payload acotado, comando manual y configuración
validada del cliente HTTP.

## Requirements

### Requirement: Identidad persistente del agente

El agente SHALL generar un `agent_id` UUID v4 aleatorio la primera vez que usa
su base SQLite local y SHALL persistirlo; las corridas posteriores sobre la
misma base SHALL reutilizar el mismo valor y una base local distinta SHALL
generar otro.

#### Scenario: Primer uso de la base local

- **WHEN** el agente abre una base SQLite nueva y consulta su identidad
- **THEN** genera un UUID v4 y lo persiste en la base
- **AND** devuelve ese mismo valor en la consulta

#### Scenario: Reutilización entre corridas

- **WHEN** se ejecuta `inventory` o `watch` dos veces sobre la misma base
- **THEN** ambos escaneos usan el mismo `agent_id`
- **AND** no se genera un UUID nuevo en la segunda corrida

#### Scenario: Otra base local

- **WHEN** se usa una base SQLite distinta
- **THEN** el `agent_id` generado es distinto del de la primera base

### Requirement: Payload de push v2 acotado

El push SHALL enviar a `POST /api/scans` un JSON con `contract_version=2`,
`host`, `agent_id`, `scanned_at`, `services` y `sources`; SHALL omitir
`findings`, `priority`, `changes` y `warnings`. Cada servicio SHALL conservar
nombre, tipo, versión, producto y CPE opcional, y `scanned_at` SHALL ir en RFC
3339 UTC.

#### Scenario: Payload mínimo

- **WHEN** se arma el push de un inventario con hallazgos y prioridad
- **THEN** el JSON enviado contiene solo los campos del contrato v2
- **AND** no incluye `findings`, `priority`, `changes` ni `warnings`

#### Scenario: Servicios con y sin CPE

- **WHEN** el inventario tiene un servicio con CPE y otro sin CPE
- **THEN** el payload conserva el CPE del primero
- **AND** el segundo se envía sin `cpe`
- **AND** se conservan nombre, tipo, versión y producto de ambos

#### Scenario: Fecha del escaneo

- **WHEN** el inventario tiene `scanned_at` en otra zona horaria
- **THEN** el payload lo envía como RFC 3339 en UTC

### Requirement: `inventory --push` manual

Cuando se pasa `--push`, `inventory` SHALL guardar el escaneo local y enviarlo
al servidor configurado; con `--json`, stdout SHALL contener solo el JSON del
inventario y los avisos/resultado del push SHALL ir a stderr. El comando SHALL
terminar con código 0 si el push responde 200 y con código distinto de 0 si
falla la configuración, la red o el servidor.

#### Scenario: Push manual exitoso

- **WHEN** se ejecuta `inventory --push` con configuración válida y el servidor
  responde 200
- **THEN** el escaneo se envía al servidor
- **AND** el comando termina con código 0

#### Scenario: Fallo del push manual

- **WHEN** se ejecuta `inventory --push` y el servidor responde 409 o no está
  disponible
- **THEN** el error se informa por stderr
- **AND** el comando termina con código distinto de 0

#### Scenario: JSON limpio con push

- **WHEN** se ejecuta `inventory --json --push`
- **THEN** stdout contiene solo el JSON del inventario, parseable
- **AND** el resultado o error del push aparece en stderr

### Requirement: Configuración validada del cliente de push

`SKAD_SERVER_URL` SHALL ser una URL absoluta `http` o `https`; si está definida,
`SKAD_API_KEY` SHALL ser no vacía y el host SHALL ser explícito vía `--host` o
`SKAD_HOST` en modo push, sin caer al hostname del sistema. Un valor inválido
SHALL impedir la ejecución con un mensaje que nombre la variable o el host, y el
token SHALL NOT registrarse en logs ni imprimirse.

#### Scenario: URL inválida

- **WHEN** `SKAD_SERVER_URL` no es una URL absoluta `http`/`https`
- **THEN** el comando falla con un error que nombra `SKAD_SERVER_URL`
- **AND** no realiza ningún request

#### Scenario: URL sin token

- **WHEN** `SKAD_SERVER_URL` está definida y `SKAD_API_KEY` está vacía
- **THEN** el comando falla con un error que nombra `SKAD_API_KEY`
- **AND** no realiza ningún request

#### Scenario: Push sin host explícito

- **WHEN** se ejecuta `inventory --push` o `watch` con URL configurada sin
  `--host` y sin `SKAD_HOST`
- **THEN** el comando falla con un error que explica que falta el host
- **AND** no usa el hostname de la máquina como sustituto

#### Scenario: Flag sobre entorno

- **WHEN** `SKAD_HOST=old` y se pasa `--host=ci-web-01`
- **THEN** el push usa `ci-web-01`
- **AND** el token no aparece en la salida ni en el log

### Requirement: Cliente HTTP con timeout y errores explícitos

El cliente SHALL enviar `POST /api/scans` con `Content-Type: application/json`
y `Authorization: Bearer <SKAD_API_KEY>`, con timeout de 10 s por request, y
SHALL reportar el status HTTP y el mensaje del servidor cuando la respuesta no
sea 200, sin reintentos automáticos.

#### Scenario: Respuesta exitosa

- **WHEN** el servidor responde 200 con el resumen de ingesta
- **THEN** el cliente devuelve ese resumen al llamador

#### Scenario: Timeout

- **WHEN** el servidor no responde dentro de 10 s
- **THEN** el cliente devuelve un error de timeout
- **AND** no inicia otro request automáticamente

#### Scenario: Error HTTP del servidor

- **WHEN** el servidor responde 401, 403, 409 o 5xx
- **THEN** el error incluye el status y el cuerpo de respuesta
- **AND** el comando manual termina con código distinto de 0
