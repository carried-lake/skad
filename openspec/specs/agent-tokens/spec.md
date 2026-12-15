# agent-tokens Specification

## Purpose

Permite emitir y revocar credenciales individuales por agente, guardadas solo
como hash y vinculadas a un host, para separar la ingesta de escaneos de la
credencial del panel y de administración.

## Requirements

### Requirement: Emisión de tokens por agente

`skad-server agent-token issue --host <host>` SHALL validar el host con el
formato de escaneo, generar un token aleatorio de al menos 32 bytes, imprimir
por stdout su id, host y token una sola vez, y persistir solo el hash SHA-256
del token junto al host y la fecha de creación. Un host inválido o un fallo de
base SHALL terminar con código distinto de 0; el token SHALL NOT escribirse en
logs ni guardarse en claro.

#### Scenario: Emisión válida

- **WHEN** se ejecuta `skad-server agent-token issue --host ci-web-01`
- **THEN** la salida incluye un id, el host `ci-web-01` y un token nuevo
- **AND** en la base queda guardado el hash SHA-256 y no el token completo

#### Scenario: Host inválido

- **WHEN** se pide un token para un host con `/`, espacios o vacío
- **THEN** el comando falla con un mensaje que nombra el host
- **AND** no se inserta ningún token

#### Scenario: Tokens distintos

- **WHEN** se emiten dos tokens para hosts distintos
- **THEN** los tokens y sus hashes son distintos
- **AND** cada uno queda vinculado a su host

### Requirement: Alcance limitado del token de agente

Un token activo SHALL autenticar únicamente `POST /api/scans` y solo cuando el
`host` del payload coincide con el host vinculado. El token SHALL NOT servir
para el login del panel ni para otras mutaciones de la API; un token ausente,
desconocido o revocado SHALL responder 401 y un token válido de otro host SHALL
responder 403 sin escribir datos.

#### Scenario: Ingesta con token del host

- **WHEN** un agente envía un escaneo de `ci-web-01` con un token activo
  vinculado a `ci-web-01`
- **THEN** la ingesta se autoriza y procesa normalmente

#### Scenario: Token usado en otro host

- **WHEN** un token de `ci-web-01` envía un payload con `host=ci-db-01`
- **THEN** la respuesta es 403 con un mensaje que explica la discrepancia
- **AND** no se modifica ningún escaneo ni watchlist

#### Scenario: Token fuera de la ingesta

- **WHEN** un token de agente se usa para `POST /api/cves` o para loguearse en
  el panel
- **THEN** la petición es rechazada como no autorizada
- **AND** el token no obtiene sesión ni permisos de administración

#### Scenario: Token revocado

- **WHEN** se intenta ingerir con un token cuyo `revoked_at` está definido
- **THEN** la respuesta es 401 con challenge Bearer

### Requirement: Revocación individual de tokens

`skad-server agent-token revoke --id <id>` SHALL marcar el token como revocado
sin afectar a los demás tokens del mismo host ni de otros hosts. El token
revocado SHALL dejar de aceptarse inmediatamente en `POST /api/scans`; un id
inexistente SHALL terminar con código distinto de 0.

#### Scenario: Revocar un token

- **WHEN** un host tiene dos tokens activos y se revoca uno por id
- **THEN** el token revocado recibe 401 en la siguiente ingesta
- **AND** el otro token sigue autorizando escaneos del mismo host

#### Scenario: Revocar un id inexistente

- **WHEN** se ejecuta `agent-token revoke --id` con un id que no existe
- **THEN** el comando termina con código distinto de 0
- **AND** no modifica otros tokens

#### Scenario: Revocación idempotente

- **WHEN** se revoca un token que ya estaba revocado
- **THEN** el comando no falla
- **AND** conserva la fecha de revocación original
