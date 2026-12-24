# Spec Delta

## ADDED Requirements

### Requirement: Último contacto en contactos autenticados de ingesta

Todo contacto autenticado a `POST /api/scans` SHALL actualizar `last_seen` del host con
hora del servidor. Con token de agente SHALL usar el host del token antes de validar el
cuerpo, aun si el payload falla o el escaneo se rechaza. Con `API_KEY` administrativa
SHALL usar el host del payload una vez validado, aun si la ingesta posterior falla.
Credenciales ausentes, inválidas o revocadas SHALL NOT actualizar `last_seen`.

#### Scenario: Token válido con cuerpo inválido

- **WHEN** un token activo de `ci-web-01` envía un JSON inválido a `POST /api/scans`
- **THEN** la respuesta es 400
- **AND** `last_seen` de `ci-web-01` se actualiza

#### Scenario: Escaneo retrocedido con API key

- **WHEN** se envía con `API_KEY` un escaneo válido de `ci-db-01` con `scanned_at` anterior al último aceptado
- **THEN** la respuesta es 409 y no se modifica el escaneo
- **AND** `last_seen` de `ci-db-01` se actualiza

#### Scenario: Host distinto al token

- **WHEN** un token activo de `ci-web-01` envía un payload con `host=ci-db-01`
- **THEN** la respuesta es 403 y no se ingiere nada
- **AND** solo se actualiza `last_seen` de `ci-web-01`

#### Scenario: Token revocado o ausente

- **WHEN** la petición no trae Bearer o usa un token revocado
- **THEN** la respuesta es 401
- **AND** ningún host cambia su `last_seen`

#### Scenario: Fallo al registrar el contacto

- **WHEN** el almacenamiento no puede actualizar `last_seen`
- **THEN** la petición responde 500
