# Spec Delta

## MODIFIED Requirements

### Requirement: Ingesta de escaneos autenticada

`POST /api/scans` SHALL aceptar el JSON de un escaneo local con
`Content-Type: application/json`. Con `API_KEY` vacía SHALL responder 503; con
`API_KEY` configurada SHALL aceptar el Bearer administrativo o un token de
agente activo vinculado al host del payload. Un token ausente, desconocido o
revocado SHALL responder 401; uno de otro host SHALL responder 403. El cuerpo
SHALL limitarse a 8 MiB y los errores de contrato, conflicto o escaneo
retrocedido SHALL responder 4xx sin escribir datos.

#### Scenario: Ingesta válida

- **WHEN** se envía un escaneo válido con Bearer correcto
- **THEN** la respuesta es 200 con host, fecha, servicios, mapeados, sin mapear
  y entradas reemplazadas

#### Scenario: Ingesta con token de agente

- **WHEN** se envía un escaneo con un token activo vinculado al `host` del
  payload
- **THEN** la respuesta es 200
- **AND** el escaneo persiste el `agent_id` recibido

#### Scenario: Servidor sin API key

- **WHEN** `API_KEY` está vacía y se envía `POST /api/scans`
- **THEN** la respuesta es 503

#### Scenario: Token inválido

- **WHEN** `API_KEY` está configurada y el Bearer falta, no coincide con
  `API_KEY` ni con un token de agente activo, o el token está revocado
- **THEN** la respuesta es 401 con challenge Bearer

#### Scenario: Token de otro host

- **WHEN** el Bearer es un token activo de `ci-web-01` y el payload declara
  `host=ci-db-01`
- **THEN** la respuesta es 403 con un mensaje que explica la discrepancia
- **AND** no se modifica ningún escaneo ni watchlist

#### Scenario: Contrato inválido

- **WHEN** el cuerpo no es JSON, le falta `host`, `agent_id`, `scanned_at` o
  `contract_version`, o declara una versión desconocida
- **THEN** la respuesta es 400 con un mensaje que nombra el campo inválido

#### Scenario: Cuerpo demasiado grande

- **WHEN** el cuerpo supera 8 MiB
- **THEN** la respuesta es 413
- **AND** no se modifica la watchlist

#### Scenario: Escaneo rechazado por estado

- **WHEN** el escaneo es más antiguo que el último del host, su etiqueta
  colisiona con una entrada manual activa o el host/`agent_id` entra en
  conflicto
- **THEN** la respuesta es 409 con un mensaje que explica el conflicto
- **AND** no se reemplaza la watchlist del host
