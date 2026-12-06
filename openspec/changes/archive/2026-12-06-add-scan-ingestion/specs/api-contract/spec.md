# Spec Delta: api-contract

## ADDED Requirements

### Requirement: Ingesta de escaneos autenticada

`POST /api/scans` SHALL aceptar el JSON de un escaneo local con
`Content-Type: application/json` y seguir el contrato de auth de las
mutaciones: 503 si no hay `API_KEY`, 401 si el token falta o no coincide. El
cuerpo SHALL limitarse a 8 MiB y los errores de contrato, colisión o escaneo
retrocedido SHALL responder 4xx sin escribir datos.

#### Scenario: Ingesta válida

- **WHEN** se envía un escaneo válido con Bearer correcto
- **THEN** la respuesta es 200 con host, fecha, servicios, mapeados, sin mapear
  y entradas reemplazadas

#### Scenario: Servidor sin API key

- **WHEN** `API_KEY` está vacía y se envía `POST /api/scans`
- **THEN** la respuesta es 503

#### Scenario: Token inválido

- **WHEN** `API_KEY` está configurada y el Bearer falta o no coincide
- **THEN** la respuesta es 401 con challenge Bearer

#### Scenario: Contrato inválido

- **WHEN** el cuerpo no es JSON, le falta `host`, `scanned_at` o
  `contract_version`, o declara una versión desconocida
- **THEN** la respuesta es 400 con un mensaje que nombra el campo inválido

#### Scenario: Cuerpo demasiado grande

- **WHEN** el cuerpo supera 8 MiB
- **THEN** la respuesta es 413
- **AND** no se modifica la watchlist

#### Scenario: Escaneo rechazado por estado

- **WHEN** el escaneo es más antiguo que el último del host o su etiqueta
  colisiona con una entrada manual
- **THEN** la respuesta es 409 con un mensaje que explica el conflicto
- **AND** no se reemplaza la watchlist del host
