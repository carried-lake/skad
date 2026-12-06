# Spec Delta: runtime-config

## MODIFIED Requirements

### Requirement: Validación de la configuración del panel

Cuando el panel está activo, `API_KEY` SHALL ser no vacía y `PANEL_SINCE`, si
está definida, SHALL ser una fecha válida. `TZ` SHALL corresponder a una zona
horaria cargable y `PANEL_COOKIE_SECURE` SHALL ser un booleano estricto (default
`false`). `SERVER_BIND` SHALL poder ser público porque el panel exige login. Un
valor inválido SHALL impedir el arranque con un mensaje que nombre la variable.

#### Scenario: Panel activo sin credencial

- **WHEN** `PANEL_ENABLED=true` y `API_KEY` está vacía
- **THEN** `Load` devuelve un error que menciona `API_KEY` y `PANEL_ENABLED`
- **AND** el servidor no arranca

#### Scenario: Panel con bind público

- **WHEN** `PANEL_ENABLED=true`, `API_KEY` no está vacía y
  `SERVER_BIND=0.0.0.0`
- **THEN** `Load` no devuelve error
- **AND** el panel sigue exigiendo login en cada request

#### Scenario: `PANEL_COOKIE_SECURE` inválido

- **WHEN** `PANEL_COOKIE_SECURE=casi`
- **THEN** `Load` devuelve un error que menciona `PANEL_COOKIE_SECURE`
- **AND** el servidor no arranca

#### Scenario: `PANEL_SINCE` inválido

- **WHEN** `PANEL_SINCE=ayer`
- **THEN** `Load` devuelve un error que menciona `PANEL_SINCE`
- **AND** el servidor no arranca

#### Scenario: `TZ` inválido

- **WHEN** `TZ=America/NoExiste`
- **THEN** `Load` devuelve un error que menciona `TZ`
- **AND** el servidor no arranca

#### Scenario: Configuración válida

- **WHEN** `PANEL_ENABLED=true`, `API_KEY` no está vacía, `SERVER_BIND=127.0.0.1`,
  `PANEL_COOKIE_SECURE=false`, `PANEL_SINCE=2026-11-01` y
  `TZ=America/Santiago`
- **THEN** la configuración carga sin error
