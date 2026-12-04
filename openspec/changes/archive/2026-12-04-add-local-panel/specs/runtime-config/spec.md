# Spec Delta: runtime-config

## ADDED Requirements

### Requirement: Validación de la configuración del panel

Cuando el panel está activo, `SERVER_BIND` SHALL ser una dirección loopback y
`PANEL_SINCE`, si está definida, SHALL ser una fecha válida. `TZ` SHALL
corresponder a una zona horaria cargable. Un valor inválido SHALL impedir el
arranque con un mensaje que nombre la variable.

#### Scenario: Panel con bind público

- **WHEN** `PANEL_ENABLED=true` y `SERVER_BIND=0.0.0.0`
- **THEN** `Load` devuelve un error que menciona `SERVER_BIND`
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

- **WHEN** `PANEL_ENABLED=true`, `SERVER_BIND=127.0.0.1`,
  `PANEL_SINCE=2026-11-01` y `TZ=America/Santiago`
- **THEN** la configuración carga sin error
