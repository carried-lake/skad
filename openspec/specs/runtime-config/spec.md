# runtime-config Specification

## Purpose
Validar al arranque los valores de configuración que el servidor asume
correctos, para fallar con un mensaje accionable en vez de degradar en silencio.

## Requirements

### Requirement: Validación estricta de HN_MAX_ITEMS

`HN_MAX_ITEMS` SHALL ser mayor que 0 cuando se carga la configuración del
servidor; un valor cero o negativo SHALL impedir el arranque con un error que
nombre la variable.

#### Scenario: Límite en cero

- **WHEN** se arranca el servidor con `HN_MAX_ITEMS=0`
- **THEN** `Load` devuelve un error que menciona `HN_MAX_ITEMS`
- **AND** el servidor no arranca

#### Scenario: Límite negativo

- **WHEN** se arranca el servidor con `HN_MAX_ITEMS=-1`
- **THEN** `Load` devuelve un error que menciona `HN_MAX_ITEMS`

#### Scenario: Límite válido

- **WHEN** se arranca el servidor con `HN_MAX_ITEMS=50`
- **THEN** la configuración carga sin error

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
