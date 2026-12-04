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
