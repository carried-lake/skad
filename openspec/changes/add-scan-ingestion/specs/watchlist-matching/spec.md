# Spec Delta: watchlist-matching

## ADDED Requirements

### Requirement: Ítems de watchlist generados por escaneo

La watchlist SHALL distinguir el origen `manual` del origen `scan`. Un ítem de
origen `scan` SHALL llevar el host del escaneo, usar la etiqueta normalizada
`<host>/<servicio>` y modo `exact`; la etiqueta SHALL seguir siendo única en toda
la watchlist. El reemplazo de los ítems `scan` SHALL ser atómico por host y
SHALL NOT tocar los ítems manuales ni los de otros hosts. La baja manual SHALL
rechazar ítems de origen `scan`.

#### Scenario: Mismo servicio en dos hosts

- **WHEN** se ingieren escaneos de `ci-web-01` y `ci-db-01` que incluyen
  `nginx`
- **THEN** existen dos ítems: `ci-web-01/nginx` y `ci-db-01/nginx`
- **AND** cada uno conserva su host

#### Scenario: Reemplazo de un host

- **WHEN** se ingiere un nuevo escaneo del mismo host sin un servicio anterior
- **THEN** el ítem de ese servicio desaparece
- **AND** los ítems manuales y los de otros hosts no cambian

#### Scenario: Colisión con etiqueta manual

- **WHEN** ya existe un ítem manual con etiqueta `ci-web-01/nginx` y el escaneo
  intenta crear la misma etiqueta
- **THEN** el reemplazo falla con un error tipado de etiqueta en conflicto
- **AND** la watchlist conserva el ítem manual y el estado anterior del host

#### Scenario: Baja manual de un ítem de escaneo

- **WHEN** se intenta borrar por la vía manual un ítem de origen `scan`
- **THEN** el store devuelve un error tipado de operación no permitida
- **AND** el ítem sigue en la watchlist

#### Scenario: Ítems manuales sin host

- **WHEN** se crea un ítem por el formulario o el seed
- **THEN** queda con origen `manual` y sin host
- **AND** el matching y la baja se comportan como antes
