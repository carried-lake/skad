# Spec Delta

## MODIFIED Requirements

### Requirement: Derivación y validación de aliases

El modo `alias` SHALL usar los aliases normalizados del ítem. Los aliases SHALL
separarse por coma, deduplicarse, ignorar vacíos y limitarse a 20 por ítem. Un
alias SHALL rechazarse si coincide con la etiqueta o un alias de otro ítem
activo; la baja lógica libera sus etiquetas y aliases. Un ítem `exact` o
`vendor` MAY declarar aliases, y esos aliases SHALL seguir participando del
matching como coincidencias adicionales.

#### Scenario: Aliases duplicados y vacíos

- **WHEN** se envían los aliases `php8, PHP8, , php-fpm`
- **THEN** se guardan `php8` y `php-fpm`

#### Scenario: Alias igual a otra etiqueta

- **WHEN** existe la etiqueta `php8` en otro ítem y se intenta usar `php8`
  como alias
- **THEN** el alta falla con un error que nombra la etiqueta en conflicto
- **AND** no se escribe el alias

#### Scenario: Alias igual a otro alias activo

- **WHEN** un ítem activo posee el alias `apache2` y otro intenta declararlo
- **THEN** el alta falla con un error de validación que nombra el alias
- **AND** no se escribe el alias ni el ítem

#### Scenario: Alias liberado tras baja lógica

- **WHEN** el ítem dueño del alias `apache2` tiene baja lógica
- **AND** otro ítem intenta declarar `apache2` como alias
- **THEN** el alta tiene éxito
- **AND** el alias del ítem borrado no participa del matching

#### Scenario: Demasiados aliases

- **WHEN** se envían más de 20 aliases distintos
- **THEN** el alta falla con un error de validación

## ADDED Requirements

### Requirement: Validación uniforme de conflictos entre canales

Las altas y borradores de watchlist SHALL aplicar las mismas reglas de
normalización y conflicto de etiquetas y aliases. Un conflicto SHALL rechazarse
con error tipado antes de persistir y sin escrituras parciales.

#### Scenario: Conflicto de alias en borrador de encuesta

- **WHEN** la watchlist activa posee el alias `apache2`
- **AND** el borrador de la encuesta intenta añadir el alias `apache2`
- **THEN** el borrador rechaza la operación con el error de validación del dominio
- **AND** no se modifica la watchlist persistida

#### Scenario: Conflicto de alias en alta directa

- **WHEN** se crea un ítem manual con un alias que pertenece a otro ítem activo
- **THEN** el alta devuelve el error tipado de validación
- **AND** la watchlist activa conserva solo el ítem original
