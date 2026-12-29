# Spec Delta

## MODIFIED Requirements

### Requirement: Persistencia local de la watchlist

La TUI SHALL guardar la watchlist en SQLite local con etiqueta normalizada
única y aliases normalizados. La tabla SHALL crearse de forma aditiva e
idempotente y SHALL sobrevivir al reinicio sin Postgres. Etiquetas vacías,
duplicadas o aliases en conflicto con otro ítem activo SHALL rechazarse con un
error visible y sin escribir filas.

#### Scenario: Alta válida

- **WHEN** se añade `  Apache   HTTP   Server  ` con aliases `httpd, apache2`
- **THEN** se guarda la etiqueta `apache http server`
- **AND** los aliases quedan normalizados y sin duplicados

#### Scenario: Etiqueta duplicada

- **WHEN** existe `php` y se intenta añadir `  PHP  `
- **THEN** el alta falla con un error que nombra la etiqueta duplicada
- **AND** la watchlist conserva un solo ítem

#### Scenario: Alias en conflicto con otro ítem

- **WHEN** existe un ítem activo con alias `apache2`
- **AND** se intenta añadir otro ítem con alias `apache2`
- **THEN** el alta falla con un error de validación que nombra el alias
- **AND** no se escribe ninguna fila

#### Scenario: Etiqueta vacía

- **WHEN** se intenta añadir una etiqueta con solo espacios
- **THEN** el alta falla con un error de validación
- **AND** no se escribe ninguna fila

#### Scenario: Alias liberado al borrar un ítem

- **WHEN** se borra el ítem dueño del alias `apache2`
- **AND** otro ítem intenta añadir `apache2` como alias
- **THEN** el alta tiene éxito
- **AND** el ítem borrado no participa del matching

#### Scenario: Reinicio sin Postgres

- **WHEN** se cierra y vuelve a abrir la TUI con la misma base SQLite
- **THEN** la watchlist conserva sus ítems y aliases
- **AND** no se requiere `DATABASE_URL` ni el panel web

## ADDED Requirements

### Requirement: Validación del borrador de encuesta

El borrador de la encuesta SHALL aplicar el mismo contrato de validación que el
store local. Un conflicto SHALL impedir añadir el ítem al borrador sin escribir
en SQLite.

#### Scenario: Alias en conflicto en el borrador

- **WHEN** la watchlist activa posee el alias `apache2`
- **AND** el usuario intenta añadir en la encuesta otro ítem con alias `apache2`
- **THEN** la encuesta muestra el error de validación del dominio
- **AND** el borrador no incorpora el ítem
- **AND** no se escribe en SQLite
