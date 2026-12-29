# persistence-verification Specification

## Purpose

Garantiza que las reglas de watchlist se comporten igual en todos sus
adaptadores y que la integración con PostgreSQL se verifique en CI.

## Requirements

### Requirement: Paridad de reglas de watchlist entre adaptadores

Las reglas de normalización, validación y conflicto de watchlist SHALL producir
el mismo resultado en el contrato puro, SQLite y PostgreSQL. La paridad SHALL
limitarse a reglas de dominio, no a la semántica de matching propia de cada
modelo.

#### Scenario: Conflicto de alias rechazado en todos los adaptadores

- **WHEN** la misma operación intenta asignar a `php` un alias activo de `apache`
- **THEN** el contrato puro devuelve error de validación
- **AND** SQLite rechaza el alta sin escribir filas
- **AND** PostgreSQL rechaza el alta sin escribir filas

#### Scenario: Normalización idéntica

- **WHEN** los tres adaptadores reciben la etiqueta `  PHP  ` y aliases `PHP8, php-fpm`
- **THEN** todos guardan o devuelven `php` con aliases `php-fpm` y `php8`

#### Scenario: Alias liberado tras baja lógica

- **WHEN** se borra el ítem que poseía un alias y otro ítem intenta usarlo
- **THEN** el contrato puro permite el alias
- **AND** SQLite permite el alta
- **AND** PostgreSQL permite el alta

#### Scenario: La paridad falla con una regla divergente

- **WHEN** un adaptador acepta una operación que el contrato puro rechaza
- **THEN** la matriz de paridad falla indicando el adaptador y el caso

### Requirement: CI ejecuta integración PostgreSQL

El pipeline de CI SHALL ejecutar la suite de integración con PostgreSQL
descartable en merge requests y rama por defecto. El job SHALL fallar si los
tests fallan o si la suite queda omitida por falta de base.

#### Scenario: Integración verde en merge request

- **WHEN** se abre un merge request con las migraciones y tests de integración
- **THEN** el job aprovisiona PostgreSQL descartable
- **AND** ejecuta la suite marcada como integración sin tests omitidos
- **AND** el job pasa

#### Scenario: Regresión de migración o SQL

- **WHEN** un cambio rompe una migración o una consulta PostgreSQL de la suite
- **THEN** el job de integración falla
- **AND** el merge request queda bloqueado por el pipeline

#### Scenario: Base no disponible

- **WHEN** el job no consigue una base PostgreSQL utilizable o los tests se omiten
- **THEN** el job falla de forma explícita
- **AND** no se reporta la integración como exitosa
