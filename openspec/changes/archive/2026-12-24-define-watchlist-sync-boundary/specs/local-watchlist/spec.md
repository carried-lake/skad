# Spec Delta

## ADDED Requirements

### Requirement: Aislamiento de la watchlist local

La watchlist local SHALL ser de ámbito por dispositivo, guardada en SQLite y
usada solo por la TUI. La TUI SHALL NOT recibir ni mostrar ítems del panel
central, y el servidor SHALL NOT ingerir ítems manuales locales.

#### Scenario: Ítem local no viaja al servidor

- **WHEN** la TUI añade `php` con alias `php8` a la watchlist local
- **AND** se ejecuta un push de escaneo
- **THEN** el payload no contiene `php`, `php8` ni una sección de watchlist
- **AND** el panel central no muestra ese ítem local

#### Scenario: Ítem del panel no aparece en la TUI

- **WHEN** el panel central crea un ítem manual `nginx`
- **THEN** la watchlist local de la TUI sigue sin `nginx`
- **AND** el matching local no usa ese ítem

#### Scenario: Misma etiqueta en ámbitos distintos

- **WHEN** la TUI local vigila `php` y el panel central también tiene `php`
- **THEN** ambos ítems existen en sus respectivos almacenes sin conflicto
- **AND** editar o borrar uno no modifica el otro
