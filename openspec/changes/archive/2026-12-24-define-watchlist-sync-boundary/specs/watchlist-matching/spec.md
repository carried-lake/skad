# Spec Delta

## ADDED Requirements

### Requirement: Alcance de la watchlist central

La watchlist central del panel SHALL estar formada solo por ítems activos del
servidor: manuales creados en el panel e ítems `origin=scan` derivados de
servicios con CPE. El matching y el listado central SHALL NOT considerar ítems
locales de la TUI.

#### Scenario: Matching central ignora ítems locales

- **WHEN** la TUI local vigila `php` y ese ítem no existe en la watchlist
  central
- **THEN** el panel no muestra coincidencias de `php` por ese ítem local
- **AND** la watchlist central no cambia tras el push del agente

#### Scenario: Ítems centrales de ambos orígenes

- **WHEN** el panel tiene un ítem manual y un ítem `origin=scan` activos
- **THEN** ambos participan del matching central
- **AND** ninguno se refleja automáticamente en la watchlist local de la TUI
