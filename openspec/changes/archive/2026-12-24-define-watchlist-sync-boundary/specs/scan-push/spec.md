# Spec Delta

## ADDED Requirements

### Requirement: Exclusión de watchlist local en el payload

El payload de push SHALL contener solo los campos del contrato de escaneo
vigente; SHALL NOT incluir ítems, etiquetas ni aliases de la watchlist local de
la TUI.

#### Scenario: Watchlist local presente en SQLite

- **WHEN** la base local tiene ítems en `watchlist_items`
- **AND** se arma un payload de push
- **THEN** el payload no tiene sección `watchlist`
- **AND** ninguna etiqueta o alias local aparece en `services`, `findings`,
  `triage` ni en otro campo del payload

#### Scenario: Triage local sí viaja en el payload

- **WHEN** la base local tiene estados de triage y watchlist
- **THEN** el payload incluye `triage`
- **AND** la watchlist local sigue excluida
