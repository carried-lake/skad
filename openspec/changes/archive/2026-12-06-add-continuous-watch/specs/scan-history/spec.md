# Spec Delta: scan-history

## ADDED Requirements

### Requirement: Escaneo por ciclo de watch

Cada ciclo de `watch` SHALL guardar su escaneo con la fecha, el inventario, los
hallazgos y las fuentes, igual que `inventory`. Si el guardado falla, el ciclo
SHALL NOT emitir alertas ni resumen para evitar avisos sobre un estado que no
quedó persistido.

#### Scenario: Ciclo guardado

- **WHEN** un ciclo de `watch` termina bien
- **THEN** el escaneo queda en SQLite y el diff usa el escaneo anterior

#### Scenario: Guardado fallido

- **WHEN** `SaveScan` falla en un ciclo
- **THEN** el ciclo registra el error y no encola eventos
- **AND** el siguiente ciclo exitoso compara contra el último escaneo guardado
