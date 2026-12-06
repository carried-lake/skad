# scan-history Specification

## Purpose

Guardar cada escaneo localmente para poder decir qué cambió desde el anterior.

## Requirements

### Requirement: Persistencia local de escaneos

El sistema SHALL guardar cada escaneo en SQLite con su fecha, el inventario,
los hallazgos y la fecha de cada fuente usada.

#### Scenario: Escaneo guardado

- **WHEN** termina un escaneo
- **THEN** queda guardado en el archivo SQLite local con su fecha

### Requirement: Diff entre escaneos

El sistema SHALL comparar el escaneo actual con el anterior y SHALL marcar cada
hallazgo como nuevo, resuelto o cambiado. Un hallazgo cambia cuando cambia su
severidad, su prioridad o su marca de explotación.

#### Scenario: Hallazgo nuevo y resuelto

- **WHEN** un CVE aparece en el escaneo actual y otro desaparece respecto del anterior
- **THEN** el primero se marca como nuevo y el segundo como resuelto

#### Scenario: CVE que entra al KEV

- **WHEN** un CVE presente en ambos escaneos pasa a estar en el KEV
- **THEN** se marca como cambiado

#### Scenario: Primer escaneo

- **WHEN** no existe un escaneo anterior
- **THEN** el diff informa "sin escaneo anterior" y no marca hallazgos como nuevos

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
