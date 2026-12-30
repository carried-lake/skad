# Spec Delta

## ADDED Requirements

### Requirement: Historial append-only de cambios de triage

Al reemplazar el snapshot de triage de un host, la ingesta SHALL comparar las
filas previas contra las entrantes y registrar en `triage_history` una fila por
cada clave nueva (estado anterior nulo) y por cada cambio de estado o nota
(estado anterior conservado), dentro de la misma transacción. Las claves sin
cambios y las que desaparecen del snapshot SHALL NOT registrar filas.

#### Scenario: Alta de triage

- **WHEN** llega un snapshot con la clave `cve:CVE-2026-0009:nginx` en estado
  `en_revision` y esa clave no existía para el host
- **THEN** `triage_history` recibe una fila con estado anterior nulo, estado
  nuevo `en_revision`, `changed_at` del snapshot y `received_at` del servidor

#### Scenario: Cambio de estado o nota

- **WHEN** la clave existía en `nuevo` con nota vacía y el snapshot la trae en
  `mitigado` con nota `parche pendiente`
- **THEN** `triage_history` recibe una fila con estado anterior `nuevo`, estado
  nuevo `mitigado` y la nota nueva
- **AND** no recibe otra fila por la clave que no cambió

#### Scenario: Snapshot idéntico no duplica historia

- **WHEN** se reingiere el mismo snapshot de triage de un host
- **THEN** `triage_history` no recibe filas nuevas
- **AND** `triage_states` conserva las mismas filas

#### Scenario: Payload sin triage no toca la historia

- **WHEN** un escaneo v3 válido no trae el campo `triage`
- **THEN** `triage_history` no recibe filas
- **AND** las filas de triage y su historia del host no cambian

#### Scenario: Clave que desaparece del snapshot

- **WHEN** el snapshot de un host ya no incluye una clave que existía
- **THEN** la fila de `triage_states` desaparece
- **AND** `triage_history` no recibe una fila de borrado

#### Scenario: Rollback de ingesta no deja historia

- **WHEN** una ingesta falla después de calcular el diff de triage
- **THEN** la transacción se revierte
- **AND** `triage_history` queda sin filas de ese intento

#### Scenario: Hosts aislados en la historia

- **WHEN** `ci-web-01` y `ci-db-01` tienen la misma clave con cambios distintos
- **THEN** cada fila de `triage_history` conserva su host
- **AND** un cambio de un host no registra filas para el otro
