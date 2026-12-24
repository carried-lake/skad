# Spec Delta

## ADDED Requirements

### Requirement: Snapshot enriquecido de hallazgos en payload v3

El payload v3 SHALL incluir en cada hallazgo `kind`, `priority`, `exposed`, `kev`, `kev_added`, `epss` y `epss_percentile`, además de `key`, `cve_id`, `service`, `version`, `severity` y `evidence`. Los hallazgos de exposición SHALL enviarse con su `kind`, `severity`, `service`, `evidence` y `priority`, con `cve_id` y `version` vacíos. `priority` SHALL ser `actuar` o `revisar`.

#### Scenario: CVE con KEV, EPSS y prioridad

- **WHEN** el inventario local tiene una CVE expuesta con `kev=true`, `epss=0.91` y acción `actuar`
- **THEN** el payload v3 envía ese hallazgo con `kind=cve`, `priority=actuar`, `exposed=true`, `kev=true` y `epss=0.91`
- **AND** conserva `key`, `cve_id`, `service`, `version`, `severity`, `evidence` y `fixed_version`

#### Scenario: Exposición en el payload

- **WHEN** el inventario local tiene un hallazgo de exposición `telnet` de severidad alta con acción `actuar`
- **THEN** el payload v3 incluye ese hallazgo con `kind=telnet`, `service`, `severity=alta`, `evidence` y `priority=actuar`
- **AND** `cve_id` y `version` viajan vacíos

#### Scenario: Exposición media visible

- **WHEN** el inventario local tiene un hallazgo de exposición de severidad media y el nivel mínimo del agente es `alta`
- **THEN** el payload v3 incluye igual ese hallazgo de exposición con su prioridad `revisar` o `actuar`

### Requirement: Snapshot de triage local en cada push

El push v3 SHALL incluir la lista completa de estados de triage local con `key`, `state`, `note` y `updated_at`, incluso cuando esté vacía. `inventory --push` y cada ciclo de `watch` SHALL leer los estados de SQLite local y enviarlos en el mismo payload del escaneo. El snapshot SHALL ser completo, no incremental.

#### Scenario: Estados locales en el push

- **WHEN** la base local tiene un triage `cve:CVE-2026-0001:apache2` en `riesgo_aceptado` con nota `red interna`
- **THEN** el payload v3 contiene una entrada de `triage` con esa clave, estado `riesgo_aceptado`, nota `red interna` y `updated_at`

#### Scenario: Sin estados locales

- **WHEN** la base local no tiene filas de triage
- **THEN** el payload v3 envía `triage` como lista vacía y no omite el campo

#### Scenario: Ciclo de watch con push

- **WHEN** `watch` guarda un escaneo con push configurado y el triage local cambió antes del ciclo
- **THEN** el payload enviado incluye el snapshot de triage vigente de esa base SQLite
- **AND** un fallo de push sigue siendo un warning que no aborta el ciclo ni la outbox local
