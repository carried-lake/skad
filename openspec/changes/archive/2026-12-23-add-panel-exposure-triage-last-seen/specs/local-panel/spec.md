# Spec Delta

## ADDED Requirements

### Requirement: Hallazgos enriquecidos y exposición en las vistas de máquina

El panel SHALL mostrar en `/maquinas/{host}` todos los hallazgos v3 del host, incluidos
los de exposición, con tipo, severidad, KEV, EPSS, prioridad (`actuar` o `revisar`) y
evidencia. KEV SHALL indicarse explícitamente con su fecha si existe, EPSS con su valor,
y los campos ausentes con `—`. `/maquinas` SHALL resumir por host el total de hallazgos,
críticas/altas, exposición y cuántos son `actuar`.

#### Scenario: CVE con KEV, EPSS y prioridad

- **WHEN** el último escaneo de `ci-web-01` tiene una CVE con `kev=true`, `kev_added=2026-01-15`, `epss=0.91` y `priority=actuar`
- **THEN** el detalle muestra KEV con su fecha, EPSS `0.91` y prioridad `Actuar`
- **AND** conserva severidad, versión instalada, versión corregida y evidencia

#### Scenario: Exposición en el detalle

- **WHEN** el host tiene un hallazgo de exposición Telnet de severidad media
- **THEN** `/maquinas/{host}` lo muestra con tipo Telnet, severidad `MEDIA`, prioridad y evidencia
- **AND** muestra `—` en CVE y versión en vez de inventar valores

#### Scenario: Hallazgo sin métricas

- **WHEN** un hallazgo no trae KEV ni EPSS
- **THEN** la tabla muestra los campos de esas métricas como `—` o sin marca
- **AND** no rellena valores por defecto

#### Scenario: Resumen en el listado

- **WHEN** `ci-web-01` tiene tres hallazgos, dos de exposición y uno en `actuar`
- **THEN** la fila del host en `/maquinas` resume tres hallazgos, exposición y al menos un `actuar`

### Requirement: Triage de solo lectura en el detalle de máquina

El detalle `/maquinas/{host}` SHALL mostrar por hallazgo el triage reflejado del host,
con estado legible y nota, y `NUEVO` si no hay fila. La vista SHALL ser de solo lectura:
sin formulario, botón ni enlace de cambio de triage.

#### Scenario: Estado con nota

- **WHEN** el hallazgo tiene triage `riesgo_aceptado` con nota `red interna`
- **THEN** la fila muestra el estado legible y la nota

#### Scenario: Hallazgo sin triage

- **WHEN** el hallazgo no tiene fila de triage para ese host
- **THEN** la fila muestra `NUEVO`

#### Scenario: Sin controles de edición

- **WHEN** se renderiza el detalle de una máquina con hallazgos
- **THEN** la página no tiene formulario, botón ni enlace para cambiar el triage
- **AND** no expone un token CSRF asociado a triage

### Requirement: Último contacto y hosts sin reportar

El panel SHALL mostrar `last_seen` por host junto al último escaneo en `/maquinas`,
`/maquinas/{host}` y el bloque «Escaneos» de `/`. Si `last_seen` supera
`HOST_STALE_AFTER`, SHALL marcar el host como sin reportar con el tiempo transcurrido,
sin ocultarlo. Un contacto reciente con escaneo viejo SHALL mostrar ambas fechas y no
marcar sin reportar.

#### Scenario: Host que dejó de reportar

- **WHEN** el último contacto de `ci-db-01` fue hace más de `HOST_STALE_AFTER`
- **THEN** el listado y el detalle lo marcan como `Sin reportar` con el tiempo transcurrido
- **AND** el host sigue visible con la fecha de su último escaneo

#### Scenario: Contacto reciente con escaneo viejo

- **WHEN** `last_seen` es reciente pero el último escaneo aceptado tiene días
- **THEN** la vista muestra ambas fechas
- **AND** no marca el host como sin reportar

#### Scenario: Host dentro del umbral

- **WHEN** el último contacto ocurrió hace menos de `HOST_STALE_AFTER`
- **THEN** la vista muestra el tiempo del último contacto sin la marca de sin reportar
