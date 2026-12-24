# Spec Delta

## ADDED Requirements

### Requirement: Hallazgos CVE enriquecidos en la ingesta

La ingesta SHALL aceptar en cada hallazgo v3 `kind` (vacío equivale a `cve`),
`priority` (vacío, `actuar` o `revisar`), `exposed`, `kev`, `kev_added`, `epss` y
`epss_percentile`, y SHALL persistirlos en `findings`. Para `kind=cve` SHALL exigir
`cve_id` y `version` no vacíos. Un `epss` o percentil fuera de [0,1] o un `priority`
desconocido SHALL responder 400 sin escribir.

#### Scenario: CVE enriquecida persistida

- **WHEN** llega un hallazgo v3 con `kind=cve`, `priority=actuar`, `exposed=true`, `kev=true` y `epss=0.91`
- **THEN** la ingesta lo guarda en `findings` con esos campos y responde 200
- **AND** el detalle de la máquina lo devuelve con los mismos valores

#### Scenario: Payload v3 anterior sin campos nuevos

- **WHEN** llega un payload v3 de un agente previo sin `kind`, `priority` ni métricas KEV/EPSS
- **THEN** la ingesta lo acepta y persiste el hallazgo con `kind=cve`, prioridad vacía y métricas nulas

#### Scenario: Métrica o prioridad inválida

- **WHEN** un hallazgo trae `epss=1.5` o `priority=urgente`
- **THEN** la ingesta responde 400 con un mensaje que nombra el hallazgo inválido
- **AND** no modifica escaneos, hallazgos ni triage

### Requirement: Hallazgos de exposición en la ingesta

La ingesta SHALL aceptar los `kind` de exposición `telnet`, `ssh-unused` y
`all-interfaces`, con `cve_id` y `version` vacíos, y SHALL persistirlos en `findings`
junto con severidad, servicio, evidencia, fuente y prioridad. Un `kind` fuera del
conjunto permitido SHALL responder 400 sin escribir.

#### Scenario: Hallazgo de exposición persistido

- **WHEN** llega un hallazgo v3 con `kind=telnet`, `cve_id=""`, `version=""`, severidad alta y prioridad `actuar`
- **THEN** la ingesta lo guarda en `findings` con `cve_id` y `version` nulos o vacíos
- **AND** reemplaza los hallazgos anteriores del host dentro de la misma transacción

#### Scenario: Tipo de hallazgo inválido

- **WHEN** llega un hallazgo v3 con `kind=desconocido`
- **THEN** la ingesta responde 400 con un mensaje que nombra el hallazgo inválido
- **AND** no modifica los hallazgos del host

### Requirement: Reflejo atómico del snapshot de triage

Si un payload v3 incluye el campo `triage`, la ingesta SHALL validar `key` no vacía y
única, un estado de los cuatro válidos, nota acotada y `updated_at` RFC 3339, y SHALL
reemplazar en la misma transacción todas las filas de `triage_states` de ese host por
el snapshot recibido. Un snapshot vacío SHALL borrar solo las filas del host. Si el
campo `triage` no viene, SHALL conservar las filas existentes del host.

#### Scenario: Snapshot con estado y nota

- **WHEN** llega un payload v3 con `triage` que incluye `cve:CVE-2026-0001:apache2`, estado `mitigado` y nota `parche pendiente`
- **THEN** `triage_states` queda con esa fila para el host, estado y nota
- **AND** otra clave previa del mismo host que no está en el snapshot desaparece

#### Scenario: Snapshot vacío de un host

- **WHEN** llega un payload v3 con `triage=[]` del host `ci-web-01`
- **THEN** se borran las filas de triage de `ci-web-01`
- **AND** las filas de `ci-db-01` se conservan

#### Scenario: Estado de triage inválido

- **WHEN** el snapshot incluye `state=ignorado` o una clave duplicada
- **THEN** la ingesta responde 400
- **AND** no se modifican escaneos, hallazgos ni filas de triage

#### Scenario: Push previo sin triage

- **WHEN** un payload v3 válido no trae el campo `triage`
- **THEN** la ingesta se completa normalmente
- **AND** las filas de triage existentes del host no cambian

### Requirement: Persistencia y lectura de último contacto por host

El servidor SHALL mantener `host_status(host, last_seen)` con una fila por host. La
migración SHALL crear la tabla de forma aditiva e idempotente y completar `last_seen` con
`max(received_at)` de los escaneos existentes. Las lecturas de últimos escaneos y del
detalle de máquina SHALL exponer `last_seen` del host además de `scanned_at`.

#### Scenario: Backfill de hosts existentes

- **WHEN** la migración corre sobre una base con escaneos previos de `ci-web-01`
- **THEN** `host_status` tiene una fila para `ci-web-01` con el mayor `received_at` de sus escaneos
- **AND** aplicarla dos veces no duplica filas ni falla

#### Scenario: Último contacto posterior al escaneo

- **WHEN** un contacto autenticado actualiza `last_seen` sin que se acepte un escaneo nuevo
- **THEN** el último escaneo conserva su fecha anterior
- **AND** la lectura del host devuelve `last_seen` más reciente que `scanned_at`
