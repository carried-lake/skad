# Spec Delta: scan-ingestion

## MODIFIED Requirements

### Requirement: Contrato de escaneo versionado

El JSON ingerido SHALL declarar `contract_version` con valor `2` o `3`, `host`,
`agent_id` y `scanned_at` en el nivel superior, además de `services` y,
opcionalmente, `sources`. Los escaneos v3 SHALL incluir el campo `findings`
(una lista, vacía o con hallazgos). Una versión distinta de 2 o 3, un `host` o
`agent_id` con caracteres fuera de `[A-Za-z0-9._-]`, un `agent_id` vacío o un
`scanned_at` ausente SHALL rechazar la ingesta con 400 sin escribir nada.

#### Scenario: Payload válido

- **WHEN** se envía un escaneo con `contract_version=2`, `host=ci-web-01`,
  `agent_id=0b0e7c2d-3d5a-4d6e-9b0f-8f5f4a1c2d3e` y `scanned_at` en RFC 3339
- **THEN** el escaneo se acepta y se persisten host, agente, fecha y servicios
- **AND** no se guardan hallazgos para ese escaneo

#### Scenario: Payload v3 válido

- **WHEN** se envía un escaneo con `contract_version=3` y los campos comunes más
  `findings` con al menos un hallazgo válido
- **THEN** el escaneo se acepta y se persisten host, agente, fecha, servicios y
  hallazgos

#### Scenario: Versión desconocida

- **WHEN** se envía `contract_version=99` o `contract_version=1`
- **THEN** la ingesta responde 400 con un mensaje que nombra la versión recibida
- **AND** no se modifican escaneos, hallazgos ni watchlist

#### Scenario: Host inválido

- **WHEN** el `host` viene vacío o contiene `/` o espacios
- **THEN** la ingesta responde 400 con un mensaje que nombra `host`
- **AND** no se modifican escaneos, hallazgos ni watchlist

#### Scenario: Agent ID ausente o inválido

- **WHEN** el payload no incluye `agent_id` o contiene caracteres fuera de
  `[A-Za-z0-9._-]`
- **THEN** la ingesta responde 400 con un mensaje que nombra `agent_id`
- **AND** no se modifican escaneos, hallazgos ni watchlist

#### Scenario: Fecha de escaneo ausente

- **WHEN** el payload no incluye `scanned_at` o no es RFC 3339
- **THEN** la ingesta responde 400 con un mensaje que nombra `scanned_at`

## ADDED Requirements

### Requirement: Validación de hallazgos v3

En un escaneo v3, cada elemento de `findings` SHALL declarar `key`, `cve_id`,
`service`, `version`, `severity` y `evidence` no vacíos, con longitudes
acotadas y sin caracteres de control; `fixed_version` y `source` SHALL ser
opcionales. `findings` SHALL estar presente en v3 y SHALL rechazarse con 400 si
falta, si un campo obligatorio falta o es inválido, o si se repite `key` dentro
del mismo escaneo, sin escribir datos.

#### Scenario: Hallazgo completo

- **WHEN** un escaneo v3 trae un hallazgo con `key=cve:CVE-2026-0001:apache2`,
  `cve_id=CVE-2026-0001`, `service=apache2`, `version=2.4.62-1~deb13u1`,
  `fixed_version=2.4.66-1~deb13u1`, `severity=ALTA`,
  `evidence=escucha en 0.0.0.0:80` y `source=osv`
- **THEN** la ingesta acepta el escaneo y conserva todos esos campos

#### Scenario: fixed_version y source ausentes

- **WHEN** un hallazgo v3 no incluye `fixed_version` ni `source`
- **THEN** la ingesta lo acepta con ambos campos vacíos
- **AND** no inventa valores

#### Scenario: Campo obligatorio faltante

- **WHEN** un hallazgo v3 omite `cve_id`, `service`, `version`, `severity` o
  `evidence`, o los envía vacíos
- **THEN** la ingesta responde 400 nombrando el campo inválido
- **AND** no inserta el escaneo ni reemplaza hallazgos o watchlist

#### Scenario: findings ausente en v3

- **WHEN** un escaneo declara `contract_version=3` pero no incluye `findings`
- **THEN** la ingesta responde 400 nombrando `findings`
- **AND** no inserta el escaneo

#### Scenario: Hallazgo con caracteres de control o demasiado largo

- **WHEN** un campo de texto de un hallazgo contiene un carácter de control o
  supera el máximo permitido
- **THEN** la ingesta responde 400 nombrando el campo
- **AND** no inserta el escaneo

#### Scenario: key duplicada en el payload

- **WHEN** dos hallazgos del mismo escaneo v3 comparten `key`
- **THEN** la ingesta responde 400 nombrando la clave duplicada
- **AND** no inserta el escaneo

#### Scenario: v3 con lista vacía

- **WHEN** un escaneo v3 envía `"findings":[]`
- **THEN** la ingesta acepta el escaneo y deja el host sin hallazgos vigentes

### Requirement: Persistencia y reemplazo de hallazgos por host

La ingesta SHALL guardar el payload completo del escaneo en `scans.payload` y,
para v3, persistir cada hallazgo en la tabla `findings` dentro de la misma
transacción, reemplazando los hallazgos vigentes del host sin tocar los de
otros hosts. Un escaneo v2 SHALL dejar al host sin hallazgos vigentes. Un fallo
en cualquier paso SHALL revertir el escaneo y conservar los hallazgos
anteriores.

#### Scenario: Hallazgo guardado con payload completo

- **WHEN** se acepta un escaneo v3 con un hallazgo
- **THEN** `scans.payload` contiene el bloque `findings` completo enviado
- **AND** la tabla `findings` contiene una fila del host con `key`, `cve_id`,
  `service`, `version`, `fixed_version`, `severity`, `evidence` y `source`

#### Scenario: Reemplazo de hallazgos del host

- **WHEN** un host tiene dos hallazgos de un escaneo v3 y llega un escaneo v3
  nuevo con uno solo
- **THEN** los dos hallazgos anteriores se reemplazan por el nuevo
- **AND** el host conserva solo el hallazgo vigente del último escaneo

#### Scenario: Otro host no se contamina

- **WHEN** se ingieren hallazgos v3 de `ci-web-01` y luego de `ci-db-01`
- **THEN** cada host conserva solo sus propios hallazgos

#### Scenario: Escaneo v2 limpia hallazgos vigentes

- **WHEN** un host tenía hallazgos de un escaneo v3 y recibe un escaneo v2
  aceptado
- **THEN** el host queda sin hallazgos vigentes en `findings`
- **AND** el escaneo v2 se persiste normalmente

#### Scenario: Rollback conserva hallazgos anteriores

- **WHEN** un escaneo v3 falla después de reemplazar los hallazgos del host
- **THEN** la transacción se revierte
- **AND** los hallazgos vigentes y el último escaneo quedan como estaban

#### Scenario: Reingesta idéntica no duplica hallazgos

- **WHEN** se ingiere dos veces el mismo escaneo v3 del host
- **THEN** la tabla `findings` mantiene una sola fila por hallazgo vigente

### Requirement: Consulta de hallazgos vigentes del host

El servidor SHALL exponer los hallazgos vigentes de un host leídos desde la
tabla `findings`, ordenados de forma determinista, y SHALL devolver una lista
vacía para un host sin hallazgos sin mezclar escaneos anteriores ni otros
hosts.

#### Scenario: Host con hallazgos

- **WHEN** se consultan los hallazgos de un host con un escaneo v3 aceptado
- **THEN** se devuelven todos los hallazgos del último escaneo con sus campos

#### Scenario: Host sin hallazgos

- **WHEN** se consultan los hallazgos de un host con escaneo v2 o v3 sin
  hallazgos
- **THEN** se devuelve una lista vacía y no un error

#### Scenario: Host inexistente

- **WHEN** se consultan los hallazgos de un host sin escaneos
- **THEN** se devuelve una lista vacía sin inventar hallazgos
