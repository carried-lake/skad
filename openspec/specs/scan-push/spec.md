# scan-push Specification

## Purpose

Define el comportamiento del agente local que empuja escaneos al servidor
central: identidad persistente, payload acotado, comando manual y configuración
validada del cliente HTTP.

## Requirements

### Requirement: Identidad persistente del agente

El agente SHALL generar un `agent_id` UUID v4 aleatorio la primera vez que usa
su base SQLite local y SHALL persistirlo; las corridas posteriores sobre la
misma base SHALL reutilizar el mismo valor y una base local distinta SHALL
generar otro.

#### Scenario: Primer uso de la base local

- **WHEN** el agente abre una base SQLite nueva y consulta su identidad
- **THEN** genera un UUID v4 y lo persiste en la base
- **AND** devuelve ese mismo valor en la consulta

#### Scenario: Reutilización entre corridas

- **WHEN** se ejecuta `inventory` o `watch` dos veces sobre la misma base
- **THEN** ambos escaneos usan el mismo `agent_id`
- **AND** no se genera un UUID nuevo en la segunda corrida

#### Scenario: Otra base local

- **WHEN** se usa una base SQLite distinta
- **THEN** el `agent_id` generado es distinto del de la primera base

### Requirement: `inventory --push` manual

Cuando se pasa `--push`, `inventory` SHALL guardar el escaneo local y enviarlo
al servidor configurado; con `--json`, stdout SHALL contener solo el JSON del
inventario y los avisos/resultado del push SHALL ir a stderr. El comando SHALL
terminar con código 0 si el push responde 200 y con código distinto de 0 si
falla la configuración, la red o el servidor.

#### Scenario: Push manual exitoso

- **WHEN** se ejecuta `inventory --push` con configuración válida y el servidor
  responde 200
- **THEN** el escaneo se envía al servidor
- **AND** el comando termina con código 0

#### Scenario: Fallo del push manual

- **WHEN** se ejecuta `inventory --push` y el servidor responde 409 o no está
  disponible
- **THEN** el error se informa por stderr
- **AND** el comando termina con código distinto de 0

#### Scenario: JSON limpio con push

- **WHEN** se ejecuta `inventory --json --push`
- **THEN** stdout contiene solo el JSON del inventario, parseable
- **AND** el resultado o error del push aparece en stderr

### Requirement: Configuración validada del cliente de push

`SKAD_SERVER_URL` SHALL ser una URL absoluta `http` o `https`; si está definida,
`SKAD_API_KEY` SHALL ser no vacía y el host SHALL ser explícito vía `--host` o
`SKAD_HOST` en modo push, sin caer al hostname del sistema. Un valor inválido
SHALL impedir la ejecución con un mensaje que nombre la variable o el host, y el
token SHALL NOT registrarse en logs ni imprimirse.

#### Scenario: URL inválida

- **WHEN** `SKAD_SERVER_URL` no es una URL absoluta `http`/`https`
- **THEN** el comando falla con un error que nombra `SKAD_SERVER_URL`
- **AND** no realiza ningún request

#### Scenario: URL sin token

- **WHEN** `SKAD_SERVER_URL` está definida y `SKAD_API_KEY` está vacía
- **THEN** el comando falla con un error que nombra `SKAD_API_KEY`
- **AND** no realiza ningún request

#### Scenario: Push sin host explícito

- **WHEN** se ejecuta `inventory --push` o `watch` con URL configurada sin
  `--host` y sin `SKAD_HOST`
- **THEN** el comando falla con un error que explica que falta el host
- **AND** no usa el hostname de la máquina como sustituto

#### Scenario: Flag sobre entorno

- **WHEN** `SKAD_HOST=old` y se pasa `--host=ci-web-01`
- **THEN** el push usa `ci-web-01`
- **AND** el token no aparece en la salida ni en el log

### Requirement: Cliente HTTP con timeout y errores explícitos

El cliente SHALL enviar `POST /api/scans` con `Content-Type: application/json`
y `Authorization: Bearer <SKAD_API_KEY>`, con timeout de 10 s por request, y
SHALL reportar el status HTTP y el mensaje del servidor cuando la respuesta no
sea 200, sin reintentos automáticos.

#### Scenario: Respuesta exitosa

- **WHEN** el servidor responde 200 con el resumen de ingesta
- **THEN** el cliente devuelve ese resumen al llamador

#### Scenario: Timeout

- **WHEN** el servidor no responde dentro de 10 s
- **THEN** el cliente devuelve un error de timeout
- **AND** no inicia otro request automáticamente

#### Scenario: Error HTTP del servidor

- **WHEN** el servidor responde 401, 403, 409 o 5xx
- **THEN** el error incluye el status y el cuerpo de respuesta
- **AND** el comando manual termina con código distinto de 0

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

### Requirement: Payload de push v3 con hallazgos

El push SHALL enviar a `POST /api/scans` un JSON con `contract_version=3`,
`host`, `agent_id`, `scanned_at`, `services`, `sources`, `findings` y metadatos
opcionales de SO. Cada hallazgo SHALL llevar `key`, `cve_id`, `service`,
`version`, `fixed_version` opcional, `severity`, `evidence` y `source`
opcional.

#### Scenario: Payload v3 con hallazgos

- **WHEN** se arma el push de un inventario con candidatos CVE en `actuar` y
  `revisar`
- **THEN** el JSON enviado declara `contract_version=3`
- **AND** el bloque `findings` incluye esos candidatos con `key`, `cve_id`,
  `service`, `version`, `severity` y `evidence`
- **AND** cada `fixed_version` y `source` disponible viaja en el hallazgo

#### Scenario: Hallazgo con versión instalada y versión corregida

- **WHEN** un candidato CVE tiene `InstalledVersion=2.4.62-1` y
  `FixedVersion=2.4.66-1`
- **THEN** el hallazgo enviado lleva `version=2.4.62-1`
- **AND** lleva `fixed_version=2.4.66-1`

#### Scenario: Solo CVEs visibles del agente

- **WHEN** el inventario tiene un candidato CVE y un candidato de exposición
- **THEN** el payload incluye el candidato CVE en `findings`
- **AND** no incluye el candidato de exposición
- **AND** no incluye CVEs ocultas por el nivel de severidad del agente

#### Scenario: Sin hallazgos CVE

- **WHEN** el inventario no tiene candidatos CVE visibles
- **THEN** el JSON incluye `"findings":[]`
- **AND** no omite el campo ni lo envía como `null`

#### Scenario: Servicios con y sin CPE

- **WHEN** el inventario tiene un servicio no interno con CPE y otro sin CPE
- **THEN** el payload conserva el CPE del primero y envía sin `cpe` al segundo
- **AND** excluye las unidades internas como `systemd-*` o `dbus`

#### Scenario: Metadatos de SO y fecha

- **WHEN** el inventario informa `distro`, `os_name`, `os_version` o
  `package_backend` y un `scanned_at` en otra zona horaria
- **THEN** el payload incluye los metadatos disponibles en el nivel superior
- **AND** envía `scanned_at` en RFC 3339 UTC

#### Scenario: Campos fuera del contrato

- **WHEN** se arma el push de un inventario con `priority`, `changes` o
  `warnings`
- **THEN** el payload v3 no incluye esos campos como bloques de primer nivel
