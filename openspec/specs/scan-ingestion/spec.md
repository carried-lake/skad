# scan-ingestion Specification

## Purpose

Permite que el servidor reciba el JSON de un escaneo local, lo valide y lo
convierta en la watchlist `exact` del host, reemplazando el estado anterior de
forma atómica y exponiendo la frescura de cada escaneo.

## Requirements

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

### Requirement: Entradas de watchlist derivadas de servicios

Cada servicio del escaneo con `cpe.vendor` y `cpe.product` SHALL convertirse en
un ítem de watchlist de modo `exact`, origen `scan`, host del escaneo y etiqueta
normalizada `<host>/<servicio>`. Un servicio sin `cpe` SHALL omitirse y contarse
como sin mapear; dos servicios que produzcan la misma etiqueta SHALL deduplicarse
y reportarse como aviso.

#### Scenario: Servicio con CPE

- **WHEN** el escaneo incluye el servicio `apache2` con
  `cpe={vendor:"apache", product:"http_server"}`
- **THEN** la watchlist del host contiene un ítem `exact` con esa etiqueta y
  ese vendor/product

#### Scenario: Servicio sin CPE

- **WHEN** un servicio no trae `cpe`
- **THEN** no se crea ítem para ese servicio
- **AND** la respuesta informa cuántos servicios quedaron sin mapear

#### Scenario: Etiqueta duplicada en el mismo escaneo

- **WHEN** dos servicios del payload producen la etiqueta `ci-web-01/nginx`
- **THEN** se guarda un solo ítem
- **AND** la respuesta incluye un aviso de duplicado

### Requirement: Reemplazo atómico por host

La ingesta SHALL marcar `deleted_at` en una sola transacción las entradas
activas de origen `scan` del host e insertar las nuevas, sin tocar las entradas
manuales ni las de otros hosts. Un fallo en cualquier paso SHALL revertir el
escaneo completo y dejar intacto el estado anterior.

#### Scenario: Dos hosts distintos

- **WHEN** se ingiere un escaneo de `ci-web-01` y luego uno de `ci-db-01`
- **THEN** la watchlist activa conserva las entradas de ambos hosts
- **AND** cada entrada muestra su host

#### Scenario: Escaneo con menos servicios

- **WHEN** el segundo escaneo de un host ya no incluye un servicio del primero
- **THEN** la entrada de ese servicio queda con `deleted_at` y desaparece de la
  watchlist activa
- **AND** los servicios restantes se conservan activos

#### Scenario: Fallo a mitad de la ingesta

- **WHEN** una inserción falla después de marcar las entradas anteriores
- **THEN** la transacción se revierte
- **AND** la watchlist activa y el último escaneo quedan como estaban

#### Scenario: Colisión con una entrada manual

- **WHEN** el escaneo produce la etiqueta `ci-web-01/nginx` y existe un ítem
  manual activo con esa misma etiqueta
- **THEN** la ingesta responde 409 con un mensaje que nombra la etiqueta
- **AND** no se reemplaza nada

#### Scenario: Ítem manual borrado no bloquea

- **WHEN** existe un ítem manual con la etiqueta `ci-web-01/nginx` y tiene
  `deleted_at` definido
- **THEN** el escaneo puede crear una entrada activa con esa etiqueta
- **AND** el ítem manual borrado no aparece en la watchlist activa

### Requirement: Idempotencia y rechazo de escaneos retrocedidos

Repetir la ingesta del mismo `host` y `scanned_at` SHALL dejar el mismo
conjunto de entradas activas sin duplicar entradas activas; las filas
reemplazadas MAY conservarse con `deleted_at` para auditoría. Un escaneo con
`scanned_at` anterior al último aceptado para ese host SHALL rechazarse con 409
sin modificar la watchlist activa.

#### Scenario: Misma ingesta dos veces

- **WHEN** se ingiere dos veces el mismo payload
- **THEN** la segunda respuesta informa el mismo conjunto de servicios
- **AND** la watchlist activa no duplica entradas

#### Scenario: Escaneo más antiguo

- **WHEN** el host ya tiene un escaneo de las 12:00 y se ingiere uno de las
  11:00
- **THEN** la ingesta responde 409
- **AND** la watchlist activa y la frescura siguen mostrando el escaneo de las 12:00

### Requirement: Conflicto de identidad host y agent_id

La ingesta SHALL rechazar con 409 y sin escribir cuando el host ya tiene un
último escaneo con otro `agent_id`, o cuando el `agent_id` recibido ya está
asociado a otro host en escaneos previos. La misma pareja host/`agent_id` SHALL
seguir aceptándose.

#### Scenario: Clon con mismo host

- **WHEN** `ci-web-01` ya fue escaneado con un `agent_id` y llega otro escaneo
  del mismo host con un `agent_id` distinto
- **THEN** la ingesta responde 409 con un mensaje que explica la colisión
- **AND** no se modifican escaneos ni watchlist

#### Scenario: Mismo agente en otro host

- **WHEN** un `agent_id` ya asociado a `ci-web-01` llega en un escaneo con
  `host=ci-db-01`
- **THEN** la ingesta responde 409
- **AND** no se modifican escaneos ni watchlist

#### Scenario: Misma pareja repetida

- **WHEN** llega un escaneo nuevo de `ci-web-01` con el mismo `agent_id` ya
  aceptado para ese host
- **THEN** la ingesta continúa normalmente y valida fecha y etiquetas

### Requirement: Frescura por host y respuesta de la ingesta

La ingesta SHALL persistir el escaneo con su fecha, sus fuentes y los conteos de
servicios, mapeados y sin mapear. La respuesta SHALL devolver host,
`scanned_at`, servicios, mapeados, sin mapear, entradas reemplazadas y avisos,
para que el operador pueda verificar qué se ingirió.

#### Scenario: Respuesta con conteos

- **WHEN** un escaneo trae 10 servicios, 7 con CPE y 3 sin CPE
- **THEN** la respuesta informa 10 servicios, 7 mapeados y 3 sin mapear
- **AND** informa cuántas entradas de watchlist se reemplazaron

#### Scenario: Frescura consultable

- **WHEN** el panel consulta el host después de una ingesta
- **THEN** muestra la fecha del último escaneo y la fecha de cada fuente
  informada por el escáner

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

### Requirement: Metadatos opcionales de sistema operativo

El contrato de escaneo v2 SHALL aceptar de forma opcional en el nivel superior
`distro`, `os_name`, `os_version`, `os_build`, `os_architecture`,
`package_backend` y `package_source`. La ausencia total o parcial de esos campos
SHALL ser válida para escaneos antiguos; un valor con caracteres de control o de
más de 200 caracteres SHALL rechazarse con 400 nombrando el campo, sin escribir
datos.

#### Scenario: Escaneo con metadatos de SO

- **WHEN** se envía un escaneo v2 con `distro=debian`, `os_name=Ubuntu`, `os_version=24.04`, `package_backend=dpkg` y `package_source=os-release`
- **THEN** la ingesta lo acepta y persiste los metadatos junto al escaneo

#### Scenario: Escaneo antiguo sin SO

- **WHEN** se envía un escaneo v2 con solo los campos existentes de host, agente, fecha, servicios y fuentes
- **THEN** la ingesta lo acepta sin error
- **AND** los metadatos de SO quedan vacíos para ese escaneo

#### Scenario: Metadato de SO inválido

- **WHEN** un campo de SO contiene un carácter de control o supera 200 caracteres
- **THEN** la ingesta responde 400 nombrando el campo inválido
- **AND** no se inserta el escaneo ni se reemplaza la watchlist del host

### Requirement: Persistencia de SO en el último escaneo por host

La ingesta SHALL persistir los metadatos de SO por escaneo de forma aditiva y el
resumen del último escaneo de cada host SHALL exponerlos. Un escaneo nuevo SHALL
reemplazar los metadatos del anterior, no mezclarlos; los escaneos previos sin
esos campos SHALL conservar el SO vacío.

#### Scenario: Resumen del host con SO

- **WHEN** `ci-web-01` tiene un escaneo aceptado con `os_name=Ubuntu` y `os_version=24.04`
- **THEN** el resumen del último escaneo de `ci-web-01` devuelve esos valores

#### Scenario: Escaneo nuevo reemplaza el SO

- **WHEN** se ingiere un escaneo más nuevo del mismo host con otro SO
- **THEN** el resumen del host devuelve el SO del escaneo nuevo
- **AND** no conserva valores del escaneo anterior

#### Scenario: Escaneo previo sin SO

- **WHEN** el último escaneo de un host se ingirió antes de existir los metadatos de SO
- **THEN** el resumen del host devuelve los campos de SO vacíos
- **AND** el escaneo sigue siendo legible

### Requirement: Lectura del último escaneo por host

El servidor SHALL exponer al panel el último escaneo aceptado de un host con su
resumen, metadatos de SO y todos los servicios del payload, incluidos los que no
tienen CPE. Un host sin escaneos SHALL informarse como no encontrado.

#### Scenario: Detalle con servicios mapeados y sin mapear

- **WHEN** el último escaneo de `ci-web-01` incluye un servicio con CPE y otro sin CPE
- **THEN** la lectura de detalle del host devuelve ambos servicios
- **AND** conserva nombre, tipo, versión y producto de cada uno

#### Scenario: Host sin escaneos

- **WHEN** se consulta el detalle de un host que no tiene escaneos aceptados
- **THEN** el store informa que el host no existe
- **AND** no devuelve servicios ni metadatos inventados

#### Scenario: Escaneo antiguo sin SO en el detalle

- **WHEN** el último escaneo de un host es un escaneo v2 previo a los metadatos de SO
- **THEN** el detalle devuelve sus servicios y fuentes
- **AND** los metadatos de SO quedan vacíos
