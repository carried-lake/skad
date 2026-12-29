# api-contract Specification

## Purpose
Define el contrato observable de la API de noticias y CVEs: paginación estable,
sync confiable y exclusivo, apagado ordenado, auth clara y entradas
normalizadas.

## Requirements

### Requirement: Paginación estable con fechas nulas

El listado SHALL recorrer cada fila exactamente una vez cuando hay filas con
`fecha_publicacion` nula, sin perder ni repetir resultados entre páginas.

#### Scenario: Recorrido con fechas mixtas

- **WHEN** existen filas con y sin fecha y se pagina con un límite menor al total
- **THEN** las páginas cubren todas las filas exactamente una vez
- **AND** las filas sin fecha aparecen después de las que tienen fecha

#### Scenario: Cursor sobre una fila sin fecha

- **WHEN** la última fila de una página no tiene fecha
- **THEN** el siguiente cursor continúa por identificador entre las filas sin fecha

### Requirement: Fechas de publicación opcionales

La API SHALL aceptar y devolver `fecha_publicacion` nula sin fallar al leerla
desde la base de datos.

#### Scenario: CVE creada sin fecha

- **WHEN** se crea una CVE sin `fecha_publicacion`
- **THEN** la creación responde 201 y el listado posterior responde 200 con `fecha_publicacion: null`

### Requirement: Sync por lotes atómico y observable

Cada lote de sincronización SHALL confirmarse completo o revertirse completo, y
los fallos SHALL registrarse con el identificador de la CVE. La respuesta del sync
SHALL conservar el campo `sincronizados` y SHALL agregar, sin romperlo, el aporte
por fuente y si la corrida quedó degradada.

#### Scenario: Fila inválida en un lote

- **WHEN** una fila del lote falla al guardarse
- **THEN** el lote se revierte, el contador no la cuenta como sincronizada y el error incluye el `cve_id`

#### Scenario: Respuesta con aporte por fuente

- **WHEN** el sync resuelve CVEs con CIRCL y las enriquece con NVD
- **THEN** la respuesta incluye `sincronizados` y un desglose con la cantidad aportada por cada fuente
- **AND** `degradado` es `false` si todas las fuentes usadas respondieron

#### Scenario: Sync degradado

- **WHEN** NVD no responde pero CIRCL y EUVD sí
- **THEN** la respuesta marca `degradado` en `true`
- **AND** incluye un aviso que nombra la fuente caída y el conteo igual reporta lo sincronizado

#### Scenario: Respuesta compatible

- **WHEN** un cliente existente solo lee `sincronizados`
- **THEN** la respuesta sigue siendo válida sin cambios en ese campo

### Requirement: Apagado ordenado

El proceso SHALL dejar de programar syncs al recibir una señal de término y
SHALL esperar a que los syncs en curso terminen antes de cerrar el pool.

#### Scenario: Sync lento durante SIGTERM

- **WHEN** llega SIGTERM mientras un sync está en curso
- **THEN** el proceso espera a que termine o al timeout configurado
- **AND** no cierra el pool mientras el sync lo está usando

### Requirement: Sync exclusivo por tipo

El sistema SHALL impedir dos ingestas simultáneas del mismo tipo, ya sean
manuales o programadas.

#### Scenario: Dos POST concurrentes

- **WHEN** se envía un segundo POST de sync mientras el primero sigue en curso
- **THEN** el segundo responde 409 y no se realiza una segunda ingesta

### Requirement: Contrato de auth explícito

Los métodos que mutan estado SHALL responder 503 si el servidor no tiene
`API_KEY`, y 401 si el token falta o es inválido.

#### Scenario: Servidor sin API key

- **WHEN** `API_KEY` está vacía y se envía un POST
- **THEN** la respuesta es 503

#### Scenario: Token inválido

- **WHEN** `API_KEY` está configurada y el token falta o no coincide
- **THEN** la respuesta es 401 con challenge Bearer

### Requirement: Fechas de entrada consistentes

El body y los parámetros de rango SHALL aceptar el mismo conjunto de formatos de
fecha.

#### Scenario: Mismos formatos en body y query

- **WHEN** se envía una fecha en cualquiera de los formatos soportados
- **THEN** el body y `?desde`/`?hasta` la interpretan igual

### Requirement: Severidad normalizada

La severidad SHALL guardarse y compararse sin distinguir mayúsculas ni espacios
externos.

#### Scenario: Alta con minúsculas y filtro en mayúsculas

- **WHEN** se crea una CVE con `high` y se lista con `?severidad=HIGH`
- **THEN** la CVE aparece en el resultado

### Requirement: Índices alineados al orden keyset

Los listados paginados SHALL ordenar por fecha descendente con nulos al final y
desempatar por identificador descendente usando un índice que cubra ese orden.

#### Scenario: Plan sin ordenamiento adicional

- **WHEN** se ejecuta el listado con datos representativos y `EXPLAIN (ANALYZE, BUFFERS)`
- **THEN** el plan usa un Index Scan sobre el índice de cursor sin un Sort adicional

### Requirement: Ingesta de escaneos autenticada

`POST /api/scans` SHALL aceptar el JSON de un escaneo local con
`Content-Type: application/json`. Con `API_KEY` vacía SHALL responder 503; con
`API_KEY` configurada SHALL aceptar el Bearer administrativo o un token de
agente activo vinculado al host del payload. Un token ausente, desconocido o
revocado SHALL responder 401; uno de otro host SHALL responder 403. El cuerpo
SHALL limitarse a 8 MiB y los errores de contrato, conflicto o escaneo
retrocedido SHALL responder 4xx sin escribir datos.

#### Scenario: Ingesta válida

- **WHEN** se envía un escaneo válido con Bearer correcto
- **THEN** la respuesta es 200 con host, fecha, servicios, mapeados, sin mapear
  y entradas reemplazadas

#### Scenario: Ingesta con token de agente

- **WHEN** se envía un escaneo con un token activo vinculado al `host` del
  payload
- **THEN** la respuesta es 200
- **AND** el escaneo persiste el `agent_id` recibido

#### Scenario: Servidor sin API key

- **WHEN** `API_KEY` está vacía y se envía `POST /api/scans`
- **THEN** la respuesta es 503

#### Scenario: Token inválido

- **WHEN** `API_KEY` está configurada y el Bearer falta, no coincide con
  `API_KEY` ni con un token de agente activo, o el token está revocado
- **THEN** la respuesta es 401 con challenge Bearer

#### Scenario: Token de otro host

- **WHEN** el Bearer es un token activo de `ci-web-01` y el payload declara
  `host=ci-db-01`
- **THEN** la respuesta es 403 con un mensaje que explica la discrepancia
- **AND** no se modifica ningún escaneo ni watchlist

#### Scenario: Contrato inválido

- **WHEN** el cuerpo no es JSON, le falta `host`, `agent_id`, `scanned_at` o
  `contract_version`, o declara una versión desconocida
- **THEN** la respuesta es 400 con un mensaje que nombra el campo inválido

#### Scenario: Cuerpo demasiado grande

- **WHEN** el cuerpo supera 8 MiB
- **THEN** la respuesta es 413
- **AND** no se modifica la watchlist

#### Scenario: Escaneo rechazado por estado

- **WHEN** el escaneo es más antiguo que el último del host, su etiqueta
  colisiona con una entrada manual activa o el host/`agent_id` entra en
  conflicto
- **THEN** la respuesta es 409 con un mensaje que explica el conflicto
- **AND** no se reemplaza la watchlist del host

### Requirement: Último contacto en contactos autenticados de ingesta

Todo contacto autenticado a `POST /api/scans` SHALL actualizar `last_seen` del host con
hora del servidor. Con token de agente SHALL usar el host del token antes de validar el
cuerpo, aun si el payload falla o el escaneo se rechaza. Con `API_KEY` administrativa
SHALL usar el host del payload una vez validado, aun si la ingesta posterior falla.
Credenciales ausentes, inválidas o revocadas SHALL NOT actualizar `last_seen`.

#### Scenario: Token válido con cuerpo inválido

- **WHEN** un token activo de `ci-web-01` envía un JSON inválido a `POST /api/scans`
- **THEN** la respuesta es 400
- **AND** `last_seen` de `ci-web-01` se actualiza

#### Scenario: Escaneo retrocedido con API key

- **WHEN** se envía con `API_KEY` un escaneo válido de `ci-db-01` con `scanned_at` anterior al último aceptado
- **THEN** la respuesta es 409 y no se modifica el escaneo
- **AND** `last_seen` de `ci-db-01` se actualiza

#### Scenario: Host distinto al token

- **WHEN** un token activo de `ci-web-01` envía un payload con `host=ci-db-01`
- **THEN** la respuesta es 403 y no se ingiere nada
- **AND** solo se actualiza `last_seen` de `ci-web-01`

#### Scenario: Token revocado o ausente

- **WHEN** la petición no trae Bearer o usa un token revocado
- **THEN** la respuesta es 401
- **AND** ningún host cambia su `last_seen`

#### Scenario: Fallo al registrar el contacto

- **WHEN** el almacenamiento no puede actualizar `last_seen`
- **THEN** la petición responde 500

### Requirement: Voz determinista aditiva en el listado de noticias

`GET /api/noticias` SHALL conservar sus campos, filtros, paginación y códigos
actuales y SHALL agregar a cada noticia un arreglo `voz` con una interpretación
por CVE identificado en su título o URL. El vínculo SHALL usar solo
identificadores CVE normalizados presentes en título o URL; sin identificador
`voz` SHALL ser `[]`. `POST /api/noticias` SHALL conservar su contrato.

#### Scenario: Noticia vinculada a un CVE

- **WHEN** una noticia menciona `CVE-2026-93546` en su título o URL y el servidor tiene evidencia
- **THEN** la respuesta incluye `voz` con una interpretación para ese CVE
- **AND** los campos previos de la noticia permanecen iguales

#### Scenario: Noticia sin CVE

- **WHEN** una noticia no contiene un identificador CVE en título ni URL
- **THEN** `voz` es `[]`
- **AND** la respuesta mantiene el mismo formato y paginación

#### Scenario: Cliente existente

- **WHEN** un cliente lee solo los campos previos de `/api/noticias`
- **THEN** la respuesta sigue siendo válida y no cambia su paginación

### Requirement: Contenido de la interpretación

Cada entrada de `voz` SHALL declarar `cve_id`, `severidad`, `producto` y
`afirmaciones`. Cada afirmación SHALL llevar `clave`, `tipo`, `estado`, `fuente`,
`fecha` y `valor` cuando aplique. El API SHALL emitir solo las afirmaciones
sostenidas por evidencia del servidor: `expuesto`, `actualizacion`, `kev`, `epss`
y `mencion_hn`; SHALL NOT emitir `Alerta CSIRT` ni `Referencia del proveedor`
mientras el servidor no las ingrese.

#### Scenario: Afirmaciones disponibles

- **WHEN** la noticia está vinculada a un CVE con hallazgos ingeridos
- **THEN** la interpretación incluye las cinco claves disponibles con su tipo, estado, fuente y fecha

#### Scenario: Afirmaciones fuera del servidor

- **WHEN** se interpreta cualquier noticia en el servidor
- **THEN** la respuesta no incluye afirmaciones de alerta CSIRT ni de referencia del proveedor

#### Scenario: EPSS con puntaje

- **WHEN** el hallazgo del CVE trae puntaje EPSS
- **THEN** la afirmación `epss` es de tipo `senal`, estado `sí`, con su valor y su fecha

### Requirement: Evidencia y frescura de la voz del API

`expuesto`, `actualizacion`, `kev` y `epss` SHALL derivarse del último escaneo
por host que reporta el CVE; `mencion_hn` SHALL derivarse de la noticia. SHALL
usar `sin datos` cuando no hay hallazgo o dato aplicable y `no` solo con
evidencia cargada. SHALL marcar `dato antiguo` cuando el único hallazgo que
sostiene la afirmación supera la antigüedad configurada para el panel.

#### Scenario: Expuesto en algún host

- **WHEN** el último escaneo de al menos un host reporta expuesto el hallazgo del CVE
- **THEN** `expuesto` es `sí` con fuente `ultimo_escaneo` y la fecha del escaneo

#### Scenario: Sin hallazgos reportados

- **WHEN** ningún host reporta un hallazgo para el CVE
- **THEN** `expuesto`, `actualizacion` y `kev` quedan en `sin datos`
- **AND** no se presentan como `no`

#### Scenario: Escaneo antiguo

- **WHEN** el único hallazgo que sostiene una afirmación supera la antigüedad configurada
- **THEN** la afirmación queda en `dato antiguo` con la fecha del escaneo

#### Scenario: Sin puntaje EPSS

- **WHEN** hay hallazgo del CVE pero no trae puntaje EPSS
- **THEN** la afirmación `epss` queda en `sin datos` y no en `no`

### Requirement: Afirmación comunitaria de Hacker News

La interpretación SHALL incluir `mencion_hn` como tipo `comunidad` en estado
`sí`, con fuente `hacker_news` y la fecha de publicación de la noticia, cuando
la noticia proviene de Hacker News. La ausencia de noticias no SHALL
interpretarse como ausencia de riesgo.

#### Scenario: Noticia de Hacker News

- **WHEN** la noticia es de Hacker News y está vinculada a un CVE
- **THEN** `mencion_hn` aparece como `comunidad` en estado `sí` con la fecha de publicación

#### Scenario: Noticia sin CVE

- **WHEN** la noticia de Hacker News no menciona un CVE
- **THEN** no se emite ninguna interpretación ni afirmación comunitaria
