# local-panel Specification

## Purpose
Panel web server-rendered con login, por defecto en loopback, para ver qué CVEs
afectan la watchlist y gestionar las etiquetas sin SQL, con filtros, detalle y
frescura de la última sincronización.

## Requirements

### Requirement: Panel condicionado por configuración

Las rutas del panel SHALL registrarse solo cuando `PANEL_ENABLED=true`. Con el
panel desactivado, `/` SHALL responder 404 con una página que explique cómo
activarlo, y `/watchlist` y `/cves/{cve_id}` SHALL responder 404. Con el panel
activo, todas las rutas salvo `/login` y el CSS SHALL exigir una sesión
autenticada.

#### Scenario: Panel desactivado

- **WHEN** se pide `/` con `PANEL_ENABLED=false`
- **THEN** la respuesta es 404 con el texto que indica poner
  `PANEL_ENABLED=true`
- **AND** `/watchlist` y `/cves/CVE-2024-1` responden 404

#### Scenario: Panel activo en loopback

- **WHEN** `PANEL_ENABLED=true`, `API_KEY` está configurada y
  `SERVER_BIND=127.0.0.1`
- **THEN** `/` sin sesión responde 303 a `/login`
- **AND** con sesión válida `/` responde 200 con el panel
- **AND** los endpoints de `/api/*` y `/health` siguen respondiendo igual

### Requirement: Página principal del panel

`GET /` SHALL mostrar el veredicto, el formulario de alta, la watchlist, la
tabla de CVEs que matchean y el bloque «Actividad reciente», en una sola página
HTML que carga el script propio de refresco en vivo. La watchlist SHALL
distinguir las entradas manuales de las generadas por escaneo, mostrar el host
de estas últimas y no ofrecer su baja desde el panel. La tabla SHALL ordenarse
por severidad descendente, fecha descendente con nulos al final y `cve_id`
ascendente, y SHALL tener como máximo 100 filas.

#### Scenario: Watchlist con matches

- **WHEN** existe al menos una etiqueta y una CVE que matchea
- **THEN** la tabla muestra CVE, etiquetas, severidad, CVSS y fecha
- **AND** una CVE con varios productos aparece una sola vez con todas sus
  etiquetas

#### Scenario: Entradas manuales y de escaneo

- **WHEN** la watchlist tiene un ítem manual y uno generado por un escaneo de
  `ci-web-01`
- **THEN** ambas entradas aparecen con su origen visible
- **AND** la de escaneo muestra el host `ci-web-01`

#### Scenario: Entrada de escaneo sin baja

- **WHEN** se abre la watchlist con una entrada de origen `scan`
- **THEN** esa entrada no muestra el enlace de baja
- **AND** las entradas manuales conservan su baja con confirmación

#### Scenario: Panel vacío

- **WHEN** la watchlist no tiene ítems
- **THEN** la página invita a agregar PHP, Apache o PostgreSQL
- **AND** el formulario de alta sigue visible

#### Scenario: Error de base

- **WHEN** el store falla al listar la watchlist o los matches
- **THEN** la página muestra una frase en español y responde 500
- **AND** con `SERVER_BIND` loopback muestra el detalle técnico dentro de un
  elemento expandible
- **AND** con `SERVER_BIND` público omite el detalle técnico del HTML

#### Scenario: Actividad reciente en la página principal

- **WHEN** hay escaneos o cambios de triaje recientes
- **THEN** la página muestra el bloque «Actividad reciente»
- **AND** la página carga `/static/panel-live.js` una sola vez

### Requirement: Filtros de severidad y fechas

El panel SHALL aceptar `severidad`, `desde` y `hasta` en la query string. Los
filtros SHALL combinarse, aplicarse a la tabla y al veredicto, y repetirse en la
página para que el usuario vea el alcance activo. Un valor inválido SHALL
mostrar un error de validación sin ejecutar la consulta. No SHALL existir una
ventana de fechas por defecto: sin `desde` ni `hasta`, el alcance es todo el
histórico.

#### Scenario: Filtros combinados

- **WHEN** se pide `/?severidad=HIGH&desde=2026-01-01&hasta=2026-12-31`
- **THEN** la tabla solo muestra CVEs altas publicadas en ese rango
- **AND** la página conserva los tres valores en los controles

#### Scenario: Sin filtros de fecha

- **WHEN** se pide `/` sin `desde` ni `hasta`
- **THEN** la tabla y el veredicto incluyen CVEs de cualquier fecha

#### Scenario: Fecha inválida

- **WHEN** se pide `/?desde=ayer`
- **THEN** la página muestra un error que nombra `desde`
- **AND** no se consultan matches

### Requirement: Alta de etiquetas desde el formulario

`POST /watchlist` SHALL crear un ítem con `label`, `vendor`, `product` y
`aliases` separados por coma. El texto SHALL normalizarse antes de guardarse y
el modo de matching SHALL derivarse de los datos. El alta exitosa SHALL
responder 303 a `return_to`.

#### Scenario: Alta válida

- **WHEN** se envía `label=Apache HTTP Server`, `vendor=apache` y
  `product=http_server`
- **THEN** la watchlist muestra `apache http server`
- **AND** la respuesta es 303 a la ruta de origen

#### Scenario: Etiqueta duplicada

- **WHEN** se intenta crear una etiqueta que ya existe
- **THEN** la página muestra el conflicto junto al campo
- **AND** conserva los valores enviados
- **AND** no se escribe un segundo ítem

#### Scenario: `return_to` externo

- **WHEN** el campo `return_to` apunta a otro origen o no es una ruta relativa
- **THEN** la respuesta redirige a `/`
- **AND** no se produce un open redirect

### Requirement: Baja de etiquetas con confirmación

`GET /watchlist/{id}/delete` SHALL mostrar una confirmación con la etiqueta y el
número de CVEs que dejarían de matchear. `POST /watchlist/{id}/delete` SHALL
borrar el ítem y responder 303 a `return_to`. Un id inexistente SHALL responder
404.

#### Scenario: Confirmación de baja

- **WHEN** se abre la baja de una etiqueta con 12 matches
- **THEN** la página pregunta si se quiere quitar y menciona 12 CVEs
- **AND** el botón destructivo no recibe foco automático

#### Scenario: Baja confirmada

- **WHEN** se confirma la baja de una etiqueta existente
- **THEN** el ítem y sus aliases desaparecen de la watchlist
- **AND** sus matches dejan de aparecer en la tabla
- **AND** la respuesta es 303

#### Scenario: Baja inexistente

- **WHEN** se confirma la baja de un id que no existe
- **THEN** la respuesta es 404

### Requirement: Paginación de la tabla

Cuando haya más de 100 matches, el panel SHALL mostrar 100 filas, el contador
`Mostrando 100 de N` con el total real y un enlace `Ver más` que continúe
desde la última fila visible. La paginación SHALL preservar el orden completo
(severidad, fecha y CVE) sin repetir ni omitir filas, y SHALL usar un cursor
propio del panel, no el de la API.

#### Scenario: Más de 100 matches

- **WHEN** hay 150 CVEs que matchean sin filtros
- **THEN** la tabla muestra 100 filas y `Mostrando 100 de 150`
- **AND** `Ver más` pide la página siguiente con el cursor de la fila 100
- **AND** la segunda página no repite ni omite ninguna CVE

#### Scenario: Última página

- **WHEN** la página siguiente ya no tiene más filas
- **THEN** el enlace `Ver más` no aparece
- **AND** el contador coincide con el total

### Requirement: Detalle de CVE

`GET /cves/{cve_id}` SHALL buscar el identificador en minúsculas y mostrar
severidad, CVSS, fecha, productos, descripción completa, enlace a NVD y los
matches con etiqueta, modo y CPE. Un identificador inexistente SHALL responder
404. El enlace de vuelta SHALL conservar la query string de origen.

#### Scenario: Detalle con match

- **WHEN** se pide un CVE que coincide por alias
- **THEN** la página muestra `por alias`, la etiqueta y el CPE que coincidió
- **AND** "Volver al panel" conserva los filtros de la URL de origen

#### Scenario: CVE inexistente

- **WHEN** se pide `/cves/CVE-0000-0000`
- **THEN** la respuesta es 404

### Requirement: Frescura y sync manual

El panel SHALL mostrar la última corrida de sync de CVEs desde `sync_runs`,
distinguiendo nunca sincronizado, corrida correcta y corrida fallida. También
SHALL mostrar por host la frescura del último escaneo: fecha, mapeados/sin
mapear y fecha de cada fuente, separada de la sync global de CVEs. `POST
/panel/sync` SHALL disparar una sync manual, registrarla en `sync_runs` y no
duplicar una ya en curso.

#### Scenario: Sin sincronizaciones

- **WHEN** `sync_runs` no tiene filas de tipo `cves`
- **THEN** el veredicto dice `Nunca se sincronizó`

#### Scenario: Última corrida correcta

- **WHEN** la última corrida terminó con estado `ok`
- **THEN** el veredicto muestra hace cuánto fue y cuántos ítems procesó

#### Scenario: Sync simultánea

- **WHEN** ya hay una ingesta de CVEs en curso y se envía `POST /panel/sync`
- **THEN** el panel informa que la sync ya está corriendo
- **AND** no se lanza una segunda ingesta

#### Scenario: Host sin escaneos

- **WHEN** no se ingirió ningún escaneo del host
- **THEN** la frescura del host dice `Sin escaneos`

#### Scenario: Host con escaneo

- **WHEN** el host tiene un escaneo aceptado
- **THEN** el panel muestra hace cuánto fue, los servicios mapeados y sin mapear
- **AND** muestra la fecha de cada fuente del escáner

#### Scenario: Escaneo más nuevo

- **WHEN** se ingiere un escaneo más nuevo del mismo host
- **THEN** la frescura del host se actualiza a ese escaneo
- **AND** las fechas de las fuentes se reemplazan, no se mezclan con las del
  escaneo anterior

### Requirement: Codificación accesible de severidad y estados

La severidad SHALL mostrarse como palabra en español (`CRÍTICA`, `ALTA`,
`MEDIA`, `BAJA` o `SIN DATOS`) además del color, y la página SHALL incluir
landmarks, `h1`, labels visibles, foco visible y mensajes de error con
`role="alert"`.

#### Scenario: Severidad nula

- **WHEN** una CVE no tiene severidad
- **THEN** la celda muestra `SIN DATOS`
- **AND** el color no es el único indicador del nivel

#### Scenario: Formulario inválido

- **WHEN** el alta falla por validación
- **THEN** el resumen de error tiene `role="alert"`
- **AND** cada campo inválido tiene `aria-invalid` y `aria-describedby`

### Requirement: Performance del panel

El panel SHALL responder en menos de 1 segundo en local con 1.000 CVEs y 20
etiquetas, sin traer más de 100 filas por página.

#### Scenario: Carga con datos representativos

- **WHEN** hay 1.000 CVEs y 20 etiquetas que matchean
- **THEN** `GET /` responde en menos de 1 segundo
- **AND** el HTML no contiene más de 100 filas de CVEs

### Requirement: Identidad de Ping en cabecera y login

El panel SHALL mostrar `ping-isotipo.svg` como marca visual en la cabecera de
todas las vistas y, en tamaño destacado, en `GET /login`. La imagen SHALL ser
un `<img>` con texto alternativo y dimensiones reservadas, sin estilos inline
ni JavaScript.

#### Scenario: Isotipo en la cabecera del panel

- **WHEN** se pide `GET /` con sesión válida
- **THEN** la cabecera muestra el isotipo de Ping junto al texto del panel
- **AND** la imagen usa `/static/ping/ping-isotipo.svg` y tiene `alt`

#### Scenario: Isotipo en el login

- **WHEN** se pide `GET /login` sin sesión
- **THEN** la página muestra el isotipo de Ping en tamaño destacado
- **AND** el formulario de clave sigue visible y accesible

### Requirement: Ánimo de Ping en el resumen del panel

El resumen de `GET /` SHALL mostrar la imagen de Ping correspondiente a los
totales: `ping-alerta.svg` con CVEs críticas o altas, `ping-tranquilo.svg` con
CVEs solo medias, bajas o sin severidad, y `ping-al-dia.svg` con total cero. Si
los totales no están disponibles por error, SHALL omitir la imagen de ánimo.

#### Scenario: Hay CVEs críticas o altas

- **WHEN** el resumen tiene al menos una CVE crítica o alta
- **THEN** se muestra `ping-alerta.svg` con texto alternativo de alerta

#### Scenario: Hay CVEs sin críticas ni altas

- **WHEN** el resumen tiene CVEs pero ninguna crítica ni alta
- **THEN** se muestra `ping-tranquilo.svg` con texto alternativo tranquilo

#### Scenario: No hay CVEs que afecten el stack

- **WHEN** el total de CVEs del resumen es cero
- **THEN** se muestra `ping-al-dia.svg` con texto alternativo al día

#### Scenario: Totales con error

- **WHEN** el store falla y el panel muestra el error de base
- **THEN** no se renderiza ninguna imagen de ánimo de Ping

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

### Requirement: Hallazgos v3 en la vista de máquinas

Para un host con último escaneo v3, `/maquinas` y `/maquinas/{host}` SHALL usar
los hallazgos persistidos del host en vez del matching por producto. El detalle
SHALL mostrar CVE, servicio, versión instalada, versión corregida, severidad y
evidencia; un host con último escaneo v2 SHALL conservar el matching por
producto y CPE.

#### Scenario: Host v3 con hallazgos

- **WHEN** el último escaneo de `ci-web-01` es v3 con dos hallazgos, uno de
  `apache2` en versión `2.4.62-1` con `fixed_version=2.4.66-1`, severidad `ALTA`
  y evidencia `escucha en 0.0.0.0:80`
- **THEN** `/maquinas/ci-web-01` muestra los dos hallazgos con CVE, servicio,
  versión instalada, versión corregida, severidad y evidencia
- **AND** no muestra CVEs obtenidas del matching por producto de la watchlist
- **AND** `/maquinas` cuenta los hallazgos de ese host y no los matches de
  producto

#### Scenario: Host v3 sin hallazgos

- **WHEN** el último escaneo de `ci-web-01` es v3 con `findings` vacío y el
  catálogo global tiene CVEs del producto `apache/http_server`
- **THEN** el detalle muestra un estado vacío de hallazgos
- **AND** no cae al matching por producto ni inventa CVEs
- **AND** el listado muestra cero hallazgos para ese host

#### Scenario: Host v2 conserva el fallback

- **WHEN** el último escaneo de `ci-srv-v2` declara `contract_version=2`
- **THEN** el detalle mantiene la tabla de CVEs acotada al matching por
  producto de la watchlist
- **AND** el listado conserva el conteo de CVEs por host

#### Scenario: Un escaneo v3 nuevo actualiza la vista

- **WHEN** `ci-web-01` tenía hallazgos de un escaneo v3 anterior y se ingiere
  un escaneo v3 nuevo con otros hallazgos
- **THEN** `/maquinas/ci-web-01` muestra solo los hallazgos del escaneo nuevo
- **AND** el listado refleja los conteos nuevos

#### Scenario: Hallazgos de otro host no contaminan

- **WHEN** `ci-db-01` tiene hallazgos v3 y se consulta `ci-web-01`
- **THEN** la vista de `ci-web-01` muestra solo sus hallazgos
- **AND** los conteos de la lista no suman hallazgos de otros hosts

#### Scenario: Nota de origen según la versión

- **WHEN** el detalle muestra un host v3
- **THEN** indica que los hallazgos fueron reportados por el agente con su
  versión instalada
- **AND** un host v2 conserva la nota de que el cruce es por producto/CPE y no
  compara la versión

#### Scenario: Estructura accesible de hallazgos

- **WHEN** se renderiza la tabla de hallazgos v3
- **THEN** la tabla tiene `caption`, encabezados con `scope="col"` y filas con
  `scope="row"`
- **AND** la página no incluye scripts inline ni atributos `style` inline
- **AND** solo carga el script estático `/static/panel-live.js`
- **AND** un `fixed_version` vacío se muestra como `—` sin inventar una versión

### Requirement: Navegación a la vista de máquinas

La cabecera del panel autenticado SHALL incluir enlaces a `Panel` (`/`) y
`Máquinas` (`/maquinas`), con `aria-current` en la sección activa. El bloque
«Escaneos» de `GET /` SHALL enlazar cada host a `/maquinas/{host}` conservando
su frescura, conteos y fuentes; si no hay escaneos, SHALL conservar el mensaje
`Sin escaneos`.

#### Scenario: Cabecera con secciones

- **WHEN** se pide `GET /` con sesión válida
- **THEN** la cabecera incluye un enlace a `/maquinas`
- **AND** `Panel` está marcado como sección activa y `Máquinas` no

#### Scenario: Sección de máquinas activa

- **WHEN** se pide `GET /maquinas` con sesión válida
- **THEN** la cabecera marca `Máquinas` como sección activa

#### Scenario: Host del bloque Escaneos enlaza al detalle

- **WHEN** `GET /` muestra el último escaneo de `ci-web-01`
- **THEN** el host enlaza a `/maquinas/ci-web-01`
- **AND** se conservan el texto de frescura, los conteos mapeados/sin mapear y las fuentes

#### Scenario: Sin escaneos

- **WHEN** no hay escaneos aceptados
- **THEN** el bloque «Escaneos» sigue mostrando `Sin escaneos`
- **AND** no aparece ningún enlace a `/maquinas/{host}`
