# Spec Delta

## MODIFIED Requirements

### Requirement: Contexto externo por hallazgo

La vista priorizada SHALL mostrar en el panel `Noticias` la voz determinista
del CVE seleccionado y, debajo, su evidencia externa: primero las afirmaciones
propias con estado, fuente y fecha, luego las referencias de NVD y al final las
menciones de Hacker News. SHALL indicar cuándo una fuente está cargando y SHALL
distinguir la ausencia de resultados de una fuente no disponible. Para un
hallazgo sin CVE SHALL indicar que no hay contexto externo. Cuando el alto no
permita mantener la fila superior más alta que la inferior, el panel SHALL
ocultarse junto con Solución y mostrar el aviso de paneles ocultos.

#### Scenario: CVE con contexto

- **WHEN** se selecciona un CVE con evidencia en el inventario y contexto en caché
- **THEN** el panel `Noticias` muestra sus afirmaciones con tipo, estado, fuente y fecha
- **AND** debajo muestra las referencias de NVD y al final las menciones de Hacker News con puntos, comentarios y fecha

#### Scenario: Hallazgo de exposición

- **WHEN** se selecciona un hallazgo de Telnet, SSH sin uso o servicio expuesto
- **THEN** el panel indica que no hay contexto externo para ese hallazgo
- **AND** el panel Solución sigue mostrando su guía

#### Scenario: Fuente no disponible

- **WHEN** Hacker News o NVD no responde y no hay caché
- **THEN** la afirmación o sección afectada queda en `sin datos`
- **AND** las demás afirmaciones conservan su estado

#### Scenario: Ancho reducido

- **WHEN** la terminal tiene un ancho reducido
- **THEN** los paneles Solución y Contexto se reparten el ancho disponible
- **AND** el contenido se envuelve sin desbordar la pantalla

#### Scenario: Panel oculto por alto insuficiente

- **WHEN** la terminal no alcanza para mostrar la fila inferior
- **THEN** el panel `Noticias` no se dibuja y la vista muestra el aviso de paneles ocultos

## ADDED Requirements

### Requirement: Afirmaciones locales y de actualización

La voz SHALL afirmar `Expuesto en este host` como hecho local cuando el producto
tiene un servicio escuchando en ámbito `red` o `todas`, y SHALL afirmar `no`
cuando solo escucha en `loopback`. SHALL afirmar `Actualización disponible`
cuando el hallazgo afecta a la versión instalada y declara versión corregida;
si no declara una, SHALL usar `sin dato`, nunca `no`. Ambas SHALL llevar la
fecha del escaneo como fecha.

#### Scenario: Producto expuesto

- **WHEN** el CVE seleccionado pertenece a un producto que escucha en ámbito `red` o `todas`
- **THEN** `Expuesto en este host` aparece como `hecho local` en estado `sí`

#### Scenario: Producto solo en loopback

- **WHEN** el producto del CVE solo escucha en `loopback`
- **THEN** `Expuesto en este host` aparece en estado `no`

#### Scenario: Con versión corregida

- **WHEN** el CVE afecta a la versión instalada y declara una versión corregida
- **THEN** `Actualización disponible` aparece como `hecho` en estado `sí` con la fecha del escaneo

#### Scenario: Sin versión corregida declarada

- **WHEN** el CVE afecta a la versión instalada pero no declara versión corregida
- **THEN** `Actualización disponible` aparece en estado `sin dato`

### Requirement: Afirmaciones oficiales

La voz SHALL mostrar `En KEV` cuando el CVE figura en el catálogo de CISA,
`Alerta CSIRT` cuando una alerta menciona el CVE y `Referencia del proveedor`
cuando NVD publica una referencia con etiqueta `Vendor Advisory`, evaluada antes
del tope de tres referencias. La alerta CSIRT SHALL nombrarse como alerta
oficial y SHALL NOT afirmar explotación confirmada. `no` SHALL emitirse solo
con la fuente cargada.

#### Scenario: CVE en KEV

- **WHEN** el CVE figura en el catálogo de CISA y la fuente está cargada
- **THEN** `En KEV` aparece como `oficial` en estado `sí` con la fecha de alta y la fecha de la fuente

#### Scenario: CVE fuera de KEV con fuente cargada

- **WHEN** la fuente KEV está cargada y el CVE no figura en ella
- **THEN** `En KEV` aparece en estado `no`

#### Scenario: Alerta CSIRT

- **WHEN** el CSIRT publicó una alerta para el CVE
- **THEN** `Alerta CSIRT` aparece como `oficial` en estado `sí` con código, título, fecha y URL
- **AND** el texto no la presenta como explotación confirmada

#### Scenario: Referencia del proveedor

- **WHEN** NVD publica una referencia con etiqueta `Vendor Advisory` aunque quede fuera de las tres primeras
- **THEN** `Referencia del proveedor` aparece como `oficial` en estado `sí`

#### Scenario: Fuente oficial sin cargar

- **WHEN** la fuente KEV, CSIRT o NVD no está disponible y no tiene caché
- **THEN** su afirmación queda en `sin datos` y no en `no`

### Requirement: Señal y comunidad

La voz SHALL mostrar `EPSS x %` como `señal` cuando hay puntaje y SHALL usar
`sin score` como `sin dato`, no como `0`, cuando la fuente está cargada y falta
el puntaje. `Mencionado en HN` SHALL mostrarse al final como `comunidad` con sus
métricas. La ausencia de menciones SHALL NOT significar ausencia de riesgo.

#### Scenario: EPSS con puntaje

- **WHEN** el CVE tiene puntaje EPSS
- **THEN** la afirmación muestra el porcentaje como `señal` en estado `sí`

#### Scenario: EPSS sin puntaje

- **WHEN** la fuente EPSS está cargada y el CVE no tiene puntaje
- **THEN** la afirmación queda en estado `sin dato` y no en `no`

#### Scenario: Sin menciones en Hacker News

- **WHEN** la búsqueda en Hacker News respondió y no hay historias del CVE
- **THEN** la afirmación aparece en estado `no` como `comunidad`
- **AND** la voz no deduce que el CVE sea seguro o no esté siendo explotado

### Requirement: Fuente, fecha y estado de cada afirmación

Cada afirmación SHALL declarar fuente, fecha y uno de los estados `sí`, `no`,
`sin datos` o `dato antiguo`. `sin datos` SHALL significar fuente no disponible
sin respuesta guardada; `dato antiguo` SHALL significar respuesta guardada
usada fuera de vigencia porque falló la actualización. El estado SHALL provenir
de datos estructurados por fuente y SHALL NOT inferirse del texto de una
advertencia.

#### Scenario: Fuente caída sin caché

- **WHEN** una fuente no responde y no hay respuesta guardada
- **THEN** sus afirmaciones quedan en `sin datos` con la fuente identificada

#### Scenario: Caché vencida usada como respaldo

- **WHEN** una fuente no responde y se reutiliza una respuesta guardada fuera de vigencia
- **THEN** sus afirmaciones quedan en `dato antiguo` con la fecha de la respuesta guardada

#### Scenario: Fuente vigente

- **WHEN** la fuente responde o su caché está vigente
- **THEN** sus afirmaciones quedan en `sí` o `no` según la evidencia, con fuente y fecha

### Requirement: Orden y honestidad de la voz

El panel SHALL ordenar las afirmaciones desde lo más propio hacia lo más
ajeno: hechos locales y oficiales antes que señal y comunidad, con Hacker News
al final. Las afirmaciones SHALL derivarse solo de la evidencia descrita y
SHALL NOT inferir explotación, seguridad ni ausencia de riesgo desde un título,
un puntaje o una ausencia.

#### Scenario: Orden de la voz

- **WHEN** el CVE tiene hechos locales, oficiales, señal y menciones de Hacker News
- **THEN** el panel muestra primero hechos locales y oficiales, luego la señal EPSS y al final Hacker News

#### Scenario: Sin evidencia de explotación

- **WHEN** solo existe una mención comunitaria en Hacker News
- **THEN** la voz no afirma explotación activa ni alerta oficial
- **AND** la mención se presenta como `comunidad`

### Requirement: Aviso de contexto sin riesgo implícito

Cuando no hay menciones en Hacker News o una fuente no está disponible, el
panel SHALL mostrar explícitamente el estado correspondiente y SHALL NOT
presentar la ausencia como prueba de que el hallazgo es seguro.

#### Scenario: Ausencia explícita

- **WHEN** el CVE no tiene menciones y NVD no está disponible
- **THEN** el panel muestra `sin menciones` o `sin datos` según cada fuente
- **AND** no reemplaza la voz por un mensaje de riesgo inexistente
