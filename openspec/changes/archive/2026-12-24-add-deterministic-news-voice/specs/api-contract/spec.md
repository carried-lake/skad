# Spec Delta

## ADDED Requirements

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
