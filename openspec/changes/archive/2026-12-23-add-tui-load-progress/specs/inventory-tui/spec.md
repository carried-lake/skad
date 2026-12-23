# Spec Delta: inventory-tui

## ADDED Requirements

### Requirement: Progreso de carga y fuentes consultadas

Durante la carga inicial o una recarga, la TUI SHALL reflejar la actividad real
del escaneo mediante una frase de Ping y una línea informativa con la fase o
fuente activa, el avance `actual/total` cuando exista y el tiempo transcurrido.
La pantalla de carga SHALL listar las fuentes consultadas con estado textual
(`listo`, `caché`, `consultando`, `sin respuesta`, `omitida`), sin depender solo
del color.

#### Scenario: Búsqueda local

- **WHEN** la carga comienza con el descubrimiento local
- **THEN** Ping muestra una frase que indica que está buscando en la máquina
- **AND** se ve la etapa activa sin inventar fuentes externas

#### Scenario: Consulta a una fuente externa

- **WHEN** comienza una consulta a OSV, Arch, MSRC, KEV, EPSS, CSIRT, CIRCL, NVD o EUVD
- **THEN** Ping muestra que está consultando con los profesionales nombrando la fuente
- **AND** la fuente aparece como `consultando…` en la lista

#### Scenario: Respuesta recibida

- **WHEN** una fuente responde correctamente
- **THEN** Ping muestra que encontró la respuesta de esa fuente y va por la siguiente
- **AND** la fuente pasa a `listo`

#### Scenario: Respuesta en caché

- **WHEN** una fuente se resuelve desde el caché local
- **THEN** Ping indica que ya tenía guardada la respuesta de esa fuente
- **AND** la fuente se muestra como `caché`

#### Scenario: Fuente sin respuesta u omitida

- **WHEN** una fuente falla, expira o se omite
- **THEN** Ping indica que no obtuvo respuesta o que la omitió y sigue con la siguiente
- **AND** la fuente se muestra como `sin respuesta` u `omitida`
- **AND** la carga continúa sin abortar

#### Scenario: Avance de metadatos CVE

- **WHEN** se resuelven metadatos de CVEs en paralelo
- **THEN** la línea informativa muestra `actual/total` de CVEs
- **AND** la frase no salta entre workers en cada respuesta intermedia

#### Scenario: Espera prolongada

- **WHEN** una fuente tarda varios segundos en responder
- **THEN** la línea informativa muestra el tiempo transcurrido de esa espera
- **AND** Ping sigue indicando la fuente que está esperando

#### Scenario: Recarga compacta

- **WHEN** se pulsa `r` y ya hay servicios visibles
- **THEN** la cabecera muestra un resumen compacto del progreso
- **AND** no se reemplazan los paneles por la pantalla de carga

#### Scenario: Sin color

- **WHEN** la TUI corre con `--no-color` o `NO_COLOR=1`
- **THEN** las frases y los estados de las fuentes se distinguen por texto
- **AND** no se usan códigos de color como única señal
