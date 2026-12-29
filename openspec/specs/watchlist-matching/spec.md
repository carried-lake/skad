# watchlist-matching Specification

## Purpose

Permite declarar las tecnologías que una persona vigila y resolver qué CVEs las
afectan, con una etiqueta y un modo de coincidencia que explican cada match.

## Requirements

### Requirement: Normalización de etiquetas, vendor, product y aliases

Todo texto de la watchlist SHALL normalizarse antes de guardarse y compararse:
minúsculas, `btrim` y espacios internos colapsados a uno. Una etiqueta vacía
después de normalizar SHALL rechazarse.

#### Scenario: Etiqueta con mayúsculas y espacios

- **WHEN** se crea un ítem con etiqueta `  Apache   HTTP   Server  `
- **THEN** la etiqueta guardada es `apache http server`

#### Scenario: Etiqueta vacía

- **WHEN** se intenta crear un ítem con etiqueta `   `
- **THEN** el alta falla con un error de validación
- **AND** no se escribe ninguna fila

### Requirement: Alta y baja de ítems con etiqueta única

El store SHALL listar, crear y dar de baja lógicamente ítems de watchlist. La
etiqueta SHALL ser única entre ítems activos (`deleted_at IS NULL`) sin
distinguir mayúsculas ni espacios; un duplicado activo SHALL devolver un error
tipado que el llamador pueda distinguir de un fallo de base. La baja SHALL
marcar `deleted_at` y conservar la fila para auditoría, de modo que la etiqueta
pueda reutilizarse después.

#### Scenario: Etiqueta duplicada

- **WHEN** existe `PHP` activo y se crea otro ítem con etiqueta ` php `
- **THEN** el alta falla con el error de etiqueta duplicada
- **AND** la watchlist activa conserva un solo ítem

#### Scenario: Baja de un ítem

- **WHEN** se borra un ítem existente
- **THEN** el ítem queda con `deleted_at` y desaparece del listado activo
- **AND** sus aliases dejan de participar del matching activo

#### Scenario: Reutilizar etiqueta tras la baja

- **WHEN** se crea un ítem nuevo con la etiqueta de un ítem borrado
- **THEN** el alta tiene éxito y crea una fila activa nueva
- **AND** la fila borrada se conserva con su `deleted_at`

#### Scenario: Baja de un ítem inexistente

- **WHEN** se borra un identificador que no existe o ya estaba borrado
- **THEN** el store devuelve el error de no encontrado

### Requirement: Derivación y validación de aliases

El modo `alias` SHALL usar los aliases normalizados del ítem. Los aliases SHALL
separarse por coma, deduplicarse, ignorar vacíos y limitarse a 20 por ítem. Un
alias SHALL rechazarse si coincide con la etiqueta o un alias de otro ítem
activo; la baja lógica libera sus etiquetas y aliases. Un ítem `exact` o
`vendor` MAY declarar aliases, y esos aliases SHALL seguir participando del
matching como coincidencias adicionales.

#### Scenario: Aliases duplicados y vacíos

- **WHEN** se envían los aliases `php8, PHP8, , php-fpm`
- **THEN** se guardan `php8` y `php-fpm`

#### Scenario: Alias igual a otra etiqueta

- **WHEN** existe la etiqueta `php8` en otro ítem y se intenta usar `php8`
  como alias
- **THEN** el alta falla con un error que nombra la etiqueta en conflicto
- **AND** no se escribe el alias

#### Scenario: Alias igual a otro alias activo

- **WHEN** un ítem activo posee el alias `apache2` y otro intenta declararlo
- **THEN** el alta falla con un error de validación que nombra el alias
- **AND** no se escribe el alias ni el ítem

#### Scenario: Alias liberado tras baja lógica

- **WHEN** el ítem dueño del alias `apache2` tiene baja lógica
- **AND** otro ítem intenta declarar `apache2` como alias
- **THEN** el alta tiene éxito
- **AND** el alias del ítem borrado no participa del matching

#### Scenario: Demasiados aliases

- **WHEN** se envían más de 20 aliases distintos
- **THEN** el alta falla con un error de validación

### Requirement: Modos de coincidencia explicables

Cada ítem SHALL tener un modo primario derivado de sus datos: `exact` si tiene
vendor y product, `vendor` si solo tiene vendor, y `alias` si declara aliases sin
vendor. El matching SHALL comparar valores normalizados y devolver, por cada
coincidencia, la etiqueta, el motivo (`exact`, `vendor` o `alias`) y el par
vendor/product que la produjo; el motivo por coincidencia MAY diferir del modo
primario cuando un alias de un ítem `exact` o `vendor` coincide.

#### Scenario: Coincidencia exacta

- **WHEN** un ítem `exact` declara `php`/`php` y una CVE tiene un producto
  `php`/`php`
- **THEN** la CVE matchea con modo `exact`
- **AND** la coincidencia incluye `php/php`

#### Scenario: Coincidencia por vendor

- **WHEN** un ítem `vendor` declara `apache` y una CVE tiene cualquier producto
  del vendor `apache`
- **THEN** la CVE matchea con modo `vendor`

#### Scenario: Coincidencia por alias

- **WHEN** un ítem `alias` declara `httpd` y una CVE tiene product `httpd`
- **THEN** la CVE matchea con modo `alias`
- **AND** la coincidencia nombra el alias que coincidió

#### Scenario: Diferencia de mayúsculas o espacios

- **WHEN** el producto guardado es `Apache` o ` php ` y la watchlist declara
  `apache` o `php`
- **THEN** el match se resuelve igual tras normalizar ambos lados

### Requirement: Consulta agrupada por CVE

La consulta de matches SHALL devolver una fila por CVE aunque varios productos o
etiquetas coincidan, con todas las etiquetas y coincidencias deduplicadas. El
resultado SHALL ordenarse por severidad descendente, fecha descendente con nulos
al final y `cve_id` ascendente, y SHALL exponer el total real de CVEs que
matchean.

#### Scenario: CVE con dos productos

- **WHEN** una CVE matchea por dos productos del mismo ítem
- **THEN** aparece una sola vez
- **AND** conserva las dos coincidencias y una etiqueta

#### Scenario: CVE con dos etiquetas

- **WHEN** una CVE matchea con dos ítems distintos de la watchlist
- **THEN** aparece una sola vez con las dos etiquetas

#### Scenario: Orden y total

- **WHEN** hay CVEs críticas, altas y sin fecha que matchean
- **THEN** las críticas van primero y las sin fecha al final
- **AND** el total informado es la cantidad de CVEs distintas, no de matches

### Requirement: Seed mínimo reproducible

El repositorio SHALL incluir un seed idempotente con PHP, Apache HTTP Server y
PostgreSQL, sus vendor/product y aliases conocidos. Aplicarlo dos veces SHALL
dejar las mismas filas y no fallar por duplicados.

#### Scenario: Seed sobre una base con datos

- **WHEN** se aplica el seed dos veces sobre una base con las migraciones y CVEs
  sincronizadas
- **THEN** no se duplican ítems ni aliases
- **AND** la consulta de matches devuelve al menos una CVE para PHP, Apache o
  PostgreSQL

### Requirement: Ítems de watchlist generados por escaneo

La watchlist SHALL distinguir el origen `manual` del origen `scan`. Un ítem de
origen `scan` SHALL llevar el host del escaneo, usar la etiqueta normalizada
`<host>/<servicio>` y modo `exact`; la etiqueta SHALL ser única solo entre ítems
activos de toda la watchlist. El reemplazo de los ítems `scan` SHALL ser atómico
por host y marcar `deleted_at` en los reemplazados, sin tocar los ítems
manuales ni los de otros hosts. La baja manual SHALL rechazar ítems de origen
`scan` y marcar `deleted_at` en los manuales.

#### Scenario: Mismo servicio en dos hosts

- **WHEN** se ingieren escaneos de `ci-web-01` y `ci-db-01` que incluyen
  `nginx`
- **THEN** existen dos ítems activos: `ci-web-01/nginx` y `ci-db-01/nginx`
- **AND** cada uno conserva su host

#### Scenario: Reemplazo de un host

- **WHEN** se ingiere un nuevo escaneo del mismo host sin un servicio anterior
- **THEN** el ítem de ese servicio queda con `deleted_at` y desaparece de la
  watchlist activa
- **AND** los ítems manuales y los de otros hosts no cambian

#### Scenario: Colisión con etiqueta manual

- **WHEN** ya existe un ítem manual activo con etiqueta `ci-web-01/nginx` y el
  escaneo intenta crear la misma etiqueta
- **THEN** el reemplazo falla con un error tipado de etiqueta en conflicto
- **AND** la watchlist conserva el ítem manual y el estado anterior del host

#### Scenario: Baja manual de un ítem de escaneo

- **WHEN** se intenta borrar por la vía manual un ítem de origen `scan`
- **THEN** el store devuelve un error tipado de operación no permitida
- **AND** el ítem sigue activo en la watchlist

#### Scenario: Ítems manuales sin host

- **WHEN** se crea un ítem por el formulario o el seed
- **THEN** queda con origen `manual` y sin host
- **AND** el matching y la baja se comportan como antes

### Requirement: Lecturas y matching ignoran ítems borrados

El listado, el matching del panel, el detalle de CVE, los conteos de matches y
la comprobación de conflictos de etiquetas y aliases SHALL considerar solo
ítems con `deleted_at IS NULL`; ninguna lectura SHALL devolver ítems ni aliases
de filas borradas.

#### Scenario: Listado sin ítems borrados

- **WHEN** la watchlist tiene un ítem activo y uno con `deleted_at`
- **THEN** `List` devuelve solo el activo
- **AND** el ítem borrado no aparece en el panel

#### Scenario: Matching sin etiquetas borradas

- **WHEN** una CVE matcheaba con un ítem que luego se borró
- **THEN** la CVE deja de aparecer por esa etiqueta
- **AND** los conteos de matches y de la etiqueta excluyen la fila borrada

#### Scenario: Alias de ítem borrado

- **WHEN** se intenta crear un ítem nuevo con un alias que pertenecía a un ítem
  borrado
- **THEN** el alta no se bloquea por ese alias
- **AND** el alias del ítem borrado no participa del matching

### Requirement: Alcance de la watchlist central

La watchlist central del panel SHALL estar formada solo por ítems activos del
servidor: manuales creados en el panel e ítems `origin=scan` derivados de
servicios con CPE. El matching y el listado central SHALL NOT considerar ítems
locales de la TUI.

#### Scenario: Matching central ignora ítems locales

- **WHEN** la TUI local vigila `php` y ese ítem no existe en la watchlist
  central
- **THEN** el panel no muestra coincidencias de `php` por ese ítem local
- **AND** la watchlist central no cambia tras el push del agente

#### Scenario: Ítems centrales de ambos orígenes

- **WHEN** el panel tiene un ítem manual y un ítem `origin=scan` activos
- **THEN** ambos participan del matching central
- **AND** ninguno se refleja automáticamente en la watchlist local de la TUI

### Requirement: Validación uniforme de conflictos entre canales

Las altas y borradores de watchlist SHALL aplicar las mismas reglas de
normalización y conflicto de etiquetas y aliases. Un conflicto SHALL rechazarse
con error tipado antes de persistir y sin escrituras parciales.

#### Scenario: Conflicto de alias en borrador de encuesta

- **WHEN** la watchlist activa posee el alias `apache2`
- **AND** el borrador de la encuesta intenta añadir el alias `apache2`
- **THEN** el borrador rechaza la operación con el error de validación del dominio
- **AND** no se modifica la watchlist persistida

#### Scenario: Conflicto de alias en alta directa

- **WHEN** se crea un ítem manual con un alias que pertenece a otro ítem activo
- **THEN** el alta devuelve el error tipado de validación
- **AND** la watchlist activa conserva solo el ítem original
