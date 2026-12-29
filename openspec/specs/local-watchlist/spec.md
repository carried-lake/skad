# local-watchlist Specification

## Purpose

Permite declarar tecnologías que no están instaladas en el host, persistirlas
en SQLite local y ver desde la TUI qué CVEs del catálogo las afectan.

## Requirements

### Requirement: Persistencia local de la watchlist

La TUI SHALL guardar la watchlist en SQLite local con etiqueta normalizada
única y aliases normalizados. La tabla SHALL crearse de forma aditiva e
idempotente y SHALL sobrevivir al reinicio sin Postgres. Etiquetas vacías,
duplicadas o aliases en conflicto con otro ítem activo SHALL rechazarse con un
error visible y sin escribir filas.

#### Scenario: Alta válida

- **WHEN** se añade `  Apache   HTTP   Server  ` con aliases `httpd, apache2`
- **THEN** se guarda la etiqueta `apache http server`
- **AND** los aliases quedan normalizados y sin duplicados

#### Scenario: Etiqueta duplicada

- **WHEN** existe `php` y se intenta añadir `  PHP  `
- **THEN** el alta falla con un error que nombra la etiqueta duplicada
- **AND** la watchlist conserva un solo ítem

#### Scenario: Alias en conflicto con otro ítem

- **WHEN** existe un ítem activo con alias `apache2`
- **AND** se intenta añadir otro ítem con alias `apache2`
- **THEN** el alta falla con un error de validación que nombra el alias
- **AND** no se escribe ninguna fila

#### Scenario: Etiqueta vacía

- **WHEN** se intenta añadir una etiqueta con solo espacios
- **THEN** el alta falla con un error de validación
- **AND** no se escribe ninguna fila

#### Scenario: Alias liberado al borrar un ítem

- **WHEN** se borra el ítem dueño del alias `apache2`
- **AND** otro ítem intenta añadir `apache2` como alias
- **THEN** el alta tiene éxito
- **AND** el ítem borrado no participa del matching

#### Scenario: Reinicio sin Postgres

- **WHEN** se cierra y vuelve a abrir la TUI con la misma base SQLite
- **THEN** la watchlist conserva sus ítems y aliases
- **AND** no se requiere `DATABASE_URL` ni el panel web

### Requirement: Encuesta de inicio

Al iniciar la TUI SHALL mostrarse una pantalla titulada `WATCHLIST` con las
tecnologías detectadas y la watchlist local. SHALL permitir añadir, borrar,
guardar o descartar; los cambios SHALL vivir en un borrador hasta guardar.
Descartar con cambios pendientes SHALL pedir confirmación; sin cambios SHALL
descartar directo. Tras guardar o descartar SHALL mostrarse una pantalla de
resultado. SHALL aparecer en cada arranque salvo `--no-survey`.

#### Scenario: Encuesta en cada arranque

- **WHEN** se abre la TUI sin `--no-survey`
- **THEN** la pantalla titulada `WATCHLIST` aparece aunque la watchlist ya tenga ítems
- **AND** muestra las tecnologías detectadas y las ya seguidas

#### Scenario: Añadir una tecnología externa

- **WHEN** el host no tiene PHP pero el usuario añade `php` con alias `php8`
- **THEN** el ítem queda en el borrador y aparece en la lista de seguidas
- **AND** la pantalla sigue abierta para añadir o borrar más ítems
- **AND** todavía no se escribió en la base local

#### Scenario: Guardar cambios

- **WHEN** el usuario pulsa `alt+e` o `g` con cambios en el borrador
- **THEN** las altas y bajas del borrador se guardan en SQLite
- **AND** aparece una pantalla con "Datos enviados" y "¡Tus datos han actualizado la base de datos!"

#### Scenario: Descartar sin cambios

- **WHEN** no hay altas ni bajas pendientes y el usuario pulsa `esc` o `q`
- **THEN** la encuesta se cierra sin pedir confirmación
- **AND** el resultado dice "Sin cambios en la watchlist"
- **AND** no afirma que los datos sean los valores por defecto encontrados por el software

#### Scenario: Descartar con cambios pide confirmación

- **WHEN** hay altas o bajas pendientes en el borrador y el usuario pulsa `esc` o `q`
- **THEN** aparece una confirmación explícita antes de descartar
- **AND** la watchlist local y la oficial no cambian mientras no se confirme
- **AND** si se elige volver, la encuesta sigue abierta con el borrador intacto

#### Scenario: Confirmar el descarte

- **WHEN** el usuario confirma descartar los cambios pendientes
- **THEN** el borrador se descarta sin escribir en SQLite
- **AND** el resultado dice "Sin cambios en la watchlist" y permite continuar a Prioridad con `enter`

#### Scenario: Etiquetas breves de la encuesta

- **WHEN** la encuesta o su pantalla de resultado muestran acciones
- **THEN** las etiquetas dicen `guardar`, `descartar` y `continuar`
- **AND** ninguna etiqueta tiene más de dos palabras

#### Scenario: Arranque automatizado

- **WHEN** se ejecuta `skad --no-survey`
- **THEN** la encuesta no se muestra
- **AND** la watchlist existente sigue disponible en la pestaña Tecnologías

#### Scenario: Error de base local

- **WHEN** la base SQLite no puede leer o escribir la watchlist
- **THEN** la encuesta muestra un error legible
- **AND** la TUI conserva el inventario y permite descartar la encuesta

### Requirement: Seguimiento de CVEs por etiqueta o alias

La TUI SHALL cruzar cada ítem de la watchlist con los productos del catálogo
local, comparando etiqueta y aliases normalizados. Cada CVE SHALL aparecer una
vez aunque coincidan varios ítems, con todas sus etiquetas y su severidad. El
resultado SHALL ordenarse por severidad descendente y, a igual severidad, por
año del identificador descendente.

#### Scenario: Coincidencia por etiqueta

- **WHEN** la watchlist declara `php` y el catálogo tiene CVEs del producto `php`
- **THEN** esas CVEs aparecen asociadas a `php`

#### Scenario: Coincidencia por alias

- **WHEN** la watchlist declara `apache http server` con alias `apache2`
- **AND** el catálogo tiene CVEs del producto `apache2`
- **THEN** esas CVEs aparecen asociadas a `apache http server`

#### Scenario: Varias etiquetas en una CVE

- **WHEN** una CVE coincide con dos ítems de la watchlist
- **THEN** aparece una sola fila con las dos etiquetas

#### Scenario: Producto fuera de catálogo

- **WHEN** la watchlist declara `postgresql` y el catálogo no tiene ese producto
- **THEN** la vista dice "producto fuera de catálogo" para ese ítem
- **AND** no se presenta como si no tuviera CVEs

#### Scenario: Producto sin CVEs

- **WHEN** el catálogo conoce el producto y no tiene CVEs para él
- **THEN** la vista informa cero CVEs con el snapshot del catálogo
- **AND** no inventa un estado seguro

#### Scenario: Orden del resultado

- **WHEN** hay CVEs críticas, altas y sin severidad que coinciden
- **THEN** las críticas van primero
- **AND** a igual severidad, las de identificador más reciente van antes

### Requirement: Vista de tecnologías

La pestaña Tecnologías SHALL listar la watchlist y las CVEs que la afectan, con
un panel de detalle para la CVE seleccionada. SHALL distinguir watchlist vacía,
producto fuera de catálogo y producto sin CVEs, y SHALL abrir el popup de la CVE con
`enter`.

#### Scenario: Watchlist vacía

- **WHEN** no hay ítems en la watchlist
- **THEN** la pestaña invita a añadir una tecnología
- **AND** no muestra una tabla vacía sin explicación

#### Scenario: Lista con coincidencias

- **WHEN** la watchlist tiene dos ítems y uno coincide con CVEs
- **THEN** la pestaña muestra ambos ítems y las CVEs del que coincide
- **AND** la CVE seleccionada muestra severidad, etiquetas y fecha en el detalle

#### Scenario: Popup de detalle

- **WHEN** se selecciona una CVE y se pulsa `enter`
- **THEN** se abre el popup con la descripción completa
- **AND** `esc` lo cierra sin perder la selección

#### Scenario: Recarga de coincidencias

- **WHEN** se añade o borra un ítem o se pulsa `r`
- **THEN** la pestaña recalcula las coincidencias sin reiniciar la TUI

#### Scenario: Fallo al consultar el catálogo

- **WHEN** la consulta de CVEs falla
- **THEN** la pestaña muestra un banner con el error
- **AND** conserva la watchlist y las coincidencias anteriores

### Requirement: Aislamiento de la watchlist local

La watchlist local SHALL ser de ámbito por dispositivo, guardada en SQLite y
usada solo por la TUI. La TUI SHALL NOT recibir ni mostrar ítems del panel
central, y el servidor SHALL NOT ingerir ítems manuales locales.

#### Scenario: Ítem local no viaja al servidor

- **WHEN** la TUI añade `php` con alias `php8` a la watchlist local
- **AND** se ejecuta un push de escaneo
- **THEN** el payload no contiene `php`, `php8` ni una sección de watchlist
- **AND** el panel central no muestra ese ítem local

#### Scenario: Ítem del panel no aparece en la TUI

- **WHEN** el panel central crea un ítem manual `nginx`
- **THEN** la watchlist local de la TUI sigue sin `nginx`
- **AND** el matching local no usa ese ítem

#### Scenario: Misma etiqueta en ámbitos distintos

- **WHEN** la TUI local vigila `php` y el panel central también tiene `php`
- **THEN** ambos ítems existen en sus respectivos almacenes sin conflicto
- **AND** editar o borrar uno no modifica el otro

### Requirement: Validación del borrador de encuesta

El borrador de la encuesta SHALL aplicar el mismo contrato de validación que el
store local. Un conflicto SHALL impedir añadir el ítem al borrador sin escribir
en SQLite.

#### Scenario: Alias en conflicto en el borrador

- **WHEN** la watchlist activa posee el alias `apache2`
- **AND** el usuario intenta añadir en la encuesta otro ítem con alias `apache2`
- **THEN** la encuesta muestra el error de validación del dominio
- **AND** el borrador no incorpora el ítem
- **AND** no se escribe en SQLite
