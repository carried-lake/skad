# Spec Delta

## Purpose

Permite declarar tecnologías que no están instaladas en el host, persistirlas
en SQLite local y ver desde la TUI qué CVEs del catálogo las afectan.

## ADDED Requirements

### Requirement: Persistencia local de la watchlist

La TUI SHALL guardar la watchlist en SQLite local, con etiqueta normalizada
única y aliases normalizados. La tabla SHALL crearse de forma aditiva e
idempotente y SHALL sobrevivir al reinicio sin Postgres. Una etiqueta vacía o
duplicada SHALL rechazarse con un error visible.

#### Scenario: Alta válida

- **WHEN** se añade `  Apache   HTTP   Server  ` con aliases `httpd, apache2`
- **THEN** se guarda la etiqueta `apache http server`
- **AND** los aliases quedan normalizados y sin duplicados

#### Scenario: Etiqueta duplicada

- **WHEN** existe `php` y se intenta añadir `  PHP  `
- **THEN** el alta falla con un error que nombra la etiqueta duplicada
- **AND** la watchlist conserva un solo ítem

#### Scenario: Etiqueta vacía

- **WHEN** se intenta añadir una etiqueta con solo espacios
- **THEN** el alta falla con un error de validación
- **AND** no se escribe ninguna fila

#### Scenario: Reinicio sin Postgres

- **WHEN** se cierra y vuelve a abrir la TUI con la misma base SQLite
- **THEN** la watchlist conserva sus ítems y aliases
- **AND** no se requiere `DATABASE_URL` ni el panel web

### Requirement: Encuesta de inicio

Al iniciar la TUI SHALL mostrarse una encuesta con las tecnologías detectadas y
la watchlist local. SHALL permitir añadir, borrar, enviar o omitir; los cambios
SHALL vivir en un borrador hasta el envío y omitir SHALL descartarlos. Tras
enviar u omitir SHALL mostrarse una pantalla de resultado. SHALL aparecer en
cada arranque salvo `--no-survey`.

#### Scenario: Encuesta en cada arranque

- **WHEN** se abre la TUI sin `--no-survey`
- **THEN** la encuesta aparece aunque la watchlist ya tenga ítems
- **AND** muestra las tecnologías detectadas y las ya seguidas

#### Scenario: Añadir una tecnología externa

- **WHEN** el host no tiene PHP pero el usuario añade `php` con alias `php8`
- **THEN** el ítem queda en el borrador y aparece en la lista de seguidas
- **AND** la encuesta sigue abierta para añadir o borrar más ítems
- **AND** todavía no se escribió en la base local

#### Scenario: Enviar cambios

- **WHEN** el usuario pulsa `alt+e` o el comando de enviar
- **THEN** las altas y bajas del borrador se guardan en SQLite
- **AND** aparece una pantalla con "Datos enviados" y "¡Tus datos han actualizado la base de datos!"

#### Scenario: Omitir la encuesta

- **WHEN** el usuario pulsa `esc` o `q`
- **THEN** los cambios del borrador se descartan y la watchlist queda como estaba
- **AND** aparece una pantalla con "Encuesta omitida" y "¡Se ha omitido la encuesta, tus datos son los default encontrados por el software!"
- **AND** la TUI permite continuar a Prioridad o abrir otra pestaña

#### Scenario: Arranque automatizado

- **WHEN** se ejecuta `skad --no-survey`
- **THEN** la encuesta no se muestra
- **AND** la watchlist existente sigue disponible en la pestaña Tecnologías

#### Scenario: Error de base local

- **WHEN** la base SQLite no puede leer o escribir la watchlist
- **THEN** la encuesta muestra un error legible
- **AND** la TUI conserva el inventario y permite omitir la encuesta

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
