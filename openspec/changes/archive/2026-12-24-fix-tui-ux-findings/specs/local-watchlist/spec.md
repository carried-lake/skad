# Spec Delta

## MODIFIED Requirements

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
