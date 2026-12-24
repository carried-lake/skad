# triage Specification

## Purpose
Permitir que una persona marque el estado de un hallazgo para que el escáner
no vuelva a avisar lo que ya está en revisión, mitigado o aceptado como riesgo.

## Requirements

### Requirement: Estados de triage

El sistema SHALL manejar cuatro estados: `nuevo`, `en_revision`, `mitigado` y
`riesgo_aceptado`. La normalización SHALL aceptar mayúsculas, espacios y
guiones bajos (`en revisión`, `EN_REVISION`, `riesgo aceptado`) y SHALL
rechazar cualquier otro valor con un error que liste los válidos. Un hallazgo
sin fila de triage SHALL tratarse como `nuevo`.

#### Scenario: Normalización

- **WHEN** se escribe `en revisión` o `RIESGO_ACEPTADO`
- **THEN** se guarda `en_revision` o `riesgo_aceptado`

#### Scenario: Estado desconocido

- **WHEN** se intenta guardar `ignorado`
- **THEN** la operación falla con un error que nombra los cuatro estados
- **AND** no se crea ni modifica ninguna fila

#### Scenario: Sin fila

- **WHEN** un hallazgo nunca fue clasificado
- **THEN** su estado efectivo es `nuevo`

### Requirement: Persistencia local del triage

El estado SHALL persistir en SQLite por clave de hallazgo, con nota opcional y
fecha de actualización. Reabrir el binario SHALL conservar el estado. Cambiar
el estado SHALL sobrescribir el anterior en la misma clave.

#### Scenario: Persistencia

- **WHEN** se marca un hallazgo como `mitigado` con una nota y se reabre la base
- **THEN** el listado devuelve `mitigado` y la misma nota

#### Scenario: Cambio de estado

- **WHEN** un hallazgo en `nuevo` pasa a `riesgo_aceptado`
- **THEN** la fila queda con el nuevo estado y una fecha nueva

### Requirement: Efecto sobre alertas y resumen

El estado SHALL filtrar los eventos: `nuevo` genera alerta inmediata y aparece
en el resumen; `en_revision` no genera alerta inmediata pero aparece en el
resumen; `mitigado` y `riesgo_aceptado` no generan alerta y se cuentan como
silenciados en el resumen. El filtrado SHALL aplicarse antes de encolar.

#### Scenario: Mitigado no alerta

- **WHEN** un hallazgo nuevo en "Actuar ahora" tiene estado `mitigado`
- **THEN** no se encola alerta inmediata
- **AND** el resumen lo cuenta como silenciado

#### Scenario: En revisión solo en el resumen

- **WHEN** un hallazgo nuevo en "Actuar ahora" tiene estado `en_revision`
- **THEN** no se encola alerta inmediata
- **AND** el resumen del día lo incluye como activo

#### Scenario: Riesgo aceptado

- **WHEN** un hallazgo tiene estado `riesgo_aceptado`
- **THEN** no genera eventos de ningún tipo

### Requirement: Comando de triage

`skad triage` SHALL listar los estados guardados y SHALL permitir cambiarlos con
`--set <key> --state <estado>` y una nota opcional con `--note`. El listado
SHALL aceptar `--json` para automatización. Un estado inválido o una clave
vacía SHALL salir con código 2 sin tocar la base.

#### Scenario: Listar

- **WHEN** se ejecuta `skad triage`
- **THEN** muestra clave, estado, nota y fecha de cada hallazgo clasificado

#### Scenario: Cambiar estado

- **WHEN** se ejecuta `skad triage --set cve:apache2:CVE-2026-0001 --state mitigado
  --note "parche pendiente"`
- **THEN** el siguiente listado muestra ese estado y nota

#### Scenario: Listado JSON

- **WHEN** se ejecuta `skad triage --json`
- **THEN** imprime un arreglo JSON válido, vacío si no hay filas

### Requirement: Triage visible en el detalle

El detalle de la TUI SHALL mostrar el estado de triage del hallazgo
seleccionado y su nota, y SHALL decir `nuevo` cuando no haya fila.

#### Scenario: Detalle con nota

- **WHEN** se selecciona un hallazgo en `riesgo_aceptado` con nota
- **THEN** el detalle muestra el estado y la nota

#### Scenario: Detalle sin fila

- **WHEN** se selecciona un hallazgo sin triage guardado
- **THEN** el detalle muestra `nuevo`

### Requirement: Reflejo central de solo lectura del triage

El servidor SHALL almacenar el último snapshot de triage empujado por cada agente en
Postgres con alcance `(host, key)`, guardando estado, nota y fecha de actualización. El
estado local del agente SHALL seguir siendo la fuente de verdad: el servidor SHALL NOT
devolver estados al agente ni modificarlos desde el panel, y el panel SHALL mostrar el
estado reflejado en modo solo lectura.

#### Scenario: Misma clave en dos hosts

- **WHEN** `ci-web-01` y `ci-db-01` empujan la clave `exposure:telnet:tcp/23` con estados distintos
- **THEN** Postgres conserva dos filas separadas por host
- **AND** el detalle de cada máquina muestra el estado de su propio host

#### Scenario: Cambio local reflejado en el siguiente push

- **WHEN** `skad triage` cambia un hallazgo local a `mitigado` con nota y el agente vuelve a empujar
- **THEN** la fila del servidor para ese host y clave queda en `mitigado` con la nota nueva

#### Scenario: Panel de solo lectura

- **WHEN** se abre el detalle de una máquina con triage guardado
- **THEN** la página muestra el estado y la nota del hallazgo
- **AND** no ofrece formulario, botón ni enlace para cambiarlo
- **AND** no existe una ruta de escritura de triage en el panel
