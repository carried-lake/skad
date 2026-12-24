# Spec Delta

## ADDED Requirements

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
