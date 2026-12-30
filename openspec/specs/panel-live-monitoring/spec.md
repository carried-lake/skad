# panel-live-monitoring Specification

## Purpose

Mantiene el panel actualizado en segundos mediante eventos de escaneo por SSE
y un bloque de actividad reciente con escaneos y cambios de triaje, sin agregar
procesos ni dependencias de frontend.

## Requirements

### Requirement: Evento SSE de escaneo aceptado

El servidor SHALL exponer `GET /panel/events` como `text/event-stream`. Cada
escaneo aceptado y confirmado en la base SHALL publicar un evento `scan` a los
suscriptores conectados. Los errores de ingesta SHALL NOT publicar evento. El
stream SHALL enviar comentarios periódicos para mantenerse vivo y SHALL cerrarse
cuando vence la sesión que lo abrió.

#### Scenario: Ingesta aceptada publica evento

- **WHEN** un agente con token válido empuja un escaneo aceptado mientras hay
  una conexión abierta a `/panel/events`
- **THEN** la conexión recibe un evento `scan` en el mismo segundo
- **AND** el evento identifica el host del escaneo

#### Scenario: Ingesta rechazada no publica

- **WHEN** llega un escaneo con contrato inválido o identidad en conflicto
- **THEN** responde 400 o 409
- **AND** ninguna conexión SSE recibe un evento nuevo

#### Scenario: Conexión sin eventos sigue viva

- **WHEN** una conexión SSE permanece abierta sin escaneos nuevos
- **THEN** el servidor envía un comentario de latido periódico
- **AND** la conexión no se corta por timeout de escritura mientras siga viva

#### Scenario: Sesión vencida cierra el stream

- **WHEN** la sesión asociada a una conexión SSE vence o se invalida por logout
- **THEN** el servidor cierra el stream
- **AND** una reconexión sin sesión válida responde 401

### Requirement: Refresco automático del navegador

Las vistas autenticadas del panel SHALL cargar el script mismo-origen
`/static/panel-live.js`, que abre una conexión SSE a `/panel/events`. Ante uno
o más eventos cercanos SHALL agrupar los avisos con un debounce y recargar la
página una sola vez. SHALL NOT recargar si el foco está en `input`, `textarea` o
`select`, ni si la pestaña está oculta; en este último caso SHALL recargar una
vez al volver a visible.

#### Scenario: Evento recarga la vista

- **WHEN** el panel está abierto, cumple un escaneo aceptado y no hay un campo
  enfocado
- **THEN** la página se recarga sin intervención del usuario
- **AND** muestra los datos del nuevo escaneo

#### Scenario: Formulario en edición no se pisa

- **WHEN** llega un evento mientras el foco está en un campo del formulario de
  alta de etiquetas
- **THEN** la página no se recarga
- **AND** lo escrito se conserva

#### Scenario: Pestaña oculta

- **WHEN** llega un evento con la pestaña oculta
- **THEN** la página no se recarga en ese momento
- **AND** se recarga una vez al volver a visible

#### Scenario: Varios eventos juntos

- **WHEN** dos escaneos de hosts distintos se aceptan con menos de un segundo
  de diferencia
- **THEN** el navegador recarga la página una sola vez para ambos

### Requirement: Bloque Actividad reciente

La página principal del panel SHALL mostrar un bloque «Actividad reciente» con
hasta 10 entradas combinadas de escaneos recientes y cambios de triaje,
ordenadas por fecha descendente. Cada escaneo SHALL mostrar host, fecha relativa
y conteos de servicios y mapeados; cada cambio de triaje SHALL mostrar host,
clave, estado anterior y nuevo, nota si existe y fecha relativa. Un host de
escaneo SHALL enlazar a `/maquinas/{host}`. Sin entradas SHALL mostrar
`Sin actividad reciente`.

#### Scenario: Escaneos de varios hosts

- **WHEN** hubo escaneos aceptados de `ci-web-01` y `ci-db-01` con fechas
  distintas
- **THEN** el bloque muestra ambos con su host, fecha relativa y conteos
- **AND** el más reciente aparece primero

#### Scenario: Cambio de triaje en el bloque

- **WHEN** `ci-web-01` pasó la clave `cve:CVE-2026-0001:apache2` de `nuevo` a
  `mitigado` con nota `parche pendiente`
- **THEN** el bloque muestra `ci-web-01`, la clave, `nuevo → mitigado` y la nota
- **AND** lo ordena en la posición que corresponde por su fecha

#### Scenario: Tope de entradas

- **WHEN** hay más de 10 escaneos y cambios de triaje recientes
- **THEN** el bloque muestra exactamente las 10 fechas más nuevas
- **AND** no mezcla entradas repetidas

#### Scenario: Sin actividad

- **WHEN** no hay escaneos ni cambios de triaje
- **THEN** el bloque muestra `Sin actividad reciente`
- **AND** la página sigue renderizando el resto del panel

#### Scenario: Host del bloque enlaza al detalle

- **WHEN** se muestra una entrada de escaneo de `ci-web-01`
- **THEN** el host enlaza a `/maquinas/ci-web-01`
