# Spec Delta: siem-delivery

## Purpose

Entregar a Wazuh los eventos del escáner por webhook o syslog, sin perder
avisos cuando el destino falla y sin repetir el mismo evento entre corridas o
reinicios.

## ADDED Requirements

### Requirement: Campos comunes del evento

Cada evento SHALL ser un JSON con `schema: "scanner.event/v1"`, `id`, `tipo`
(`alerta` o `resumen`), `ocurrido_en` en RFC3339 UTC, `host`, `triage` y
`sources` con la fecha de cada fuente usada.

#### Scenario: Campos comunes

- **WHEN** se serializa cualquier evento
- **THEN** incluye `schema`, `id`, `tipo`, `ocurrido_en`, `host`, `triage` y
  `sources`

### Requirement: Contenido por tipo de evento

Un evento de alerta SHALL incluir el bloque `hallazgo` con clave, tipo,
servicio, CVE, severidad, exposición, KEV, EPSS, versión que corrige, evidencia
y fuente. Un resumen SHALL incluir los conteos de actuar, revisar y
silenciados.

#### Scenario: Bloque de hallazgo

- **WHEN** se serializa una alerta
- **THEN** `hallazgo` incluye la clave, el servicio, el CVE, la severidad y la
  fuente

#### Scenario: Bloque de resumen

- **WHEN** se serializa un resumen
- **THEN** incluye los conteos de actuar, revisar y silenciados

### Requirement: Identificador por episodio

El `id` SHALL ser estable por episodio: `alerta:<key>:<scan_id>` o
`resumen:<YYYY-MM-DD>`. Un mismo episodio SHALL producir un solo evento por
canal.

#### Scenario: Id de alerta

- **WHEN** un hallazgo se alerta en el escaneo 42
- **THEN** su `id` termina en `:42` e incluye la clave del hallazgo

#### Scenario: Id de resumen

- **WHEN** se genera el resumen del 2026-12-06
- **THEN** su `id` es `resumen:2026-12-06`

### Requirement: Entrega por webhook

El emisor webhook SHALL hacer `POST` del evento con
`Content-Type: application/json`, un timeout de 10 s y, si
`WATCH_WEBHOOK_TOKEN` está definida, `Authorization: Bearer <token>`. Solo una
respuesta 2xx SHALL contar como entregada. Un error de red o un código distinto
SHALL dejar el evento pendiente y registrar el código y un fragmento acotado del
cuerpo (máximo 512 bytes), nunca el token.

#### Scenario: Webhook exitoso

- **WHEN** el destino responde 200
- **THEN** el evento queda marcado como entregado para ese canal

#### Scenario: Webhook caído

- **WHEN** el destino responde 500 o no responde
- **THEN** el evento sigue pendiente, con intentos y último error registrados
- **AND** el proceso no se detiene

#### Scenario: Token no se filtra

- **WHEN** se registra un fallo de webhook con token configurado
- **THEN** el log no contiene el valor del token

### Requirement: Entrega por syslog

El emisor syslog SHALL enviar un mensaje RFC 5424 sobre UDP o TCP según el
esquema de `WATCH_SYSLOG_ADDR` (`udp://host:puerto` o `tcp://host:puerto`), con
severidad informativa, aplicación `scanner`, msgid `CVE_ACTUAR` para alertas y
`RESUMEN` para el resumen, y el JSON del evento como mensaje. Una dirección sin
esquema, sin puerto o con otro esquema SHALL impedir el arranque.

#### Scenario: Syslog UDP

- **WHEN** `WATCH_SYSLOG_ADDR=udp://127.0.0.1:5514` y hay un evento
- **THEN** se envía un datagrama RFC 5424 con el JSON del evento

#### Scenario: Syslog TCP

- **WHEN** `WATCH_SYSLOG_ADDR=tcp://127.0.0.1:5514`
- **THEN** el mensaje se envía por una conexión TCP y se cierra al terminar

#### Scenario: Dirección inválida

- **WHEN** `WATCH_SYSLOG_ADDR=127.0.0.1:514` o `tls://host:514`
- **THEN** el proceso falla al arrancar y nombra `WATCH_SYSLOG_ADDR`

### Requirement: Outbox y dedupe por canal

Los eventos SHALL encolarse en SQLite antes de enviarse, una fila por canal,
con unicidad `(clave, canal)`. La entrega exitosa SHALL marcarse con fecha; la
fallida SHALL conservar la fila pendiente para reintentarse en el siguiente
ciclo. Un reinicio del proceso SHALL conservar pendientes y entregados.

#### Scenario: Reintento tras fallo

- **WHEN** un evento falla en el ciclo uno y el destino responde en el ciclo dos
- **THEN** el ciclo dos entrega el mismo evento y lo marca entregado
- **AND** no se encola una segunda fila para ese canal

#### Scenario: Un canal caído no bloquea al otro

- **WHEN** el webhook falla y syslog responde
- **THEN** syslog queda entregado y el webhook pendiente
- **AND** el ciclo siguiente reintenta solo el webhook

#### Scenario: Sin duplicados entre reinicios

- **WHEN** el proceso se reinicia con eventos entregados en la base
- **THEN** no se vuelven a enviar esos eventos

### Requirement: Eventos concurrentes en un canal

Si hay varios eventos pendientes para el mismo canal, SHALL intentarse todos en
orden de inserción durante el ciclo. El límite de entregas por ciclo SHALL ser
configurable y su valor por defecto SHALL ser 100.

#### Scenario: Varios pendientes

- **WHEN** hay tres alertas pendientes y el canal responde
- **THEN** se entregan las tres en el mismo ciclo
- **AND** el resultado informa cuántas se entregaron y cuántas quedaron
  pendientes
