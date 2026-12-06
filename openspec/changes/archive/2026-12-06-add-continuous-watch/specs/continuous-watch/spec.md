# Spec Delta: continuous-watch

## Purpose

Mantener el escáner corriendo en segundo plano, guardar cada escaneo, comparar
con el anterior y decidir qué hallazgo merece un aviso inmediato, además de un
resumen diario con el resto.

## ADDED Requirements

### Requirement: Modo watch con ciclos periódicos

`tui watch` SHALL ejecutar un ciclo al arrancar y luego uno cada
`WATCH_INTERVAL` (default `1h`), y SHALL aceptar `--once` para ejecutar un solo
ciclo y salir con código 0. Cada ciclo SHALL guardar su escaneo en SQLite y
calcular el diff contra el anterior con las mismas garantías de C5.

#### Scenario: Un ciclo por intervalo

- **WHEN** `tui watch` corre durante tres intervalos sin errores
- **THEN** se ejecutan cuatro ciclos (el inicial más tres)
- **AND** cada ciclo deja un escaneo nuevo en SQLite

#### Scenario: Una sola corrida

- **WHEN** se ejecuta `tui watch --once`
- **THEN** se ejecuta exactamente un ciclo y el proceso sale con código 0

#### Scenario: Intervalo inválido

- **WHEN** `WATCH_INTERVAL` no es una duración positiva (por ejemplo `cada rato`
  o `0s`)
- **THEN** el proceso falla al arrancar con un mensaje que nombra
  `WATCH_INTERVAL`
- **AND** no se ejecuta ningún escaneo

### Requirement: Alerta inmediata solo para lo nuevo en "Actuar ahora"

El ciclo SHALL generar un evento inmediato por cada hallazgo que el diff marca
como nuevo o cambiado y que la prioridad clasifica como "Actuar ahora". El
primer escaneo (`has_previous:false`) SHALL NOT generar alertas. Los hallazgos
de "Revisar después" SHALL NOT generar alertas inmediatas.

#### Scenario: Hallazgo nuevo que actúa

- **WHEN** un CVE expuesto, de severidad alta y con explotación activa aparece
  por primera vez respecto del escaneo anterior
- **THEN** se encola un evento de tipo alerta para ese hallazgo
- **AND** el evento incluye servicio, CVE, severidad, KEV/EPSS, versión que
  corrige y evidencia

#### Scenario: Sin duplicado en la corrida siguiente

- **WHEN** el mismo hallazgo sigue en "Actuar ahora" en el ciclo siguiente
- **THEN** no se encola otro evento porque el diff ya no lo marca como nuevo ni
  cambiado

#### Scenario: Primer escaneo

- **WHEN** no existe un escaneo anterior
- **THEN** el ciclo guarda el escaneo y no encola alertas
- **AND** el log dice "sin escaneo anterior"

#### Scenario: Hallazgo para revisar

- **WHEN** el diff marca como nuevo un hallazgo de "Revisar después"
- **THEN** no se encola alerta inmediata y el hallazgo solo aparece en el
  resumen diario

### Requirement: El ciclo no alerta sin escaneo guardado

Si el guardado del escaneo falla, el ciclo SHALL registrar el error y SHALL NOT
encolar alertas ni resumen. El siguiente ciclo exitoso vuelve a comparar contra
el último escaneo persistido y puede alertar una sola vez.

#### Scenario: Fallo al guardar

- **WHEN** `SaveScan` devuelve error en un ciclo
- **THEN** el ciclo termina con error, no encola eventos y el proceso sigue
- **AND** el log nombra el error de guardado

### Requirement: Resumen diario

El primer ciclo cuya hora local sea mayor o igual a `WATCH_SUMMARY_HOUR`
(default `8`, rango 0–23) SHALL encolar un resumen del día con los conteos de
"Actuar ahora", "Revisar después" y hallazgos silenciados por triage. SHALL
existir como máximo un resumen por fecha local, aunque el proceso se reinicie.
El resumen SHALL enviarse también cuando no haya hallazgos.

#### Scenario: Un resumen por día

- **WHEN** dos ciclos del mismo día local ocurren después de la hora configurada
- **THEN** se encola un solo resumen con la fecha como clave
- **AND** el segundo ciclo no lo repite

#### Scenario: Día siguiente

- **WHEN** el primer ciclo del día siguiente alcanza la hora configurada
- **THEN** se encola un resumen nuevo con la nueva fecha

#### Scenario: Día sin hallazgos

- **WHEN** el resumen se genera sin hallazgos
- **THEN** el evento informa conteos en cero y no inventa hallazgos

#### Scenario: Hora inválida

- **WHEN** `WATCH_SUMMARY_HOUR` está fuera de 0–23 o no es un entero
- **THEN** el proceso falla al arrancar con un mensaje que nombra la variable

### Requirement: Errores de ciclo no detienen la vigilancia

Un error de descubrimiento o de carga del catálogo SHALL registrarse, cerrar el
ciclo con error y dejar que el siguiente tick lo reintente. El proceso SHALL
seguir vivo hasta recibir una señal de término.

#### Scenario: Escaneo fallido y recuperación

- **WHEN** un ciclo falla porque el descubrimiento devuelve error
- **THEN** el log registra el error y no se encolan eventos
- **AND** el ciclo siguiente se ejecuta normalmente

### Requirement: Apagado ordenado

Al recibir SIGINT o SIGTERM, `watch` SHALL dejar de programar ciclos, esperar
el ciclo en curso hasta `WATCH_SHUTDOWN_TIMEOUT` (default `10s`) y salir con
código 0. Si el timeout vence, SHALL cancelar el ciclo en curso y salir sin
panic.

#### Scenario: Señal durante un ciclo

- **WHEN** llega SIGTERM mientras corre un ciclo lento
- **THEN** el proceso espera a que el ciclo termine o venza el timeout
- **AND** no inicia otro ciclo ni cierra SQLite antes de terminar

### Requirement: Configuración del modo watch

`watch` SHALL exigir al menos un canal configurado (`WATCH_WEBHOOK_URL` o
`WATCH_SYSLOG_ADDR`) y SHALL validar todas sus variables al arrancar. Los flags
de la línea de comandos SHALL tener prioridad sobre las variables de entorno.
Un valor inválido SHALL impedir el arranque con un mensaje accionable.

#### Scenario: Sin canal

- **WHEN** se ejecuta `tui watch` sin webhook ni syslog
- **THEN** el proceso falla al arrancar y explica que configure un canal

#### Scenario: Flag sobre variable

- **WHEN** `WATCH_INTERVAL=2h` y se pasa `--interval 30m`
- **THEN** el ciclo usa `30m`

#### Scenario: Timeout inválido

- **WHEN** `WATCH_SHUTDOWN_TIMEOUT` es negativo o no es una duración
- **THEN** el proceso falla al arrancar y nombra la variable
