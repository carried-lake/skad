# Spec Delta: continuous-watch

## Purpose

Renombrar a `skad` el ejecutable que corre la vigilancia, sin cambiar su
comportamiento ni sus variables de entorno.

## MODIFIED Requirements

### Requirement: Modo watch con ciclos periódicos

`skad watch` SHALL ejecutar un ciclo al arrancar y luego uno cada
`WATCH_INTERVAL` (default `1h`), y SHALL aceptar `--once` para ejecutar un solo
ciclo y salir con código 0. Cada ciclo SHALL guardar su escaneo en SQLite y
calcular el diff contra el anterior con las mismas garantías de C5.

#### Scenario: Un ciclo por intervalo

- **WHEN** `skad watch` corre durante tres intervalos sin errores
- **THEN** se ejecutan cuatro ciclos (el inicial más tres)
- **AND** cada ciclo deja un escaneo nuevo en SQLite

#### Scenario: Una sola corrida

- **WHEN** se ejecuta `skad watch --once`
- **THEN** se ejecuta exactamente un ciclo y el proceso sale con código 0

#### Scenario: Intervalo inválido

- **WHEN** `WATCH_INTERVAL` no es una duración positiva (por ejemplo `cada rato`
  o `0s`)
- **THEN** el proceso falla al arrancar con un mensaje que nombra
  `WATCH_INTERVAL`
- **AND** no se ejecuta ningún escaneo

### Requirement: Configuración del modo watch

`watch` SHALL exigir al menos un canal configurado (`WATCH_WEBHOOK_URL` o
`WATCH_SYSLOG_ADDR`) y SHALL validar todas sus variables al arrancar. Los flags
de la línea de comandos SHALL tener prioridad sobre las variables de entorno.
Un valor inválido SHALL impedir el arranque con un mensaje accionable.

#### Scenario: Sin canal

- **WHEN** se ejecuta `skad watch` sin webhook ni syslog
- **THEN** el proceso falla al arrancar y explica que configure un canal

#### Scenario: Flag sobre variable

- **WHEN** `WATCH_INTERVAL=2h` y se pasa `--interval 30m`
- **THEN** el ciclo usa `30m`

#### Scenario: Timeout inválido

- **WHEN** `WATCH_SHUTDOWN_TIMEOUT` es negativo o no es una duración
- **THEN** el proceso falla al arrancar y nombra la variable
