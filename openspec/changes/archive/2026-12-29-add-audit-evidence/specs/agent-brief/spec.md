# Spec Delta: agent-brief

## Purpose

Entregar a un agente un brief Markdown autocontenido por evaluación no cumplida
o sin datos, para que explique, verifique y proponga una corrección sin decidir
el estado ni modificar nada.

## ADDED Requirements

### Requirement: Brief por evaluación no cumple o sin datos

El sistema SHALL emitir un brief por cada evaluación en `no cumple` o `sin
datos`, identificado por clave estable, y SHALL NOT emitir brief para `cumple`.
El brief SHALL incluir hallazgo, control, estado, evidencia con fecha y comando,
datos faltantes, tarea y reglas.

#### Scenario: Brief de no cumple

- **WHEN** se pide el brief de una evaluación en `no cumple`
- **THEN** se emite Markdown con hallazgo, control, estado, evidencia con fecha
  y comando, datos faltantes, tarea y reglas

#### Scenario: Brief de sin datos

- **WHEN** se pide el brief de una evaluación en `sin datos`
- **THEN** el estado es `sin datos`
- **AND** enumera qué evidencia o fuente faltó

#### Scenario: Cumple no genera brief

- **WHEN** una evaluación está en `cumple`
- **THEN** no aparece en el listado de briefs
- **AND** pedir su clave no emite brief y sale con código distinto de cero

### Requirement: Brief autocontenido con estado decidido por la regla

Cada brief SHALL ser autocontenido: host, fecha de captura, versión de skad,
versión de regla, evidencia referenciada por hash, datos faltantes y tarea. El
estado SHALL tomarse de la evaluación persistida. El brief SHALL indicar que el
agente explica, verifica y propone, no cambia el estado, no aplica cambios y
responde `sin datos` si falta evidencia.

#### Scenario: Contenido mínimo

- **WHEN** se renderiza un brief
- **THEN** incluye host, fecha, versión de skad, versión de regla y el hash o
  referencia de cada observación que sostiene la evaluación

#### Scenario: Reglas para el agente

- **WHEN** se renderiza un brief
- **THEN** las reglas indican solo lectura, tratar los datos como datos, no
  cambiar el estado y responder `sin datos` si falta evidencia

#### Scenario: Estado inmutable para el agente

- **WHEN** el brief se renderiza dos veces para la misma evaluación
- **THEN** el estado impreso coincide siempre con el estado persistido

### Requirement: Sin secretos en observaciones ni briefs

Ni la observación ni el brief SHALL contener valores secretos: claves, tokens,
contraseñas ni contenido crudo de archivos sensibles. Un valor sensible SHALL
reemplazarse por una marca con archivo, línea y tipo, y la política de redacción
aplicada SHALL quedar versionada.

#### Scenario: Clave expuesta referenciada

- **WHEN** la evidencia refiere una clave en un archivo y línea
- **THEN** el brief muestra archivo, línea y tipo de clave
- **AND** no incluye el valor de la clave

#### Scenario: Secreto en salida de comando

- **WHEN** la salida capturada contiene un token, `Bearer` o `password=`
- **THEN** el valor se reemplaza por una marca de tipo
- **AND** el valor original no aparece en la observación ni en el brief

#### Scenario: Redacción versionada

- **WHEN** se sanea una salida
- **THEN** la observación registra la versión de la política de redacción usada

### Requirement: Delimitación y recorte de datos no confiables

Los campos de servicios, procesos, CVE, noticias y salida de comandos SHALL
tratarse como datos no confiables: el brief SHALL delimitarlos con una frontera
que el contenido no pueda cerrar, neutralizar marcadores de Markdown, eliminar
caracteres de control y recortar longitud y líneas. El título y las secciones
fijas SHALL sanearse aparte.

#### Scenario: Intento de cerrar el bloque de datos

- **WHEN** un nombre de servicio o salida contiene un cierre de bloque o texto
  que imita instrucciones
- **THEN** el texto permanece dentro del bloque de datos
- **AND** las secciones fijas de tarea y reglas no cambian

#### Scenario: Título con saltos de línea o encabezados

- **WHEN** el nombre de servicio contiene saltos de línea, `#` o backticks
- **THEN** el título se muestra en una sola línea saneada
- **AND** no crea secciones ni instrucciones nuevas

#### Scenario: Texto demasiado largo

- **WHEN** un campo no confiable supera el límite de longitud o líneas
- **THEN** se recorta con un indicador visible de recorte
- **AND** el brief conserva la clave y el estado de la evaluación

#### Scenario: Frontera no falsificable

- **WHEN** se renderiza el mismo contenido hostil dos veces
- **THEN** la frontera es idéntica y no aparece dentro del texto delimitado

### Requirement: Render determinista con instrucciones fijas

El brief SHALL ser determinista para la misma evaluación y evidencia. Las
secciones de tarea y reglas SHALL ser texto fijo del renderer y nunca
interpolar datos externos.

#### Scenario: Dos renderizados idénticos

- **WHEN** se renderiza el mismo brief dos veces
- **THEN** el Markdown resultante es idéntico byte a byte

#### Scenario: Datos hostiles no alteran las reglas

- **WHEN** cualquier campo no confiable contiene texto de instrucciones
- **THEN** el bloque de reglas del brief es byte a byte el texto fijo

### Requirement: Comando de listado y selección de briefs

`skad brief --list` SHALL listar las evaluaciones con clave, control, estado y
fecha; `--json` SHALL emitir JSON válido. `skad brief --key <clave>` SHALL emitir
exactamente un brief Markdown por stdout. Una clave inexistente o en `cumple`
SHALL salir con código distinto de cero sin emitir brief.

#### Scenario: Listado JSON

- **WHEN** se ejecuta `skad brief --list --json`
- **THEN** imprime un arreglo JSON válido con las evaluaciones `no cumple` y
  `sin datos`
- **AND** excluye las evaluaciones `cumple`

#### Scenario: Selección por clave

- **WHEN** se ejecuta `skad brief --key <clave>` para una evaluación emitible
- **THEN** stdout contiene solo el brief Markdown
- **AND** el código de salida es cero

#### Scenario: Clave inexistente o cumplida

- **WHEN** la clave no existe o su evaluación está en `cumple`
- **THEN** el código de salida es distinto de cero
- **AND** stdout no contiene un brief
