# Spec Delta: audit-evidence

## Purpose

Producir y conservar evidencia técnica trazable de cada hallazgo: observaciones
inmutables con hash encadenado, catálogo explícito de controles ISO 27001:2022,
reglas versionadas y evaluaciones con cobertura y datos faltantes.

## ADDED Requirements

### Requirement: Observación inmutable por chequeo

Toda observación SHALL registrar host, fecha de captura, identificador de
chequeo, método o comando, salida saneada, código de salida, versión de skad,
versión de la política de redacción y hash SHA-256. La observación SHALL ser
inmutable: no se actualiza ni se elimina.

#### Scenario: Escaneo con Telnet expuesto

- **WHEN** termina un escaneo que detecta TCP 23 en `0.0.0.0`
- **THEN** se guarda una observación con host, fecha, método, salida saneada,
  código de salida, versión de skad y hash
- **AND** un escaneo posterior no modifica esa observación

#### Scenario: Intento de modificar o borrar una observación

- **WHEN** se intenta actualizar o eliminar una observación persistida
- **THEN** la operación falla y el registro original queda intacto

#### Scenario: Versión de skad registrada

- **WHEN** el binario se compila como `dev` o con una versión de release
- **THEN** la observación registra exactamente esa versión

### Requirement: Hash encadenado y verificación de integridad

Las observaciones y evaluaciones SHALL encadenarse por hash con la anterior del
mismo host y base, incluyendo `hash_anterior` y hash propio calculado de forma
determinista sobre una forma canónica. El sistema SHALL verificar la cadena y
reportar la primera rotura sin modificar registros.

#### Scenario: Dos observaciones encadenadas

- **WHEN** se guardan dos observaciones consecutivas
- **THEN** la segunda incluye como `hash_anterior` el hash de la primera

#### Scenario: Alteración detectada

- **WHEN** se altera una observación o evaluación persistida
- **THEN** la verificación informa la primera rotura con su identificador
- **AND** no modifica ningún registro

#### Scenario: Hash determinista

- **WHEN** se calcula el hash dos veces de la misma observación canónica
- **THEN** el resultado es idéntico

### Requirement: Catálogo explícito de controles ISO 27001:2022

El sistema SHALL incluir un catálogo curado y versionado con las 19 preguntas de
uso de IA y los controles base A.8.5 y A.8.20. Cada entrada SHALL declarar
marco, edición, identificador, pregunta o título, qué se revisa, cuándo cumple,
qué queda fuera y cobertura `parcial` o `ninguna`.

#### Scenario: Catálogo completo

- **WHEN** se consulta el catálogo
- **THEN** contiene las 19 preguntas y los controles base A.8.5 y A.8.20
- **AND** cada entrada tiene marco, edición, identificador único, pregunta o
  título, qué se revisa, cuándo cumple, qué queda fuera y cobertura

#### Scenario: Control sin chequeo técnico

- **WHEN** un control del catálogo no tiene chequeo en este corte, como 6.3
- **THEN** su cobertura es `ninguna`
- **AND** no produce evaluaciones ni se muestra como cumplido

#### Scenario: Catálogo versionado

- **WHEN** cambia la definición de una entrada o regla
- **THEN** la versión del catálogo cambia
- **AND** las evaluaciones anteriores conservan la versión con que se calcularon

### Requirement: Reglas versionadas y deterministas

Cada control cubierto SHALL tener una regla con identificador, versión y
condición explícita sobre hechos estructurados. La regla SHALL decidir `cumple`,
`no cumple` o `sin datos` sin leer el texto de evidencia ni consultar la red, y
SHALL ser determinista para los mismos hechos y versión.

#### Scenario: Mismos hechos, mismo resultado

- **WHEN** una regla evalúa dos veces los mismos hechos con la misma versión
- **THEN** el estado, la evidencia y los datos faltantes son idénticos

#### Scenario: La presentación no cambia el veredicto

- **WHEN** cambia solo el texto de evidencia presentacional sin cambiar los
  hechos estructurados
- **THEN** el estado de la evaluación no cambia

#### Scenario: Regla nueva no reescribe evaluaciones viejas

- **WHEN** una regla pasa de versión 1 a versión 2 y se reevalúa un escaneo
- **THEN** se crea una evaluación nueva con versión 2
- **AND** la evaluación anterior con versión 1 permanece intacta

### Requirement: Evaluación de A.8.20 en exposición de red

La regla de A.8.20 SHALL evaluar hallazgos de Telnet y servicios en todas las
interfaces. Con socket expuesto SHALL dar `no cumple`; un chequeo completo sin
esos hallazgos SHALL dar `cumple`. La cobertura del control SHALL permanecer
`parcial` y el firewall externo SHALL figurar en datos faltantes.

#### Scenario: Servicio en todas las interfaces

- **WHEN** existe un servicio escuchando en `0.0.0.0`
- **THEN** la evaluación de A.8.20 queda en `no cumple`
- **AND** registra como dato faltante si el firewall bloquea el acceso externo
- **AND** la cobertura del control queda en `parcial`

#### Scenario: Sin exposición detectada

- **WHEN** la revisión termina sin Telnet ni servicios en todas las interfaces
- **THEN** la evaluación queda en `cumple`
- **AND** declara que el firewall y el NAT quedan fuera del chequeo

#### Scenario: Sin observación de puertos

- **WHEN** el escaneo no produjo observación de puertos utilizable
- **THEN** la evaluación de A.8.20 queda en `sin datos`
- **AND** no se infiere `cumple`

### Requirement: Evaluación de A.8.5 en accesos SSH sin uso

La regla de A.8.5 SHALL dar `no cumple` por cada usuario con llaves SSH y
último acceso sobre el umbral. Si la fuente de accesos falta o no se puede leer
SHALL generar una evaluación `sin datos` que nombra la fuente faltante. El
control SHALL tener cobertura `parcial`.

#### Scenario: Usuario inactivo con llaves

- **WHEN** un usuario con llaves no registra conexión en más de 730 días
- **THEN** la evaluación queda en `no cumple` con el usuario y la fecha
- **AND** referencia la observación de `authorized_keys` y la fuente de acceso

#### Scenario: Fuente de accesos ilegible

- **WHEN** no se puede leer `lastlog`, `wtmp` o el registro de seguridad
- **THEN** se emite una evaluación `sin datos`
- **AND** nombra la fuente y el permiso faltante
- **AND** no se reporta al usuario como activo ni como inactivo

### Requirement: Evaluación de A.8.8 en CVEs

La regla de A.8.8 SHALL dar `no cumple` cuando la versión instalada está
afectada y existe versión corregida; SHALL dar `cumple` cuando la versión
instalada ya cubre el hallazgo o el estado no es `afecta`; SHALL dar `sin datos`
cuando falta versión o fuente. El control SHALL tener cobertura `parcial`.

#### Scenario: CVE afectada con corrección disponible

- **WHEN** la versión instalada es anterior a la corregida y el estado es
  `afecta`
- **THEN** la evaluación queda en `no cumple` con paquete, versiones y fuente
- **AND** referencia la observación de la CVE

#### Scenario: CVE ya cubierta

- **WHEN** la versión instalada es igual o posterior a la corregida
- **THEN** la evaluación queda en `cumple`
- **AND** no propone actualizar el paquete

#### Scenario: Falta versión o fuente

- **WHEN** el hallazgo CVE no tiene versión instalada o la fuente no respondió
- **THEN** la evaluación queda en `sin datos`
- **AND** no se infiere `no cumple`

### Requirement: Evaluación con estado, cobertura y datos faltantes

Toda evaluación SHALL registrar control, regla y versión, estado, cobertura del
control, referencias por hash a observaciones, host, fecha y datos faltantes. La
cobertura SHALL ser independiente del estado: un chequeo puede dar `cumple` con
cobertura `parcial`.

#### Scenario: Cumple parcial

- **WHEN** el chequeo de Telnet no encuentra sockets y la revisión fue completa
- **THEN** el estado del chequeo es `cumple`
- **AND** la cobertura de A.8.20 sigue siendo `parcial`
- **AND** el brief de ese `cumple` no se emite

#### Scenario: Evidencia enlazada

- **WHEN** se guarda una evaluación
- **THEN** incluye el hash de cada observación que la sostiene
- **AND** incluye identificador y versión de la regla

### Requirement: Persistencia local append-only del historial

Las observaciones y evaluaciones SHALL persistirse en SQLite local junto al
escaneo, en la misma transacción, con host y fecha. Los registros SHALL
conservarse entre escaneos sin sobrescritura y SHALL poder recuperarse por
escaneo y fecha.

#### Scenario: Dos escaneos conservan historial

- **WHEN** se completan dos escaneos
- **THEN** las observaciones y evaluaciones de ambos siguen guardadas
- **AND** cada una queda enlazada a su escaneo

#### Scenario: Guardado atómico

- **WHEN** falla el guardado de una observación o evaluación
- **THEN** el escaneo tampoco queda confirmado

#### Scenario: Recuperación por escaneo

- **WHEN** se consulta un escaneo por su identificador
- **THEN** devuelve sus observaciones y evaluaciones con fecha y host
