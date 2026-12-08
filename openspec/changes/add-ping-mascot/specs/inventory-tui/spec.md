# Spec Delta

## ADDED Requirements

### Requirement: Mascota Ping en la cabecera

Cuando la terminal mide al menos `100x45`, la cabecera SHALL mostrar a Ping a la
izquierda y el texto de la cabecera a la derecha, ocupando seis líneas en total.
Con menos espacio, la cabecera SHALL conservar sus cuatro líneas actuales y
SHALL NOT mostrar a Ping.

#### Scenario: Terminal con espacio

- **WHEN** la TUI principal se muestra en una terminal de `100x45` o mayor
- **THEN** la cabecera ocupa seis líneas y muestra el dibujo de Ping a la izquierda
- **AND** el texto de la cabecera se muestra a la derecha, completo en lo que permita el ancho

#### Scenario: Terminal sin espacio

- **WHEN** la TUI principal se muestra en `100x30` o en cualquier terminal menor a `100x45`
- **THEN** la cabecera ocupa cuatro líneas y no muestra a Ping
- **AND** el texto de la cabecera y el alto de los paneles se calculan como antes

### Requirement: Ánimo de Ping según el estado

Ping SHALL reflejar el estado del escaneo en una de cuatro expresiones:
escaneando mientras hay una carga en curso, alerta cuando hay hallazgos en
"Actuar ahora" o hallazgos de exposición, al día cuando no hay nada para
revisar, y tranquilo en el resto de los casos.

#### Scenario: Escaneo en curso

- **WHEN** el modelo está cargando
- **THEN** Ping muestra la expresión de escaneo

#### Scenario: Hallazgos que actuar

- **WHEN** hay al menos un hallazgo en "Actuar ahora" o un hallazgo de exposición
- **THEN** Ping muestra la expresión de alerta

#### Scenario: Escaneo limpio

- **WHEN** está cargado y no hay hallazgos para revisar
- **THEN** Ping muestra la expresión de al día

#### Scenario: Solo hallazgos para revisar

- **WHEN** está cargado, hay hallazgos para revisar y ninguno para actuar
- **THEN** Ping muestra la expresión tranquila

### Requirement: Dibujo ASCII estable

El dibujo de Ping SHALL ser solo ASCII, sin caracteres de dibujo de caja ni
emoji, y SHALL ocupar exactamente seis líneas de doce columnas en cada ánimo,
para que el layout no se desplace al cambiar de estado.

#### Scenario: Ancho fijo en todos los ánimos

- **WHEN** se renderiza cualquiera de los cuatro ánimos
- **THEN** el dibujo ocupa seis líneas
- **AND** cada línea ocupa exactamente doce columnas
- **AND** no contiene caracteres fuera del ASCII imprimible

#### Scenario: Sin color

- **WHEN** la TUI se ejecuta con `--no-color` o con `NO_COLOR=1`
- **THEN** no se emiten códigos de color
- **AND** la cabecera conserva el mismo dibujo y el texto de la cabecera

### Requirement: Ping en la pantalla de carga

Mientras se descubre el inventario y se carga el catálogo, la pantalla de carga
SHALL mostrar a Ping escaneando junto a una frase corta que indique que está
revisando.

#### Scenario: Carga inicial

- **WHEN** la TUI arranca y todavía no hay servicios cargados
- **THEN** la pantalla de carga muestra el dibujo de Ping escaneando
- **AND** muestra una frase que indica que Ping está revisando
