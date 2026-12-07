# Spec Delta

## ADDED Requirements

### Requirement: Solución en panel propio

La vista priorizada SHALL mostrar una sección "Solución" en un panel propio
debajo de los paneles de hallazgos y detalle, con el resumen y los pasos de
remediación del hallazgo seleccionado. El panel SHALL ser visible sin mover el
foco ni desplazar el detalle, SHALL aparecer tanto para CVEs como para
hallazgos de exposición y SHALL indicar explícitamente cuando no haya
recomendación disponible, sin quedar vacío.

#### Scenario: CVE con versión corregida

- **WHEN** se selecciona una CVE que tiene versión corregida
- **THEN** el panel Solución muestra el paquete, la versión corregida y el
  comando sugerido para la familia detectada
- **AND** no hace falta pulsar `tab` ni desplazar el detalle

#### Scenario: Hallazgo de exposición

- **WHEN** se selecciona el hallazgo de Telnet
- **THEN** el panel Solución muestra los pasos para identificar, deshabilitar y
  verificar el puerto 23

#### Scenario: Sin recomendación disponible

- **WHEN** el planificador no puede producir ningún paso para el hallazgo
- **THEN** el panel muestra "sin recomendación disponible"
- **AND** no se presenta la pantalla como si hubiera una solución

### Requirement: Desplazamiento del detalle priorizado

Con el foco en el panel de detalle de la vista priorizada, `j`/`k` y
`pgup`/`pgdown` SHALL desplazar su contenido. El desplazamiento SHALL
reiniciarse al cambiar de hallazgo y la ayuda y el footer SHALL documentarlo.
El detalle SHALL conservar el desplazamiento cuando su contenido exceda la
altura del panel superior, aunque la solución ya no dependa de él.

#### Scenario: Detalle más alto que el panel

- **WHEN** la terminal es chica y el detalle no cabe completo
- **THEN** `tab` lleva el foco al detalle y `j`/`pgdown` permiten recorrerlo
- **AND** el texto del detalle no se recorta antes de tiempo

#### Scenario: Cambio de hallazgo

- **WHEN** el detalle estaba desplazado y se elige otro hallazgo con la lista
- **THEN** el detalle vuelve al inicio del contenido

#### Scenario: Foco en la lista

- **WHEN** el foco está en la lista y se pulsa `j` o `k`
- **THEN** la selección cambia como antes
- **AND** el detalle no se desplaza
