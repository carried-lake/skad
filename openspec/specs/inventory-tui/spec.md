# inventory-tui Specification

## Purpose

Presenta el inventario local y sus CVEs en una interfaz de terminal navegable,
con detalle verificable, estados de degradación explícitos y una estética
consistente que no pierde información al cambiar de tamaño o desactivar color.

## Requirements

### Requirement: Layout de inventario

La TUI SHALL mostrar una cabecera con hostname, cantidad de hallazgos en
"Actuar ahora" y "Revisar después", la fecha de cada fuente y la
familia/backend de paquetes usados (`debian/dpkg`, `arch/pacman`,
`windows/registry` o sus variantes de fixtures); una vista principal con dos
listas, **Actuar ahora** y **Revisar después**; un panel de detalle; y un footer
con atajos. La vista de inventario por servicio SHALL seguir disponible con un
atajo.

#### Scenario: Cabecera con totales

- **WHEN** la TUI carga un escaneo
- **THEN** la cabecera muestra cuántos hallazgos hay en cada lista, la fecha de la base de detección, KEV, EPSS y CSIRT, y la familia/backend de paquetes

#### Scenario: Listas priorizadas

- **WHEN** hay hallazgos
- **THEN** cada fila muestra servicio, puerto con su ámbito, CVE o id del hallazgo, severidad y marcas (KEV, EPSS, CL)

#### Scenario: Sin hallazgos que actuar

- **WHEN** ningún hallazgo cumple la regla de "Actuar ahora"
- **THEN** la lista lo dice en una línea en vez de quedar vacía

#### Scenario: Panel de servicios y detalle

- **WHEN** se abre la vista de inventario por servicio y hay al menos un servicio visible
- **THEN** el panel izquierdo lista nombre, versión corta, `afectan/revisadas` e ícono
- **AND** el panel derecho muestra tipo, unidad o imagen, versión completa, producto, puertos con su ámbito y estado

#### Scenario: Cabecera en Windows

- **WHEN** la TUI carga un inventario Windows real
- **THEN** la cabecera muestra `windows/registry`
- **AND** la fecha de la fuente MSRC aparece junto a las demás fuentes

#### Scenario: Detalle de servicio Windows

- **WHEN** se selecciona un servicio Windows o el host `windows`
- **THEN** el detalle muestra `Servicio` o `Host` en vez de `Unidad`
- **AND** conserva nombre, versión, producto, puertos y estado

### Requirement: Navegación y acciones

La TUI SHALL permitir mover la selección, cambiar de panel, abrir el detalle de
una CVE, filtrar, alternar la lista de relevantes a todas, recargar, abrir la
ayuda y salir mediante atajos de teclado.

#### Scenario: Navegación básica

- **WHEN** se pulsa `j`, `k`, `↑` o `↓`
- **THEN** la selección se mueve dentro del panel activo sin salirse de los límites

#### Scenario: Cambio de panel y popup

- **WHEN** se pulsa `tab` y luego `enter`
- **THEN** el foco pasa al detalle y se abre el popup de la CVE seleccionada
- **AND** `esc` cierra el popup y devuelve el foco sin perder la selección

#### Scenario: Filtro y toggle

- **WHEN** se escribe `/samba` y se confirma con `enter`
- **THEN** la lista muestra solo los servicios que coinciden por nombre o producto
- **AND** `a` alterna entre servicios relevantes y todas las unidades no internas

### Requirement: Detalle de CVEs

El detalle SHALL mostrar por separado lo que dice cada fuente (distro nativa
`osv` o `arch-asa`, MSRC, NVD, KEV, EPSS y CSIRT), la versión instalada, la
versión que corrige y el ámbito de escucha del servicio; el popup SHALL mostrar
la descripción completa y permitir desplazarla.

#### Scenario: Detalle de un producto con CVEs

- **WHEN** se selecciona `apache2`
- **THEN** el detalle muestra sus CVEs detectadas con severidad, versión que
  corrige y la fecha de la fuente nativa

#### Scenario: Detalle de un CVE con varias fuentes

- **WHEN** se selecciona un CVE presente en KEV con EPSS conocido
- **THEN** el detalle muestra la severidad de cada fuente, la fecha de alta en
  KEV, el EPSS y la versión que corrige

#### Scenario: Detalle de una CVE de Windows

- **WHEN** se selecciona una CVE detectada por MSRC
- **THEN** el detalle muestra la severidad de `msrc`, el KB o build que corrige y
  la fecha del caché MSRC

#### Scenario: Detalle de un CVE alertado en Chile

- **WHEN** se selecciona un CVE que aparece en una alerta del CSIRT
- **THEN** el detalle muestra el código, la fecha y el título de la alerta
- **AND** el popup muestra la misma marca y la URL de la alerta

#### Scenario: Detalle sin fuente CSIRT

- **WHEN** las alertas del CSIRT no se cargaron
- **THEN** el detalle dice "sin datos" y no presenta la CVE como no alertada

#### Scenario: Detalle de un hallazgo de exposición

- **WHEN** se selecciona un hallazgo de Telnet o de SSH sin uso
- **THEN** el detalle muestra la evidencia y la fuente usada (por ejemplo, `wtmp`
  o `security-log-4624`)

#### Scenario: Detalle de una fuente desactualizada

- **WHEN** OSV, el tracker de Arch o MSRC se usó desde el caché
- **THEN** el detalle muestra la fecha del caché y no la fecha actual

#### Scenario: Descripción larga en el popup

- **WHEN** la descripción de una CVE no cabe en el popup
- **THEN** el texto se envuelve y `j`/`k` o `pgup`/`pgdown` permiten recorrerlo
  completo
- **AND** `esc` cierra el popup y reinicia el desplazamiento

#### Scenario: Ayuda

- **WHEN** se pulsa `?`
- **THEN** se abre un modal con las teclas y la aclaración de que `0/N` no
  significa que el servicio sea seguro

### Requirement: Estados de degradación

La TUI SHALL representar explícitamente la carga, la falta de base de datos, el
servicio sin mapping, el producto sin catálogo, la ausencia de CVEs, la fuente
de detección no disponible, el filtro sin resultados y la terminal demasiado
pequeña.

#### Scenario: Base de datos caída

- **WHEN** `DATABASE_URL` apunta a un puerto cerrado
- **THEN** la TUI conserva el inventario y muestra un banner de una línea con el aviso de base no disponible

#### Scenario: Servicio sin mapping

- **WHEN** el servicio seleccionado no pertenece al mapping curado
- **THEN** el detalle muestra `sin mapeo` y `—` en el estado, sin conteos inventados

#### Scenario: MSRC no disponible

- **WHEN** el inventario Windows no pudo usar MSRC ni su caché
- **THEN** el detalle muestra `sin datos` para las CVEs del host
- **AND** un banner explica que la fuente MSRC no está disponible

#### Scenario: Terminal pequeña

- **WHEN** la terminal mide menos de 60x14
- **THEN** la TUI muestra un aviso de tamaño mínimo en lugar de recortar el layout

### Requirement: Estilo y accesibilidad

La TUI SHALL usar una paleta semántica con paneles redondeados, borde verde en
el panel activo, borde gris en el inactivo, header azul y footer con teclas
verdes y etiquetas grises. La TUI SHALL respetar `--no-color` y `NO_COLOR` sin
perder texto ni estructura.

#### Scenario: Panel activo

- **WHEN** el foco está en el panel de servicios
- **THEN** su borde se muestra verde y el del detalle gris
- **AND** al pulsar `tab` los colores se intercambian

#### Scenario: Ejecución sin color

- **WHEN** se ejecuta la TUI con `--no-color` o con `NO_COLOR=1`
- **THEN** no se emiten códigos de color y se conservan hostname, totales, servicios, estado y footer

#### Scenario: Redimensionado

- **WHEN** la terminal cambia entre 120x32 y 80x24
- **THEN** la vista se recalcula sin panic ni líneas fuera del ancho
- **AND** el footer reparte sus atajos en más líneas en vez de truncarlos

### Requirement: Consistencia y diagnóstico

La TUI y el comando `inventory --json` SHALL mostrar los mismos hallazgos,
prioridades, totales y fechas de fuentes. En modo TUI los logs SHALL escribirse
en un archivo y no contaminar stdout.

#### Scenario: TUI y JSON coinciden

- **WHEN** se comparan `skad --fixtures` e `inventory --fixtures --json`
- **THEN** ambos muestran los mismos hallazgos en "Actuar ahora" y "Revisar después" y los mismos totales

#### Scenario: Logs fuera de stdout

- **WHEN** se arranca la TUI con `--fixtures`
- **THEN** stdout no recibe logs y `logs/tui.log` registra la preparación y la finalización

### Requirement: Vista de novedades

La TUI SHALL ofrecer una vista con lo que cambió desde el escaneo anterior:
hallazgos nuevos, resueltos y cambiados.

#### Scenario: Escaneo con cambios

- **WHEN** el escaneo actual tiene un CVE que no estaba en el anterior y otro que entró al KEV
- **THEN** la vista de novedades lista el primero como nuevo y el segundo como cambiado

#### Scenario: Primer escaneo

- **WHEN** no hay escaneo anterior
- **THEN** la vista dice "sin escaneo anterior" en vez de marcar todo como nuevo

### Requirement: Filtro de severidad configurable

La TUI SHALL filtrar por un nivel mínimo de severidad configurable, con ALTA
por defecto: CRÍTICA, ALTA, MEDIA, BAJA y TODAS. El nivel SHALL configurarse
con `--min-severity=<nivel>` en `skad` e `inventory` o con `TUI_MIN_SEVERITY`,
y el flag SHALL ganar. Un valor inválido SHALL impedir el arranque con un
mensaje que nombre el flag o la variable. El nivel activo SHALL verse en la
cabecera, la tecla `s` SHALL rotarlo en caliente y el footer y la ayuda SHALL
documentarla.

#### Scenario: Arranque sin configuración

- **WHEN** se arranca la TUI sin flag ni variable
- **THEN** la cabecera muestra "severidad ≥ ALTA"
- **AND** solo se listan los hallazgos ALTA o CRÍTICA, salvo las excepciones

#### Scenario: Umbral por flag

- **WHEN** se arranca con `--min-severity=media`
- **THEN** aparecen también los hallazgos MEDIA
- **AND** la cabecera lo indica

#### Scenario: Valor inválido

- **WHEN** se arranca con `--min-severity=urgente`
- **THEN** la TUI no arranca
- **AND** el error nombra el flag `--min-severity` y los valores válidos

#### Scenario: Rotación en caliente

- **WHEN** se pulsa `s`
- **THEN** el nivel rota de CRÍTICA a ALTA, MEDIA, BAJA, TODAS y de vuelta a CRÍTICA
- **AND** la cabecera y la línea de ocultos se recalculan

### Requirement: Visibilidad de hallazgos filtrados

La TUI SHALL resumir al pie de cada lista los hallazgos ocultos por severidad,
sin hacerlos desaparecer sin aviso. Un hallazgo en KEV, con noticia de
explotación o alertado por el CSIRT SHALL mostrarse siempre, con una marca que
explique por qué aparece. Los hallazgos sin severidad SHALL ocultarse salvo con
nivel TODAS y SHALL contarse aparte.

#### Scenario: Excepción de KEV

- **WHEN** un CVE de severidad MEDIA está en KEV y el nivel es ALTA
- **THEN** el CVE aparece igual en su lista
- **AND** una marca explica que se muestra por estar en KEV

#### Scenario: Excepción de alerta del CSIRT

- **WHEN** un CVE de severidad MEDIA está alertado por el CSIRT y el nivel es ALTA
- **THEN** el CVE aparece igual en su lista con la marca `CL`

#### Scenario: Hallazgos bajo el umbral

- **WHEN** hay hallazgos por debajo del umbral
- **THEN** una línea al pie de cada lista los cuenta por severidad, por ejemplo "12 medias · 30 bajas · 5 sin severidad ocultas (s para cambiar)"

### Requirement: Totales y navegación del filtro

`inventory --json` SHALL aceptar el mismo flag de severidad y agregar a los
totales cuántos hallazgos quedaron ocultos por nivel. La lista SHALL hacer
scroll dentro de su panel, sin paginar ni cortar filas.

#### Scenario: Totales ocultos en JSON

- **WHEN** se ejecuta `inventory --json --min-severity=alta`
- **THEN** los totales incluyen cuántos hallazgos quedaron ocultos por nivel
- **AND** coinciden con la línea de ocultos de la TUI

#### Scenario: Scroll sin paginación

- **WHEN** el nivel es TODAS y hay más filas que el alto del panel
- **THEN** la lista hace scroll dentro de su panel
- **AND** ninguna fila se corta ni se omite

### Requirement: Solución en panel propio

La vista priorizada SHALL mostrar una sección "Solución" en un panel propio en
la fila inferior, a la izquierda del panel Contexto, con el resumen y los pasos
de remediación del hallazgo seleccionado. El panel SHALL ser visible sin mover
el foco ni desplazar el detalle, SHALL aparecer tanto para CVEs como para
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

### Requirement: Contexto externo por hallazgo

La vista priorizada SHALL mostrar un panel Contexto a la derecha del panel
Solución con dos secciones: menciones de Hacker News y referencias de NVD. Cada
sección SHALL mostrar como máximo tres elementos con su título o URL y las
métricas disponibles, SHALL indicar cuándo está cargando y SHALL distinguir la
ausencia de resultados de una fuente no disponible. Para un hallazgo sin CVE
SHALL indicar que no hay contexto externo.

#### Scenario: CVE con contexto

- **WHEN** se selecciona una CVE con menciones y referencias en caché
- **THEN** el panel Contexto muestra los titulares de Hacker News con puntos,
  comentarios y fecha
- **AND** muestra las referencias de NVD con origen y etiquetas

#### Scenario: Hallazgo de exposición

- **WHEN** se selecciona un hallazgo de Telnet, SSH sin uso o servicio expuesto
- **THEN** el panel Contexto indica que no hay contexto externo para ese hallazgo
- **AND** el panel Solución sigue mostrando su guía

#### Scenario: Fuente no disponible

- **WHEN** Hacker News o NVD no responde y no hay caché
- **THEN** la sección afectada dice que la fuente no está disponible
- **AND** la otra sección conserva su contenido si está disponible

#### Scenario: Ancho reducido

- **WHEN** la terminal tiene un ancho reducido
- **THEN** los paneles Solución y Contexto se reparten el ancho disponible
- **AND** el contenido se envuelve sin desbordar la pantalla

### Requirement: Carga asíncrona del contexto

La TUI SHALL cargar el contexto de la CVE seleccionada sin bloquear la
navegación, SHALL ignorar las respuestas de un hallazgo que ya no está
seleccionado y SHALL reutilizar la caché local para evitar consultas repetidas.
El cambio de selección SHALL actualizar el panel con el contexto del hallazgo
vigente.

#### Scenario: Selección rápida

- **WHEN** se mueve la selección antes de que termine la carga anterior
- **THEN** la TUI sigue respondiendo a las teclas
- **AND** solo se muestra el contexto del hallazgo seleccionado al final

#### Scenario: Contexto en caché

- **WHEN** la CVE seleccionada ya tiene contexto guardado y vigente
- **THEN** el panel lo muestra sin esperar una consulta de red

#### Scenario: Recarga manual

- **WHEN** se pulsa `r` para recargar el escaneo
- **THEN** la TUI vuelve a cargar el contexto de la selección vigente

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
