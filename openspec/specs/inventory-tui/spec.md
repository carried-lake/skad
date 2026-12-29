# inventory-tui Specification

## Purpose

Presenta el inventario local y sus CVEs en una interfaz de terminal navegable,
con detalle verificable, estados de degradación explícitos y una estética
consistente que no pierde información al cambiar de tamaño o desactivar color.

## Requirements

### Requirement: Layout de inventario

La TUI SHALL mostrar una cabecera con la marca `SKAD`, hostname, cantidad de
hallazgos en Actuar y Revisar, la fecha de cada fuente y la familia/backend de
paquetes usados (`debian/dpkg`, `arch/pacman`, `windows/registry` o sus
variantes de fixtures); una barra de pestañas con Prioridad, Inventario,
Cambios, Tecnologías y Agente, con la pestaña activa resaltada y la marca
`en trabajo` en Agente; una vista principal con dos listas tituladas `ACTUAR`
y `REVISAR`; un panel de detalle; y un pie contextual de atajos. La vista de
inventario por servicio SHALL seguir disponible con un atajo.

#### Scenario: Cabecera con totales

- **WHEN** la TUI carga un escaneo
- **THEN** la cabecera muestra la marca `SKAD`, cuántos hallazgos hay en cada lista, la fecha de la base de detección, KEV, EPSS y CSIRT, y la familia/backend de paquetes

#### Scenario: Listas priorizadas

- **WHEN** hay hallazgos
- **THEN** cada fila muestra servicio, puerto con su ámbito, CVE o id del hallazgo, severidad y marcas (KEV, EPSS, CL)
- **AND** los encabezados de sección dicen `ACTUAR` y `REVISAR`

#### Scenario: Sin hallazgos que actuar

- **WHEN** ningún hallazgo cumple la regla de Actuar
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

#### Scenario: Barra de pestañas visible

- **WHEN** la TUI tiene una terminal de al menos 60x14
- **THEN** la barra muestra Prioridad, Inventario, Cambios, Tecnologías y Agente
- **AND** la pestaña activa se distingue de las demás

#### Scenario: Pestaña Agente marcada

- **WHEN** se muestra la barra de pestañas
- **THEN** Agente aparece con la marca `en trabajo`
- **AND** el resto de pestañas no lleva esa marca

### Requirement: Navegación y acciones

La TUI SHALL permitir mover la selección, cambiar de panel, abrir el detalle de
una CVE, filtrar, alternar la lista de relevantes a todas, recargar, abrir la
ayuda y salir mediante atajos de teclado. Las teclas `1`–`5` SHALL seleccionar
Prioridad, Inventario, Cambios, Tecnologías y Agente; `v` y `n` SHALL conservar
sus atajos como alias.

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

#### Scenario: Cambio de pestaña

- **WHEN** se pulsa `4`
- **THEN** la TUI muestra la pestaña Tecnologías
- **AND** la barra resalta Tecnologías como activa

#### Scenario: Alias de navegación

- **WHEN** se pulsan `v` o `n`
- **THEN** la TUI cambia a Inventario o Cambios respectivamente
- **AND** la barra de pestañas refleja la pestaña activa

### Requirement: Pestaña Agente en trabajo

La pestaña Agente SHALL estar visible en la barra con la marca `en trabajo`. Al
seleccionarla SHALL mostrar un placeholder que explique que la funcionalidad
aún no está disponible, sin acciones ni datos simulados; las demás pestañas
SHALL seguir funcionando.

#### Scenario: Contenido de la pestaña Agente

- **WHEN** se pulsa `5`
- **THEN** el cuerpo muestra "Agente" y la leyenda "en trabajo"
- **AND** explica que la funcionalidad aún no está disponible

#### Scenario: Sin acciones simuladas

- **WHEN** la pestaña Agente está activa
- **THEN** no se muestran formularios, métricas ni resultados de agente
- **AND** no se ofrece ninguna acción que prometa funcionalidad inexistente

#### Scenario: Salida de la pestaña Agente

- **WHEN** se pulsa `1` o `esc` desde la pestaña Agente
- **THEN** la TUI vuelve a Prioridad
- **AND** la selección y el resto del estado se conservan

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
cabecera; en la pestaña Prioridad la tecla `s` SHALL rotarlo en caliente y el
pie de esa pestaña SHALL mostrar `severidad`. En las demás pestañas `s` SHALL
NOT modificar el nivel ni los totales, el pie SHALL NOT ofrecerlo y la ayuda
SHALL documentar su alcance.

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

- **WHEN** se pulsa `s` en la pestaña Prioridad
- **THEN** el nivel rota de CRÍTICA a ALTA, MEDIA, BAJA, TODAS y de vuelta a CRÍTICA
- **AND** la cabecera y la línea de ocultos se recalculan

#### Scenario: Fuera de Prioridad

- **WHEN** se pulsa `s` en Inventario, Cambios, Tecnologías o Agente
- **THEN** el nivel, la cabecera y los totales no cambian
- **AND** el pie de esa pestaña no muestra el botón de severidad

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
recomendación disponible, sin quedar vacío. Cuando el alto no permita mantener
la fila superior más alta que la inferior, Solución SHALL ocultarse junto con
Contexto y mostrar el aviso de paneles ocultos descrito en el requisito de
redimensionado.

#### Scenario: CVE con versión corregida

- **WHEN** se selecciona una CVE que tiene versión corregida
- **THEN** el panel Solución muestra el paquete, la versión corregida y el comando sugerido para la familia detectada
- **AND** no hace falta pulsar `tab` ni desplazar el detalle

#### Scenario: Hallazgo de exposición

- **WHEN** se selecciona el hallazgo de Telnet
- **THEN** el panel Solución muestra los pasos para identificar, deshabilitar y verificar el puerto 23

#### Scenario: Sin recomendación disponible

- **WHEN** el planificador no puede producir ningún paso para el hallazgo
- **THEN** el panel muestra "sin recomendación disponible"
- **AND** no se presenta la pantalla como si hubiera una solución

#### Scenario: Panel oculto por alto insuficiente

- **WHEN** la terminal no alcanza para mostrar la fila inferior
- **THEN** el panel Solución no se dibuja y la vista muestra el aviso de paneles ocultos

### Requirement: Contexto externo por hallazgo

La vista priorizada SHALL mostrar en el panel `Noticias` la voz determinista
del CVE seleccionado y, debajo, su evidencia externa: primero las afirmaciones
propias con estado, fuente y fecha, luego las referencias de NVD y al final las
menciones de Hacker News. SHALL indicar cuándo una fuente está cargando y SHALL
distinguir la ausencia de resultados de una fuente no disponible. Para un
hallazgo sin CVE SHALL indicar que no hay contexto externo. Cuando el alto no
permita mantener la fila superior más alta que la inferior, el panel SHALL
ocultarse junto con Solución y mostrar el aviso de paneles ocultos.

#### Scenario: CVE con contexto

- **WHEN** se selecciona un CVE con evidencia en el inventario y contexto en caché
- **THEN** el panel `Noticias` muestra sus afirmaciones con tipo, estado, fuente y fecha
- **AND** debajo muestra las referencias de NVD y al final las menciones de Hacker News con puntos, comentarios y fecha

#### Scenario: Hallazgo de exposición

- **WHEN** se selecciona un hallazgo de Telnet, SSH sin uso o servicio expuesto
- **THEN** el panel indica que no hay contexto externo para ese hallazgo
- **AND** el panel Solución sigue mostrando su guía

#### Scenario: Fuente no disponible

- **WHEN** Hacker News o NVD no responde y no hay caché
- **THEN** la afirmación o sección afectada queda en `sin datos`
- **AND** las demás afirmaciones conservan su estado

#### Scenario: Ancho reducido

- **WHEN** la terminal tiene un ancho reducido
- **THEN** los paneles Solución y Contexto se reparten el ancho disponible
- **AND** el contenido se envuelve sin desbordar la pantalla

#### Scenario: Panel oculto por alto insuficiente

- **WHEN** la terminal no alcanza para mostrar la fila inferior
- **THEN** el panel `Noticias` no se dibuja y la vista muestra el aviso de paneles ocultos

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

### Requirement: Paneles priorizados proporcionales

En la vista Prioridad, la fila superior (Hallazgos y Detalle) SHALL ocupar cerca
del 65 % del alto del cuerpo y la fila inferior (Solución y Contexto) cerca del
35 %, sin depender del hallazgo seleccionado. En 194x58, 120x40, 100x30 y
80x24 la fila superior SHALL ser más alta que la inferior y ambas SHALL caber.
El alto de cada fila SHALL conservarse al cambiar la selección.

#### Scenario: Proporción independiente del contenido

- **WHEN** se seleccionan hallazgos con textos cortos y largos en Solución o Contexto en una terminal de 120x40
- **THEN** el panel superior y el inferior conservan el mismo alto al cambiar la selección
- **AND** el panel superior es más alto que el inferior

#### Scenario: Tamaños de referencia

- **WHEN** la vista Prioridad se renderiza en 194x58, 120x40, 100x30 y 80x24
- **THEN** la fila superior es más alta que la inferior en los cuatro tamaños
- **AND** Solución y Contexto son visibles en los cuatro tamaños

#### Scenario: Contenido que excede el panel

- **WHEN** Solución o Contexto tienen más líneas que su alto
- **THEN** el alto del panel no cambia por el contenido
- **AND** el texto excedente sigue disponible mediante desplazamiento

### Requirement: Navegación y desplazamiento de los cuatro paneles

En la vista Prioridad, `tab` SHALL recorrer en orden Hallazgos, Detalle,
Solución, Contexto y volver a Hallazgos, marcando el panel activo en el borde.
Cada panel SHALL desplazarse cuando su contenido exceda el alto, y el
desplazamiento de Detalle, Solución y Contexto SHALL reiniciarse al cambiar de
hallazgo. `esc` SHALL volver el foco a Hallazgos; en Inventario y Tecnologías
`tab` SHALL seguir alternando lista y detalle.

#### Scenario: Ciclo completo de tab

- **WHEN** se pulsa `tab` cuatro veces desde Prioridad
- **THEN** el foco recorre Hallazgos, Detalle, Solución y Contexto en ese orden
- **AND** al cuarto `tab` vuelve a Hallazgos con el borde activo correspondiente

#### Scenario: Desplazamiento con teclado del panel enfocado

- **WHEN** el foco está en Detalle, Solución o Contexto y su contenido no cabe
- **THEN** `j`/`k`, flechas y `pgup`/`pgdown` desplazan el contenido del panel enfocado
- **AND** la lista de Hallazgos mueve la selección en vez de desplazar texto

#### Scenario: Solución y Contexto alcanzan el texto oculto

- **WHEN** en 100x30 se enfoca Contexto con `tab` y se pulsa `pgdown` o `j`
- **THEN** se muestran las referencias NVD que no cabían al inicio
- **AND** el pie indica `desplazar` en lugar de `mover`

#### Scenario: El desplazamiento se reinicia al cambiar de hallazgo

- **WHEN** se desplaza Contexto o Solución y luego se cambia la selección en Hallazgos
- **THEN** los paneles de texto vuelven al inicio de su contenido

#### Scenario: Tab en otras vistas

- **WHEN** se pulsa `tab` en Inventario o Tecnologías
- **THEN** el foco alterna entre el panel de lista y el de detalle sin sumar paneles inexistentes

### Requirement: Redimensionado y paneles ocultos

Al cambiar el tamaño de la terminal, la TUI SHALL conservar pestaña, foco,
selección, filtros y desplazamientos válidos, y SHALL recalcular los offsets
para que la fila seleccionada de la lista activa siga visible. Si el alto no
alcanza para que la fila superior de Prioridad sea más alta que la inferior,
SHALL ocultar Solución y Contexto y SHALL mostrar un aviso visible de que los
paneles están ocultos y cómo recuperarlos; el foco no SHALL quedar en un panel
oculto.

#### Scenario: La selección sigue visible al achicar

- **WHEN** se selecciona una fila profunda en 120x40 y se redimensiona a 80x24 o 60x14
- **THEN** la fila seleccionada permanece visible en la lista
- **AND** la pestaña y el filtro activos se conservan

#### Scenario: Aviso de paneles ocultos en 60x14

- **WHEN** la vista Prioridad se renderiza en 60x14
- **THEN** la vista muestra un aviso de que Solución y Contexto están ocultos y que se recuperan agrandando la terminal
- **AND** no desaparecen en silencio
- **AND** si el foco estaba en uno de ellos, pasa a un panel visible

#### Scenario: 80x24 mantiene los cuatro paneles

- **WHEN** la vista Prioridad se renderiza en 80x24
- **THEN** Solución y Contexto están visibles y son alcanzables con `tab`

#### Scenario: Restaurar el tamaño

- **WHEN** la terminal vuelve de 60x14 a 120x40
- **THEN** los paneles ocultos reaparecen y la selección se conserva

### Requirement: Estado de CVE consistente

La TUI y `inventory --json` SHALL usar el mismo estado afecta/no afecta del
catálogo o la detección en Prioridad, el popup y el detalle de Inventario. Solo
las CVEs con estado `afecta` SHALL entrar en los candidatos priorizados; una
CVE `no_afecta` SHALL NOT aparecer en Prioridad ni generar en Solución una
recomendación de actualizar a una versión más antigua. El detalle de Prioridad
SHALL mostrar el estado de la CVE seleccionada, nunca un valor fijo.

#### Scenario: CVE no afecta en la demo

- **WHEN** se carga `--fixtures` con apache2 2.4.71 y la CVE-2026-93546 con versión corregida 2.4.69 y estado `no_afecta`
- **THEN** CVE-2026-93546 no aparece en las listas de Prioridad ni en `priority` de `inventory --fixtures --json`
- **AND** el detalle de Inventario y el popup muestran `no afecta`
- **AND** Solución no recomienda actualizar a 2.4.69

#### Scenario: CVE afecta aparece y coincide

- **WHEN** una CVE del catálogo o la detección tiene estado `afecta`
- **THEN** aparece en Prioridad según la regla de priorización
- **AND** si se muestra en más de un lugar, Prioridad, popup e Inventario muestran el mismo estado

#### Scenario: TUI y JSON muestran los mismos candidatos

- **WHEN** se comparan `inventory --fixtures --json` con las listas de Prioridad de la TUI
- **THEN** las claves y cantidades de Actuar y Revisar coinciden
- **AND** ninguna CVE `no_afecta` está en las listas

#### Scenario: Sin estado fijo en el detalle

- **WHEN** el detalle de Prioridad muestra una CVE cuyo estado en el catálogo es `no_afecta`
- **THEN** muestra `no afecta` y no `afecta`

### Requirement: Pie contextual por pestaña

El pie SHALL mostrar solo los botones que producen un cambio en la pestaña
activa y SHALL ocultar el resto, que queda documentado en la ayuda. Prioridad:
mover, panel, abrir, severidad, ayuda, salir. Inventario: mover, panel, abrir,
filtrar, ver todas, ayuda, salir. Cambios: recargar, volver, ayuda, salir.
Tecnologías: mover, panel, abrir, editar, ayuda, salir. Agente: ayuda, salir.

#### Scenario: Pie de Prioridad

- **WHEN** la pestaña Prioridad está activa
- **THEN** el pie muestra mover, panel, abrir, severidad, ayuda y salir
- **AND** no muestra filtrar, ver todas, vista, novedades ni pestañas

#### Scenario: Pie de Inventario

- **WHEN** la pestaña Inventario está activa
- **THEN** el pie muestra mover, panel, abrir, filtrar, ver todas, ayuda y salir
- **AND** no muestra severidad, vista ni novedades

#### Scenario: Pie de Cambios

- **WHEN** la pestaña Cambios está activa
- **THEN** el pie muestra recargar, volver, ayuda y salir
- **AND** no muestra mover, filtrar ni abrir

#### Scenario: Pie de Tecnologías

- **WHEN** la pestaña Tecnologías está activa
- **THEN** el pie muestra mover, panel, abrir, editar, ayuda y salir
- **AND** no muestra filtrar ni severidad

#### Scenario: Pie de Agente

- **WHEN** la pestaña Agente está activa
- **THEN** el pie muestra solo ayuda y salir
- **AND** no ofrece mover, filtrar ni abrir CVE

#### Scenario: Cada botón visible funciona

- **WHEN** se pulsa la tecla de cualquier botón visible en el pie de la pestaña activa
- **THEN** la pantalla produce el cambio correspondiente a esa etiqueta

#### Scenario: Atajos fuera de su pestaña

- **WHEN** se pulsa `/` o `a` fuera de Inventario, o `s` fuera de Prioridad
- **THEN** el estado de la pantalla no cambia
- **AND** esos botones no aparecen en el pie

### Requirement: Etiquetas de botones de una o dos palabras

Las etiquetas visibles de botones y atajos SHALL tener una o dos palabras y
SHALL describir la acción, no el objeto. `enter` SHALL usar `abrir`; el toggle
de todas SHALL usar `ver todas`; guardar la watchlist SHALL usar `guardar`; en
la encuesta descartar SHALL usar `descartar`; continuar desde un resultado SHALL
usar `continuar`; volver desde Cambios SHALL usar `volver`. Ninguna etiqueta
SHALL superar las dos palabras.

#### Scenario: Abrir en vez de CVE

- **WHEN** el pie o la ayuda muestran la acción de `enter`
- **THEN** la etiqueta dice `abrir` y no `CVE`

#### Scenario: Ver todas en vez de todas

- **WHEN** el pie de Inventario muestra la tecla `a`
- **THEN** la etiqueta dice `ver todas` y no `todas`

#### Scenario: Guardar y descartar en la encuesta

- **WHEN** la encuesta o su resultado muestran acciones de teclado
- **THEN** `g` y `alt+e` se rotulan `guardar`, `esc` se rotula `descartar` y la continuación se rotula `continuar`
- **AND** ninguna etiqueta tiene más de dos palabras

#### Scenario: Volver desde Cambios

- **WHEN** la pestaña Cambios muestra `esc`
- **THEN** la etiqueta dice `volver` y no `cerrar`

### Requirement: Títulos coherentes con el contenido

Los títulos visibles SHALL describir su contenido: cabecera, carga y aviso de
terminal chica usan `SKAD` en vez de `INVENTARIO LOCAL`; las listas usan
`ACTUAR` y `REVISAR`; la pestaña Cambios titula su panel `CAMBIOS` en vez de
`NOVEDADES`; la encuesta titula `WATCHLIST` en vez de `ENCUESTA DE INICIO`; el
panel de contexto externo titula `Noticias` en vez de `Contexto`.

#### Scenario: Cabecera con la marca SKAD

- **WHEN** se renderiza la cabecera en cualquiera de las cinco pestañas, la pantalla de carga o el aviso de terminal chica
- **THEN** el título dice `SKAD` y no `INVENTARIO LOCAL`

#### Scenario: Listas y acción con el mismo nombre

- **WHEN** se muestra la vista Prioridad
- **THEN** los encabezados de lista dicen `ACTUAR` y `REVISAR`
- **AND** el detalle usa `Actuar` y `Revisar` como nombres de acción
- **AND** no aparecen `ACTUAR AHORA` ni `REVISAR DESPUÉS`

#### Scenario: Panel de cambios

- **WHEN** se muestra la pestaña Cambios
- **THEN** el panel se titula `CAMBIOS` y no `NOVEDADES`

#### Scenario: Encuesta y contexto

- **WHEN** se muestra la encuesta o el panel derecho de la fila inferior
- **THEN** la encuesta se titula `WATCHLIST` y el panel derecho se titula `Noticias`

### Requirement: Ayuda completa

La ayuda SHALL mostrar todas las filas de atajos con su descripción completa,
sin terminar líneas con `…` ni `. . .`, y SHALL listar todas las pestañas y
niveles de severidad. Las descripciones largas SHALL envolverse en varias
líneas; si el contenido excede el alto disponible, `j`/`k` y `pgup`/`pgdown`
SHALL desplazar la ayuda. `esc`, `?` o `q` SHALL cerrarla.

#### Scenario: Ayuda completa en terminal ancha

- **WHEN** se abre la ayuda en 194x58
- **THEN** se leen completas las listas de pestañas (`Prioridad`, `Inventario`, `Cambios`, `Tecnologías`, `Agente`) y de severidades (`CRÍTICA`, `ALTA`, `MEDIA`, `BAJA`, `TODAS`)
- **AND** ninguna línea de descripción termina truncada con puntos suspensivos

#### Scenario: Descripciones envueltas

- **WHEN** una descripción no cabe en el ancho de la ayuda
- **THEN** continúa en la línea siguiente sin perder texto

#### Scenario: Ayuda desplazable en terminal chica

- **WHEN** se abre la ayuda en 80x24 y el contenido supera el alto
- **THEN** ninguna línea excede el ancho de la terminal
- **AND** `pgdown` permite llegar hasta la última fila y `esc` cierra la ayuda

#### Scenario: La ayuda refleja los atajos vigentes

- **WHEN** se revisa la ayuda
- **THEN** documenta `/` y `a` solo para Inventario, `s` para Prioridad, `esc` como descartar en la encuesta y `e` como editar en Tecnologías

### Requirement: Interacción con mouse

La TUI SHALL habilitar el reporte de mouse cuando el terminal lo soporta,
incluido `ttyd` en el navegador, y SHALL responder al clic izquierdo en la barra
de pestañas, las filas visibles de las listas y los botones del pie. El teclado
SHALL seguir funcionando igual y un clic fuera de zonas activas SHALL NOT
cambiar el estado.

#### Scenario: Clic en una pestaña

- **WHEN** se hace clic sobre la etiqueta de la pestaña Tecnologías o Cambios
- **THEN** la pestaña activa cambia a la elegida y el pie se actualiza

#### Scenario: Clic en una fila

- **WHEN** se hace clic sobre una fila visible de una lista
- **THEN** esa fila queda seleccionada y el foco pasa a su lista
- **AND** un clic sobre el borde, un título o una zona vacía no cambia la selección

#### Scenario: Clic en un botón del pie

- **WHEN** se hace clic sobre el botón `ayuda`, `abrir`, `severidad` o `salir` del pie
- **THEN** se ejecuta la misma acción que al pulsar su tecla
- **AND** un clic sobre `[esc] volver` en Cambios vuelve a Prioridad

#### Scenario: Teclado sin cambios

- **WHEN** se navega con teclado después de habilitar el mouse
- **THEN** todos los atajos de teclado conservan su comportamiento
- **AND** `--no-color` no altera la respuesta al mouse

### Requirement: ID de CVE completo en filas priorizadas

En la vista Prioridad, cada fila SHALL mostrar el ID completo de la CVE (por
ejemplo `CVE-2007-2447`) sin acortarlo ni reemplazarlo por puntos suspensivos,
incluso en 80x24. Si falta ancho, la fila SHALL acortar u omitir antes el
servicio o el puerto y conservar el ID, la severidad y las marcas.

#### Scenario: IDs completos en 80x24

- **WHEN** se muestra la vista Prioridad en 80x24 con varias CVEs del mismo año
- **THEN** cada fila muestra su ID completo y distinto
- **AND** ninguna fila muestra un ID cortado con puntos suspensivos

#### Scenario: Recorte de servicio o puerto antes que el ID

- **WHEN** una fila no cabe completa en el ancho disponible
- **THEN** se acortan u omiten servicio o puerto antes de tocar el ID
- **AND** la severidad y la marca KEV/EPSS/CL se conservan si caben

### Requirement: Popup de detalle para hallazgos sin CVE

Al pulsar `enter` o `abrir` sobre cualquier hallazgo priorizado, incluidos los
de exposición sin CVE (Telnet, SSH sin uso o servicio en todas las interfaces),
SHALL abrirse un popup con su detalle legible: título del hallazgo, severidad,
servicio o puerto, evidencia, fuente, acción y triage. `esc` SHALL cerrarlo
conservando la selección y el contenido largo SHALL desplazarse con
`j`/`k`/`pgup`/`pgdown`.

#### Scenario: Abrir detalle de Telnet

- **WHEN** se selecciona el hallazgo de Telnet en Actuar y se pulsa `enter`
- **THEN** se abre un popup con tipo Telnet, servicio o puerto 23, severidad, evidencia, fuente, acción y triage
- **AND** no se queda la pantalla sin respuesta

#### Scenario: Cerrar conserva la selección

- **WHEN** el popup de exposición está abierto y se pulsa `esc`
- **THEN** el popup se cierra y el hallazgo seleccionado sigue siendo el mismo

#### Scenario: CVE sigue usando su popup

- **WHEN** se pulsa `enter` sobre una CVE con detalle
- **THEN** se abre el popup de la CVE con su descripción completa y desplazable

### Requirement: Paginación reversible de la lista priorizada

En la vista Prioridad, `pgdown` y `pgup` SHALL mover la selección una página
calculada con el alto fijo del panel y no con el contenido del hallazgo. Desde
el primer hallazgo, un `pgdown` seguido de `pgup` SHALL volver al primer
hallazgo tanto en 80x24 como en una terminal de 58 filas con nivel TODAS.

#### Scenario: Ida y vuelta en 58 filas

- **WHEN** se muestran todas las severidades en una terminal de 58 filas y se pulsa `pgdown` y luego `pgup` desde el primer hallazgo
- **THEN** la selección vuelve al primer hallazgo

#### Scenario: Ida y vuelta en 80x24

- **WHEN** en 80x24 se pulsa `pgdown` y luego `pgup` desde el primer hallazgo
- **THEN** la selección vuelve al primer hallazgo

#### Scenario: Tamaño de página estable

- **WHEN** cambia la longitud del detalle o del contexto del hallazgo seleccionado
- **THEN** la cantidad de filas que avanza `pgdown` no cambia
- **AND** `pgup` invierte el mismo desplazamiento

### Requirement: Servicios relevantes incluyen hallazgos priorizados

En la pestaña Inventario, la lista de relevantes (sin `a`) SHALL incluir los
servicios mapeados y además todo servicio descubierto que tenga al menos un
hallazgo en Prioridad (Actuar o Revisar), aunque no esté mapeado al catálogo,
vinculado por nombre, producto, etiqueta o puerto escuchado. `a` SHALL seguir
alternando con todas las unidades no internas.

#### Scenario: Telnet en relevantes

- **WHEN** el servicio telnetd tiene un hallazgo de Telnet en Actuar
- **THEN** telnetd aparece en la lista de relevantes sin pulsar `a`
- **AND** sigue apareciendo en la lista de todas

#### Scenario: Servicio sin hallazgo ni mapping

- **WHEN** un servicio no está mapeado y no tiene hallazgos en Prioridad
- **THEN** no aparece en relevantes y solo se ve al activar `a`

#### Scenario: Filtro sobre relevantes

- **WHEN** se filtra por texto en Inventario
- **THEN** el filtro se aplica sobre la lista de relevantes sin duplicar servicios

### Requirement: Severidad resuelta visible en Prioridad

Cuando una CVE tiene severidad resuelta desde una fuente de metadatos, la lista
priorizada, el detalle y el popup SHALL mostrar esa severidad resuelta y no
`S/D` ni `sin dato`; la fila conservará la marca KEV y se ordenará según la
severidad resuelta. Si ninguna fuente aportó severidad, se SHALL mostrar
`sin dato`/`S/D` explícitamente.

#### Scenario: CVE en KEV con severidad de metadatos

- **WHEN** CVE-2020-1472 está en KEV con EPSS y el catálogo no traía severidad, pero un metadato la aporta
- **THEN** la lista y el detalle muestran la severidad resuelta y no `S/D`
- **AND** la fila conserva la marca KEV y se ordena según esa severidad

#### Scenario: Sin fuente de severidad

- **WHEN** ninguna fuente de metadatos aporta severidad para una CVE
- **THEN** la lista y el detalle muestran `sin dato` o `S/D`
- **AND** no se deduce severidad desde KEV o EPSS

### Requirement: Entorno de ejecución en la pantalla de triage

La pantalla de hallazgos priorizados SHALL mostrar el entorno de ejecución
junto a la familia/backend de paquetes: `host` o el runtime del contenedor
(`podman`, `docker` o `contenedor`). El detalle SHALL indicar cuando el
servicio del hallazgo es un contenedor. Los fixtures SHALL rotularse como tales
y SHALL NOT simular el contenedor real donde corre la prueba.

#### Scenario: Host Linux

- **WHEN** la TUI carga un escaneo real en Debian
- **THEN** la pantalla de triage muestra `debian/dpkg · host`

#### Scenario: Dentro de un contenedor

- **WHEN** la TUI corre dentro de un contenedor podman
- **THEN** la pantalla de triage muestra `· contenedor podman`

#### Scenario: Detalle de un servicio contenedor

- **WHEN** el hallazgo seleccionado pertenece a un servicio descubierto como
  contenedor
- **THEN** el detalle lo marca como contenedor e incluye su nombre o imagen

#### Scenario: Fixtures

- **WHEN** la TUI carga `--fixtures`
- **THEN** la etiqueta de entorno dice `fixtures/...` y `host`
- **AND** no refleja un contenedor real aunque la prueba corra dentro de uno

### Requirement: Solución coherente con el entorno

El panel Solución SHALL mostrar el plan del entorno resuelto e incluir su línea
de contexto. SHALL NOT mostrar comandos de un entorno distinto: `ufw` o `ss` en
Windows, comandos de host para un paquete de contenedor, o `ufw`/`systemd`
cuando skad corre dentro de un contenedor.

#### Scenario: Exposición en Windows

- **WHEN** el hallazgo es de exposición y el entorno es Windows
- **THEN** el panel muestra referencias PowerShell o `netsh`
- **AND** no muestra `ss` ni `ufw`

#### Scenario: CVE de un contenedor

- **WHEN** el hallazgo CVE pertenece a un servicio contenedor
- **THEN** el panel muestra pasos sobre la imagen o el contenedor
- **AND** no muestra `apt` ni `pacman` del host

#### Scenario: skad dentro de un contenedor

- **WHEN** la TUI corre dentro de un contenedor y muestra un hallazgo de
  exposición
- **THEN** el panel evita `ufw` y `systemd`
- **AND** indica actuar sobre la imagen o el despliegue

#### Scenario: Sin recomendación

- **WHEN** el tipo de hallazgo no tiene guía para el entorno detectado
- **THEN** el panel lo dice explícitamente
- **AND** no inventa comandos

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

### Requirement: Progreso de carga y fuentes consultadas

Durante la carga inicial o una recarga, la TUI SHALL reflejar la actividad real
del escaneo mediante una frase de Ping y una línea informativa con la fase o
fuente activa, el avance `actual/total` cuando exista y el tiempo transcurrido.
La pantalla de carga SHALL listar las fuentes consultadas con estado textual
(`listo`, `caché`, `consultando`, `sin respuesta`, `omitida`), sin depender solo
del color.

#### Scenario: Búsqueda local

- **WHEN** la carga comienza con el descubrimiento local
- **THEN** Ping muestra una frase que indica que está buscando en la máquina
- **AND** se ve la etapa activa sin inventar fuentes externas

#### Scenario: Consulta a una fuente externa

- **WHEN** comienza una consulta a OSV, Arch, MSRC, KEV, EPSS, CSIRT, CIRCL, NVD o EUVD
- **THEN** Ping muestra que está consultando con los profesionales nombrando la fuente
- **AND** la fuente aparece como `consultando…` en la lista

#### Scenario: Respuesta recibida

- **WHEN** una fuente responde correctamente
- **THEN** Ping muestra que encontró la respuesta de esa fuente y va por la siguiente
- **AND** la fuente pasa a `listo`

#### Scenario: Respuesta en caché

- **WHEN** una fuente se resuelve desde el caché local
- **THEN** Ping indica que ya tenía guardada la respuesta de esa fuente
- **AND** la fuente se muestra como `caché`

#### Scenario: Fuente sin respuesta u omitida

- **WHEN** una fuente falla, expira o se omite
- **THEN** Ping indica que no obtuvo respuesta o que la omitió y sigue con la siguiente
- **AND** la fuente se muestra como `sin respuesta` u `omitida`
- **AND** la carga continúa sin abortar

#### Scenario: Avance de metadatos CVE

- **WHEN** se resuelven metadatos de CVEs en paralelo
- **THEN** la línea informativa muestra `actual/total` de CVEs
- **AND** la frase no salta entre workers en cada respuesta intermedia

#### Scenario: Espera prolongada

- **WHEN** una fuente tarda varios segundos en responder
- **THEN** la línea informativa muestra el tiempo transcurrido de esa espera
- **AND** Ping sigue indicando la fuente que está esperando

#### Scenario: Recarga compacta

- **WHEN** se pulsa `r` y ya hay servicios visibles
- **THEN** la cabecera muestra un resumen compacto del progreso
- **AND** no se reemplazan los paneles por la pantalla de carga

#### Scenario: Sin color

- **WHEN** la TUI corre con `--no-color` o `NO_COLOR=1`
- **THEN** las frases y los estados de las fuentes se distinguen por texto
- **AND** no se usan códigos de color como única señal

### Requirement: Afirmaciones locales y de actualización

La voz SHALL afirmar `Expuesto en este host` como hecho local cuando el producto
tiene un servicio escuchando en ámbito `red` o `todas`, y SHALL afirmar `no`
cuando solo escucha en `loopback`. SHALL afirmar `Actualización disponible`
cuando el hallazgo afecta a la versión instalada y declara versión corregida;
si no declara una, SHALL usar `sin dato`, nunca `no`. Ambas SHALL llevar la
fecha del escaneo como fecha.

#### Scenario: Producto expuesto

- **WHEN** el CVE seleccionado pertenece a un producto que escucha en ámbito `red` o `todas`
- **THEN** `Expuesto en este host` aparece como `hecho local` en estado `sí`

#### Scenario: Producto solo en loopback

- **WHEN** el producto del CVE solo escucha en `loopback`
- **THEN** `Expuesto en este host` aparece en estado `no`

#### Scenario: Con versión corregida

- **WHEN** el CVE afecta a la versión instalada y declara una versión corregida
- **THEN** `Actualización disponible` aparece como `hecho` en estado `sí` con la fecha del escaneo

#### Scenario: Sin versión corregida declarada

- **WHEN** el CVE afecta a la versión instalada pero no declara versión corregida
- **THEN** `Actualización disponible` aparece en estado `sin dato`

### Requirement: Afirmaciones oficiales

La voz SHALL mostrar `En KEV` cuando el CVE figura en el catálogo de CISA,
`Alerta CSIRT` cuando una alerta menciona el CVE y `Referencia del proveedor`
cuando NVD publica una referencia con etiqueta `Vendor Advisory`, evaluada antes
del tope de tres referencias. La alerta CSIRT SHALL nombrarse como alerta
oficial y SHALL NOT afirmar explotación confirmada. `no` SHALL emitirse solo
con la fuente cargada.

#### Scenario: CVE en KEV

- **WHEN** el CVE figura en el catálogo de CISA y la fuente está cargada
- **THEN** `En KEV` aparece como `oficial` en estado `sí` con la fecha de alta y la fecha de la fuente

#### Scenario: CVE fuera de KEV con fuente cargada

- **WHEN** la fuente KEV está cargada y el CVE no figura en ella
- **THEN** `En KEV` aparece en estado `no`

#### Scenario: Alerta CSIRT

- **WHEN** el CSIRT publicó una alerta para el CVE
- **THEN** `Alerta CSIRT` aparece como `oficial` en estado `sí` con código, título, fecha y URL
- **AND** el texto no la presenta como explotación confirmada

#### Scenario: Referencia del proveedor

- **WHEN** NVD publica una referencia con etiqueta `Vendor Advisory` aunque quede fuera de las tres primeras
- **THEN** `Referencia del proveedor` aparece como `oficial` en estado `sí`

#### Scenario: Fuente oficial sin cargar

- **WHEN** la fuente KEV, CSIRT o NVD no está disponible y no tiene caché
- **THEN** su afirmación queda en `sin datos` y no en `no`

### Requirement: Señal y comunidad

La voz SHALL mostrar `EPSS x %` como `señal` cuando hay puntaje y SHALL usar
`sin score` como `sin dato`, no como `0`, cuando la fuente está cargada y falta
el puntaje. `Mencionado en HN` SHALL mostrarse al final como `comunidad` con sus
métricas. La ausencia de menciones SHALL NOT significar ausencia de riesgo.

#### Scenario: EPSS con puntaje

- **WHEN** el CVE tiene puntaje EPSS
- **THEN** la afirmación muestra el porcentaje como `señal` en estado `sí`

#### Scenario: EPSS sin puntaje

- **WHEN** la fuente EPSS está cargada y el CVE no tiene puntaje
- **THEN** la afirmación queda en estado `sin dato` y no en `no`

#### Scenario: Sin menciones en Hacker News

- **WHEN** la búsqueda en Hacker News respondió y no hay historias del CVE
- **THEN** la afirmación aparece en estado `no` como `comunidad`
- **AND** la voz no deduce que el CVE sea seguro o no esté siendo explotado

### Requirement: Fuente, fecha y estado de cada afirmación

Cada afirmación SHALL declarar fuente, fecha y uno de los estados `sí`, `no`,
`sin datos` o `dato antiguo`. `sin datos` SHALL significar fuente no disponible
sin respuesta guardada; `dato antiguo` SHALL significar respuesta guardada
usada fuera de vigencia porque falló la actualización. El estado SHALL provenir
de datos estructurados por fuente y SHALL NOT inferirse del texto de una
advertencia.

#### Scenario: Fuente caída sin caché

- **WHEN** una fuente no responde y no hay respuesta guardada
- **THEN** sus afirmaciones quedan en `sin datos` con la fuente identificada

#### Scenario: Caché vencida usada como respaldo

- **WHEN** una fuente no responde y se reutiliza una respuesta guardada fuera de vigencia
- **THEN** sus afirmaciones quedan en `dato antiguo` con la fecha de la respuesta guardada

#### Scenario: Fuente vigente

- **WHEN** la fuente responde o su caché está vigente
- **THEN** sus afirmaciones quedan en `sí` o `no` según la evidencia, con fuente y fecha

### Requirement: Orden y honestidad de la voz

El panel SHALL ordenar las afirmaciones desde lo más propio hacia lo más
ajeno: hechos locales y oficiales antes que señal y comunidad, con Hacker News
al final. Las afirmaciones SHALL derivarse solo de la evidencia descrita y
SHALL NOT inferir explotación, seguridad ni ausencia de riesgo desde un título,
un puntaje o una ausencia.

#### Scenario: Orden de la voz

- **WHEN** el CVE tiene hechos locales, oficiales, señal y menciones de Hacker News
- **THEN** el panel muestra primero hechos locales y oficiales, luego la señal EPSS y al final Hacker News

#### Scenario: Sin evidencia de explotación

- **WHEN** solo existe una mención comunitaria en Hacker News
- **THEN** la voz no afirma explotación activa ni alerta oficial
- **AND** la mención se presenta como `comunidad`

### Requirement: Aviso de contexto sin riesgo implícito

Cuando no hay menciones en Hacker News o una fuente no está disponible, el
panel SHALL mostrar explícitamente el estado correspondiente y SHALL NOT
presentar la ausencia como prueba de que el hallazgo es seguro.

#### Scenario: Ausencia explícita

- **WHEN** el CVE no tiene menciones y NVD no está disponible
- **THEN** el panel muestra `sin menciones` o `sin datos` según cada fuente
- **AND** no reemplaza la voz por un mensaje de riesgo inexistente

### Requirement: Banner con todos los avisos

La TUI SHALL mostrar todos los warnings del inventario en el banner, uno por
línea y truncado al ancho disponible, ajustando la altura del cuerpo; ningún
warning SHALL quedar oculto por otro.

#### Scenario: Varios warnings visibles a la vez

- **WHEN** el inventario Windows trae un warning de MSRC y otro de revisión SSH incompleta
- **THEN** el banner muestra ambos en líneas distintas
- **AND** el aviso de SSH incompleta es visible en la cabecera

#### Scenario: Banner de un solo warning

- **WHEN** la TUI muestra un único warning de base no disponible
- **THEN** el banner conserva una línea con el aviso
- **AND** el cuerpo usa la altura restante
