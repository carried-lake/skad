# Spec Delta

## MODIFIED Requirements

### Requirement: Layout de inventario

La TUI SHALL mostrar una cabecera con hostname, cantidad de hallazgos en
"Actuar ahora" y "Revisar después", la fecha de cada fuente y la
familia/backend de paquetes usados (`debian/dpkg`, `arch/pacman`,
`windows/registry` o sus variantes de fixtures); una barra de pestañas con
Prioridad, Inventario, Cambios, Tecnologías y Agente, con la pestaña activa
resaltada y la marca `en trabajo` en Agente; una vista principal con dos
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

## ADDED Requirements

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
