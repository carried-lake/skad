# inventory-tui Specification

## Purpose

Presenta el inventario local y sus CVEs en una interfaz de terminal navegable,
con detalle verificable, estados de degradación explícitos y una estética
consistente que no pierde información al cambiar de tamaño o desactivar color.

## Requirements

### Requirement: Layout de inventario

La TUI SHALL mostrar una cabecera con hostname, totales de servicios, CVEs
revisadas, CVEs que afectan y snapshot; un panel de servicios; un panel de
detalle; y un footer con atajos.

#### Scenario: Cabecera con totales

- **WHEN** la TUI carga el inventario de la demo
- **THEN** la cabecera muestra `16/39 relevantes`, `0 afectan`, `831 revisadas` y el snapshot `2026-12-03`

#### Scenario: Panel de servicios y detalle

- **WHEN** hay al menos un servicio visible
- **THEN** el panel izquierdo lista nombre, versión corta, `afectan/revisadas` e ícono
- **AND** el panel derecho muestra tipo, unidad o imagen, versión completa, producto, puertos y estado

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

El detalle SHALL listar hasta 15 CVEs recientes del producto con severidad,
identificador, versión corregida y resumen; el popup SHALL mostrar la
descripción completa y permitir desplazarla.

#### Scenario: Detalle de un producto con CVEs

- **WHEN** se selecciona `apache2`
- **THEN** el detalle muestra `0 afectan / 261 revisadas` y las CVEs con su versión corregida

#### Scenario: Descripción larga en el popup

- **WHEN** la descripción de una CVE no cabe en el popup
- **THEN** el texto se envuelve y `j`/`k` o `pgup`/`pgdown` permiten recorrerlo completo
- **AND** `esc` cierra el popup y reinicia el desplazamiento

#### Scenario: Ayuda

- **WHEN** se pulsa `?`
- **THEN** se abre un modal con las teclas y la aclaración de que `0/N` no significa que el servicio sea seguro

### Requirement: Estados de degradación

La TUI SHALL representar explícitamente la carga, la falta de base de datos, el
servicio sin mapping, el producto sin catálogo, la ausencia de CVEs, el filtro
sin resultados y la terminal demasiado pequeña.

#### Scenario: Base de datos caída

- **WHEN** `DATABASE_URL` apunta a un puerto cerrado
- **THEN** la TUI conserva el inventario y muestra un banner de una línea con el aviso de base no disponible

#### Scenario: Servicio sin mapping

- **WHEN** el servicio seleccionado no pertenece al mapping curado
- **THEN** el detalle muestra `sin mapeo` y `—` en el estado, sin conteos inventados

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

La TUI y el comando `inventory --json` SHALL mostrar el mismo inventario,
totales y snapshot. En modo TUI los logs SHALL escribirse en un archivo y no
contaminar stdout.

#### Scenario: TUI y JSON coinciden

- **WHEN** se comparan `tui --fixtures` e `inventory --fixtures --json`
- **THEN** ambos muestran `16/39 relevantes`, `0 afectan`, `831 revisadas`, `apache2 0/261` y el contenedor sin catálogo como `—`

#### Scenario: Logs fuera de stdout

- **WHEN** se arranca la TUI con `--fixtures`
- **THEN** stdout no recibe logs y `logs/tui.log` registra la preparación y la finalización
