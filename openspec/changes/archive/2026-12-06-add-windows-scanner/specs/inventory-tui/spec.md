# Spec Delta: inventory-tui

## MODIFIED Requirements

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

### Requirement: Detalle de CVEs

El detalle SHALL mostrar por separado lo que dice cada fuente (distro,
trivy-db, MSRC, NVD, KEV, EPSS y CSIRT), la versión instalada, la versión que
corrige y el ámbito de escucha del servicio; el popup SHALL mostrar la
descripción completa y permitir desplazarla.

#### Scenario: Detalle de un producto con CVEs

- **WHEN** se selecciona `apache2`
- **THEN** el detalle muestra sus CVEs detectadas con severidad, versión que corrige y la fecha de la base

#### Scenario: Detalle de un CVE con varias fuentes

- **WHEN** se selecciona un CVE presente en KEV con EPSS conocido
- **THEN** el detalle muestra la severidad de cada fuente, la fecha de alta en KEV, el EPSS y la versión que corrige

#### Scenario: Detalle de una CVE de Windows

- **WHEN** se selecciona una CVE detectada por MSRC
- **THEN** el detalle muestra la severidad de `msrc`, el KB o build que corrige y la fecha del caché MSRC

#### Scenario: Detalle de un CVE alertado en Chile

- **WHEN** se selecciona un CVE que aparece en una alerta del CSIRT
- **THEN** el detalle muestra el código, la fecha y el título de la alerta
- **AND** el popup muestra la misma marca y la URL de la alerta

#### Scenario: Detalle sin fuente CSIRT

- **WHEN** las alertas del CSIRT no se cargaron
- **THEN** el detalle dice "sin datos" y no presenta la CVE como no alertada

#### Scenario: Detalle de un hallazgo de exposición

- **WHEN** se selecciona un hallazgo de Telnet o de SSH sin uso
- **THEN** el detalle muestra la evidencia y la fuente usada (por ejemplo, `wtmp` o `security-log-4624`)

#### Scenario: Descripción larga en el popup

- **WHEN** la descripción de una CVE no cabe en el popup
- **THEN** el texto se envuelve y `j`/`k` o `pgup`/`pgdown` permiten recorrerlo completo
- **AND** `esc` cierra el popup y reinicia el desplazamiento

#### Scenario: Ayuda

- **WHEN** se pulsa `?`
- **THEN** se abre un modal con las teclas y la aclaración de que `0/N` no significa que el servicio sea seguro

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
