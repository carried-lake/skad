# Spec Delta: inventory-tui

## MODIFIED Requirements

### Requirement: Layout de inventario

La TUI SHALL mostrar una cabecera con hostname, cantidad de hallazgos en
"Actuar ahora" y "Revisar después", la fecha de cada fuente y la
familia/backend de paquetes usados (`debian/dpkg`, `arch/pacman` o
`fixtures/debian`); una vista principal con dos listas, **Actuar ahora** y
**Revisar después**; un panel de detalle; y un footer con atajos. La vista de
inventario por servicio SHALL seguir disponible con un atajo.

#### Scenario: Cabecera con totales

- **WHEN** la TUI carga un escaneo
- **THEN** la cabecera muestra cuántos hallazgos hay en cada lista, la fecha de la base de Trivy, KEV, EPSS y CSIRT, y la familia/backend de paquetes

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
