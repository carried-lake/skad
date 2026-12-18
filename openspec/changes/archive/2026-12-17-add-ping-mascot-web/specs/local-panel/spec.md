# Spec Delta

## ADDED Requirements

### Requirement: Identidad de Ping en cabecera y login

El panel SHALL mostrar `ping-isotipo.svg` como marca visual en la cabecera de
todas las vistas y, en tamaño destacado, en `GET /login`. La imagen SHALL ser
un `<img>` con texto alternativo y dimensiones reservadas, sin estilos inline
ni JavaScript.

#### Scenario: Isotipo en la cabecera del panel

- **WHEN** se pide `GET /` con sesión válida
- **THEN** la cabecera muestra el isotipo de Ping junto al texto del panel
- **AND** la imagen usa `/static/ping/ping-isotipo.svg` y tiene `alt`

#### Scenario: Isotipo en el login

- **WHEN** se pide `GET /login` sin sesión
- **THEN** la página muestra el isotipo de Ping en tamaño destacado
- **AND** el formulario de clave sigue visible y accesible

### Requirement: Ánimo de Ping en el resumen del panel

El resumen de `GET /` SHALL mostrar la imagen de Ping correspondiente a los
totales: `ping-alerta.svg` con CVEs críticas o altas, `ping-tranquilo.svg` con
CVEs solo medias, bajas o sin severidad, y `ping-al-dia.svg` con total cero. Si
los totales no están disponibles por error, SHALL omitir la imagen de ánimo.

#### Scenario: Hay CVEs críticas o altas

- **WHEN** el resumen tiene al menos una CVE crítica o alta
- **THEN** se muestra `ping-alerta.svg` con texto alternativo de alerta

#### Scenario: Hay CVEs sin críticas ni altas

- **WHEN** el resumen tiene CVEs pero ninguna crítica ni alta
- **THEN** se muestra `ping-tranquilo.svg` con texto alternativo tranquilo

#### Scenario: No hay CVEs que afecten el stack

- **WHEN** el total de CVEs del resumen es cero
- **THEN** se muestra `ping-al-dia.svg` con texto alternativo al día

#### Scenario: Totales con error

- **WHEN** el store falla y el panel muestra el error de base
- **THEN** no se renderiza ninguna imagen de ánimo de Ping
