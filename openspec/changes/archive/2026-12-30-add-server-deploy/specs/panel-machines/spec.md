# Spec Delta

## MODIFIED Requirements

### Requirement: Errores, navegación y accesibilidad de máquinas

Las vistas de máquinas SHALL seguir la protección de sesión del panel, la CSP
estricta de solo recursos propios y sin estilos inline, y `DESIGN.md`. La
cabecera SHALL ofrecer navegación a `Panel` y `Máquinas` con `aria-current` en
la sección activa; los errores de store SHALL responder 500 con banner
`role="alert"` y detalle técnico expandible solo con bind loopback (T13), y las
tablas SHALL tener `caption` accesible y `th scope`.

#### Scenario: Rutas de máquinas sin sesión

- **WHEN** se pide `GET /maquinas` o `GET /maquinas/ci-web-01` sin cookie
- **THEN** cada respuesta es 303 a `/login` con `return_to`
- **AND** no se consulta el store

#### Scenario: Error de base de datos en máquinas

- **WHEN** el store falla al cargar el listado o el detalle de una máquina
- **THEN** la respuesta es 500 con un banner en español con `role="alert"`
- **AND** con `SERVER_BIND` loopback el detalle técnico queda dentro de un
  elemento expandible
- **AND** con `SERVER_BIND` público el HTML no contiene el detalle crudo

#### Scenario: Estructura accesible sin JavaScript

- **WHEN** se pide `GET /maquinas/ci-web-01` con sesión válida
- **THEN** la página tiene un único `h1`, tablas con `caption` y `th scope`, y enlace de vuelta a `/maquinas`
- **AND** no contiene scripts inline ni atributos `style` inline
- **AND** solo admite como script externo `/static/panel-live.js`
- **AND** `Máquinas` es la sección activa en la cabecera
