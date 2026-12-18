# Spec Delta

## ADDED Requirements

### Requirement: Navegación a la vista de máquinas

La cabecera del panel autenticado SHALL incluir enlaces a `Panel` (`/`) y
`Máquinas` (`/maquinas`), con `aria-current` en la sección activa. El bloque
«Escaneos» de `GET /` SHALL enlazar cada host a `/maquinas/{host}` conservando
su frescura, conteos y fuentes; si no hay escaneos, SHALL conservar el mensaje
`Sin escaneos`.

#### Scenario: Cabecera con secciones

- **WHEN** se pide `GET /` con sesión válida
- **THEN** la cabecera incluye un enlace a `/maquinas`
- **AND** `Panel` está marcado como sección activa y `Máquinas` no

#### Scenario: Sección de máquinas activa

- **WHEN** se pide `GET /maquinas` con sesión válida
- **THEN** la cabecera marca `Máquinas` como sección activa

#### Scenario: Host del bloque Escaneos enlaza al detalle

- **WHEN** `GET /` muestra el último escaneo de `ci-web-01`
- **THEN** el host enlaza a `/maquinas/ci-web-01`
- **AND** se conservan el texto de frescura, los conteos mapeados/sin mapear y las fuentes

#### Scenario: Sin escaneos

- **WHEN** no hay escaneos aceptados
- **THEN** el bloque «Escaneos» sigue mostrando `Sin escaneos`
- **AND** no aparece ningún enlace a `/maquinas/{host}`
