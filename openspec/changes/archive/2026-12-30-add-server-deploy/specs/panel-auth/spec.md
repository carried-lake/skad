# Spec Delta

## ADDED Requirements

### Requirement: Detalle técnico solo con bind loopback

El panel SHALL renderizar el detalle técnico de errores (`ErrorDetail`) solo
cuando `SERVER_BIND` sea una dirección loopback (`127.0.0.0/8`, `::1` o
`localhost`). Con cualquier otro bind, incluido vacío (todas las interfaces),
ninguna vista del panel SHALL incluir el detalle crudo en el HTML; el mensaje
en español y el código HTTP de error se conservan y el detalle SHALL quedar
registrado en el log del servidor.

#### Scenario: Bind loopback muestra detalle

- **WHEN** `SERVER_BIND=127.0.0.1` o `::1` y el store falla en `GET /`
- **THEN** la respuesta es 500 con el detalle técnico dentro de `<details>`
- **AND** el log del servidor no se usa como único registro

#### Scenario: Bind vacío oculta detalle

- **WHEN** `SERVER_BIND` está vacío y el store falla en `GET /`
- **THEN** la respuesta es 500 con el mensaje en español
- **AND** el HTML no contiene el texto crudo del error ni `<details>`

#### Scenario: Bind público oculta detalle en otras vistas

- **WHEN** `SERVER_BIND=0.0.0.0` y falla la sync, el detalle de CVE, la baja o
  una vista de máquina
- **THEN** el HTML no contiene `ErrorDetail` ni el error crudo
- **AND** el código HTTP de error se conserva

#### Scenario: Detalle registrado en el log

- **WHEN** el panel oculta el detalle técnico por bind público
- **THEN** el servidor registra el error original con `slog` para diagnóstico
- **AND** el log no incluye `API_KEY` ni cookies
