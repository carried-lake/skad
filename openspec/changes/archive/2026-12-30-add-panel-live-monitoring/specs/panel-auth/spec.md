# Spec Delta

## MODIFIED Requirements

### Requirement: Rutas del panel protegidas

Todas las rutas del panel salvo `GET|POST /login`, `GET /static/panel.css`,
`GET /static/panel-live.js` y `GET /static/ping/{archivo}.svg` SHALL exigir
una sesión válida. Sin sesión, un GET/HEAD SHALL responder 303 a
`/login?return_to=<ruta>` y un método que muta estado SHALL responder 303 a
`/login`, salvo `GET /panel/events` que SHALL responder 401. Sin sesión no se
ejecuta la acción ni se consulta el store.

#### Scenario: Acceso sin credencial

- **WHEN** se pide `GET /`, `GET /cves/CVE-2026-1` o `GET /watchlist/{id}/delete`
  sin cookie
- **THEN** cada respuesta es 303 a `/login` con `return_to`
- **AND** no se consulta el store ni se muestra contenido del panel

#### Scenario: POST sin credencial

- **WHEN** se envía `POST /watchlist`, `POST /panel/sync` o
  `POST /watchlist/{id}/delete` sin cookie
- **THEN** la respuesta es 303 a `/login`
- **AND** la watchlist y el sync no se modifican

#### Scenario: Login y CSS públicos

- **WHEN** se pide `GET /login` o `GET /static/panel.css` sin cookie
- **THEN** la respuesta es 200

#### Scenario: Script de refresco público

- **WHEN** se pide `GET /static/panel-live.js` sin cookie
- **THEN** la respuesta es 200 con `Content-Type: text/javascript; charset=utf-8`
- **AND** el contenido no incluye secretos ni datos del servidor

#### Scenario: SVG de Ping públicos

- **WHEN** se pide `GET /static/ping/ping-isotipo.svg` sin cookie
- **THEN** la respuesta es 200 con `Content-Type: image/svg+xml`

#### Scenario: SSE sin sesión responde 401

- **WHEN** se pide `GET /panel/events` sin cookie o con sesión vencida
- **THEN** la respuesta es 401
- **AND** no responde 303 ni abre un stream

### Requirement: Headers de seguridad

Todas las respuestas del panel SHALL incluir
`Content-Security-Policy: default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`,
`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
`Referrer-Policy: no-referrer`, `Permissions-Policy: interest-cohort=()` y
`Cache-Control: no-store`. La política SHALL funcionar con el panel actual, que
solo usa un script propio, su stream del mismo origen y recursos locales.

#### Scenario: Página autenticada

- **WHEN** se pide `GET /` con una sesión válida
- **THEN** la respuesta incluye los seis headers
- **AND** el HTML solo referencia recursos del propio origen (`/static/panel.css`,
  `/static/panel-live.js` y `/static/ping/*.svg`)

#### Scenario: Página de login

- **WHEN** se pide `GET /login`
- **THEN** la respuesta también incluye los headers de seguridad

#### Scenario: Assets SVG de Ping

- **WHEN** se pide `GET /static/ping/ping-alerta.svg`
- **THEN** la respuesta es 200 con `Content-Type: image/svg+xml`
- **AND** incluye los headers de seguridad del panel

#### Scenario: Script propio permitido

- **WHEN** se pide `GET /` con sesión válida
- **THEN** la CSP incluye `script-src 'self'` y `connect-src 'self'`
- **AND** no permite scripts inline ni orígenes externos
