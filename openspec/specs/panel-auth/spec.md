# panel-auth Specification

## Purpose
Barrera de acceso del panel server-rendered: login con la API key compartida,
sesión en cookie HttpOnly, CSRF por formulario, rate limit por IP y headers de
seguridad, para que el panel pueda salir de loopback sin quedar abierto.

## Requirements

### Requirement: Login con API key

`GET /login` SHALL mostrar un formulario server-rendered con un campo de clave,
label visible y `autocomplete="current-password"`. `POST /login` SHALL comparar
la clave recibida con `API_KEY` en tiempo constante. Con la clave correcta SHALL
crear una sesión, emitir la cookie y responder 303 a `return_to` (ruta relativa
validada, `/` si falta). Con la clave incorrecta SHALL responder 401 con un
mensaje genérico, sin crear sesión y sin revelar la clave esperada.

#### Scenario: Login correcto

- **WHEN** se envía `POST /login` con la API key configurada y
  `return_to=/?severidad=HIGH`
- **THEN** la respuesta es 303 a `/?severidad=HIGH`
- **AND** `Set-Cookie` define `panel_session` con `HttpOnly`, `SameSite=Strict`
  y `Path=/`
- **AND** la cookie permite acceder a `GET /`

#### Scenario: Login incorrecto

- **WHEN** se envía `POST /login` con una clave distinta de `API_KEY`
- **THEN** la respuesta es 401 con el formulario y un error genérico
- **AND** no se emite `Set-Cookie` de sesión

#### Scenario: `return_to` externo

- **WHEN** `POST /login` recibe `return_to=https://evil.test/`
- **THEN** la redirección es a `/`
- **AND** no se produce un open redirect

### Requirement: Sesión con expiración

La sesión SHALL vivir en memoria del servidor con un token aleatorio de al menos
32 bytes y una expiración de 12 horas. Una cookie ausente, desconocida o vencida
SHALL considerarse no autenticada. El logout o un reinicio del proceso SHALL
invalidar las sesiones.

#### Scenario: Sesión vencida

- **WHEN** una cookie apunta a una sesión cuya expiración ya pasó
- **THEN** el panel la trata como no autenticada
- **AND** redirige a `/login`

#### Scenario: Logout

- **WHEN** se envía `POST /logout` con una sesión y su CSRF válidos
- **THEN** la respuesta es 303 a `/login`
- **AND** la cookie deja de servir para acceder al panel
- **AND** la cookie se borra en el cliente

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

### Requirement: Protección CSRF

Todo método distinto de GET, HEAD y OPTIONS SHALL exigir el campo `csrf_token`
igual al token ligado a la sesión, comparado en tiempo constante. Un token
ausente, inválido o perteneciente a otra sesión SHALL responder 403 y no
ejecutar el handler. Los formularios de alta, baja, sync y logout SHALL incluir
el token como campo oculto.

#### Scenario: POST sin CSRF

- **WHEN** se envía `POST /watchlist` con cookie válida y sin `csrf_token`
- **THEN** la respuesta es 403
- **AND** no se crea el ítem

#### Scenario: CSRF de otra sesión

- **WHEN** se envía un `csrf_token` de otra sesión
- **THEN** la respuesta es 403

#### Scenario: Formularios con token

- **WHEN** se renderiza el panel autenticado
- **THEN** los formularios de alta, sync y logout incluyen
  `name="csrf_token"` con el token de la sesión

### Requirement: Rate limit por IP

El login SHALL aceptar como máximo 5 intentos por minuto por IP y el panel como
máximo 120 requests por minuto por IP. Al excederse SHALL responder 429 con
`Retry-After` y no ejecutar la acción. Las ventanas SHALL usar un reloj
inyectable para poder probarse. La IP SHALL obtenerse de `RemoteAddr`;
`X-Forwarded-For` SHALL NOT usarse sin una allowlist explícita. Detrás de un
proxy que no reescribe el origen, todos los clientes comparten la IP del proxy.

#### Scenario: Fuerza bruta al login

- **WHEN** la misma IP envía 6 `POST /login` en un minuto
- **THEN** el sexto responde 429 con `Retry-After`
- **AND** no se evalúa la clave

#### Scenario: Límite general del panel

- **WHEN** la misma IP supera 120 requests al panel en un minuto
- **THEN** la respuesta es 429
- **AND** el resto del panel sigue disponible para otras IP

#### Scenario: IP detrás de un proxy

- **WHEN** el panel recibe requests a través de un reverse proxy que no
  reescribe el origen
- **THEN** el rate limit cuenta la IP de `RemoteAddr`, que es la del proxy
- **AND** no confía en `X-Forwarded-For`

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
