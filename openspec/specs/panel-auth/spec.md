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

Todas las rutas del panel salvo `GET|POST /login`, `GET /static/panel.css` y
`GET /static/ping/{archivo}.svg` SHALL exigir una sesión válida. Sin sesión, un
GET/HEAD SHALL responder 303 a `/login?return_to=<ruta>` y un método que muta
estado SHALL responder 303 a `/login` sin ejecutar la acción. La página de login,
el CSS y los SVG de Ping SHALL ser públicos para poder autenticarse y mostrar la
marca.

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

#### Scenario: SVG de Ping públicos

- **WHEN** se pide `GET /static/ping/ping-isotipo.svg` sin cookie
- **THEN** la respuesta es 200 con `Content-Type: image/svg+xml`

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
`Content-Security-Policy: default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`,
`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
`Referrer-Policy: no-referrer`, `Permissions-Policy: interest-cohort=()` y
`Cache-Control: no-store`. La política SHALL funcionar con el panel actual, que
no usa JavaScript ni recursos externos fuera del propio origen.

#### Scenario: Página autenticada

- **WHEN** se pide `GET /` con una sesión válida
- **THEN** la respuesta incluye los seis headers
- **AND** el HTML solo referencia recursos del propio origen (`/static/panel.css`
  y `/static/ping/*.svg`)

#### Scenario: Página de login

- **WHEN** se pide `GET /login`
- **THEN** la respuesta también incluye los headers de seguridad

#### Scenario: Assets SVG de Ping

- **WHEN** se pide `GET /static/ping/ping-alerta.svg`
- **THEN** la respuesta es 200 con `Content-Type: image/svg+xml`
- **AND** incluye los headers de seguridad del panel
