# Proposal: autenticación del panel para deploy

## Why

F3 dejó el panel server-rendered sin auth y atado a loopback. Para sacarlo de
localhost hace falta una barrera de acceso real: hoy cualquiera con acceso al
puerto puede leer la watchlist y sus matches, y disparar syncs. F4 agrega login
con la API key existente, sesión en cookie HttpOnly, CSRF, rate limit y headers
de seguridad, sin inventar un sistema de cuentas.

## What Changes

- `PANEL_ENABLED=true` SHALL exigir `API_KEY` no vacía: sin credencial el
  servidor no arranca, porque el panel no puede quedar abierto.
- `GET /login` sirve un formulario server-rendered; `POST /login` valida la API
  key con comparación en tiempo constante y crea una sesión en memoria.
- La sesión viaja en una cookie `panel_session` HttpOnly, SameSite=Strict,
  `Path=/` y `Secure` configurable con `PANEL_COOKIE_SECURE` para deploy detrás
  de TLS.
- Todas las rutas del panel salvo `/login` y `/static/panel.css` exigen sesión.
  Sin sesión, un GET redirige 303 a `/login?return_to=...` y un POST responde
  303 al login sin ejecutar la acción.
- Todo método que muta estado exige un token CSRF ligado a la sesión; sin token
  o con token ajeno responde 403. Los formularios de alta, baja, sync y logout
  incluyen el token.
- `POST /logout` invalida la sesión y borra la cookie.
- Rate limit por IP: intentos de login (5 por minuto) y requests al panel
  (120 por minuto), con `429` y `Retry-After`.
- Headers de seguridad en todas las respuestas del panel: CSP sin JS, `nosniff`,
  `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` y `Cache-Control:
  no-store`.
- Se elimina la exigencia de bind loopback cuando hay auth; el deploy expuesto
  SHALL usar TLS (directo o reverse proxy) y `PANEL_COOKIE_SECURE=true`. La
  sesión es en memoria: reiniciar el proceso cierra las sesiones y no hay
  soporte multi-instancia.

## Capabilities

### New Capabilities

- `panel-auth`: login con API key, ciclo de vida de la sesión, CSRF, rate limit
  y headers de seguridad del panel.

### Modified Capabilities

- `runtime-config`: `PANEL_ENABLED=true` exige `API_KEY` y valida
  `PANEL_COOKIE_SECURE`; deja de exigir bind loopback.
- `local-panel`: las rutas del panel pasan a requerir sesión; la página
  principal y los formularios incluyen el token CSRF y el logout.

## Impact

- Código: `internal/handlers/panel_auth.go` (nuevo), `internal/handlers/panel.go`
  (token CSRF en vistas), templates y CSS, `cmd/server/main.go` (rutas y
  middleware), `internal/config` (variable nueva y validación).
- Contrato: rutas nuevas `GET|POST /login` y `POST /logout`; el resto del panel
  deja de responder sin sesión. `/api/*` y `/health` no cambian.
- Base de datos: sin migración; las sesiones viven en memoria.
- Dependencias: ninguna nueva; se usa `crypto/rand`, `crypto/subtle` y la
  biblioteca estándar.

## Fuera de alcance

- Multiusuario, roles, registro, recuperación de contraseña y OAuth.
- Persistencia de sesiones o soporte multi-instancia.
- TLS automático, Dockerfile, backup de Supabase y métricas (siguen en F4 de
  `ROADMAP.md`, no en este change).
- Cambios al contrato de `/api/*`, a la TUI o a los datos de watchlist.
- Notificaciones y alertas (F5).
