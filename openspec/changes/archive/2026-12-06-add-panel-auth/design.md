# Design: autenticación del panel para deploy

## Contexto

El panel de F3 es server-rendered, sin JavaScript y sin sesiones. La API ya usa
una `API_KEY` compartida por header Bearer. F4 necesita una barrera de acceso
real sin construir cuentas, roles ni un proveedor de identidad. La opción más
simple que mantiene el panel autocontenido es reutilizar `API_KEY` como secreto
único de login y emitir una cookie de sesión.

## Decisiones

### 1. Credencial: `API_KEY` existente

- `PANEL_ENABLED=true` exige `API_KEY` no vacía; sin ella el arranque falla con
  un mensaje que nombra ambas variables.
- El login compara la clave con `crypto/subtle.ConstantTimeCompare`.
- No se agrega `PANEL_PASSWORD`: un secreto menos que rotar y documentar. La
  misma clave sigue autenticando `/api/*` por Bearer.
- El valor nunca se escribe en logs ni se vuelve a mostrar en el HTML.

### 2. Sesión en memoria

- Token de 32 bytes de `crypto/rand`, codificado en base64 URL.
- `map[token]sesion{csrf, expira}` protegido por `sync.Mutex`.
- TTL fijo de 12 h; al autenticar y al validar se purgan las vencidas.
- Cookie `panel_session`: `HttpOnly`, `SameSite=Strict`, `Path=/`, `Secure`
  según `PANEL_COOKIE_SECURE` (default `false` para loopback HTTP) y `MaxAge`
  igual al TTL.
- Reiniciar el proceso invalida todas las sesiones. Es aceptable para un panel
  local/single-instance; documentado como límite.

### 3. CSRF ligado a la sesión

- Cada sesión tiene un token CSRF independiente de 32 bytes.
- Todo método distinto de GET/HEAD/OPTIONS exige el campo `csrf_token` igual al
  token de la sesión, comparado en tiempo constante.
- Un token ausente, inválido o de otra sesión responde 403 y no ejecuta el
  handler.
- Los formularios de alta, baja, sync y logout incluyen el token como hidden.
- La cookie `SameSite=Strict` es defensa adicional, no el único control.

### 4. Protección de rutas

`PanelAuth.Protect` envuelve cada handler del panel:

1. Agrega los headers de seguridad.
2. Si no hay cookie válida:
   - GET/HEAD → 303 a `/login?return_to=<ruta relativa>`.
   - Otro método → 303 a `/login` sin ejecutar la acción.
3. Si es método unsafe, valida el CSRF antes de llamar al handler.
4. Inyecta la sesión en el contexto para que las vistas obtengan el token.

`/login` y `/static/panel.css` quedan públicos: el formulario y su hoja de
estilos deben cargar antes de autenticar. El CSS no contiene datos.

### 5. Rate limit

Dos ventanas fijas por IP, con reloj inyectable para tests:

- Login: 5 POST por minuto. Excedido → 429 con `Retry-After`.
- Panel completo: 120 requests por minuto, aplicado antes de la auth para
  frenar también intentos no autenticados.
- Las entradas vencidas se purgan al consultar; no hay goroutine de limpieza.
- La IP sale de `RemoteAddr`. Detrás de un reverse proxy todos los clientes
  comparten IP salvo que el proxy reescriba el origen; se documenta. No se
  confía en `X-Forwarded-For` por defecto para no permitir spoofing.

### 6. Headers

En todas las respuestas del panel:

```text
Content-Security-Policy: default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Referrer-Policy: no-referrer
Cache-Control: no-store
Permissions-Policy: interest-cohort=()
```

No se envía HSTS desde la aplicación: el TLS lo termina el proxy o el operador.
El panel no usa JavaScript ni recursos externos, así que la CSP no necesita
excepciones.

### 7. Configuración y bind

- `PANEL_COOKIE_SECURE` es un booleano estricto, default `false`.
- Con auth obligatoria, `SERVER_BIND` puede ser público. Se retira la
  restricción de loopback de F3; el riesgo se traslada a la credencial y al
  TLS del deploy.
- El README indica: exponer solo detrás de TLS, activar
  `PANEL_COOKIE_SECURE=true`, rotar `API_KEY` si se filtra y no publicar el
  puerto sin proxy.

## Flujo de login

```text
GET /            -> sin cookie -> 303 /login?return_to=/
GET /login       -> 200 formulario
POST /login      -> clave correcta -> 303 return_to + Set-Cookie
                 -> clave incorrecta -> 401 formulario con error
GET /            -> cookie válida -> 200 panel con CSRF
POST /watchlist  -> cookie + CSRF válidos -> alta -> 303
POST /watchlist  -> cookie sin CSRF -> 403
POST /logout     -> cookie + CSRF -> borra sesión -> 303 /login
```

## Alternativas descartadas

- **Basic auth en la aplicación:** simple, pero obliga a reenviar la clave en
  cada request, no tiene logout real y complica el rate limit por intento. La
  cookie HttpOnly es la opción que el propio TODO nombra.
- **Reverse proxy con basic auth solamente:** válida para deploy, pero deja el
  binario inseguro si alguien lo expone sin proxy y no se puede probar en el
  repo. Se documenta como alternativa, no como implementación.
- **Persistir sesiones en Postgres:** más piezas y migración para un panel
  single-instance; se puede agregar cuando exista más de una réplica.
- **JWT firmado sin estado:** no permite logout ni revocación inmediata sin una
  lista negra; el mapa en memoria es más simple y cumple el alcance.

## Riesgos y mitigaciones

| Riesgo | Mitigación |
| --- | --- |
| Fuerza bruta contra el login | 5 intentos/min por IP + clave larga recomendada (`openssl rand -hex 32`) |
| Robo de cookie | HttpOnly, SameSite=Strict, Secure en TLS, TTL 12 h |
| CSRF | token por sesión en todos los POST + SameSite |
| Credencial filtrada | rotar `API_KEY`, reiniciar invalida sesiones |
| Panel expuesto sin TLS | README y `.env.example` exigen proxy TLS y `PANEL_COOKIE_SECURE=true` |
| Rate limit detrás de proxy | documentar que todos comparten IP; el límite sigue protegiendo el login |
| CSRF en login | no hay estado autenticado que proteger; el formulario solo recibe la clave y no ejecuta acciones |

## Pruebas

- Config: `PANEL_ENABLED=true` sin `API_KEY` falla; bind público con auth pasa;
  `PANEL_COOKIE_SECURE` inválido falla.
- Auth: login correcto/incorrecto, cookie HttpOnly/SameSite/Secure, expiración,
  logout, CSRF ausente/ajeno, rate limit de login y de panel, headers.
- Rutas: sin cookie, todo el panel redirige a login; `/login` y CSS responden.
- Vistas: el HTML autenticado incluye `csrf_token` en todos los formularios y el
  botón de logout; el login tiene label y `autocomplete`.
