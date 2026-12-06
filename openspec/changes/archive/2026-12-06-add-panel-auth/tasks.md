# Tasks: autenticación del panel para deploy

## 1. Configuración

- [x] 1.1 Escribir `TestLoadPanelExigeAPIKey`, `TestLoadPanelAceptaBindPublico`
  y `TestLoadPanelCookieSecureInvalido` (rojo). Verificación:
  `go test ./internal/config -run 'TestLoadPanel'`.
- [x] 1.2 Agregar `PanelCookieSecure` a `Config` con `getEnvBool` estricto;
  exigir `API_KEY` cuando `PANEL_ENABLED=true`; retirar la restricción de bind
  loopback y el helper `esLoopback` si queda sin uso. Verificación:
  `go test ./internal/config`.
- [x] 1.3 Documentar `PANEL_COOKIE_SECURE` en `.env.example` y actualizar el
  comentario de `PANEL_ENABLED`/`API_KEY`. Verificación: los defaults coinciden
  con `Config`.

## 2. Núcleo de autenticación

- [x] 2.1 Escribir `TestPanelLoginCreaSesionYRedirige`,
  `TestPanelLoginRechazaClaveIncorrecta`, `TestPanelLoginReturnToSeguro`,
  `TestPanelSesionVencida` y `TestPanelLogout` (rojo). Verificación:
  `go test ./internal/handlers -run 'TestPanelLogin|TestPanelSesion|TestPanelLogout'`.
- [x] 2.2 Implementar `internal/handlers/panel_auth.go`: token de sesión con
  `crypto/rand`, mapa con expiración de 12 h, cookie HttpOnly/SameSite=Strict/
  Secure configurable, comparación de clave con `subtle`, login y logout.
  Verificación: los tests anteriores.
- [x] 2.3 Escribir `TestPanelProtegeRutasSinSesion`,
  `TestPanelProtegeCSRF`, `TestPanelCSRFAjeno` y
  `TestPanelSesionInyectaCSRFEnVistas` (rojo). Verificación:
  `go test ./internal/handlers -run 'TestPanelProtege|TestPanelCSRF'`.
- [x] 2.4 Implementar `Protect`: redirección 303 a login sin sesión, 403 por
  CSRF inválido y sesión en el contexto; helper `csrfDe` para las vistas.
  Verificación: los tests anteriores.

## 3. Rate limit y headers

- [x] 3.1 Escribir `TestPanelLoginRateLimit`,
  `TestPanelRateLimitGeneral` y `TestPanelHeadersDeSeguridad` (rojo).
  Verificación:
  `go test ./internal/handlers -run 'TestPanelLoginRateLimit|TestPanelRateLimitGeneral|TestPanelHeaders'`.
- [x] 3.2 Implementar ventanas fijas por IP con reloj inyectable (5/min login,
  120/min panel), `429` con `Retry-After`, y los seis headers de seguridad.
  Verificación: los tests anteriores.

## 4. Vistas y rutas

- [x] 4.1 Agregar `login.html`, campo `CSRF` a las vistas y tokens ocultos en
  los formularios de panel, baja y logout; escribir
  `TestPanelHomeIncluyeCSRF` y `TestPanelLoginAccesible` (rojo). Verificación:
  `go test ./internal/handlers -run 'TestPanelHomeIncluyeCSRF|TestPanelLoginAccesible'`.
- [x] 4.2 Cablear `registrarPanel` en `cmd/server`: `GET|POST /login`,
  `POST /logout`, panel envuelto en `Protect` y CSS con headers. Actualizar
  `TestPanelActivoMontaRutas` y agregar `TestPanelRutasRequierenCredencial`
  (rojo → verde). Verificación: `go test ./cmd/server -run TestPanel`.

## 5. Documentación y verificación

- [x] 5.1 Actualizar `README.md`: login con `API_KEY`, cookie, CSRF, logout,
  rate limits, headers, sesión en memoria y requisitos de deploy (TLS +
  `PANEL_COOKIE_SECURE=true`). Verificación: seguir la sección con el binario y
  obtener 303 a `/login` sin cookie, 200 con login y 403 sin CSRF.
- [x] 5.2 Actualizar `TODO.md` y `ROADMAP.md` con F4 cerrado y su evidencia.
- [x] 5.3 Verificación final: `go test ./... -race -count=1`, `go vet ./...`,
  `go build ./cmd/...`, `gofmt -l cmd internal` y
  `openspec validate add-panel-auth --strict`.
- [x] 5.4 Archivar el change con `openspec archive add-panel-auth` y comprobar
  que las specs principales quedan actualizadas.
