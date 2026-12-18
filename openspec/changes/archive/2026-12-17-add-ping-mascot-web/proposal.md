# Proposal: Usar los SVG de Ping en el panel web

## Why

Los cinco SVG de la mascota Ping ya viven en `docs/brand/` como activos de
marca, pero ningún binario los usa: la TUI mantiene su dibujo ASCII y el panel
web no muestra la identidad de Ping. La petición es usar los SVG reales dentro
de la web y, si es posible, en la TUI; la web es server-rendered y puede
servirlos sin JavaScript, mientras que una terminal no puede renderizar SVG de
forma portable.

## What Changes

- Incrustar en el binario del servidor los cinco SVG de Ping
  (`ping-isotipo.svg`, `ping-al-dia.svg`, `ping-tranquilo.svg`,
  `ping-alerta.svg` y `ping-escaneando.svg`) como assets estáticos públicos en
  `GET /static/ping/{archivo}.svg`, con copias en `internal/handlers/static/ping/`
  sincronizadas con `docs/brand/` y verificadas por test.
- Permitir imágenes del propio origen en la CSP (`img-src 'self'`) manteniendo
  el panel sin JavaScript ni recursos externos.
- Mostrar el isotipo de Ping en la marca de la cabecera de todas las vistas del
  panel y, en tamaño destacado, en `GET /login`.
- Mostrar a Ping con estado en el resumen del panel principal según los totales:
  `ping-alerta.svg` si hay CVEs críticas o altas, `ping-tranquilo.svg` si hay
  CVEs sin críticas ni altas, y `ping-al-dia.svg` si no hay CVEs que afecten el
  stack. Ante un error de base o totales no disponibles no se muestra ánimo.
- Servir `ping-escaneando.svg` como parte del set de marca; el panel no tiene un
  estado de carga observable sin JavaScript y no se simula uno.
- La TUI conserva el dibujo ASCII actual de Ping y su paleta semántica.

### Fuera de alcance

- No se agregan protocolos de imagen de terminal (Kitty, iTerm2, Sixel) ni
  dependencias de renderizado de imágenes en la TUI; el SVG no es portable en
  terminal y rompería `--no-color` y los tests de layout ASCII.
- No se modifica `docs/brand/` ni se recolorean o editan los SVG.
- No se agrega JavaScript, animaciones, build de frontend ni recursos externos.
- No cambia el contrato JSON, la API, la base de datos, la autenticación ni la
  lógica de matching, severidades o sync.
- No se toca el change activo `add-ping-mascot` ni su spec delta.

## Capabilities

### New Capabilities

Ninguna.

### Modified Capabilities

- `local-panel`: el panel muestra la mascota Ping con assets SVG reales en la
  cabecera, el login y el resumen, con ánimo derivado de los totales.
- `panel-auth`: las rutas de assets de Ping son públicas igual que el CSS y la
  CSP admite `img-src 'self'` sin habilitar scripts ni orígenes externos.

## Impact

- Código: `internal/handlers/panel.go`, `internal/handlers/panel_auth.go`,
  `internal/handlers/templates/layout.html`, `login.html`, `panel.html`,
  `internal/handlers/static/panel.css` y `cmd/server/main.go`.
- Recursos: copias de los SVG en `internal/handlers/static/ping/` embebidas con
  `//go:embed`.
- Tests: handlers del panel, auth/CSP y comparación de assets contra
  `docs/brand/`.
- Sin cambios en dependencias, API, migraciones ni configuración.
