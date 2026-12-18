# Tasks

## 1. Assets SVG embebidos y ruta estática

- [x] 1.1 Escribir primero `TestPingAssetsSincronizadosConDocs` en `internal/handlers/ping_assets_test.go` para comparar byte a byte los cinco SVG de `internal/handlers/static/ping/` contra `docs/brand/`, y ver el rojo con `go test ./internal/handlers -run TestPingAssetsSincronizadosConDocs`; copiar `ping-isotipo.svg`, `ping-al-dia.svg`, `ping-tranquilo.svg`, `ping-alerta.svg` y `ping-escaneando.svg` desde `docs/brand/` y cerrar en verde con el mismo comando.
- [x] 1.2 Escribir primero `TestPanelPingAsset` en `internal/handlers/panel_test.go` (200 con `Content-Type: image/svg+xml` y bytes iguales al archivo para cada nombre permitido; 404 para nombre desconocido o intento de traversal) y ver el rojo con `go test ./internal/handlers -run TestPanelPingAsset`; incrustar `static/ping/*.svg` con `//go:embed`, agregar `PingAsset` con allowlist en `internal/handlers/panel.go` y cerrar en verde con el mismo comando.
- [x] 1.3 Escribir primero `TestPanelPingAssetPublicoYSeguridad` en `cmd/server/main_test.go` (pedir `/static/ping/ping-isotipo.svg` sin sesión y esperar 200 con headers de seguridad y `Content-Type` SVG) y actualizar `TestPanelHeadersDeSeguridad` en `panel_auth_test.go` para exigir `img-src 'self'`; ver el rojo con `go test ./cmd/server ./internal/handlers -run 'TestPanelPingAssetPublicoYSeguridad|TestPanelHeadersDeSeguridad'`; registrar la ruta con `auth.Headers` en `cmd/server/main.go`, agregar `img-src 'self'` a la CSP en `panel_auth.go` y cerrar en verde con el mismo comando.

## 2. Ánimo de Ping en el resumen

- [x] 2.1 Escribir primero `TestPanelPingAnimo` en `internal/handlers/panel_test.go` (críticas o altas → `ping-alerta.svg`; solo medias, bajas o sin severidad → `ping-tranquilo.svg`; total cero → `ping-al-dia.svg`; error de totales → sin ánimo) y ver el rojo con `go test ./internal/handlers -run TestPanelPingAnimo`; agregar los campos de ánimo al modelo de vista y resolverlos en Go desde `construirHome`/`construirHomeBase`, y cerrar en verde con el mismo comando.
- [x] 2.2 Escribir primero `TestPanelHomeMuestraPing` en `internal/handlers/panel_test.go` (HTML con `<img>` del ánimo esperado, `alt` descriptivo, sin `style=` inline y sin ánimo en error) y ver el rojo con `go test ./internal/handlers -run TestPanelHomeMuestraPing`; modificar `internal/handlers/templates/panel.html` y `internal/handlers/static/panel.css` (contenedor flex de resumen, tamaño reservado y apilado en pantallas angostas) y cerrar en verde con el mismo comando.

## 3. Isotipo en cabecera y login

- [x] 3.1 Escribir primero `TestPanelPingIsotipo` en `internal/handlers/panel_test.go` y ampliar `TestPanelLoginAccesible` en `internal/handlers/panel_auth_test.go` para exigir el isotipo `/static/ping/ping-isotipo.svg` con `alt` en la cabecera de panel/detalle/baja y en tamaño destacado en `GET /login`, y ver el rojo con `go test ./internal/handlers -run 'TestPanelPingIsotipo|TestPanelLoginAccesible'`; modificar `layout.html`, `login.html` y `panel.css` (marca con isotipo, contenedor oscuro de contraste en tema claro y tamaño responsivo sin estilos inline) y cerrar en verde con el mismo comando.

## 4. Regresión e integración

- [x] 4.1 Ejecutar `go test ./...`, `go vet ./...` y `gofmt -l .`; los tres deben terminar sin errores ni archivos listados, y `python3 -c 'import glob, xml.etree.ElementTree as ET; [ET.parse(p) for p in glob.glob("internal/handlers/static/ping/*.svg")]'` debe validar los cinco SVG copiados.
- [x] 4.2 Confirmar que la TUI conserva el dibujo ASCII sin cambios con `go test ./internal/tui` y `git diff --name-only -- internal/tui` vacío.
- [x] 4.3 Verificar el comportamiento observable del panel con los tests de handlers (`go test ./internal/handlers ./cmd/server -run 'TestPanel'`) y, si el entorno tiene Postgres/demo disponible, revisar el HTML servido en tema oscuro y claro comprobando que las imágenes cargan y no hay errores de CSP en consola.

## Workflow follow-up

- Archivar el change con `/opsx-archive` después de que los tests, `go vet` y `gofmt` estén verdes y la revisión esté aprobada.
- Mantener sincronizadas las copias de `internal/handlers/static/ping/` con `docs/brand/` ante cualquier cambio futuro de los SVG.
