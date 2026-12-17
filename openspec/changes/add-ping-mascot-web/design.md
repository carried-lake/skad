# Design

## Context

El panel es server-rendered con `html/template`, CSS embebido con `//go:embed`
y una CSP estricta (`default-src 'none'; style-src 'self'`). El handler del
panel y `PanelAuth` comparten `panelTemplatesFS`; el CSS se sirve público en
`GET /static/panel.css`. Los SVG de Ping están en `docs/brand/` y hoy no se
incrustan en ningún binario. Ver `proposal.md` para la motivación y los specs
delta de `local-panel` y `panel-auth` para el contrato observable.

## Goals / Non-Goals

**Goals:**

- Servir los cinco SVG reales desde el binario del servidor sin recursos
  externos, sin JavaScript y sin romper la CSP.
- Mostrar el isotipo en todas las vistas y un ánimo coherente con los totales
  del resumen.
- Mantener `docs/brand/` como fuente de los activos y detectar cualquier
  divergencia con las copias embebidas.

**Non-Goals:**

- Renderizar SVG o imágenes en la TUI: se conserva el ASCII actual.
- Cambiar la lógica de matching, totales, filtros o sync.
- Editar, recolorear o comprimir los SVG de `docs/brand/`.

## Decisions

### Assets embebidos y ruta estática con allowlist

Se copian los cinco SVG a `internal/handlers/static/ping/` y se incrustan con
`//go:embed static/ping/*.svg`. `PanelHandler` expone `GET /static/ping/{archivo}`
con un mapa allowlist de los cinco nombres, `Content-Type: image/svg+xml` y
`http.NotFound` para cualquier otro valor. La ruta se registra sin `Protect`,
igual que el CSS, envuelta en `auth.Headers` para conservar los headers de
seguridad; el login necesita mostrar el isotipo antes de autenticarse.

Alternativas descartadas:

- **Inline SVG en cada template:** evita la ruta y el cambio de CSP, pero
  duplica el marcado, arrastra los metadatos C2PA (~8,5 KB por archivo) al HTML
  y mezcla dibujo con plantillas. La ruta estática mantiene el template limpio.
- **Leer `docs/brand` en runtime:** falla fuera del repo y `//go:embed` no
  admite `..`. Las copias se validan por test de igualdad byte a byte contra
  `docs/brand/`.

### CSP con `img-src 'self'`

La CSP pasa a
`default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`.
Solo se habilita imágenes del mismo origen; no se permite `data:`, orígenes
externos ni scripts. Los SVG se referencian con `<img src="/static/ping/...">`,
sin `style=""` inline.

### Modelo de vista para el ánimo

`construirHome` ya calcula totales y `TotalesError`. Se agregan al modelo de
vista los campos del ánimo (archivo y texto alternativo) resueltos en Go, no en
el template:

- `TotalesError` → sin imagen de ánimo.
- `Total == 0` → `ping-al-dia.svg` / `Ping al día`.
- `Criticas > 0 || Altas > 0` → `ping-alerta.svg` / `Ping en alerta`.
- Resto con `Total > 0` → `ping-tranquilo.svg` / `Ping tranquilo`.

`ping-escaneando.svg` queda servido como activo de marca, pero no se asigna a
ningún estado del panel: no existe una pantalla de carga observable sin
JavaScript y simular "escaneando" en un render síncrono sería engañoso.

### Ubicación visual y estilos

- **Cabecera:** `layout.html` antepone un `<img class="brand-mark">` con el
  isotipo dentro del enlace `.brand`; aplica a panel, detalle, baja y login.
- **Login:** `login.html` muestra el isotipo grande (`.login-mascot`) sobre el
  título, dentro de un contenedor de marca con fondo oscuro fijo, para que el
  cuerpo gris claro del SVG conserve contraste en el tema claro.
- **Resumen del panel:** el bloque `.resumen` envuelve el `h1` y la imagen de
  ánimo en un contenedor flex que apila en pantallas angostas. La imagen usa
  tamaño reservado (`width`/`height` en CSS) para no desplazar el layout y un
  `alt` que describe el ánimo.
- Todo el estilo vive en `panel.css`; los SVG no se recolorean ni se editan.
  Se respeta `DESIGN.md`: sin sombras, sin estilos inline, sin animaciones
  nuevas y tamaños acotados al ritmo visual existente.

### Cobertura de tests

- `panel_test.go`: render de `GET /` en los tres ánimos y en error de totales;
  presencia de `<img>` con archivo y `alt` esperados.
- `panel_auth_test.go`: login con isotipo, CSP con `img-src 'self'`, ruta de
  asset pública 200 con `image/svg+xml` y headers, nombre desconocido 404.
- Test de sincronía de activos: comparar bytes de cada SVG embebido en
  `internal/handlers/static/ping/` contra `docs/brand/`.

## Risks / Trade-offs

- **Divergencia entre `docs/brand` y las copias embebidas** → test de igualdad
  byte a byte; si falla, copiar de nuevo desde `docs/brand`.
- **Endurecer o aflojar la CSP de más** → solo se agrega `img-src 'self'`; los
  tests de headers verifican que no aparezcan scripts ni orígenes externos.
- **Contraste del SVG en tema claro** → contenedor de marca oscuro para la
  mascota, sin alterar el archivo ni introducir sombras.
- **Peso del manifiesto C2PA dentro de los SVG** → se sirven como archivos
  separados y la página pide a lo sumo isotipo + un ánimo; no se inlinean.
- **Ruta estática pública** → solo expone cinco archivos de marca mediante
  allowlist, nunca un directorio arbitrario.
