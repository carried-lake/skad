# Design

## Context

Ver `proposal.md` para la motivación y `specs/` para el contrato de
comportamiento. El panel actual es un monolito server-rendered en
`internal/handlers/panel.go`: `PanelHandler` construye vistas con `html/template`
y `//go:embed`, y `cmd/server/main.go` registra las rutas en `registrarPanel`
detrás de `PanelAuth.Protect`. La página principal mezcla un stack global
(watchlist manual + entradas `scan` por host) con una tabla global de matches;
el bloque «Escaneos» solo muestra frescura y el host en texto plano. No hay
rutas ni plantillas centradas en una máquina.

Hechos observados que condicionan el diseño:

- `internal/watchlist/panel.go` define `PanelFilter` (severidad, desde, hasta,
  cursor) y `internal/watchlist/postgres/store.go` implementa `MatchesPanel`
  con `coincidenciasSQL`; la agregación agrupa por CVE antes de filtros y no
  conoce el host de la entrada de watchlist.
- `internal/ingest/ingest.go` define el contrato v2 con `services` y `sources`,
  sin metadatos de SO. `internal/ingest/postgres/store.go` guarda el payload
  JSONB en `scans`, expone `UltimosEscaneos` y `FuentesHost`, y la migración
  `000006_scan_ingestion.up.sql` crea `scans` y `scan_sources`.
- `internal/scanpush/payload.go` arma el push solo con
  `out.Inventory.Services` (servicios mapeados) y omite `distro`,
  `package_backend` y `package_source`, aunque `inventory.Output` ya los expone
  porque embebe `*discovery.Inventory`.
- `discovery.Inventory` ya tiene `Distro`, `PackageBackend` y `PackageSource`;
  `Release` guarda los campos de `/etc/os-release` y `HostInfo` de Windows
  guarda `ProductName`, `DisplayVersion`, `Build` y `Architecture`.
- `DESIGN.md` exige server-rendering sin JavaScript, CSP con `style-src 'self'`,
  tema oscuro editorial, pills, bordes finos, foco visible, landmarks, `h1`
  único, tablas con `caption` y `th scope`, y mínimo 44 px en controles.
- Los tests del panel usan `fakePanelStore` en `internal/handlers/panel_test.go`;
  el router se prueba en `cmd/server/main_test.go`; el store Postgres se prueba
  con `pgxmock` y con tests de integración opcionales (`TEST_DATABASE_URL`).

## Goals / Non-Goals

**Goals:**

- Agregar `/maquinas` y `/maquinas/{host}` con identidad explícita de una sola
  máquina, SO, tecnologías, frescura y CVEs acotadas por host, respetando el
  sistema visual y la accesibilidad existentes.
- Extender de punta a punta, de forma aditiva, los metadatos de SO del escaneo
  v2 (escáner → `inventory --json` → push → ingesta → Postgres → panel) y
  mantener compatibilidad con escaneos antiguos sin esos campos.
- Empujar todos los servicios no internos del inventario, incluidos los que no
  tienen CPE, para mostrar tecnologías sin mapear y conteos reales.
- Reutilizar el orden, la paginación y los helpers del panel para las CVEs de
  cada máquina; evitar duplicar la lógica de presentación.
- Tests rojos antes de cada paso, migración aditiva/idempotente, sin
  dependencias nuevas ni JavaScript.

**Non-Goals:**

- No se implementa ciclo de vida de VMs ni administración remota (SSH, energía,
  borrado); las máquinas son hosts reportados por escaneos aceptados.
- No se asocian etiquetas manuales a un host ni se cambia el matching por
  versión instalada.
- No se muestran puertos/listening, exposición, prioridad ni remediación en la
  vista web; tampoco historial navegable de escaneos.
- No se cambian autenticación, rate limit, CSP, sync global de CVEs,
  severidades, KEV/EPSS/CSIRT ni el contrato JSON de salida de `POST /api/scans`.
- No se rediseña la página principal más allá de la navegación y del enlace de
  cada host del bloque «Escaneos».

## Decisions

1. **Rutas y plantillas nuevas, protegidas por la sesión existente.**
   `PanelHandler` expone `Maquinas` (`GET /maquinas`) y `Maquina`
   (`GET /maquinas/{host}`) y `registrarPanel` las monta con
   `auth.Protect(...)`, igual que `/cves/{cve_id}`. Se agregan
   `templates/maquinas.html` y `templates/maquina.html`, parseadas en
   `NewPanelHandler` junto con `layout.html`. El detalle usa `maquina.html`
   también para el 404 de host inexistente (bloque condicional como
   `cve.html`) y así conserva cabecera, navegación y enlace a `/maquinas`.
   Se eligen rutas en español `/maquinas` para alinear la URL con la UI;
   alternativa descartada: `/hosts`, que mezcla el vocabulario del contrato con
   el lenguaje del panel.

2. **Navegación de secciones en el layout compartido.**
   `layout.html` incorpora, solo cuando `not .EsLogin`, un `<nav>` con enlaces
   `Panel` (`/`) y `Máquinas` (`/maquinas`). Las vistas que usan layout ganan un
   campo `NavActual` (`"panel"` o `"maquinas"`) para emitir `aria-current="page"`
   en el enlace activo. Las vistas de CVE, confirmación de baja, sync, 404 y
   progreso marcan `"panel"`. En `panel.html`, cada host del bloque «Escaneos»
   pasa a ser un enlace `<a href="/maquinas/{host}">` sin perder su frescura,
   conteos ni fuentes; alternativa descartada: un enlace único «Ver máquinas» en
   el sidebar, que obligaría a buscar el host en otra página.

3. **Contrato v2 extensible con campos opcionales planos, sin bump de versión.**
   Se agregan a `ingest.Payload` y `wirePayload` los campos opcionales
   `distro`, `os_name`, `os_version`, `os_build`, `os_architecture`,
   `package_backend` y `package_source` (`omitempty`). `Decode` los recorta y
   rechaza caracteres de control o longitudes mayores a 200 con un nuevo
   `ErrOSInvalido`, que `responderErrorIngesta` mapea a 400. Los escaneos v2
   antiguos que no traen esos campos siguen decodificándose con valores vacíos.
   No se sube a v3 porque `scan-ingestion` rechaza versiones distintas de 2 y
   rompería a los agentes ya desplegados; campos opcionales dan
   interoperabilidad en ambos sentidos. Alternativa descartada: objeto anidado
   `os`, que obliga a un tipo nuevo en el wire y duplica la forma plana que ya
   usa `inventory --json`.

4. **Migración aditiva en `scans` y lectura del detalle desde el payload JSONB.**
   `migrations/000010_scan_host_os.up.sql` agrega a `scans` columnas `text`
   nulables `distro`, `os_name`, `os_version`, `os_build`, `os_architecture`,
   `package_backend` y `package_source` con
   `ADD COLUMN IF NOT EXISTS`; el `down` las elimina con `IF EXISTS`. La
   ingesta las inserta desde el payload. `UltimosEscaneos` las devuelve en
   `ingest.ScanSummary` (`COALESCE` a cadena vacía o `sql.NullString`), de modo
   que el panel recibe SO y frescura en la misma consulta. Se agrega
   `ingest.ScanDetail` (`ScanSummary` + `Services []Service`) y
   `DetalleMaquina(ctx, host)` en `internal/ingest/postgres/store.go`: lee la
   fila más reciente (`ORDER BY scanned_at DESC, id DESC LIMIT 1`), decodifica
   `payload->services` y devuelve `ingest.ErrHostNoEncontrado` si no hay fila.
   No se normaliza una tabla `scan_services` ni se hace backfill: el payload ya
   contiene los servicios de escaneos v2 anteriores y solo se decodifica una
   fila por host; si el volumen lo justifica en el futuro se puede normalizar.
   Alternativa descartada: agregar columnas JSONB por servicio, que duplicaría
   datos ya persistidos.

5. **El escáner empuja SO y todos los servicios no internos.**
   `discovery.Inventory` agrega campos JSON opcionales `os_name`, `os_version`,
   `os_build` y `os_architecture`. En Linux se completan desde `Release`
   (`NAME`/`VERSION_ID` con respaldo de ID/codename) y en Windows desde
   `HostInfo` (`ProductName`, `DisplayVersion`, `Build`, `Architecture`). Los
   fixtures Debian y Windows usan valores deterministas (`Debian 13` y
   `Windows 11 Pro 24H2`, build/arquitectura del fixture) sin depender de
   `runtime.GOARCH`. `scanpush.BuildPayload` copia `Distro`, `OSName`,
   `OSVersion`, `OSBuild`, `OSArchitecture`, `PackageBackend` y `PackageSource`
   y recorre `out.Inventory.All` (con respaldo en `Services` para salidas
   armadas a mano en tests), enviando todos los servicios no internos con y sin
   CPE. `Derive` ya omite los servicios sin CPE de la watchlist y los cuenta en
   `unmapped`, así que no cambian las reglas de matching. Alternativa
   descartada: seguir enviando solo `Services`, que dejaría la tabla de
   tecnologías incompleta y mantendría `sin mapear` siempre en cero.

6. **Filtro por host en `MatchesPanel` antes de agrupar matches.**
   `watchlist.PanelFilter` gana `Host string`. En `MatchesPanel`, si `Host` no
   está vacío se agrega `w.origin = 'scan' AND w.host = $n` a la condición de
   `JOIN watchlist_items w` dentro de `coincidencias`, antes del `jsonb_agg` y
   de los conteos. Así una CVE que coincide con el host y con una etiqueta
   manual aparece una vez con solo los matches del host, y los totales
   `criticas/altas/medias/bajas/sin severidad` reflejan solo ese host. El
   handler reutiliza `MatchesPanel` con `Host` y el cursor opaco para el detalle
   de la máquina, y sin cursor para obtener los conteos del listado; no se
   duplica SQL de matching. Alternativa descartada: filtrar por prefijo de
   `label` en Go, que rompería si el host contiene caracteres especiales y
   obligaría a traer todas las filas antes de paginar.

7. **Vistas y reutilización de helpers del panel.**
   `GET /maquinas` llama `UltimosEscaneos`, y por cada host `MatchesPanel` con
   `Host` para obtener `Total`, `Criticas` y `Altas`; arma una tabla con
   columnas `Máquina`, `Sistema operativo`, `Último escaneo`, `Servicios` y
   `CVEs`, con enlace en el host a `/maquinas/{host}`. `GET /maquinas/{host}`
   normaliza el parámetro con el mismo validador de host de la ingesta (se
   expone una función reutilizable en `internal/ingest`), busca
   `DetalleMaquina` y `FuentesHost`, y llama `MatchesPanel` con `Host` y cursor
   opcional. El detalle muestra: enlace `← Volver a máquinas`, `h1` con el host,
   bloque de identidad (`SO`, `Familia/backend`, `Build`/`Arquitectura` y último
   escaneo), fuentes, tabla `Tecnologías` (servicio, tipo, versión, producto,
   CPE; `Sin mapear` si no hay CPE; `—` para vacíos) y tabla de CVEs con la
   misma presentación y paginación de 25 filas del panel. Se extrae un helper de
   filas (`panelRow` a partir de `watchlist.CVEMatch`) para que el panel y el
   detalle compartan formato, severidad, CVSS y enlaces; el `return_to` de
   `DetalleURL` apunta a la URL actual de la máquina. El texto de SO ausente es
   `SO no informado`; si no hay servicios o CVEs se muestran estados vacíos en
   español. Errores de store devuelven 500 con el banner y `<details>` ya
   existentes; cursor inválido responde 400 con el mismo patrón del panel.

8. **Sistema visual y accesibilidad sin cambios de CSP.**
   Las nuevas vistas usan las custom properties y componentes existentes
   (botones pill `.p`/`.g`, tablas con `caption` y `th scope`, `section-title`,
   enlaces subrayados, borde `line`). Se agregan solo clases en
   `static/panel.css` para la nav de cabecera, la tabla de máquinas y el bloque
   de identidad; sin colores nuevos, sin sombras, sin estilos inline y sin
   JavaScript. Los enlaces de nav y las tablas son foco-visibles con el
   `:focus-visible` global; las páginas mantienen un único `h1`. Se documenta el
   componente en `DESIGN.md` para que el sistema visual siga siendo la fuente de
   verdad.

## Risks / Trade-offs

- **Compatibilidad de escaneos antiguos** → Los campos de SO son opcionales y
  se leen con valores vacíos; la UI muestra `SO no informado` y conserva
  servicios desde el payload. Test de contrato con payload v2 previo sin SO.
- **Payload JSONB como fuente de servicios** → Un payload dañado o con forma
  inesperada hace fallar la decodificación del detalle; se valida con tests de
  payload antiguo y actual, y la API ya limita el cuerpo a 8 MiB. Si el volumen
  crece se puede normalizar en otra migración.
- **N+1 consultas en `/maquinas`** → El listado ejecuta una consulta de matches
  por host; es aceptable para pocos hosts y reutiliza el matching exacto. Se
  documenta como límite y se puede agregar una consulta agrupada si aparece
  lentitud con muchos hosts.
- **Filtro por host mal ubicado** → Si se aplica después del `jsonb_agg`,
  contaminaría matches y conteos. El test de `MatchesPanel` verifica que el
  filtro va en el `JOIN` y que los argumentos posicionales conservan su orden.
- **Payload de push más grande** → Enviar servicios sin CPE aumenta `services`,
  pero no agrega puertos ni hallazgos y el contrato sigue acotado; el límite de
  8 MiB del servidor sigue vigente.
- **Migración y rollback** → Las columnas son nulables y la migración es
  idempotente; el `down` solo elimina columnas. Para volver atrás se revierte
  primero el binario que las consulta y luego se aplica el `down`, sin tocar
  `scans`, `scan_sources` ni la watchlist.

## Migration Plan

1. Aplicar `migrations/000010_scan_host_os.up.sql` sobre la base existente; las
   filas previas de `scans` quedan con columnas de SO en `NULL`.
2. Desplegar el servidor nuevo: acepta payloads v2 con o sin SO, persiste los
   campos nuevos y monta `/maquinas` y `/maquinas/{host}`. Un host escaneado
   antes del cambio se ve con `SO no informado`.
3. Actualizar los agentes/escáneres para que `inventory --json` y `--push`
   incluyan SO y todos los servicios no internos; los agentes viejos pueden
   seguir empujando sin cambios.
4. Verificar con `go test ./...`, `go vet ./...`, `gofmt -l .` y una prueba
   manual del panel con un escaneo antiguo y uno nuevo.
5. Rollback: revertir el binario del servidor, ejecutar
   `migrations/000010_scan_host_os.down.sql` si se quiere retirar el esquema y
   conservar los escaneos existentes; no hay datos derivados que reconstruir.
