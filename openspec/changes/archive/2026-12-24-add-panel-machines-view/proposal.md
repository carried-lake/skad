# Proposal

## Why

El panel web actual está organizado alrededor del stack global y de las CVEs que
matchean, no de las máquinas escaneadas. Aunque la watchlist distingue entradas
`scan` y el bloque «Escaneos» muestra la frescura por host, no existe una vista
que deje claro que se está mirando **una VM concreta**, con su sistema operativo,
sus tecnologías instaladas y las CVEs que afectan a esa máquina. Además, el
contrato de push no envía la distro/SO al servidor y el agente solo empuja los
servicios mapeados, por lo que hoy no es posible mostrar una máquina completa.

## What Changes

- Agregar una sección **Máquinas** en el panel web con:
  - `GET /maquinas`: listado de máquinas escaneadas (host, SO, último escaneo,
    servicios mapeados/sin mapear y resumen de CVEs por máquina).
  - `GET /maquinas/{host}`: detalle de una sola máquina con identidad del host,
    sistema operativo/distro, backend de paquetes, tabla de tecnologías
    detectadas (servicio, tipo, versión, producto y CPE), frescura y fuentes del
    último escaneo, y tabla de CVEs que afectan solo a esa máquina con
    paginación y enlace al detalle de cada CVE.
  - Navegación desde la cabecera del panel (`Panel` / `Máquinas`) y enlace
    desde cada host del bloque «Escaneos» al detalle de la máquina.
  - Estados vacío, de error y 404 para hosts inexistentes, respetando
    `DESIGN.md`, CSP sin JavaScript y accesibilidad del panel.
- Ampliar de forma aditiva el contrato de escaneo v2 y el push del agente:
  - Campos opcionales de SO en el payload: `distro`, `os_name`, `os_version`,
    `os_build`, `os_architecture`, `package_backend` y `package_source`.
  - El agente empujará todos los servicios no internos del inventario, incluidos
    los que no tienen CPE, para que la vista de máquina muestre también las
    tecnologías sin mapear y los conteos `mapped`/`unmapped` sean reales.
  - El servidor seguirá aceptando escaneos v2 antiguos sin campos de SO; esos
    hosts mostrarán `SO no informado` y conservarán sus tecnologías y CVEs.
- Persistir los metadatos de SO en `scans` mediante una migración aditiva e
  idempotente, exponer el resumen de escaneo con SO y agregar una lectura de
  detalle por host que reutiliza el payload JSONB de servicios.
- Agregar filtro por host en el matching del panel para que `/maquinas/{host}`
  y el resumen por máquina cuenten solo CVEs de las entradas `scan` de ese host.

### Fuera de alcance

- No se administran máquinas a nivel de hipervisor/VM (crear, apagar, reiniciar,
  borrar, SSH remoto ni inventario de VMs): el panel sigue siendo de inventario y
  CVEs reportadas por los agentes.
- No se asocian etiquetas manuales de la watchlist a una máquina; siguen siendo
  globales del panel principal.
- No se muestra en la web el detalle de puertos/listening, hallazgos de
  exposición, prioridad ni remediación del agente; la vista web se limita a SO,
  tecnologías, frescura y CVEs que matchean.
- No se implementa matching por versión instalada: el cruce del panel sigue
  siendo por producto/CPE, aunque la versión detectada se muestre como contexto.
- No se cambia la autenticación (sigue siendo una sola `API_KEY`), el rate
  limit, la CSP, el diseño visual, ni se agrega JavaScript, build de frontend o
  dependencias nuevas.
- No se agregan roles, edición/borrado de máquinas ni historial de escaneos
  navegable más allá del último escaneo aceptado por host.
- No se modifica la lógica de sync global de CVEs, severidades, KEV/EPSS/CSIRT
  ni las reglas de matching existentes fuera del filtro por host.
- No se tocan los changes activos previos ni se archivan; este change asume su
  contenido y debe sincronizarse cuando corresponda.

## Capabilities

### New Capabilities

- `panel-machines`: vistas server-rendered de listado y detalle de máquinas
  escaneadas, identidad de una VM, SO, tecnologías, frescura y CVEs acotadas por
  host, con navegación y estados de error/vacío/404.

### Modified Capabilities

- `local-panel`: la cabecera y la sección de escaneos enlazan a la nueva vista de
  máquinas; el panel principal conserva su comportamiento actual.
- `scan-ingestion`: el contrato v2 acepta campos opcionales de SO, los persiste
  y los expone en resúmenes/detalles; los escaneos antiguos sin SO siguen siendo
  válidos y la lectura por host devuelve servicios desde el payload.
- `scan-push`: el payload de push incluye metadatos opcionales de SO y todos los
  servicios no internos (con y sin CPE), sin filtrar `findings`, `priority`,
  `changes` ni `warnings`.
- `local-inventory`: `inventory --json` expone los campos de SO de forma aditiva
  y los fixtures de Debian/Windows son deterministas.

## Impact

- Código del panel: `internal/handlers/panel.go`,
  `internal/handlers/templates/layout.html`, nuevas plantillas
  `internal/handlers/templates/maquinas.html` y `maquina.html`,
  `internal/handlers/static/panel.css`, `cmd/server/main.go` y tests de handlers
  y router.
- Código de matching/lectura: `internal/watchlist/panel.go`,
  `internal/watchlist/postgres/store.go` y
  `internal/ingest/postgres/store.go`.
- Código del escáner/agente: `internal/discovery/` (`Inventory`, release,
  Windows), `internal/inventory/inventory.go`, `internal/scanpush/payload.go` e
  `internal/ingest/` (`ingest.go`, `decode.go`).
- Migración nueva `migrations/000010_scan_host_os.up.sql` y su `down`.
- Docs: `docs/panel.md`, `docs/escaner.md`, `docs/demo/README.md` y `README.md`
  si corresponde, más `DESIGN.md` si se agregan componentes visuales nuevos.
- Tests: handlers del panel y router, store Postgres (unitarios e integración),
  decode/derive/ingest, inventory, scanpush y contrato JSON.
- Sin dependencias nuevas ni cambios incompatibles para escaneos v2 existentes.
