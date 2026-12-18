# Proposal

## Why

El informe de UI/UX de la TUI (`docs/informes/hallazgos/ui-ux/Informe_UX_skad.pdf`)
identifica 17 hallazgos UX y 2 hallazgos adicionales (OT): paneles que se
invierten, texto inalcanzable, IDs de CVE cortados, atajos muertos, popup vacío
en Telnet, etiquetas ambiguas, títulos incoherentes, ayuda truncada y falta de
mouse. Además expone errores funcionales: CVEs `no_afecta` aparecen en Prioridad
como si afectaran y Solución recomienda instalar una versión más antigua que la
instalada, servicios con hallazgos quedan fuera de "relevantes", una CVE en KEV
queda sin severidad y la demo lee archivos reales del host.

## What Changes

- **Estado de CVE consistente (UX-04)**: Prioridad, el popup, Inventario y
  `inventory --json` usan el mismo estado afecta/no afecta; solo las CVEs
  `afecta` entran en los candidatos priorizados y en Solución. El plan nunca
  propone actualizar a una versión corregida anterior o igual a la instalada.
- **Layout priorizado estable (UX-01, UX-02, UX-03, UX-14, UX-16)**: la fila
  superior ocupa cerca del 65 % del cuerpo y la inferior el 35 %, sin depender
  del contenido. `tab` recorre Hallazgos, Detalle, Solución y Contexto, y los
  cuatro paneles se desplazan. Al redimensionar se conserva la selección
  visible; si el alto no alcanza se avisa explícitamente de los paneles ocultos.
  Las filas nunca cortan el ID de la CVE y la paginación es reversible.
- **Inventario y relevancia (UX-17)**: la lista de relevantes incluye todo
  servicio que tenga un hallazgo en Prioridad, aunque no esté mapeado al
  catálogo; `a` sigue alternando a todas las unidades no internas.
- **Pie contextual y etiquetas (UX-05, UX-07, UX-08, UX-09, UX-10, UX-15)**:
  cada pestaña muestra solo botones cuya acción funciona en esa pantalla. `/` y
  `a` quedan en Inventario, `s` en Prioridad y `v`/`n` salen del pie. `enter`
  abre un popup de detalle también para hallazgos de exposición sin CVE. Los
  botones usan etiquetas de una o dos palabras (`abrir`, `ver todas`,
  `guardar`, `descartar`, `continuar`, `volver`).
- **Descarte seguro de la encuesta (UX-06)**: si el borrador de WATCHLIST tiene
  cambios, descartar pide confirmación; sin cambios descarta directo. La
  pantalla de resultado dice `Sin cambios en la watchlist` y no atribuye
  valores por defecto al software.
- **Títulos coherentes (UX-12)**: la cabecera dice `SKAD`, las vistas usan
  `ACTUAR`/`REVISAR`, `CAMBIOS`, `WATCHLIST` y `Noticias` según su contenido.
- **Ayuda completa (UX-13)**: la ayuda envuelve el texto en vez de truncarlo,
  muestra todas las pestañas y severidades y se puede desplazar si no cabe.
- **Mouse (UX-11)**: las pestañas, filas de lista y botones del pie responden
  al clic en terminales que reportan mouse, incluido `ttyd` en el navegador.
- **Severidad de CVE en KEV (OT-01)**: si el catálogo no trae severidad, se
  completa desde las fuentes de metadatos (CIRCL/NVD/EUVD según disponibilidad)
  y la CVE deja de mostrarse `S/D`; sin fuente se conserva `sin dato`.
- **Demo aislada del host (OT-02)**: `--demo`/`--fixtures` no leen
  `authorized_keys`, `lastlog`, `wtmp` ni otros archivos del equipo real; la
  revisión de exposición usa solo datos de ejemplo y no emite avisos de
  permisos del host.
- **BREAKING (visible)**: cambian títulos, textos de botones, orden de foco en
  Prioridad y la composición del pie; se actualizan golden files, tests y docs.
  El contrato JSON v2 conserva su esquema; el reporte `priority` deja de incluir
  CVEs `no_afecta`.

### Fuera de alcance

- No se modifica el panel web, `DESIGN.md`, la API del servidor, migraciones ni
  el esquema JSON de `contract_version=2`.
- No se agregan dependencias, llamadas de red, ni se ejecutan comandos de
  remediación.
- No se implementa la pestaña Agente ni se cambia la paleta global.
- No se rediseñan las vistas Cambios, Tecnologías o Agente más allá de títulos,
  pie, ayuda, scroll necesario y mouse; en Inventario solo se ajusta la lista
  de relevantes y el detalle de exposición.
- No se cambia la priorización por severidad ni las reglas de KEV/EPSS/CSIRT;
  OT-01 solo completa la severidad faltante desde las fuentes de metadatos.
- No se agrega una fuente de red nueva ni se consulta la red en modo fixtures.
- No se archivan los changes activos previos; este change asume su contenido y
  debe sincronizarse después de ellos.

## Capabilities

### New Capabilities

Ninguna.

### Modified Capabilities

- `inventory-tui`: layout proporcional y scroll de paneles, foco de cuatro
  paneles, redimensionado, IDs completos, paginación reversible, pie contextual,
  popup de exposición sin CVE, etiquetas, títulos, ayuda completa, mouse,
  consistencia de estado de CVE, relevantes con hallazgos y severidad resuelta.
- `local-watchlist`: encuesta WATCHLIST con confirmación al descartar cambios,
  copy de resultado sin cambios y etiquetas breves.
- `remediation`: el plan no recomienda actualizar a una versión corregida
  anterior o igual a la instalada.
- `vuln-detection`: completar severidad faltante desde metadatos y priorizar
  esas consultas para CVEs en KEV/EPSS.
- `local-inventory`: la demo con fixtures no lee archivos ni fuentes reales del
  host en la revisión de exposición.

## Impact

- Código: `internal/inventory/inventory.go` (candidatos solo `afecta`,
  `fixtureExposure` sin I/O real, relevantes para TUI), `internal/priority/`,
  `internal/detect/metadata.go` (prioridad de severidad faltante),
  `internal/remediation/` (guarda de versión), `internal/tui/` (`model.go`,
  `update.go`, `view.go`, `survey.go`, `styles.go`, `context.go`) y
  tests/goldens.
- Datos de demo: `demo/circl-fixtures.json`/`demo/euvd-fixtures.json` con la
  severidad de CVE-2020-1472 y fixtures de exposición sin archivos reales.
- Docs: `README.md`, `docs/demo/README.md`, `docs/tutorial-skad.md`,
  `docs/resumen.md`, `docs/escaner.md`, `docs/problemas.md` y `usage()` para
  reflejar etiquetas, títulos, atajos y el aislamiento de la demo.
- Dependencias: `add-tui-watchlist-onboarding-tabs`,
  `add-environment-aware-remediation` y `add-ping-mascot` deben estar
  sincronizados/archivados antes de archivar este change para no perder sus
  deltas de `inventory-tui` y `local-watchlist`.
- Sin cambios en `cmd/server`, Postgres, migraciones ni binarios.
