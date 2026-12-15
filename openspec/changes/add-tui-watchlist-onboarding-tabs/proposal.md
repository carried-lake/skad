# Proposal

## Why

La TUI solo muestra lo que descubre en la máquina. Una persona que administra
varios servicios necesita declarar tecnologías que no están instaladas en este
host (por ejemplo, la versión de PHP de un servidor remoto) y ver si el catálogo
local tiene CVEs que las afecten. Hoy esa watchlist existe únicamente en
Postgres para el panel web, así que la TUI no puede usarla sin servidor.

Además, la navegación actual por vistas (`v`, `n`) no escala: cada nueva
funcionalidad necesita una pestaña visible y un lugar estable donde crecer. La
siguiente funcionalidad prevista es el agente, que debe quedar anunciada como
"en trabajo" sin prometer comportamiento que aún no existe.

## What Changes

- **Encuesta de inicio**: al abrir la TUI se muestra una encuesta con las
  tecnologías detectadas en el host y la watchlist local actual. Permite añadir
  una tecnología con etiqueta y aliases, borrar una existente y **enviar** los
  cambios o **omitir** la encuesta para esa ejecución. Los cambios viven en un
  borrador hasta el envío; omitir los descarta. Tras enviar u omitir aparece una
  pantalla de resultado. Aparece en cada arranque salvo `--no-survey`.
- **Watchlist local en SQLite**: los ítems añadidos se normalizan, se guardan en
  la base local de la TUI y sobreviven al reinicio. No requieren Postgres ni el
  panel web.
- **Seguimiento contra el catálogo local**: las etiquetas y aliases de la
  watchlist se cruzan con los productos del catálogo disponible y sus CVEs.
- **Pestaña Tecnologías**: nueva vista con la watchlist, sus coincidencias y el
  detalle de la CVE seleccionada. Distingue "producto fuera de catálogo" de "sin
  CVEs".
- **Pestañas visibles**: barra de pestañas con Prioridad, Inventario, Cambios,
  Tecnologías y Agente. Las teclas `1`–`5` cambian de pestaña; `v` y `n`
  conservan su comportamiento como alias.
- **Pestaña Agente marcada "en trabajo"**: placeholder explícito, sin acciones
  ni datos inventados, visible en la barra y en el cuerpo.
- **BREAKING**: la cabecera gana una línea de pestañas. Los golden files y los
  cálculos de alto de la TUI se actualizan en consecuencia.

### Fuera de alcance

- Implementar el agente o cualquier integración con un modelo/CLI de agente.
- Sincronizar la watchlist local con Postgres, el panel web o la API.
- Crear ítems de watchlist a partir de escaneos remotos o de otros hosts.
- Añadir edición de vendor/product o modos `exact`/`vendor` en la encuesta; la
  primera iteración trabaja con etiqueta y aliases.
- Cambiar el formato de `inventory --json` o el contrato del servidor.

## Capabilities

### New Capabilities

- `local-watchlist`: watchlist persistida en SQLite local, encuesta de inicio,
  normalización de etiquetas/aliases y seguimiento de CVEs del catálogo local.

### Modified Capabilities

- `inventory-tui`: se añaden la barra de pestañas, la navegación numérica, la
  pestaña Tecnologías y la pestaña Agente marcada como "en trabajo".

## Impact

- Código: `cmd/tui/` (flag `--no-survey`, apertura del store y cableado),
  `internal/tui/` (modelo, update, vista, comandos, estilos y golden files) y
  `internal/store/sqlite/` (tabla y métodos de watchlist local).
- Datos: nueva tabla SQLite aditiva e idempotente; sin migraciones Postgres.
- Dependencias: ninguna nueva; se reutilizan Bubble Tea, Lipgloss y el paquete
  `internal/watchlist` para normalización.
- Pruebas: unitarias de store SQLite, matching, modelo/update y golden files de
  la TUI; la suite completa con `go test ./...`, `go vet ./...` y `gofmt -l .`.
