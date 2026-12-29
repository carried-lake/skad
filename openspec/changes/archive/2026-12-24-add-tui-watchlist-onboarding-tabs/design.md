# Design

## Context

La TUI vive en `internal/tui` y se arranca desde `cmd/tui`. Su estado es un
`Model` de Bubble Tea con `viewMode` (`viewPriority`, `viewInventory`,
`viewChanges`), cursor por panel y comandos de I/O en `commands.go`. La cabecera
ocupa 4 líneas y `bodyHeight` descuenta cabecera, banner y footer.

El historial local y el triage viven en `internal/store/sqlite`; el esquema se
aplica con `CREATE TABLE IF NOT EXISTS` al abrir. El catálogo de la TUI es un
`catalog.Store` (JSON en local, Postgres en el servidor) y `inventory.Bundle`
lo entrega ya envuelto con KEV/EPSS y alertas CSIRT. `catalog.CVE` no tiene
fecha de publicación; `catalog.SortCVEs` ordena por año del identificador.

La watchlist existente (`internal/watchlist` y `watchlist-matching`) está
pensada para Postgres y el panel web. Sus helpers de normalización, aliases y
`Coincide` son reutilizables, pero su persistencia no.

## Goals / Non-Goals

**Goals:**

- Watchlist local persistente, sin Postgres, con etiqueta y aliases.
- Encuesta de inicio en cada arranque, omitible y con `--no-survey`.
- Coincidencias contra el catálogo local y distinción entre "producto fuera de catálogo" y
  "sin CVEs".
- Barra de pestañas estable, con Tecnologías y Agente "en trabajo".
- Cambios aditivos: el esquema SQLite existente sigue funcionando.

**Non-Goals:**

- Implementar el agente o su backend.
- Sincronizar la watchlist con el panel, la API o escaneos remotos.
- Añadir vendor/product o modos `exact`/`vendor` a la encuesta.
- Cambiar el contrato de `inventory --json` o del servidor.
- Cambiar la estética general de la TUI.

## Decisions

### 1. Persistencia: tabla SQLite nueva y API local, no `store.Store`

Se añade `watchlist_items` a `internal/store/sqlite` con `id` autoincremental,
`label` normalizada única, `aliases` normalizados y `created_at`; el `CREATE
TABLE IF NOT EXISTS` se suma a la lista de `Open`. La TUI recibe una interfaz
pequeña (`WatchlistStore`) con listar, añadir y borrar; `*sqlite.Store` la
implementa y los tests usan un fake.

Se reutilizan `watchlist.Normalizar` y `watchlist.PrepararAliases` para validar
etiqueta y aliases, y se rechazan etiquetas vacías o duplicadas con un error
visible en la encuesta. Un alias que coincide con la etiqueta de otro ítem se
rechaza para no crear ambigüedad.

Alternativas descartadas: usar la tabla Postgres (la TUI debe funcionar sin
servidor), guardar en un JSON de configuración (menos transaccional y sin
unicidad), o mantener todo en memoria (no cumple "seguimiento" entre
ejecuciones).

### 2. Matching: etiqueta/aliases contra `catalog.Store`, sin tocar Postgres

La TUI consulta `ByProducts` con el conjunto normalizado de etiquetas y
aliases, y asocia cada CVE a los ítems cuyo label/alias coincide con
`cve.Product`. Se deduplica por `cve_id` y se ordena por severidad descendente
y, a igual severidad, por año del identificador (reutilizando el criterio de
`catalog.SortCVEs`). No se añade fecha de publicación porque el catálogo local
no la tiene.

Para distinguir "producto fuera de catálogo" de "sin CVEs", `inventory.Bundle` expone
`CatalogProducts []string`, poblado en `use` desde un interface opcional
`catalog.ProductLister` que implementa el store JSON (lista de `products` del
snapshot). Si el store no lo implementa, el ítem se muestra como "producto fuera de catálogo".
Se prefiere un campo del bundle a ampliar `catalog.Store`, porque añadir un
método obligatorio rompería `detect`, `msrc`, `enrich.Wrap` y `news.Wrap` sin
aportar valor al servidor.

La consulta se lanza con un `tea.Cmd` y un número de secuencia, igual que el
contexto de CVEs, para que una respuesta vieja no pise una selección nueva.

### 3. Encuesta: overlay del mismo `Model`, abierta tras la primera carga

La encuesta es un estado del `Model` (`surveyOpen`, cursor, listas de detectadas
y seguidas, borrador de etiqueta y aliases, error). Se abre cuando llega el
primer `inventoryMsg` o `errMsg` si no se pasó `--no-survey`; así puede mostrar
las tecnologías detectadas sin bloquear el arranque. Si el inventario falla, la
encuesta se abre igual con la watchlist y el error en un banner.

Las altas y bajas se acumulan en un borrador en memoria; la base local no se
toca hasta enviar. Teclas: `↑`/`↓` mueven, `tab` alterna entre listas y campo,
`i` enfoca el campo, `enter` añade al borrador, `d` borra del borrador, `alt+e`
envía los cambios, y `esc` o `q` omiten y descartan el borrador. Tras enviar u
omitir se muestra una pantalla de resultado: "Datos enviados" con
"¡Tus datos han actualizado la base de datos!", o "Encuesta omitida" con "¡Se
ha omitido la encuesta, tus datos son los default encontrados por el software!".
No hay opción "no volver a preguntar": el requisito es que aparezca en cada
arranque; `--no-survey` es la salida para automatización.

Alternativas descartadas: un segundo programa Bubble Tea (complica el ciclo de
vida y el cierre del bundle), una pantalla previa a `Init` (no tendría el
inventario detectado), o preguntar solo la primera vez (contradice el pedido).

### 4. Pestañas: extender `viewMode`, no introducir un router externo

Se añaden `viewTechnologies` y `viewAgents` a `viewMode`. La barra se renderiza
como una línea bajo la cabecera, con la pestaña activa resaltada y `Agente (en
trabajo)`. `headerHeight` pasa de 4 a 5 y `bodyHeight` se recalcula; en modo
terminal pequeña se mantiene el aviso actual.

Las teclas `1`–`5` seleccionan pestañas. `v` y `n` conservan sus alias
existentes; `esc` desde Agente vuelve a Prioridad. El footer y la ayuda
documentan las teclas nuevas. La pestaña Agente solo renderiza un placeholder
con el texto "en trabajo" y ninguna acción.

Alternativas descartadas: una librería de tabs (una línea de texto no la
justifica), reutilizar `tab` para cambiar pestaña (rompe el cambio de panel), o
dejar las vistas sin barra (no cumple el pedido de pestañas visibles).

### 5. Vista Tecnologías: dos paneles reutilizando patrones existentes

Panel izquierdo: ítems de la watchlist con etiqueta, aliases, conteo de CVEs o
`producto fuera de catálogo`/`0 CVEs`. Panel derecho: CVEs del ítem seleccionado y detalle de la
CVE seleccionada. `enter` abre el popup de descripción reutilizando el popup
actual; `esc` cierra. `e` reabre la encuesta de inicio desde la pestaña. Si la
watchlist está vacía, un estado explicativo invita a añadir con `e` en lugar de
una tabla vacía. Un fallo de catálogo muestra banner y conserva las
coincidencias anteriores.

## Risks / Trade-offs

- [La encuesta en cada arranque puede resultar intrusiva] → `esc` para omitir,
  `--no-survey` para automatización y apertura después de la carga, no antes.
- [Etiquetas que no coinciden con el producto del catálogo] → aliases y estado
  "producto fuera de catálogo" explícito; no se presenta como seguro.
- [Añadir una línea a la cabecera rompe golden files y cálculos de alto] →
  actualizar `headerHeight`, `bodyHeight` y los dos golden files en la misma
  tarea.
- [Las respuestas asíncronas de matching pueden llegar fuera de orden] →
  secuencia por consulta y descarte de respuestas viejas.
- [El catálogo JSON puede no exponer productos conocidos] → campo opcional en
  el bundle; sin él, "producto fuera de catálogo" en vez de un cero engañoso.
- [La pestaña Agente puede parecer funcional] → leyenda "en trabajo" en barra y
  cuerpo, sin controles ni métricas simuladas.
- [Duplicados de etiqueta por mayúsculas/espacios] → normalización única en
  store y validación antes de escribir.

## Migration Plan

1. Añadir la tabla `watchlist_items` al esquema SQLite; es aditiva e
   idempotente y no requiere migración de datos existentes.
2. Añadir `CatalogProducts` al bundle sin cambiar el contrato JSON ni el
   servidor; los stores que no lo implementen siguen funcionando.
3. Introducir la barra de pestañas y la encuesta detrás de `--no-survey` para
   permitir arranques automatizados y comparar golden files.
4. Rollback: revertir el cambio deja la tabla huérfana pero inofensiva; no hay
   migración Postgres ni datos que restaurar.
