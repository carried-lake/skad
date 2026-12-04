# Design: panel local de watchlist y CVEs

## Context

Ver `proposal.md` para la motivación. `DESIGN.md` ya fija la jerarquía, la
geometría, el sistema visual, la accesibilidad y los estados del panel; este
documento solo resuelve las decisiones técnicas que faltan para implementarlo.
F2 dejó `internal/watchlist/postgres` con `List`, `Create`, `Delete` y
`Matches`, y la migración `000005` con `watchlist_*`, `cves`, `cve_products` y
`sync_runs`. `cmd/server` ya monta `/api/*` y `/health`; `PANEL_ENABLED` existe
en `internal/config` y exige bind loopback.

## Goals / Non-Goals

**Goals:**

- Rutas y HTML server-rendered, sin JavaScript, con el contrato de
  `specs/local-panel/spec.md`.
- SQL de panel aislado en `internal/watchlist/postgres`, sin mezclar consultas
  con `http.Handler`.
- Handler testeable con un store falso y sin base real.
- Frescura real desde `sync_runs`, registrada por el sync programado y el
  manual.

**Non-Goals:**

- Reutilizar el cursor keyset de la API para el panel.
- Editar ítems existentes, historial de cambios de watchlist o triage.
- Autenticación, cookies o CSRF (F4).
- Cambiar el contrato JSON de `/api/*` o la TUI.

## Decisions

### Montaje de rutas

`cmd/server` monta el panel solo si `PANEL_ENABLED=true`. Con Go 1.26 se usan
patrones con método (`POST /watchlist`, `GET /cves/{cve_id}`) sobre el
`http.ServeMux` existente. Con el panel apagado se registra únicamente `/`, que
responde 404 con la página de panel desactivado; `/watchlist` y `/cves/...` no
tienen patrón y caen en ese mismo 404. Se evita registrar dos veces el handler
cuando el flag está activo.

### Separación handler / store

`internal/handlers` define una interfaz mínima `PanelStore` con las operaciones
que la página necesita: listar y crear la watchlist, borrar, consultar matches
filtrados, contar matches de una etiqueta, leer el detalle de un CVE, contar
CVEs sin producto y leer la última corrida de `sync_runs`. La implementación
Postgres vive en `internal/watchlist/postgres`. El handler se prueba con un
doble en memoria, igual que los handlers actuales con `cveDB`.

Alternativa descartada: embeber `*postgres.Store` en el handler. Acopla HTTP al
driver y obliga a una base real para cada test.

### Filtros y orden

La consulta del panel recibe un `watchlist.PanelFilter` con severidad normalizada
y rango de fechas. Reutiliza `handlers.parseFechaParam` para aceptar los mismos
formatos que la API. Una fecha sin hora se interpreta como día completo en la
zona `TZ`: `desde` al inicio del día y `hasta` al final del día, convertidos a
UTC antes de comparar. Los filtros se combinan con `AND`.

El orden es el de F2: ranking de severidad descendente, `fecha_publicacion DESC
NULLS LAST`, `cve_id ASC`. La tabla reutiliza esa consulta agregada por CVE.

### Paginación del panel

Un cursor opaco propio codifica el ranking de severidad, la fecha (o su
ausencia) y el `cve_id` de la última fila. La consulta siguiente aplica la
comparación lexicográfica completa, así que no repite ni omite filas aunque
cambie la severidad entre páginas. No se usa `hasta` para paginar: `hasta` es un
filtro de fecha y se conserva junto con `severidad` y `desde` en el enlace `Ver
más`.

Alternativa descartada: `hasta = fecha de la última fila`. Con el orden por
severidad primero, salta CVEs de severidad menor publicadas después y pierde
filas. Alternativa descartada: `OFFSET`, porque el panel puede cambiar entre
clics y el costo crece con la página.

### Templates y CSS embebidos

`go:embed` no puede leer fuera del directorio del paquete, así que los assets
viven en `internal/handlers/templates/` (`layout.html`, `panel.html`,
`cve.html`) y `internal/handlers/static/panel.css`; los nombres y el contenido
siguen el diseño de `DESIGN.md`. Se parsean una vez al construir el handler y se
sirven con `Cache-Control: no-store`. No se agrega ninguna dependencia.

Se usa `html/template` con datos ya preparados: severidad traducida, fechas
formateadas en `TZ`, etiquetas limitadas a tres con `+N`, y URLs construidas con
`url.Values`. El CSS se sirve en `/static/panel.css` solo con el panel activo.

### Frescura y sync manual

`CVESyncHandler.Run` inserta una fila en `sync_runs` al empezar y la completa al
terminar con `status`, `items` y `error`. El panel lee la última fila
`kind='cves'` para el veredicto: nunca sincronizado, última corrida correcta o
última corrida fallida. `POST /panel/sync` reutiliza `CVESyncHandler.Run`, así
que hereda el `TryLock` que ya devuelve `ErrSyncEnCurso`; el panel lo muestra
como aviso, no como error 500.

El registro del run no debe romper la ingesta si falla: se loguea el error y el
resultado del sync se conserva.

### Configuración

`internal/config` agrega `PanelSince` y `Timezone`. `PANEL_SINCE` acepta
`YYYY-MM-DD` y se interpreta en `TZ`; `TZ` por defecto es
`America/Santiago`. El binario importa `time/tzdata` para que la zona exista en
imágenes mínimas. `Load` valida ambos valores y mantiene la regla actual de
loopback cuando el panel está activo.

### Performance

No se agrega migración por adelantado. Primero se mide con 1.000 CVEs y 20
etiquetas usando `EXPLAIN (ANALYZE, BUFFERS)` sobre la consulta real. Ya existen
`idx_cves_severidad_fecha`, `idx_cve_products_vendor_product` y
`idx_watchlist_aliases_alias`; si el plan sigue haciendo un `Seq Scan` o un
`Sort` costoso, se agrega una migración aditiva `000006` solo con los índices
que el plan justifique. La aceptación es el tiempo de respuesta del handler, no
la existencia de un índice.

## Risks / Trade-offs

- [El join por productos puede degradarse con muchas CVEs] → medir con el
  volumen de aceptación y agregar índice parcial solo si `EXPLAIN` lo pide.
- [El cursor opaco agrega complejidad frente a `OFFSET`] → tests de dos páginas
  con severidades mezcladas que verifican cero duplicados y cero omisiones.
- [Registrar cada sync en `sync_runs` suma una escritura por corrida] → una
  inserción y un update por corrida, fuera de las transacciones de lotes; si el
  registro falla, la ingesta sigue.
- [La zona horaria depende de tzdata] → se embebe `time/tzdata` y se valida `TZ`
  al arrancar.
- [HTML acoplado a Go] → un único paquete de templates, datos preparados y
  tests de handler que buscan texto y estructura, no el HTML completo.
- [El panel sin auth es peligroso fuera de loopback] → `Load` sigue fallando si
  `PANEL_ENABLED=true` con bind no loopback; F4 agrega auth antes de exponerlo.

## Migration Plan

1. Sin migración obligatoria. Si la medición lo justifica, `000006` solo agrega
   índices y su `.down.sql` los elimina.
2. Desplegar con `PANEL_ENABLED=false`; el comportamiento actual no cambia.
3. Activar en local con `PANEL_ENABLED=true` y `SERVER_BIND=127.0.0.1`.
4. Rollback: volver el flag a `false`; las tablas y datos de F2 no se tocan.

## Open Questions

Ninguna que cambie el alcance, los specs o las tareas.
