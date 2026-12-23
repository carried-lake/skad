# Design

## Context

Ver `proposal.md`. La pantalla de carga actual (`renderLoading`) muestra a Ping
animado, `pingCaption(pingScanning)` y texto fijo. `inventory.Load` no emite
progreso y ejecuta descubrimiento local, detección nativa (OSV/Arch/MSRC),
enriquecimiento (KEV/EPSS), CSIRT, metadatos CVE (CIRCL/NVD/EUVD), exposición y
prioridad. Los subpaquetes tienen clientes HTTP con timeouts propios.

## Goals / Non-Goals

**Goals:**
- Hacer visible la actividad real sin cambiar el resultado del escaneo.
- Frases de Ping dinámicas y línea informativa con fuente, avance y espera.
- Evitar parpadeo con consultas concurrentes y mantener compatibilidad con
  `--no-color` y los tests de ancho fijo de Ping.

**Non-Goals:**
- No se tocan timeouts, reintentos, panel web ni comandos distintos a la TUI.

## Decisions

1. **Evento de progreso y contexto.** Se crea `internal/progress` con
   `Event{Phase, Source, State, Current, Total, Detail}` y
   `WithObserver(ctx, fn)` / `Emit(ctx, event)`. `inventory.Options` agrega
   `OnProgress progress.Observer`; `Load` inyecta el observador en el contexto.
   Así `detect`, `enrich`, `news` y `cvesources` emiten sin importar la TUI ni
   cambiar sus firmas públicas.
2. **Emisión en los puntos reales.** `inventory.Load` emite fases locales
   (`descubrimiento`, `exposicion`, `prioridad`). `detect.Native.Load` emite
   eventos de OSV por paquete (`actual/total`) y de Arch; `loadWindowsDetection`
   emite MSRC. `enrich` emite KEV/EPSS con estado `caché` u `ok`/`error`. `news`
   emite CSIRT. `cvesources.Chain.ResolveMany` emite el avance de metadatos y el
   estado agregado de CIRCL/NVD/EUVD.
3. **Captions de Ping derivadas del último evento.** En la TUI, un estado
   `loadProgress` guarda fase, fuente, estado, actual/total, detalle, mapa de
   fuentes y momento del último cambio. Las frases se eligen con una función
   pura: descubrimiento → "Ping está buscando en la máquina…"; fuente externa
   activa → "Ping está consultando con los profesionales (X)…"; `ok` → "Ping
   encontró la respuesta de X, va por el siguiente…"; `cache` → "Ping tenía
   guardada la respuesta de X…"; error → "Ping no obtuvo respuesta de X, pero
   sigue con el siguiente…".
4. **Transporte seguro a Bubble Tea.** `resources` guarda el `*tea.Program` y
   un mutex; `tui.Run` lo registra antes de `program.Run()`. El callback de
   `OnProgress` llama `program.Send(progressMsg{event})` desde cualquier
   goroutine. En tests sin programa el callback no falla. `Update` aplica el
   evento y `pingTickMsg` sigue animando y refrescando el tiempo transcurrido.
5. **Vista de carga y recarga.** `renderLoading` muestra Ping, frase dinámica,
   título, línea de etapa/avance/tiempo y lista de fuentes con estado textual.
   Si no hay eventos aún, conserva el texto actual para no romper el arranque.
   Con servicios ya cargados y `loading=true`, la cabecera añade una línea
   compacta de actividad en vez de reemplazar la vista.

## Risks / Trade-offs

- **Ruido de eventos concurrentes** → `Chain.ResolveMany` agrega el estado por
  fuente antes de emitir; la TUI muestra el último evento y el contador global,
  sin animar una frase por cada worker.
- **Canal/programa no listo** → el observador ignora eventos si el programa aún
  no se registró; `program.Send` es seguro desde goroutines una vez iniciado.
- **Tests dependientes del reloj** → la espera se calcula desde el timestamp del
  último evento y se testea con eventos con hora fija o solo por texto de estado.
