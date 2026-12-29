# Design

## Context

Ver `proposal.md` — Why. Con P0 aplicado, las reglas de watchlist son comunes,
pero los ámbitos siguen sin estar escritos como contrato:

- La watchlist local vive en SQLite (`watchlist_items`: label, aliases) y solo
  la usa la TUI.
- La watchlist central vive en PostgreSQL (`watchlist_items`: manual y
  `origin=scan`, vendor/product/match_mode, soft-delete) y solo la usa el panel.
- `scanpush.BuildPayload` arma servicios, fuentes, hallazgos y triage; no incluye
  `LocalItem`.
- El servidor deriva ítems `origin=scan` desde servicios con CPE
  (`ingest.Derive`) y los reemplaza atómicamente por host.

## Goals / Non-Goals

**Goals:**
- Hacer explícito y verificable que ambos ámbitos no se sincronizan.
- Cubrir con tests de contrato que el push y el panel no mezclan ítems locales.
- Documentar el alcance para producto, soporte y desarrollo.

**Non-Goals:**
- Sincronizar o unificar watchlists; cambiar payload, versión o tablas.
- Cambiar UI, mensajes, matching o reglas de ingesta.
- Multitenancy o permisos por usuario.

## Domain Model

- **Watchlist local**: conjunto de tecnologías seguidas por dispositivo,
  declaradas manualmente en la TUI, persistidas en SQLite local. Fuera del
  servidor central.
- **Watchlist central**: conjunto de tecnologías vigiladas del panel, persistido
  en PostgreSQL; incluye ítems manuales del panel e ítems `scan` derivados del
  inventario empujado con CPE.
- **Frontera de sincronización**: no existe contrato de transporte entre ambas
  watchlists. El único estado que viaja en push es inventario, fuentes,
  hallazgos y triage.

Invariantes: un ítem local nunca aparece en payloads ni en tablas PostgreSQL;
un ítem central nunca altera SQLite local; una misma etiqueta puede coexistir
en ambos ámbitos porque sus espacios de nombres son distintos.

## Decisions

### D1. Separación explícita, sin nuevo contrato de transporte

Mantener dos ámbitos sin sincronización y formalizarlo en specs, tests y
documentación. No se agrega campo al payload ni migración.

- **Alternativas:** llevar la watchlist local en el push (requiere contrato v4,
  conciliación manual/scan y decidir propiedad de borrados); fusionar modelos
  (descartado en P0 por alcance). La separación cuesta menos y refleja la
  propiedad actual de los datos.
- **Consecuencia:** si en el futuro se pide vigilancia compartida, será otro
  change con versión de contrato.

### D2. Tests de contrato como guardia anti-mezcla

- `internal/scanpush`: test que serializa `BuildPayload` con watchlist local
  poblada y verifica que las claves del JSON son exactamente las del contrato
  vigente y que ninguna etiqueta/alias local aparece en el payload.
- `internal/tui`: test que actualiza el modelo tras un push/inventario y verifica
  que `watchlistItems` solo cambia por altas/bajas locales, no por inventario.
- `internal/watchlist/postgres` (tag integration): test que verifica que la
  watchlist central contiene solo manuales y `origin=scan`; un ítem local no
  tiene camino de entrada al store del servidor.

- **Alternativas:** solo documentación (no detecta regresiones); test de
  integración E2E completo (más lento y no añade señal). Los tests de contrato
  por paquete son rápidos y precisos.

### D3. Documentación ubicada en la spec del panel

Agregar en `docs/designs/watchlist-panel.md` una sección "Alcance y
sincronización de watchlists" con los dos ámbitos, la tabla de propiedad y la
ausencia de sync; enlazar desde `docs/desarrollo.md` si aplica al operador.

- **Alternativas:** nuevo documento extenso (duplica contexto existente). El
  diseño del panel es el lugar natural.

## Risks / Trade-offs

- **[Expectativa de usuario de vigilancia compartida]** → la documentación y
  specs lo hacen explícito; una mejora futura requiere change propio.
- **[Tests de push demasiado acoplados a claves]** → usar la lista de claves
  esperadas del contrato vigente y fallar con el exceso explícito.
- **[Doble mantenimiento de watchlist local y central]** → aceptado por diseño;
  P0 comparte reglas puras y P1 fija la frontera.

## Migration Plan

1. Tests de contrato/documentación (carácter guardia; verificar que describen
   el comportamiento actual).
2. Actualizar `docs/designs/watchlist-panel.md`.
3. Verificación completa.
4. Rollback: revertir MR; sin cambios de datos ni despliegue.
