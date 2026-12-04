# Design

## Context

Ver `proposal.md`. Referencias estudiadas: Vuls (bases locales, detección
separada del enriquecimiento, una opinión por fuente, diff entre escaneos),
OpenCVE (proyecto por máquina, alertas vs resumen, triage) y Trivy (trivy-db,
cliente/servidor, JSON). Detalle en el documento "Vuls a fondo y API CVE
Noticias" y en `ROADMAP.md` (Track C).

## Goals / Non-Goals

**Goals:**

- Un binario `cmd/tui` que se copia a una VM y funciona sin Postgres.
- Detección por versión exacta para el host y los contenedores.
- Separar "¿me afecta?" (detect) de "¿qué tan grave es en la práctica?"
  (enrich, exposure).
- Una pantalla que responde primero qué hacer y después muestra el inventario.

**Non-Goals:**

- Ver `proposal.md` (Out of Scope).

## Decisions

### D1. Un módulo, dos binarios

`cmd/tui` y `cmd/server` en el mismo `go.mod`. La lógica vive en `internal/`.
Cada binario importa solo su implementación de `store.Store`, así que
`go build ./cmd/tui` no incluye `pgx`. Alternativa descartada: repos separados,
porque hoy hay un solo equipo y un solo ritmo de versiones.

### D2. SQLite sin CGO para la TUI

Un archivo local, sin servidor, que no agrega superficie de ataque a la máquina
escaneada y mantiene el binario estático. Postgres queda para `cmd/server`.

### D3. Trivy como binario externo

`internal/detect` ejecuta Trivy a través del mismo `Runner` de
`internal/discovery` (testeable con fixtures) y traduce su JSON. Leer trivy-db
desde Go queda para
después: acopla al formato interno de la base. La versión se fija por checksum;
la base se cachea y su fecha se muestra.

### D4. Ámbito de escucha, no "expuesto a internet"

`todas` (`0.0.0.0`, `::`, `*`) es una señal de exposición, no una prueba. La UI
dice "escucha en todas las interfaces", no "expuesto a internet".

### D5. Una opinión por fuente

Cada CVE guarda por separado lo que dice cada fuente (distro o trivy-db, NVD,
KEV, EPSS). La severidad mostrada en la lista es la de mayor confianza
disponible, y el detalle muestra todas.

### D6. Regla de priorización

Un hallazgo va a **Actuar ahora** si el servicio escucha en `todas` o `red`,
la severidad es alta o crítica, y hay explotación activa (KEV, noticia de
explotación o EPSS sobre un umbral configurable; por defecto 0.5). Un hallazgo
de exposición alta (Telnet en `todas`) también va a Actuar ahora. Todo lo demás
va a **Revisar después**. La regla vive en una función pura con tests de tabla.

### D7. Fixtures para la demo

`--fixtures` sigue funcionando sin red: usa salidas de Trivy, KEV y EPSS
guardadas en `demo/`, además del catálogo JSON actual.

## Risks / Trade-offs

- Cadena de suministro de Trivy → versión fijada y checksum.
- `lastlog` no existe en todas las distros → probar `lastlog`, `lastlog2` y
  `wtmp`, y decir cuál se usó.
- Formato de `ss` distinto entre versiones → fixtures de más de una distro.
- Los paquetes ya están en `internal/` (C0); nuevos movimientos deben ir en un
  MR separado para no mezclar el diff.

## Open Questions

- Umbral de EPSS por defecto: decidido en 0.5, configurable en
  `priority.DefaultEPSSThreshold` y documentado en la TUI.
- Relación escaneo–watchlist: decidida el 2026-12-03. El escaneo complementa la
  watchlist, crea entradas `exact` por servicio y se reemplaza en cada corrida;
  la watchlist manual cubre lo que el escaneo no ve. Se implementa en F2.
