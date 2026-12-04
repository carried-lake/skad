# Revisión de diseño: panel de watchlist y CVEs

- **Fecha:** 2026-12-01
- **Fuente:** `DESIGN.md` (Track A, panel local)
- **Estado:** histórico. Lo vinculante vive en [`../../DESIGN.md`](../../DESIGN.md).

Este documento conserva los reportes de la revisión de diseño. No se actualiza
con el código; las referencias de línea son las del momento de la revisión.

## Design Review Completion Summary

```
  +====================================================================+
  |         DESIGN PLAN REVIEW — COMPLETION SUMMARY                    |
  +====================================================================+
  | System Audit         | DESIGN.md = brief de producto, sin tokens   |
  |                      | UI scope: panel server-rendered + detalle    |
  | Step 0               | 4/10 inicial; foco: las 7 dimensiones        |
  | Pass 1  (Info Arch)  | 3/10 → 8/10 after fixes                      |
  | Pass 2  (States)     | 3/10 → 8/10 after fixes                      |
  | Pass 3  (Journey)    | 4/10 → 8/10 after fixes                      |
  | Pass 4  (AI Slop)    | 4/10 → 8/10 after fixes                      |
  | Pass 5  (Design Sys) | 3/10 → 8/10 after fixes                      |
  | Pass 6  (Responsive) | 1/10 → 8/10 after fixes                      |
  | Pass 7  (Decisions)  | 2 resueltas, 0 diferidas                     |
  +--------------------------------------------------------------------+
  | NOT in scope         | escrito (6 ítems)                            |
  | What already exists  | escrito                                      |
  | TODOS.md updates     | 0 propuestos                                 |
  | Approved Mockups     | 0 generados, 0 aprobados                     |
  | Decisions made       | 22 agregadas al plan                         |
  | Decisions deferred   | 0                                            |
  | Overall design score | 1/10 → 8/10                                  |
  +====================================================================+
```

### NOT in scope

- **Mockups visuales.** El binario de diseño está instalado pero no tiene API key
  de imagen; no se sustituyen por wireframes a mano.
- **Tema elegible por el usuario.** Solo `prefers-color-scheme`, sin selector
  persistente.
- **Skeleton o spinners.** El HTML es server-rendered; el único estado en curso
  es el botón de sync.
- **Paginación keyset.** Reemplazada por `Ver más` por fecha.
- **Notificaciones, login, multiusuario, deploy público.** Fases F4 y F5.
- **Cruce noticias-CVEs.** Fase F6.

### What already exists

- `net/http` `ServeMux` con patrones método+ruta (Go 1.25) para las rutas nuevas.
- `logRequests` y `lib/log` (slog) para el logging de requests.
- `supabase.NewPool`, migraciones aditivas e idempotentes.
- `handlers/pagination.go` para `parseRango`/`parseFechaParam` (el cursor no se
  reusa: no expresa el orden por severidad).
- `handlers.RequireAuth`, que **no** aplica al panel (loopback, sin bearer).

### Unresolved Decisions

Ninguna: las 22 decisiones se respondieron y se aplicaron al plan.

## What I noticed about how you think

- Elegiste "panel web sin notificaciones" sobre alertas. Querés ver el problema
  antes de automatizar la interrupción.
- "puedes crear este repo estilo monolito, traer aca lo que necesites del otro
  proyecto": preferís reusar el pensamiento y adaptarlo, no copiar el alcance
  completo de `feed-api`.
- Elegiste local sin login. Separás aprender de operar; no querés auth antes de
  que el panel sirva.
- Cuando el modo recomendado era otro, elegiste el que te sirve a vos. Eso es
  criterio de producto, no obediencia.

