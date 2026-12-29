# Evidencia de verificación manual (tarea 7.2)

Fecha: 2026-12-17
Entorno: Linux, tmux (`-x 100 -y 30`), repositorio en `/home/fabian/Proyectos/skad`.

## Comandos ejecutados

```bash
go run ./cmd/tui --fixtures --no-survey --db /tmp/opencode/evidence-tui.db
go run ./cmd/tui --fixtures --no-survey --no-color --db /tmp/opencode/evidence-tui.db
```

Se recorrieron las cinco pestañas con `1`–`5`, `tab`, `enter`, `esc`, `?`,
`pgdown` y redimensionado de la ventana tmux a `60x14`, `80x24` y vuelta a
`100x30`.

## Comprobaciones observadas

- **Cabecera y títulos**: `SKAD · fabian`; `1 actuar · 0 revisar · severidad ≥
  ALTA · 4 exposición`; pestañas `Prioridad`, `Inventario`, `Cambios`,
  `Tecnologías` y `Agente (en trabajo)`. Paneles `ACTUAR`/`REVISAR`, `CAMBIOS`,
  `AGENTE` y `Noticias`.
- **Pie contextual**: en Prioridad `[j/k] mover [tab] panel [enter] abrir [s]
  severidad [?] ayuda [q] salir`; en Inventario agrega `[/] filtrar` y `[a] ver
  todas`; en Cambios `[r] recargar [esc] volver [?] ayuda [q] salir`; en
  Tecnologías agrega `[e] editar`; en Agente solo `ayuda` y `salir`.
- **Cuatro paneles y foco**: `tab` tres veces dejó el foco en Noticias y el pie
  mostró `[j/k] desplazar`. En `100x30` y `80x24` se ven Hallazgos, Detalle,
  Solución y Noticias, con la fila superior más alta que la inferior.
- **Resize `60x14`**: la vista muestra `Solución y Contexto ocultos: agrandá la
  terminal`; al volver a `100x30` reaparecen Solución y Noticias conservando la
  selección.
- **Ayuda**: `?` mostró todas las pestañas y severidades (`CRÍTICA` → `TODAS`)
  sin puntos suspensivos; `pgdown` desplazó hasta `(28/28)` y `esc` la cerró.
- **Popup de exposición**: `enter` sobre el Telnet mostró `Telnet · ALTA`,
  `Tipo: Telnet`, `Servicio: telnetd · 23`, `Severidad: ALTA`, `Evidencia: ss:
  0.0.0.0:23 (todas)`, `Fuente: —`, `Acción: Actuar`, `Triage: NUEVO` y `esc
  cerrar`; `esc` lo cerró conservando la selección. También se verificó con
  `--no-color`.
- **Relevantes**: en Inventario la cabecera indicó `5/5 relevantes · 0 afectan ·
  576 revisadas` y la lista incluyó `telnetd` sin pulsar `a`.
- **CVE-2020-1472**: en Inventario → samba se navegó la lista de CVEs recientes
  (detalle enfocado, `pgdown`) y la fila mostró `CVE-2020-1472` con severidad
  resuelta `CRÍTICA` y marca `KEV` (la fila de `CVE-2020-1472` dejó de mostrar
  `S/D`). En Prioridad no aparece porque el catálogo de demo la marca
  `no_afecta`, conforme a la regla de estado.
- **Sin avisos de permisos reales**: no aparecieron avisos de `authorized_keys`,
  `lastlog`, `lastlog2` ni `wtmp` del host en modo fixtures.

Resultado: OK.
