# Design

## Context

Ver `proposal.md` para la motivación y los deltas de `specs/` para el contrato
de comportamiento. El código actual concentra la TUI en `internal/tui/view.go`
(render de paneles, footer, ayuda, títulos), `update.go` (foco, teclas,
redimensionado), `model.go` (estado y offsets), `survey.go` (encuesta) y
`styles.go` (paleta). La priorización se arma en
`internal/inventory/inventory.go` (`buildCandidates`/`buildPriority`) y los
planes en `internal/remediation`. Los tests de layout están en
`internal/tui/view_test.go`, `tabs_test.go`, `survey_test.go` y `update_test.go`;
los golden viven en `internal/tui/testdata/`.

Hechos observados que condicionan el diseño:

- `buildCandidates` incluye todas las CVEs devueltas por el catálogo sin mirar
  `cve.Status`; por eso `no_afecta` entra en Prioridad, mientras
  `Inventory`/`catalog.Counts` solo cuentan `afecta`.
- `view.go` usa `m.field("Estado", "afecta", ...)` fijo en el detalle de
  Prioridad, y `bottomPanelHeight` ajusta la fila inferior al contenido; la
  superior recibe el resto, invirtiendo proporciones.
- `focus` solo tiene `focusServices`/`focusDetail`; no hay offsets para
  Solución/Contexto. `renderHelp` trunca la descripción a `contentW-14`.
- La encuesta titula `ENCUESTA DE INICIO`, el pie usa etiquetas largas y
  `skipSurvey` descarta el borrador sin confirmar.
- Bubble Tea v2 expone `tea.View.MouseMode` (`MouseModeCellMotion`), y
  `tea.MouseClickMsg` trae `X`, `Y` y `Button`; no hace falta dependencia nueva.
- `renderPriorityRow` trunca `id` a 14 columnas y después `truncate(line,width)`
  corta el resultado en 80×24; `openPriorityPopup` retorna sin abrir nada si
  `candidate.CVEID == ""`, y `renderPopup` solo acepta `catalog.CVE`.
- `movePriority` usa `priorityPanelRows()` para `pgdown`/`pgup`, derivado del
  alto superior que antes cambiaba con el contenido; de ahí UX-16.
- `visibleServices` filtra por `service.Mapped` antes de mirar hallazgos; un
  servicio con exposición en Prioridad puede quedar fuera de relevantes.
- `SelectMetadataIDs` ordena por severidad y deja `sin dato` al final; CVE en
  KEV/EPSS sin severidad pueden quedar fuera del límite de metadatos.
- `fixtureExposure` solo desactiva `authorized_keys`/últimos accesos para
  Windows; con `--fixtures` en Linux `exposure.Review` sigue usando `HomeKeys`
  y `LinuxAccess` reales.

## Goals / Non-Goals

**Goals:**

- Una sola fuente de verdad para el estado `afecta`/`no_afecta` en candidatos,
  detalle, popup, `inventory --json` y remediación.
- Layout priorizado determinista (65/35), cuatro paneles enfocables y
  desplazables, resize seguro y aviso explícito de paneles ocultos.
- Pie contextual por pestaña, etiquetas breves, títulos coherentes, ayuda
  completa y mouse en ttyd/navegador.
- Encuesta con descarte confirmado cuando hay borrador y copy correcto.
- Filas priorizadas con ID de CVE completo, paginación reversible, popup
  genérico para exposición y relevantes que incluyen servicios con hallazgos.
- Severidad faltante completada por metadatos y demo aislada de archivos reales.
- Tests rojos antes de cada cambio, actualización de goldens y docs; sin
  cambiar el contrato JSON v2 ni agregar dependencias.

**Non-Goals:**

- Modificar el panel web, `DESIGN.md`, la API, Postgres, migraciones o el
  scanner.
- Implementar la pestaña Agente o rediseñar Inventario/Cambios/Tecnologías más
  allá de títulos, pie, ayuda, scroll y mouse.
- Cambiar la paleta, `--no-color`, la prioridad por severidad, KEV/EPSS/CSIRT,
  ni la carga asíncrona de contexto salvo completar severidad faltante.
- Cambiar las reglas de descubrimiento; en demo solo se aíslan las fuentes
  reales de exposición y se agregan datos de ejemplo.
- Hacer que el mouse reemplace al teclado o agregar selección por arrastre.

## Decisions

1. **Filtrar candidatos por estado en `inventory` y usar el estado real en la
   vista.** En `buildCandidates` se omiten las CVEs cuyo `Status` no sea
   `afecta` (comparación sin mayúsculas), y `buildPriority` conserva los mismos
   filtros para TUI y `inventory --json`. El detalle priorizado deja de escribir
   `afecta` fijo: resuelve el estado desde el candidato/catálogo y usa
   `statusLabel`. En `openPriorityPopup`, el respaldo toma el mismo estado en
   vez de inventarlo. Alternativa descartada: mostrar `no afecta` dentro de
   Prioridad; una CVE que no afecta no es un hallazgo priorizable y seguiría
   generando ruido en la lista.

2. **Guardar versión instalada y estado internos en el candidato para que
   remediación no recomiende bajar versiones.** `priority.Candidate` gana
   `Status` e `InstalledVersion` con `json:"-"` (o se completan en
   `buildCandidates` desde el inventario), de modo que `inventory --json` y
   `POST /api/scans` conservan exactamente el contrato actual. En
   `remediation.For`, antes de elegir el plan de sistema, si el estado no es
   `afecta` o `detect.Vercmp(installed, fixed) >= 0`, se devuelve un plan que
   dice que la versión instalada ya cubre el hallazgo y no incluye paso ni
   comando de actualización. Se reutiliza `detect.Vercmp` ya existente.
   Alternativa descartada: cambiar el contrato JSON para exponer esos campos;
   no hace falta para el objetivo y rompería compatibilidad.

3. **Layout 65/35 con una única función de reparto.** `priorityLayout(bodyH)`
   devuelve `(topH, bottomH, showBottom)`; `topH` usa el 65 % redondeado y
   `bottomH = bodyH - topH`. La fila inferior se oculta si `bottomH` no alcanza
   un mínimo de `5` filas (borde, título y contenido) o si `topH <= bottomH`.
   En ese caso `bodyH-1` filas quedan para la fila superior y una línea visible
   avisa `Solución y Contexto ocultos: agrandá la terminal`. Las alturas ya no
   dependen de `solutionLines`/`contextLines`; el contenido excedente se
   recorta al panel y se alcanza con scroll. Alternativa descartada: mantener
   altura por contenido y solo limitar la fila inferior; seguiría saltando al
   navegar.

4. **Cuatro paneles con offsets separados y foco explícito.** Se agregan
   `focusSolution` y `focusContext` al enum de foco y `solutionOffset`/
   `contextOffset` al modelo (más `helpOffset` para la ayuda). `tabCycle(view)`
   define el orden: Prioridad recorre servicios → detalle → solución → contexto;
   Inventario y Tecnologías conservan servicios ↔ detalle; Cambios y Agente no
   agregan paneles. `esc` en cualquier panel de Prioridad devuelve el foco a la
   lista. `j/k`, flechas, `pgup/pgdown`, `home/end` desplazan el panel enfocado
   (lista mueve selección, texto mueve offset). Al cambiar de hallazgo se
   reinician `detailOffset`, `solutionOffset` y `contextOffset`. El pie usa
   `mover` en listas y `desplazar` en paneles de texto. Alternativa descartada:
   un scroll único compartido; perdería la posición independiente de Solución y
   Contexto.

5. **Resize determinista con `ensureVisible`.** `WindowSizeMsg` continúa
   llamando `clamp()`, pero además recalcula el offset mínimo para que el
   cursor quede dentro de las filas visibles en la lista activa (servicios,
   prioridad, CVEs, watchlist). Si el foco estaba en un panel oculto por alto
   insuficiente, se redirige a la lista o al detalle visible; los offsets de
   texto se reclampan contra el nuevo alto. Alternativa descartada: esperar al
   siguiente `j/k` para corregir el scroll, que es el bug UX-03.

6. **Pie como tabla de acciones por vista, no listas ad hoc.** Se reemplaza el
   `if` de `footerLines` por `footerItems(view)` con pares
   `{tecla, etiqueta, acción}` según la tabla del informe (Prioridad,
   Inventario, Cambios, Tecnologías, Agente). La misma tabla alimenta el
   render, la ayuda y el hit-testing del mouse. `Update` condiciona `/` y `a` a
   Inventario y `s` a Prioridad; `v`/`n` siguen como alias de teclado de la
   spec vigente pero no se dibujan en el pie. Las etiquetas se escriben en
   español con máximo dos palabras (`abrir`, `ver todas`, `guardar`,
   `descartar`, `continuar`, `volver`). Alternativa descartada: ocultar solo
   algunos botones con reglas dispersas; volvería a desincronizar pie, ayuda y
   teclas.

7. **Títulos como constantes y copia única.** Se centralizan las cadenas de
   marca/títulos (`SKAD`, `ACTUAR`, `REVISAR`, `CAMBIOS`, `WATCHLIST`,
   `Noticias`) en helpers/constantes usados por cabecera, carga, tiny, paneles,
   encuesta y pruebas. `actionLabel` devuelve `Actuar`/`Revisar` para que el
   detalle y las listas usen el mismo nombre. Alternativa descartada: cambiar
   solo el render y dejar tests/docs con textos viejos.

8. **Ayuda con wrap y scroll, sin truncado.** `renderHelp` calcula filas
   `{atajo, descripción}`, envuelve la descripción en `contentW - etiquetaW` y
   repite la sangría en las líneas de continuación; la ventana usa
   `clamp(m.width-8, 40, 120)` y `helpOffset` con `j/k/pgup/pgdown` si excede
   `m.height-2`. El pie del modal indica `j/k mover` y `esc cerrar`; `esc`,
   `?` y `q` cierran. Alternativa descartada: ampliar a 194 columnas; en
   terminales angostas seguiría cortando.

9. **Mouse por hit-testing puro sobre el layout actual.** `View()` devuelve
   `v.MouseMode = tea.MouseModeCellMotion`. En `Update` se maneja
   `tea.MouseClickMsg` con botón izquierdo: las funciones `hitTab`, `hitFooter`
   y `hitRow` calculan la zona a partir de las mismas funciones de layout
   (`headerHeight`, `footerLines`, offsets y anchos) sin parsear ANSI. Un clic
   en pestaña cambia la vista; en fila selecciona y enfoca la lista; en pie
   ejecuta la acción asociada (reutilizando el mismo despacho que la tecla;
   en botones compuestos `j/k`/`pgup/pgdn` avanza una fila/página y `tab` rota
   el panel). Clics fuera de zonas activas se ignoran. Alternativa descartada:
   pedir confirmación por cada clic o parsear el string renderizado, más
   frágil y no testeable sin TUI real. `ttyd` ya reenvía los eventos apenas
   Bubble Tea activa el modo mouse.

10. **Descarte de encuesta en dos pasos.** `surveyState` suma `confirmDiscard`.
    `esc`/`q` con `pendingAdds` o `pendingDeletes` no vacíos abre una
    confirmación modal (`enter descartar`, `esc volver`); volver conserva
    borrador, foco y cursor, y confirmar llama a `skipSurvey`. Sin cambios,
    `skipSurvey` corre directo. El resultado de omisión usa siempre `Sin
    cambios en la watchlist` y un detalle que distingue borrador vacío de
    cambios descartados; se elimina la frase de valores por defecto. La
    encuesta se titula `WATCHLIST` y sus botones dicen `guardar`/`descartar`/
    `continuar`. Alternativa descartada: confirmar siempre; molesta en el caso
    sin cambios y contradice el flujo rápido.

11. **Dependencia de los changes activos.** `add-tui-watchlist-onboarding-tabs`
    todavía no está sincronizado en `openspec/specs/local-watchlist` y los
    changes de Ping/entorno agregan requisitos a `inventory-tui`. Este change
    documenta su contenido en la delta de `Layout de inventario` y requiere que
    esos changes se sincronicen/archiven antes de archivar el nuestro. No se
    editan `openspec/specs/` a mano; la sincronización se hace con el flujo
    `/opsx-sync` correspondiente. Alternativa descartada: duplicar sus
    requisitos en este change, que agravaría el conflicto.

12. **El ID de CVE se reserva primero en la fila priorizada.** `renderPriorityRow`
    arma las columnas por prioridad de recorte: severidad y marcas conservan
    su ancho, el ID se muestra completo siempre que quepa (o se omite el
    servicio/puerto antes), y luego servicio y puerto se acortan u omiten según
    el ancho restante. Nunca se trunca el ID ni se parte en dos filas. Prueba
    en 80×24 con cinco CVEs distintas. Alternativa descartada: ensanchar la
    columna del ID, que quitaría servicio en todas las terminales.

13. **Popup de detalle genérico para CVE y exposición.** Se reemplaza el estado
    de popup por un detalle que acepta campos de candidato y, si existe, la
    `catalog.CVE` asociada. `openPriorityPopup` construye el detalle para
    cualquier candidato seleccionado: usa la CVE cuando existe; para Telnet o
    cualquier exposición arma título con tipo/servicio, severidad, puerto,
    evidencia, fuente, acción y triage. El modal reutiliza wrap/scroll/cierre
    actuales. Un hallazgo sin CVE deja de ser un no-op silencioso. Alternativa
    descartada: seguir usando `catalog.CVE` con campos vacíos, que mostraría
    una ficha de CVE engañosa.

14. **Página priorizada derivada del layout fijo.** `priorityPageSize()` se
    calcula con el mismo `priorityLayout(bodyH)` fijo y las filas de cabecera
    visibles, no con el alto que ocupaba el contenido seleccionado. `pgdown` y
    `pgup` aplican la misma cantidad de candidatos (clamp en extremos), de modo
    que en 58 filas con todas las severidades y en 80×24 se vuelve al primer
    hallazgo. Se prueba la ida y vuelta después de UX-01. Alternativa
    descartada: guardar el delta del último `pgdown`; innecesario si la página
    es función pura del tamaño.

15. **Relevantes incluye servicios con hallazgos priorizados.** `visibleServices`
    deja de filtrar solo por `Mapped`: en modo relevantes incluye un servicio si
    está mapeado o si algún candidato de Prioridad lo referencia por nombre,
    producto, puerto escuchado o etiqueta de servicio. Se conserva el filtro de
    texto y el toggle `a` para "todas" las unidades no internas. En fixtures se
    asegura que `telnetd`/puerto 23 quede vinculado al hallazgo Telnet para que
    aparezca sin pulsar `a`. Alternativa descartada: agregar todos los servicios
    sin mapping a relevantes, que llenaría la lista de ruido ajeno.

16. **Severidad faltante resuelta por metadatos y no por heurística local.** En
    la resolución de metadatos de `inventory`, `SelectMetadataIDs` prioriza
    las CVEs sin severidad que están en KEV o tienen EPSS antes del límite; la
    cadena configurada (CIRCL, NVD, EUVD según disponibilidad) aporta
    `severity` y su procedencia. `ApplyMetadata` actualiza la fila del catálogo
    aun cuando el catálogo decía `sin dato`. Si ninguna fuente la aporta, se
    mantiene `sin dato`/`S/D`. Para `--fixtures` se agrega la severidad de
    CVE-2020-1472 al fixture de metadatos, sin red. Alternativa descartada:
    derivar severidad de KEV/EPSS, que confundiría explotación con gravedad.

17. **Aislar la revisión de exposición en fixtures.** `fixtureExposure` se
    extiende a cualquier familia: con `--fixtures`/`--demo` inyecta
    `exposure.NoKeys` y `exposure.NoAccess`, sin runner de host, igual que ya
    hacía Windows; Telnet y servicios en todas las interfaces se derivan solo
    del inventario fixture. Así no se leen `authorized_keys`, `lastlog`,
    `lastlog2`, `wtmp` ni archivos del usuario real y no aparecen avisos de
    permisos ajenos. Alternativa descartada: suprimir los avisos después de
    leerlos; el I/O real seguiría ocurriendo.

## Risks / Trade-offs

- **La demo Prioridad queda casi vacía de CVEs** → es el comportamiento
  correcto del fixture (`0 afectan`); el hallazgo de exposición Telnet sigue en
  Actuar y los tests de layout usan contenido sintético o CVE afectada.
- **Bajar el panel inferior a 35 % deja menos texto visible** → el scroll de
  Solución/Contexto lo compensa; el aviso cubre el mínimo de 60x14.
- **Mouse con coordenadas y caracteres anchos** → los hit-tests usan los mismos
  helpers de ancho y se prueban en 60x14, 80x24, 100x30 y con filas al final;
  un clic fuera de rango no muta el modelo.
- **Ayuda envuelta crece y desborda** → `helpOffset` con clamp y test de
  `80x24`; en `194x58` debe entrar completa sin `…`.
- **Confusión al archivar cambios previos** → el proposal y las tareas de
  cierre listan el orden de sincronización; no se toca `openspec/specs/` ahora.
- **Regresión de contrato JSON** → los campos nuevos se marcan `json:"-"`; los
  tests de contrato v2 y de push deben seguir intactos.
- **Severidad de demo ausente en metadatos** → el fixture incluye CVE-2020-1472;
  sin fuente se conserva `sin dato` y no se inventa.
- **Relevantes con servicios sin mapping** → solo se agregan los que tienen
  un hallazgo priorizado vinculado; el toggle `a` conserva el resto.
- **Demo con I/O real de exposición** → los tests usan fuentes espía que
  fallarían si se leen `authorized_keys`, `lastlog` o `wtmp` en fixtures.

## Migration Plan

- Cambio de solo código y specs: no hay migraciones de datos ni configuración.
- Orden de implementación: estado CVE, remediación y relevantes → layout,
  IDs, paginación/scroll/resize → pie/teclas/títulos → encuesta → ayuda y
  mouse → severidad de metadatos y demo aislada → goldens/docs/verificación.
- Rollback: revertir los archivos de `internal/inventory`, `internal/priority`,
  `internal/detect/metadata.go`, `internal/remediation`, `internal/tui`,
  fixtures de demo y docs; los datos SQLite/Postgres no cambian.
- Verificación final: `go test ./...`, `go vet ./...`, `gofmt -l .`, y prueba
  manual `skad --demo` / `--no-color` en terminal y, si está disponible, en
  `ttyd`.
