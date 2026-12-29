# Design: mascota Ping en la TUI

## Context

Ver `proposal.md` para la motivación. El código base relevante:

- `internal/tui/view.go`: `renderHeader()` arma cuatro líneas y las une con
  `lipgloss.JoinVertical`; `renderLoading()` centra un bloque de texto.
- `internal/tui/update.go`: `headerHeight()` devuelve `4` y `bodyHeight()` lo
  descuenta del alto disponible.
- `internal/tui/model.go`: el modelo expone `loading`, `report.Actuar`,
  `report.Revisar`, `findings`, `width` y `height`.
- `internal/tui/styles.go`: paleta semántica (`styleOK`, `styleDanger`,
  `styleMuted`, `colorInfo`, `colorText`) que la vista ya usa.
- `internal/tui/view_test.go`: `renderASCII()` elimina el color con
  `colorprofile.ASCII`; los golden de `100x30` no deben cambiar.
- `AGENTS.md`: comentarios de dos líneas como máximo y funciones atómicas.

Los dibujos y el borrador viven en `mascota skad/`; el borrador incluye un
parche, pero se integra como archivos nuevos y ediciones mínimas.

## Goals / Non-Goals

**Goals:**

- Integrar la mascota sin agregar estado al modelo ni dependencias.
- Mantener el layout actual cuando no hay espacio y no tocar los golden de
  `100x30`.
- Dejar helpers puros y testeables: ánimo, geometría, render y frase.
- Conservar el dibujo con `--no-color` y en consolas Windows.

**Non-Goals:**

- Animar la mascota, cargar los SVG en tiempo de ejecución o mostrarla fuera de
  la TUI.
- Cambiar `60x14` (terminal pequeña), la paleta global o los paneles.
- Persistir preferencias de la mascota o agregar atajos.

## Decisions

1. **Módulo propio `internal/tui/ping.go`.** Agrupa constantes, tipos de ánimo y
   tono, `pingArt`, `renderPing` y `pingCaption`; `view.go` solo gana dos
   llamadas. Alternativa descartada: incrustar todo en `view.go`, que ya supera
   las 1000 líneas.

2. **Umbral `pingMinWidth=100`, `pingMinHeight=45` y `showPing()`.** La cabecera
   crece de 4 a 6 líneas solo con espacio suficiente; `headerHeight()` consulta
   `showPing()`. Alternativa descartada: mostrar siempre el dibujo, que quita
   filas a los paneles en `100x30` y rompe los golden existentes.

3. **Precedencia del ánimo: cargando → alerta → al día → tranquilo.** Mientras
   carga, el resultado anterior es stale y manda el escaneo; luego pesa lo que
   requiere acción; "al día" solo si no hay nada para revisar. Alternativa
   descartada: priorizar "al día" sobre alerta, que ocultaría exposición.

4. **Dibujo por tramos con tono semántico.** `pingSeg{text,tone}` separa el arte
   del color; `pingStyles` mapea cada tono a la paleta existente y Lip Gloss
   aplica el perfil de color. Alternativa descartada: ANSI embebido en el
   string, que rompe `--no-color` y los tests de ancho.

5. **Geometría fija de 12x6 con `pingGap=2`.** La cabecera une a Ping y el texto
   con `JoinHorizontal`; el texto se trunca a `ancho-14` y lleva una línea en
   blanco arriba y otra abajo para centrarse sobre seis líneas. Alternativa
   descartada: dibujo adaptable, que complica el test de ancho fijo sin
   beneficio visible.

6. **Pantalla de carga con ánimo escaneando.** Se reutiliza `renderPing` y una
   frase de `pingCaption`; no hay temporizador ni animación.

7. **Recursos en `docs/brand/` sin `go:embed`.** Los SVG son material de marca,
   no se leen en ejecución; copiarlos evita peso en el binario y mantiene la
   carpeta de entrada fuera del build. Alternativa descartada: incrustarlos,
   innecesario para la TUI.

8. **Comentarios alineados a `AGENTS.md`.** El borrador trae bloques largos; al
   integrar se recortan a título y una línea, y cada helper queda con una sola
   responsabilidad.

## Risks / Trade-offs

- **Texto recortado en el umbral exacto** → `truncate()` usa `ancho-14` y el
  texto ya se truncaba por línea; se prueba en `100x45`.
- **Regresión de alto del cuerpo** → `headerHeight()` es la única fuente y
  `bodyHeight()` lo descuenta; el test de `100x30` y el de `100x45` cubren ambos
  caminos.
- **Ancho variable por caracteres no ASCII** → el arte se limita a ASCII
  imprimible y se prueba que cada línea mide 12 bytes.
- **Consolas sin color o Windows** → `renderASCII` debe conservar el dibujo; el
  test compara el texto sin ANSI.
- **Distracción visual** → solo aparece con espacio y no reemplaza totales ni
  banner; el umbral es la válvula de escape.
- **Deriva entre SVG y ASCII** → los SVG son material de marca y los tests
  fijan el arte ASCII; no se sincronizan automáticamente.

## Migration Plan

- Cambio aditivo: archivos nuevos y dos ediciones en la TUI; sin migraciones de
  datos ni configuración.
- Rollback: eliminar `ping.go`, `ping_test.go` y `docs/brand/`, y revertir las
  llamadas en `view.go`/`update.go`.
- Verificación antes de archivar: `go test ./internal/tui/...`, `go test ./...`,
  `go vet ./...` y `gofmt -l .`.
