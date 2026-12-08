# Tasks

## 1. Arte y ánimo de Ping

- [x] 1.1 Escribir primero `TestPingArtAnchoFijo` (los cuatro ánimos ocupan 6 líneas de 12 columnas ASCII) y ver el rojo con `go test ./internal/tui -run TestPingArtAnchoFijo`; luego crear `internal/tui/ping.go` con los tipos de ánimo y tono, las constantes de geometría y `pingArt`, y cerrar en verde con el mismo comando. Recortar los comentarios del borrador a dos líneas como máximo.
- [x] 1.2 Escribir primero `TestPingMood` (cargando → escaneando, actuar/exposición → alerta, nada para revisar → al día, solo revisar → tranquilo) y ver el rojo con `go test ./internal/tui -run TestPingMood`; implementar `pingMood` y cerrar en verde con el mismo comando.
- [x] 1.3 Escribir primero `TestPingRenderSinColor` (renderizar los cuatro ánimos y comprobar seis líneas de 12 columnas tras quitar ANSI) y ver el rojo con `go test ./internal/tui -run TestPingRenderSinColor`; agregar `pingStyles` con la paleta existente y `renderPing`, y cerrar en verde con el mismo comando.
- [x] 1.4 Escribir primero `TestPingCaption` (cada ánimo devuelve una frase no vacía y la de escaneo menciona que revisa) y ver el rojo con `go test ./internal/tui -run TestPingCaption`; implementar `pingCaption` y cerrar en verde con el mismo comando.

## 2. Cabecera adaptativa

- [x] 2.1 Escribir primero `TestPingSoloConEspacio` (en `100x30` no hay Ping y la cabecera mide 4 líneas; en `100x45` hay Ping, la cabecera mide 6 y el título sigue visible) y ver el rojo con `go test ./internal/tui -run TestPingSoloConEspacio`; implementar `showPing()`, ajustar `headerHeight()` y unir Ping con el texto en `renderHeader()`, y cerrar en verde con el mismo comando.
- [x] 2.2 Verificar que el layout sin mascota no cambió con `go test ./internal/tui` (incluye `TestGolden100x30` y los tests de tamaño) y corregir cualquier regresión de alto o ancho antes de seguir.

## 3. Pantalla de carga

- [x] 3.1 Escribir primero `TestPantallaCargaMuestraPing` (con `loading` y sin servicios, el render contiene el dibujo de escaneo y una frase de revisión) y ver el rojo con `go test ./internal/tui -run TestPantallaCargaMuestraPing`; agregar el dibujo y la frase a `renderLoading()`, y cerrar en verde con el mismo comando.

## 4. Recursos de marca

- [x] 4.1 Copiar `ping-tranquilo.svg`, `ping-alerta.svg`, `ping-escaneando.svg`, `ping-al-dia.svg` y `ping-isotipo.svg` desde `mascota skad/` a `docs/brand/` y verificar que existen y son XML válido con `python3 -c 'import glob, xml.etree.ElementTree as ET; [ET.parse(p) for p in glob.glob("docs/brand/*.svg")]'`.
- [x] 4.2 Verificar que los SVG son material de marca y no se leen en ejecución: `grep -rn "go:embed" internal cmd` no debe mostrar referencias a `docs/brand`, y `go build ./...` sigue compilando.

## 5. Integración y regresión

- [x] 5.1 Ejecutar `go test ./...`, `go vet ./...` y `gofmt -l .`; los tres deben terminar sin errores ni archivos listados.
- [x] 5.2 Verificar el comportamiento observable con `go run ./cmd/tui --fixtures` en una terminal de al menos `100x45`: Ping aparece en la cabecera y cambia de ánimo al recargar; al reducir por debajo de `100x45` desaparece y la cabecera vuelve a cuatro líneas.
- [x] 5.3 Repetir la verificación con `--no-color` y confirmar que el dibujo y el texto se conservan sin códigos de color.

## Workflow follow-up

- Archivar el change con `/opsx-archive` después de que los tests, `go vet` y `gofmt` estén verdes y la revisión esté aprobada.
- La carpeta `mascota skad/` se eliminó el 2026-12-08 con confirmación del usuario, después de copiar los SVG y adaptar el código.
