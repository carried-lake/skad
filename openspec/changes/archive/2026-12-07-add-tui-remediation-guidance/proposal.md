# Proposal

## Why

El detalle de la TUI priorizada explica qué hallazgo es, su severidad, sus
fuentes y un resumen, pero no dice qué hacer para resolverlo. La persona queda
con el diagnóstico y debe salir a buscar el comando o los pasos en otra parte,
justo cuando el panel ya identificó la versión corregida, el puerto expuesto o
la llave SSH sin uso. El objetivo es cerrar ese último tramo dentro de la misma
pantalla, debajo de "Resumen", sin ejecutar nada y sin depender de la red.

## What Changes

- Agregar un planificador de remediación local y determinista que, a partir del
  hallazgo y de la familia/backend de paquetes, produce un resumen accionable y
  una lista de pasos con comandos cortos cuando corresponden.
- Cubrir CVEs detectadas por distro (Debian/Ubuntu, Arch, Windows/MSRC y
  catálogo de fixtures) y los tres hallazgos de exposición: Telnet, SSH sin uso
  y servicios en todas las interfaces.
- Mostrar el bloque "Solución" en un panel propio debajo de los paneles de
  hallazgos y detalle de la vista priorizada, con comandos mostrados como
  referencia y nunca ejecutados.
- Hacer desplazable el detalle priorizado cuando el foco está en el panel
  derecho, para que la sección nueva siga siendo alcanzable en terminales
  chicas donde el contenido excede la altura.
- Actualizar la ayuda de la TUI y la documentación funcional para describir el
  bloque y el desplazamiento.

### Fuera de alcance

- No se ejecutan comandos ni se aplican parches desde la TUI.
- No se agregan fuentes de red, referencias externas ni migraciones; la guía se
  deriva solo de datos que el escaneo ya tiene.
- No cambia el contrato JSON de `inventory`, ni el panel web, ni la vista de
  inventario por servicio.
- No se editan archivos del sistema (`authorized_keys`, configuración de
  servicios) ni se automatiza el firewall; solo se indican pasos y comandos de
  referencia.
- No se modifica la lógica de priorización ni de detección de CVEs.

## Capabilities

### New Capabilities

- `remediation`: generación determinista de recomendaciones, pasos y comandos
  de referencia por hallazgo, según su tipo y la familia/backend del host.

### Modified Capabilities

- `inventory-tui`: el detalle priorizado incorpora la sección "Solución" debajo
  de "Resumen" y el panel de detalle se puede desplazar con el foco puesto en
  él.

## Impact

- Código nuevo: `internal/remediation` con su planner y tests.
- TUI: `internal/tui/view.go` (bloque de solución), `internal/tui/update.go`
  (desplazamiento del detalle), `internal/tui/model.go` (estado de scroll) y
  `internal/tui/commands.go`/ayuda si hace falta exponer la tecla.
- Tests y golden: `internal/tui/*_test.go` y
  `internal/tui/testdata/model_100x30.golden`.
- Documentación: `docs/resumen.md` y `docs/tutorial-skad.md`.
- Sin cambios en dependencias, esquema de base de datos ni API HTTP.
