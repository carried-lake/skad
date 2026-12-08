# Proposal: mascota Ping en la TUI

## Why

La TUI ya resume el escaneo con totales, severidades y banner de advertencias,
pero no tiene una identidad visual propia. Una mascota que cambia de ánimo
según el resultado del escaneo permite leer el estado de un vistazo y refuerza
la marca de skad. Los dibujos y el primer borrador del código quedaron en la
carpeta `mascota skad/`; este change los integra al proyecto.

## What Changes

- Incorporar los recursos de marca a `docs/brand/`: `ping-tranquilo.svg`,
  `ping-alerta.svg`, `ping-escaneando.svg`, `ping-al-dia.svg` y
  `ping-isotipo.svg`.
- Agregar el módulo de la mascota en `internal/tui` con el dibujo ASCII de seis
  líneas por doce columnas, sus tramos con tono semántico y la frase de apoyo.
- Mostrar a Ping en la cabecera principal solo cuando la terminal tenga al menos
  `100x45`; con menos espacio la cabecera conserva sus cuatro líneas actuales.
  Con espacio, la cabecera pasa a seis líneas y el texto queda a la derecha.
- Elegir el ánimo a partir del estado del modelo: cargando → escaneando; algo
  en "Actuar ahora" o hallazgos de exposición → alerta; nada que revisar →
  al día; otros hallazgos → tranquilo.
- Mostrar a Ping escaneando y su frase en la pantalla de carga.
- Respetar `--no-color`/`NO_COLOR`: sin color queda el mismo dibujo ASCII. No se
  agregan atajos, datos ni llamadas de red.

### Fuera de alcance

- No se muestra la mascota en el panel web ni en la documentación publicada.
- No hay animaciones, sprites ni imágenes dentro de la TUI: solo ASCII.
- No cambia el contrato JSON de `inventory` ni la lógica de descubrimiento,
  priorización o remediación.
- No se agregan dependencias: se usa Lip Gloss, ya presente.
- No se rediseñan la paleta, el layout de paneles ni los umbrales de terminal
  pequeña (`60x14`).

## Capabilities

### New Capabilities

Ninguna.

### Modified Capabilities

- `inventory-tui`: se agrega el requisito de la mascota Ping en la cabecera y
  en la pantalla de carga, con su adaptación al tamaño de la terminal y la
  conservación del dibujo sin color.

## Impact

- Código: `internal/tui/ping.go` (nuevo), `internal/tui/ping_test.go` (nuevo),
  `internal/tui/view.go` y `internal/tui/update.go`.
- Recursos: `docs/brand/*.svg` (nuevos).
- Sin cambios en API, JSON, migraciones, dependencias ni configuración.
