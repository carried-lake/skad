# Proposal: progreso de carga y fuentes en la TUI

## Why

Durante la carga inicial, `skad` puede tardar minutos consultando fuentes
externas y la TUI muestra siempre el mismo texto. El usuario no sabe qué etapa
está corriendo ni qué fuente está esperando, y parece que la aplicación se
colgó.

## What Changes

- `inventory` emite eventos de progreso opcionales con fase, fuente, estado,
  avance y detalle; no cambia el resultado del escaneo ni los timeouts.
- `detect`, `enrich`, `news` y `cvesources` informan sus consultas y respuestas
  a través de un observador propagado por contexto.
- La TUI muestra a Ping con frases dinámicas ("Ping está buscando en la
  máquina…", "Ping está consultando con los profesionales…", "Ping encontró la
  respuesta de CIRCL, va por el siguiente…") y una línea informativa con fuente,
  avance y tiempo transcurrido.
- La pantalla de carga lista las fuentes consultadas con estado textual (`listo`,
  `caché`, `consultando`, `sin respuesta`, `omitida`).
- Durante una recarga con `r` y datos ya visibles, el progreso se muestra de
  forma compacta en la cabecera sin tapar los paneles.

## Fuera de alcance

- `skad watch`, `skad inventory`, logs y panel web.
- Cambiar timeouts, reintentos, orden de fuentes o resultados de detección.
- Persistir el historial de consultas.

## Capabilities

### New Capabilities

Ninguna.

### Modified Capabilities

- `inventory-tui`: la pantalla de carga y la cabecera durante recarga muestran
  el avance de la carga y el estado de las fuentes que Ping está consultando.

## Impact

- `internal/progress/`: tipo de evento y propagación por contexto.
- `internal/inventory/`, `internal/detect/`, `internal/enrich/`,
  `internal/news/`, `internal/cvesources/`: emisión de eventos.
- `internal/tui/`: modelo, mensajes, captions de Ping, vista de carga y tests.
- `cmd/tui/tui.go` y `internal/tui/run.go`: conectar el observador con el
  programa Bubble Tea.
