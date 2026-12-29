# Proposal

**Tipo:** negocio

## Why

El fallback de `store.DefaultPath` solo consulta el historial heredado cuando
el archivo nuevo no existe. Un archivo nuevo vacío oculta una base vieja
poblada y el triage pierde su estado; además se acepta como candidato heredado
cualquier ruta existente aunque no sea un archivo regular, y un error de
estadística distinto de «no existe» saltea el fallback sin aviso.

## What Changes

- Adoptar el historial heredado `api-noticias-y-cves/scans.db` cuando el
  archivo nuevo no existe y el heredado es un archivo regular, o cuando el
  nuevo está vacío y el heredado es un archivo regular con contenido.
- Preferir siempre un historial nuevo regular con contenido.
- Rechazar como candidato heredado cualquier ruta que no sea un archivo
  regular, sin dejar de devolver la ruta nueva.
- Devolver un error accionable ante errores de estadística distintos de
  «no existe» en las rutas evaluadas, en lugar de elegir en silencio.
- Cubrir con tests los branches de archivo nuevo vacío, heredado poblado,
  heredado no regular y errores de estadística.

## Capabilities

### New Capabilities

Ninguna.

### Modified Capabilities

- `scan-history`: agregar la resolución endurecida de la ruta local del
  historial y su escenario de adopción del historial heredado.

## Impact

- `internal/store/store.go` y tests de `internal/store`.
- Sin cambios de esquema SQLite, flags, API ni firma pública de
  `store.DefaultPath`.
- Fuera de alcance: copiar o fusionar bases SQLite, borrar el historial
  heredado, migrar datos y cambiar cómo la TUI muestra avisos.
