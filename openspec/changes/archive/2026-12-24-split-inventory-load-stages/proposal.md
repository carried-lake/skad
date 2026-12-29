# Proposal

**Tipo:** negocio

## Why

`inventory.Load` concentra selección de fuente, descubrimiento, detección,
enriquecimiento, exposición, prioridad y persistencia en una sola función de
unos 80 líneas con 12 dependencias internas. La auditoría lo señaló como
orquestador monolítico difícil de probar por etapas y de modificar sin efectos
transversales.

## What Changes

- Separar `inventory.Load` en etapas explícitas con contratos pequeños:
  resolución de entradas, descubrimiento, detección con fallbacks, enriquecimiento
  y noticias, exposición, prioridad y persistencia/diff.
- Mantener `Load(Options) (*Bundle, error)` como fachada pública y conservar
  exactamente el orden, los warnings, las degradaciones y el guardado del
  escaneo.
- Agregar pruebas de caracterización por etapa y con fakes de dependencias;
  conservar los tests actuales del inventario en verde.

## Capabilities

### New Capabilities

Ninguna. Es un refactor puro que preserva el comportamiento observable; se
declara `skip_specs: true` en `.openspec.yaml`.

### Modified Capabilities

Ninguna.

### Specs relacionadas (sin delta)

- `local-inventory`: pipeline de inventario local y salida.
- `vuln-detection`: detección nativa y degradaciones.
- `cve-sources`: cadena de fuentes y metadata.
- `host-exposure`: revisión de exposición.
- `scan-history`: guardado del escaneo y cálculo de diff.
- `scan-push`: campos del payload armados desde el inventario.

El refactor preserva el comportamiento de estas specs; no modifica requisitos.

## Out of Scope

- Cambiar reglas de detección, prioridad, enriquecimiento o exposure.
- Cambiar formatos JSON, contrato de inventario o esquemas de persistencia.
- Tocar `Model`, la TUI, `scan-push` o `CVESyncHandler`.
- Optimizar rendimiento o rediseñar el pipeline de fuentes.

## Impact

- `internal/inventory/inventory.go` y nuevos archivos de etapas dentro de
  `internal/inventory`.
- Tests de `internal/inventory` y pruebas con fakes.
- Sin cambios de API pública de `inventory.Options`, `Bundle` u `Output`.
