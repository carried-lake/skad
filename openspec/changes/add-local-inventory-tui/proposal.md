# Proposal

## Why

La API ya centraliza noticias y CVEs, pero no responde una pregunta operativa
básica: qué servicios corren en esta máquina y si alguno tiene un parche
pendiente. La demo necesita mostrar ese inventario con evidencia real y sin
depender de una sincronización en vivo durante la presentación.

## What Changes

- Nuevo comando `inventory` para descubrir servicios systemd, contenedores y
  puertos, y cruzar sus versiones contra un catálogo curado de CVEs de Debian.
- Nuevo comando `tui` con una interfaz de terminal de dos paneles: lista de
  servicios, detalle de versión y CVEs, filtros, ayuda y popup de CVE.
- Nuevo paquete `catalog` con backends JSON y Postgres para el snapshot de CVEs.
- Nuevo paquete `discovery` para systemd, `dpkg`, `podman`, puertos y mapping
  curado de productos.
- Nuevo paquete `inventory` que orquesta descubrimiento + catálogo y degrada a
  fixtures cuando Postgres no está disponible.
- Catálogo de demo generado desde el Debian Security Tracker, con 12 productos
  curados y 831 CVEs revisadas; el resultado esperado es 0 con parche pendiente.
- Estilo de terminal inspirado en lazygit, con soporte de `--no-color` y
  `NO_COLOR`.
- Documentación de uso de la demo en `docs/demo/README.md`.

## Capabilities

### New Capabilities

- `local-inventory`: descubre servicios locales, resuelve su producto curado y
  los cruza con un catálogo de CVEs, exponiendo el resultado por CLI y JSON.
- `inventory-tui`: presenta el inventario en una TUI navegable, con detalle de
  CVEs, estados de degradación, ayuda y accesibilidad sin color.

### Modified Capabilities

<!-- Ninguna: openspec/specs aún no tenía capacidades declaradas. -->

## Impact

- **Código:** `main.go`, `catalog/`, `discovery/`, `inventory/`, `tui/`.
- **Dependencias:** Bubble Tea v2, Lipgloss v2 y `colorprofile`; Go 1.26.
- **Datos de demo:** `demo/mapping.json`, `demo/catalog.json`, `demo/seed.sql`.
- **Documentación:** `docs/demo/README.md`, `docs/demo/TODO-DEMO.md`.
- **Compatibilidad:** `run` mantiene el comportamiento de la API; `inventory` y
  `tui` no exigen `DATABASE_URL`.
