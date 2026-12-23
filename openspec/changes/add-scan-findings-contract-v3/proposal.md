# Proposal: contrato v3 con hallazgos por host

## Why

Hoy el agente detecta CVEs por versión exacta, pero al servidor solo le envía el
inventario de servicios. El panel central compensa esa ausencia con un matching
global por `vendor`/`product`, que ignora la versión instalada: puede mostrar
CVEs de una versión que el host no tiene y pierde los servicios sin CPE. La
primera meta de la auditoría multi-VM es que, al escanear una VM, el panel
muestre los mismos CVEs que ve el agente, con su versión instalada y la versión
que corrige.

## What Changes

- **Contrato v3 de escaneo**: el payload de push incorpora un bloque `findings`
  con los CVEs que afectan al host según el agente. Cada hallazgo lleva `key`,
  `cve_id`, `service`, `version`, `fixed_version` opcional, `severity`,
  `evidence` y `source` opcional.
- **Construcción del payload**: el agente arma `findings` a partir de los
  candidatos CVE visibles en `Priority` (`actuar` y `revisar`), usando la
  versión instalada que ya calcula el inventario. No cambia la detección local.
- **Compatibilidad con v2**: `POST /api/scans` sigue aceptando
  `contract_version=2`. Un escaneo v2 no trae `findings` y conserva la vista
  actual de matching por producto.
- **Ingesta v3**: el servidor valida los hallazgos y los guarda completos en el
  `payload` JSONB del escaneo, además de persistirlos en una tabla `findings`
  nueva. La ingesta reemplaza por host los hallazgos anteriores dentro de la
  misma transacción atómica del escaneo.
- **Panel de máquinas**: para hosts cuyo último escaneo es v3, `/maquinas` y
  `/maquinas/{host}` leen los hallazgos persistidos y muestran CVE, servicio,
  versión instalada, versión corregida, severidad y evidencia. No usan el
  matching por producto. Los hosts con último escaneo v2 mantienen el
  comportamiento actual.
- **Documentación**: se registra la forma del hallazgo v3 y se actualizan
  `docs/api.md`, `docs/escaner.md` y `docs/panel.md` según corresponda.

## Fuera de alcance

- KEV, EPSS, CSIRT, prioridad, exposición, remediación y triage central.
- Sincronización de la watchlist local del agente, aislar etiquetas por host o
  cambiar la unicidad global de `watchlist_items`.
- Auth de usuarios/roles, sesiones persistentes, TLS propio, multi-instancia y
  retención/compactación de escaneos o hallazgos.
- Vista de historial de hallazgos por host: `findings` guarda el último estado
  vigente por host; el historial completo sigue estando en `scans.payload`.
- Agregar nuevas fuentes de detección, cambiar el contrato de alertas o tocar
  la API de noticias/CVEs y el panel principal (`/`).

## Capabilities

### New Capabilities

Ninguna.

### Modified Capabilities

- `scan-push`: el payload de push pasa de v2 a v3 e incluye `findings` con
  versión instalada y versión corregida.
- `scan-ingestion`: acepta v2 y v3, valida los hallazgos, los persiste en la
  tabla `findings` y los reemplaza por host de forma atómica.
- `local-panel`: las vistas de máquinas muestran los hallazgos v3 almacenados
  en vez del matching por producto, manteniendo el fallback para escaneos v2.

## Impact

- `internal/ingest/ingest.go`, `internal/ingest/decode.go` y
  `internal/ingest/postgres/store.go`: contrato v3, validación, persistencia y
  lectura de hallazgos.
- `internal/scanpush/payload.go`: armado del bloque `findings` desde
  `inventory.Output`.
- `internal/handlers/panel.go`, `internal/handlers/panel_machines.go` y
  `internal/handlers/templates/{maquinas,maquina}.html`: nueva fuente de datos y
  columnas de hallazgos en la vista de máquinas.
- `migrations/000011_scan_findings.up.sql` y `.down.sql`: tabla `findings` e
  índices por host.
- Tests de contrato, ingesta, migración, panel y mocks del panel.
- Sin dependencias nuevas. El contrato v3 es un cambio de comportamiento del
  agente que se despliega junto con el servidor; los agentes viejos siguen
  funcionando con v2.
