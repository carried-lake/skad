# Proposal: corregir hallazgos de la aceptación Windows

**Tipo:** negocio.

## Why

La aceptación manual de C10 en VM Windows 11 dejó criterios en FAIL por
defectos de producto: MSRC responde HTTP 403 cuando se envía `$select`, el
registro 4624 usa `wevtutil /f:json` (formato inválido en Windows 11 26200), el
JSON no expone servicios Win32 con PID ni software, el banner de la TUI oculta
warnings posteriores y Windows 11 25H2 se reporta como Windows 10. Corregirlos
es prerrequisito para repetir la aceptación y cerrar C10.

## What Changes

- Quitar `$select` de la consulta de vulnerabilidades MSRC para evitar el 403;
  conservar filtros, paginación y caché.
- Normalizar el nombre de producto Windows desde el build (`>= 22000` es
  Windows 11) para `os_name`, host y línea MSRC; validar `Windows 11 Version
  25H2`.
- Leer el evento 4624 con `wevtutil /f:xml` y parser XML; degradar a aviso si el
  registro no está disponible.
- Agregar al JSON de `inventory` un bloque opcional `windows` con host,
  servicios Win32 (PID incluido), software del registro y listeners; mantener
  `contract_version=2` y los campos existentes.
- Mostrar en el banner de la TUI todos los warnings, uno por línea, ajustando la
  altura del cuerpo; el aviso de revisión SSH incompleta deja de quedar oculto.
- Actualizar documentación de Windows y pruebas para cubrir los defectos.

**Fuera de alcance:** repetir la aceptación manual en la VM (corresponde al
change `add-windows-vm-acceptance`), agregar software/PID a la TUI si no es
necesario para la aceptación, cambiar el contrato de push v3, migraciones y
cambios de CI.

## Capabilities

### New Capabilities

Ninguna.

### Modified Capabilities

- `windows-discovery`: normalización de Windows 11 desde el build y datos
  crudos de servicios/software/listeners disponibles para el inventario.
- `host-exposure`: lectura del registro 4624 con formato soportado en Windows
  11.
- `local-inventory`: bloque `windows` en el JSON de inventario para revisar
  servicios con PID, software y listeners.
- `vuln-detection`: consulta MSRC sin `$select` y línea de producto Windows 11
  correcta.
- `inventory-tui`: banner con todos los warnings visibles por línea.

## Impact

- **Código:** `internal/msrc`, `internal/discovery`, `internal/exposure`,
  `internal/inventory`, `internal/tui` y pruebas asociadas; `cmd/tui` solo si el
  cableado del bloque Windows lo requiere.
- **Contrato:** `inventory --json` gana el campo opcional `windows` solo en
  Windows; `contract_version=2` y el resto de campos no cambian.
- **Documentación:** `docs/escaner.md` y evidencia de aceptación enlazada.
- **Sin cambios:** `POST /api/scans` (push v3), migraciones, `.gitlab-ci.yml`.
