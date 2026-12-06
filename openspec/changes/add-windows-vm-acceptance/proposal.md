# Proposal: aceptación manual de C10 en VM Windows 11 amd64

## Why

El escáner nativo de Windows (C10) está implementado y con verificación
automática verde: tests, `go vet`, `gofmt` y compilación cruzada amd64/arm64. Lo
único que falta para cerrar C10 es la aceptación manual en una VM Windows 11
amd64 (tarea 8.5 del change `add-windows-scanner`), con y sin administrador, y
su evidencia guardada. Sin esa corrida no se puede afirmar que el
descubrimiento, MSRC, la TUI, `triage` y el diff funcionan en hardware real, ni
marcar el ítem de `TODO.md`.

## What Changes

- Ejecutar el protocolo de aceptación en una VM Windows 11 amd64 con un build
  `tui.exe` del commit que se acepte: `inventory --json`, la TUI,
  `--fixtures --distro=windows`, `triage` y dos escaneos para el diff.
- Repetir la corrida sin administrador y comparar: el inventario debe seguir y
  declarar incompleta la revisión SSH cuando no pueda leer el registro 4624 o
  las llaves.
- Guardar comandos, salida y capturas en
  `docs/done/<fecha>-c10-vm-windows.md`, con datos sensibles saneados (hostname,
  usuario, IP, SIDs y rutas personales).
- Actualizar `TODO.md` y `ROADMAP.md` para cerrar C10 solo si todos los
  criterios pasan; si alguno falla, dejar la evidencia del fallo y no cerrar el
  ítem.
- **Fuera de alcance:** corregir el producto. Cualquier defecto que aparezca se
  registra como hallazgo y se planifica en un change aparte; este change no toca
  código, specs de comportamiento ni CI, y no repite la compilación cruzada ya
  cubierta por 8.4.

## Capabilities

### New Capabilities

Ninguna. El cambio es verificación manual y documentación de evidencia; no
introduce ni modifica comportamiento observable. Se declara `skip_specs: true`
en `.openspec.yaml`.

### Modified Capabilities

Ninguna. Los criterios que se van a comprobar ya están especificados en
`windows-discovery`, `host-exposure`, `inventory-tui`, `vuln-detection`,
`local-inventory`, `scan-history` y `triage`.

## Impact

- **Documentación:** nuevo `docs/done/<fecha>-c10-vm-windows.md`, índice
  `docs/done/README.md`, `TODO.md` y `ROADMAP.md`; checklist de 8.5 en el change
  archivado.
- **Código:** ninguno. No se modifican `cmd/`, `internal/`, migraciones ni
  `.gitlab-ci.yml`.
- **Entorno:** VM Windows 11 amd64 con Go 1.26 y credenciales de administrador
  para la corrida elevada; red disponible para MSRC y, opcionalmente, una
  corrida sin red para comprobar el caché.
- **Datos:** la evidencia se publica saneada; el JSON completo de la VM no se
  versiona.
