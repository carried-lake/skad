# Proposal

## Why

El panel **Solución** ya adapta el comando de actualización a la familia de
paquetes para CVEs, pero el resto de los planes asume un host Linux: Telnet y
servicios en todas las interfaces siempre proponen `ss` y `ufw`, y las CVEs de
un contenedor proponen actualizar paquetes del host. En Windows esas
instrucciones no se pueden aplicar, y dentro de un contenedor el firewall, el
reinicio de servicios y la actualización de paquetes del host no resuelven el
hallazgo. La pantalla de triage tampoco indica en qué entorno se ejecuta el
escaneo, así que la persona no puede saber si el plan corresponde a su sistema.

La solución debe depender del SO y del contenedor donde corre el sistema: misma
pantalla, pasos aplicables al entorno detectado.

## What Changes

- Detectar el entorno de ejecución además de la familia/backend de paquetes:
  host o contenedor, y el runtime (`podman`, `docker` o contenedor no
  identificado). La detección es inyectable para los tests y no altera el
  contrato JSON de `inventory`.
- Extender el planificador de remediación para recibir el entorno y el objetivo
  del hallazgo (host o contenedor):
  - **Windows:** los hallazgos de exposición usan referencias PowerShell
    (`Get-NetTCPConnection`, `New-NetFirewallRule`, `Get-LocalUser`,
    `Disable-LocalUser`) en vez de `ss`/`ufw`; las CVEs conservan la guía
    MSRC/Windows Update.
  - **Contenedor:** si el hallazgo pertenece a un servicio contenedor
    descubierto, el plan propone actualizar o reconstruir la imagen y recrear
    el contenedor con `podman`, en vez de actualizar paquetes del host; la
    verificación se hace dentro del contenedor y desde el host.
  - **skad dentro de un contenedor:** los planes no proponen `ufw`, `systemd`
    ni reinicios del host; proponen corregir la imagen o el despliegue y
    verificar desde el host.
  - **Linux host (Debian/Arch):** se conservan los comandos actuales
    (`apt`/`pacman`, `ss`, `ufw`).
- Mostrar el entorno detectado en la pantalla de triage/hallazgos priorizados
  (cabecera o distintivo junto a la familia/backend) y marcar en el detalle
  cuando el servicio del hallazgo es un contenedor.
- Incluir en el panel Solución una línea de contexto con el entorno aplicado
  (por ejemplo `debian/dpkg · host` o `debian/dpkg · contenedor podman "web"`).
- Revisar la ayuda de la TUI (sin atajos nuevos) y actualizar la documentación
  funcional (`docs/resumen.md`, `docs/tutorial-skad.md`) para describir el
  distintivo y la adaptación.

### Fuera de alcance

- No se ejecutan comandos ni se aplican cambios: la guía sigue siendo de
  referencia y no se ejecuta automáticamente.
- No cambia el contrato JSON de `inventory` ni de `inventory --json`: la
  detección de contenedor se usa solo en la TUI y en el plan.
- No cambia el contrato de `skad triage` (`--json` sigue listando clave,
  estado, nota y fecha); el alcance de "triage" es la pantalla priorizada de la
  TUI.
- No se agregan fuentes de red ni cachés nuevas; no se consulta el runtime para
  listar imágenes o contenedores distintos de los que ya descubre `podman ps`.
- No se agrega guía específica para Windows Containers, WSL, Kubernetes ni
  runtimes sin `podman`; en esos casos el plan cae a pasos genéricos.
- No se detecta el backend de firewall del host (firewalld, nftables, iptables):
  se mantienen `ufw` y `New-NetFirewallRule` como referencias, y los pasos
  manuales cubren el resto.
- No se modifica la lógica de descubrimiento de servicios, la priorización ni
  la detección de CVEs.

## Capabilities

### New Capabilities

Ninguna. El comportamiento nuevo se apoya en capacidades existentes.

### Modified Capabilities

- `remediation`: el plan deja de asumir host Linux y pasa a depender del
  entorno de ejecución y del objetivo (host o contenedor), con guía Windows
  para exposición y guía de contenedor para CVEs y puertos.
- `inventory-tui`: la pantalla de triage/hallazgos priorizados muestra el
  entorno de ejecución, el detalle distingue servicios contenedor y el panel
  Solución declara el entorno aplicado.
- `distro-discovery`: se agrega la detección del entorno de ejecución
  (host o contenedor con su runtime) como dato de descubrimiento, sin exponerlo
  en el JSON de inventario.

## Impact

- **Código:** `internal/remediation` (planificador y pruebas), nuevo paquete
  `internal/runtimeenv` para la detección inyectable, `internal/tui` (`model.go`,
  `update.go`, `view.go` y golden `model_windows_100x30.golden` /
  `model_100x30.golden` si cambia la cabecera).
- **Contratos:** sin cambios en JSON de inventario, API HTTP, `skad triage` ni
  esquema SQLite. Solo cambian textos y comandos de referencia de la TUI.
- **Documentación:** `docs/resumen.md`, `docs/tutorial-skad.md` y ayuda de la
  TUI.
- **Dependencias:** ninguna nueva; se usan `os`, `runtime` y lectura de
  `/proc/self/mountinfo`, `/.dockerenv` y `/run/.containerenv`.
- **Tests:** unitarios de detección y de planes por entorno, tests de la TUI con
  modelos Debian/Arch/Windows y contenedor, y golden de la vista Windows.
