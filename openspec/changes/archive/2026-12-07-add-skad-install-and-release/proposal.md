# Proposal: instalación con un solo `skad` y matriz de release

## Why

El escáner no se puede entregar a otra máquina. `scripts/skad` es un script de
bash que ejecuta `go run`, así que instalar exige bash, Go 1.26 y el repo
completo; en Windows ni siquiera hay bash. Además el comando está definido dos
veces (el `switch` de `cmd/tui` y el `case` del script), y `scripts/skad` se
enlaza en el `PATH` con el mismo nombre `skad` que tendría el binario: dos
ejecutables homónimos con comportamientos distintos.

En paralelo, `demo/mapping.json` es obligatorio y se resuelve relativo al
directorio actual, así que un binario instalado desde otra carpeta falla aunque
se copie solo.

El resultado esperado es un `skad` único, instalable y sin dependencias, más una
matriz de release que lo publique con checksums.

## What Changes

- Unificar el despacho de comandos en `cmd/tui`: subcomandos (`inventory`,
  `watch`, `triage`, `demo`) y alias con guiones (`--run`, `--demo`,
  `--inventory`, `--watch`, `--triage`), más `--version` con la versión
  inyectada en build.
- Renombrar `scripts/skad` a `scripts/run` (solo desarrollo, `go run`) y agregar
  `scripts/install`, que compila `skad` y `skad-server` al `PATH`.
- Quitar el nombre `skad` del árbol de desarrollo: `skad` SHALL ser únicamente el
  binario instalado.
- Embeber el mapping curado como respaldo cuando no se pasa `--mapping` y el
  archivo por defecto no existe.
- Agregar la matriz de release por tag (`vX.Y.Z`) en el CI: linux/amd64,
  linux/arm64 y windows/amd64, con archivos `.tar.gz`/`.zip` y `SHA256SUMS`.
- Renombrar `deploy/systemd/tui-watch.service` a `skad-watch.service` con
  `ExecStart=/usr/local/bin/skad watch`.
- Actualizar README, tutorial y `docs/resumen.md`: instalado (`skad`) separado de
  desarrollo (`./scripts/run`).

## Capabilities

### New Capabilities

- `release-packaging`: artefactos por plataforma, checksums, publicación por tag
  y binario autocontenido para Windows, Linux amd64 y arm64.

### Modified Capabilities

- `distro-discovery`: el lanzador `skad` pasa a ser el binario instalado con
  subcomandos y alias; el camino de desarrollo es `scripts/run`.
- `local-inventory`: el mapping curado se resuelve con archivo explícito, archivo
  por defecto o respaldo embebido, en ese orden.
- `continuous-watch`: los comandos de vigilancia pasan de `tui watch` a
  `skad watch`, sin cambios de comportamiento.
- `triage`: el comando pasa de `tui triage` a `skad triage`.
- `inventory-tui`: la TUI y el filtro de severidad se invocan como `skad`, no
  como `tui`.

## Fuera de alcance

- Paquetes nativos (`.deb`, AUR/PKGBUILD, MSI/Inno Setup) y firma de código para
  SmartScreen.
- Auto-update y canal beta.
- windows/arm64 en el primer release y aceptación en VM de Windows 11 (sigue en
  C10; el release de Windows queda marcado experimental).
- GoReleaser u otra herramienta de release.
- Suite de pruebas E2E y aprovisionamiento de VMs.
- Portar el panel o Postgres a Windows.
