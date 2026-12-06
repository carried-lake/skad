# Proposal: descubrimiento nativo en distribuciones basadas en Arch

## Why

El descubrimiento real está atado a Debian: `internal/discovery` ejecuta
`dpkg-query -W` y `dpkg-query -S`, y falla si no existe. En CachyOS/Arch el
lanzador `skad --run` solo funciona porque cae a `--fixtures` con stubs de
Debian, así que no muestra los servicios, versiones ni puertos reales de la
máquina. La demo tampoco debe mezclar un host Arch con el catálogo Debian como
si fueran datos comparables.

Este change agrega un backend de paquetes para Arch (`pacman`) y deja Debian
como está, con detección explícita de la familia y degradación segura cuando no
hay backend.

## Decisiones confirmadas (encuesta 2026-12-06)

1. Selección por `/etc/os-release` + override `--distro`/`DISTRO`.
2. Soporte para Arch y derivadas: CachyOS, Manjaro, EndeavourOS y Artix
   mediante `ID`/`ID_LIKE=arch`.
3. `--fixtures` usa un host Debian sintético determinista
   (`demo/host-fixtures.json`); no mezcla el host real con el catálogo Debian.
4. En Arch sin Trivy ni `--catalog`, los conteos quedan en `—` con un aviso; no
   se usa el catálogo Debian implícitamente.
5. La fuente de CVEs para Arch en esta iteración es Trivy; el tracker de Arch
   queda fuera de alcance.
6. Los nombres Arch se agregan como aliases en `demo/mapping.json`, sin mapping
   separado.
7. `skad --run` usa el backend nativo; `skad --demo` es la única vía que fuerza
   fixtures. No hay fallback automático a la demo si el backend falla.

## What Changes

- Detectar la familia de la distribución desde `/etc/os-release` (`ID` e
  `ID_LIKE`) con override `--distro auto|debian|arch` o `DISTRO`; `auto` decide
  por `os-release` y, si no alcanza, prueba `dpkg-query` y `pacman`.
- Extraer el acceso a paquetes a una interfaz con dos implementaciones:
  - Debian: `dpkg-query -W` y `dpkg-query -S` (comportamiento actual).
  - Arch: `pacman -Q` para nombre/versión y `pacman -Qo` para dueño de cada
    ruta de `ExecStart`.
- Normalizar el paquete fuente: en Arch el nombre del paquete es la fuente; en
  Debian se conserva `${source:Package}` y el fallback actual.
- Resolver productos Arch con el mapping curado, agregando nombres reales:
  `apache`/`httpd`, `openssh`/`sshd`, `samba`/`smbd`, `cups`/`cupsd`,
  `nfs-utils`/`nfs-server`, `postgresql`/`postgresql`, `mariadb`/`mariadbd`,
  `nginx` y `clamav`.
- Hacer `--fixtures` determinista: usa un host Debian sintético (systemd,
  paquetes y sockets de fixture) y el catálogo JSON de `demo/`, sin ejecutar
  `dpkg-query` ni `systemctl` del host. Así la demo es igual en cualquier SO y
  nunca presenta conteos Debian como si fueran de Arch. `skad --demo` deja de
  necesitar stubs en el `PATH`.
- En un escaneo real fuera de Debian, si Trivy no está disponible, no cargar el
  catálogo JSON Debian por defecto: mostrar `—`/`sin datos` y un aviso. Un
  `--catalog` explícito sigue permitido y se marca como catálogo externo.
- Si no hay backend de paquetes disponible, continuar con systemd, `ss` y
  contenedores, con un warning; no abortar todo el inventario.
- Mostrar en la cabecera o en el detalle la familia/backend de paquetes usado
  (`debian/dpkg`, `arch/pacman`, `fixtures/debian`) para que el resultado sea
  explicable.
- Actualizar `scripts/skad`: `--run` usa el backend nativo; solo `--demo`
  fuerza fixtures.

## Capabilities

### New Capabilities

- `distro-discovery`: detección de familia, selección de backend de paquetes,
  lectura de `pacman`, resolución de dueños y degradación cuando no hay backend.

### Modified Capabilities

- `local-inventory`: el producto se resuelve con el paquete de la distro, no
  exclusivamente `dpkg`; el catálogo Debian de fixtures deja de aplicarse
  implícitamente a hosts no Debian.
- `inventory-tui`: el inventario muestra la familia/backend de paquetes y no
  presenta conteos Debian sobre un host Arch.

## Impact

- Código: `internal/discovery` (nuevo `distro.go`, `pacman.go`, interfaz de
  paquetes y selector), `internal/inventory` (selección de backend y catálogo
  según distro/fixtures), `cmd/tui` (flag `--distro` y salida), `scripts/skad`.
- Datos: `demo/mapping.json` con aliases Arch; sin migraciones.
- Contrato: `inventory --json` agrega la familia/backend; servicios y versiones
  pasan a reflejar Arch. Debian conserva el contrato actual.
- Dependencias: ninguna nueva; solo comandos del sistema (`pacman`, `dpkg`).
- Documentación: README, `docs/demo/README.md`, `.env.example` si aplica
  `DISTRO`, TODO/ROADMAP.

## Fuera de alcance

- Catálogo de vulnerabilidades de Arch (Arch Security Team/AVG) o paridad con
  el Debian Security Tracker. En Arch, las CVEs reales siguen viniendo de Trivy;
  sin Trivy no se inventan conteos.
- AUR, Flatpak, Snap, NixOS, Fedora/RHEL y otras familias. La interfaz queda
  lista para agregarlas, pero no se implementan.
- Comparación de versiones por `pkgrel`/`epoch` propia: Trivy decide con su
  base; el inventario solo muestra la versión instalada.
- Actualizar paquetes, firmar repositorios o ejecutar `pacman -Syu`.
- Panel web, Postgres y cambios de auth.
