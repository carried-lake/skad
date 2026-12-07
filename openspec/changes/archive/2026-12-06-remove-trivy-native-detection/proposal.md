# Proposal: reemplazar Trivy por detección nativa de CVEs

## Why

La detección de CVEs del escáner depende hoy de un binario externo, Trivy
0.77.0, fijado por SHA-256. Eso agrega una cadena de suministro que ya tuvo un
incidente (v0.69.4–0.69.6 maliciosas, GHSA-69fq-xp46-6x23), obliga a descargar
y mantener una base aparte y deja a Arch sin fuente propia cuando Trivy no está.
Para el alcance real del proyecto —unos pocos productos curados en Debian,
Arch y Windows— no hace falta escanear un rootfs completo ni inspeccionar
imágenes con un motor externo.

El reemplazo mantiene la detección por versión exacta y la misma interfaz
`catalog.Store`, pero la alimenta con fuentes nativas y caché local: OSV.dev
para Debian/Ubuntu, el Arch Linux Security Tracker para Arch y MSRC para
Windows. Así el escáner queda en Go puro, sin binarios externos obligatorios.

## What Changes

- Reescribir `internal/detect` para consultar fuentes nativas en vez de
  ejecutar Trivy:
  - Debian/Ubuntu: OSV.dev por paquete fuente y versión instalada.
  - Arch: `security.archlinux.org/issues/all.json` filtrado por los paquetes
    del mapping, con comparación de versiones `vercmp`.
  - Windows: MSRC se mantiene sin cambios.
- Cachear cada fuente en `source_cache` (SQLite local) con refresco máximo
  diario. Sin red se usa el caché y se informa su fecha; sin caché los conteos
  quedan en `—`, nunca en `0`.
- Extender `internal/discovery` para exponer la release de la distribución
  (`VERSION_ID`, `VERSION_CODENAME`, `UBUNTU_CODENAME`) y el paquete fuente que
  resolvió cada servicio, necesarios para elegir el ecosistema OSV.
- Detectar contenedores activos con `podman exec` para leer su `/etc/os-release`
  y las versiones de los paquetes. Solo se soportan familias con fuente nativa
  (Debian/Ubuntu/Arch); las imágenes RPM/Oracle Linux quedan en `—` con aviso.
- Eliminar `scripts/install-trivy.sh`, los fixtures `demo/trivy-*.json`,
  `TRIVY_CACHE_DIR` y toda mención operativa a Trivy.
- Mantener `--fixtures` con `demo/host-fixtures.json` y `demo/catalog.json`, y
  `--catalog` explícito como respaldo.
- Actualizar `README.md`, `docs/resumen.md`, `docs/demo/`, `docs/wazuh.md`,
  `ROADMAP.md` y las specs afectadas.
- **Fuera de alcance:** detección en imágenes RPM/Oracle Linux, NVD/CPE como
  fuente de detección local, escaneo remoto, cambios en la API, el panel o las
  migraciones de Postgres, y familias distintas de Debian, Arch y Windows.

## Capabilities

### New Capabilities

Ninguna. El cambio reemplaza la implementación de una capacidad existente sin
introducir una nueva.

### Modified Capabilities

- `vuln-detection`: la detección Linux deja de usar Trivy y pasa a OSV/Arch
  tracker, con caché y degradación propias; se agrega la detección en
  contenedores soportados.
- `distro-discovery`: la elección de fuente depende de la familia y la release;
  se exponen los datos de `/etc/os-release` que OSV necesita.
- `local-inventory`: el cruce contra CVEs usa fuentes nativas y los contenedores
  solo aportan conteos en familias soportadas.
- `inventory-tui`: el detalle muestra la fuente nativa en vez de `trivy-db`.

## Impact

- **Código:** `internal/detect` (reescritura), `internal/inventory` (wiring y
  fuentes), `internal/discovery` (release y paquete fuente),
  `internal/store` (nombres de caché) y tests asociados.
- **Datos:** nuevas claves en `source_cache`; no hay migración de Postgres ni de
  SQLite. Los fixtures de Trivy se reemplazan por fixtures de OSV y Arch.
- **Contrato:** `inventory --json` cambia los nombres de `sources[].name` de
  `trivy` a `osv`/`arch-asa`; el resto del contrato se conserva. Los eventos de
  Wazuh usan el mismo campo.
- **Operación:** desaparece la instalación de Trivy y `TRIVY_CACHE_DIR`. No se
  agregan variables de entorno.
- **Documentación:** README, resumen funcional, demo, Wazuh, roadmap y specs.
