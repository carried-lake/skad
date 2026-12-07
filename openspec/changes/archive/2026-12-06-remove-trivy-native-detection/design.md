# Design: detección nativa sin Trivy

## Context

Ver `proposal.md`. Hoy `internal/detect/scanner.go` ejecuta Trivy para el host
(`rootfs /`) y para cada imagen (`image`), y `internal/detect/detect.go` traduce
su JSON a `catalog.Store`. El inventario ya descubre servicios, paquetes y
versiones con `dpkg`/`pacman`, y el mapping curado limita la detección a unos
pocos productos. Ese contexto permite reemplazar el escaneo genérico por
consultas por paquete contra la fuente de la distribución.

Restricciones: un change = un MR; `cmd/tui` no debe depender de Postgres; la
detección debe funcionar sin red usando caché; ningún fallo de fuente puede
presentarse como “0 CVEs”.

## Goals / Non-Goals

**Goals:**

- Eliminar Trivy como binario, instalador, fixture y variable de entorno.
- Detectar CVEs por versión exacta en Debian/Ubuntu (OSV) y Arch (tracker).
- Mantener Windows con MSRC y la misma interfaz `catalog.Store`.
- Cachear las fuentes en SQLite y degradar con avisos accionables.
- Conservar `--fixtures`, `--catalog` y el contrato de `inventory --json`
  salvo los nombres de `sources[]`.

**Non-Goals:**

- Detectar CVEs en imágenes RPM/Oracle Linux.
- Usar NVD/CPE como fuente de detección local.
- Escanear máquinas remotas, imágenes detenidas o sistemas de archivos.
- Cambiar prioridad, KEV/EPSS, CSIRT, historial, watch, triage o panel.
- Agregar familias fuera de Debian, Arch y Windows.

## Decisions

1. **OSV.dev para Debian/Ubuntu, consultando por paquete fuente y versión.**
   - `POST https://api.osv.dev/v1/query` con `package.name`, `package.ecosystem`
     y `version`.
   - El ecosistema sale de `/etc/os-release`: `Debian:<VERSION_ID>` y
     `Ubuntu:<VERSION_ID>`; para derivadas se usa `UBUNTU_CODENAME` o
     `ID_LIKE`/`VERSION_ID` cuando alcance.
   - La respuesta trae solo CVEs que afectan a esa versión; `reviewed` y
     `affecting` coinciden, igual que con Trivy. El catálogo de fixtures sigue
     mostrando revisadas > afectan.
   - CVE: `upstream[]` si existe; si no, el `id` (`DEBIAN-CVE-...`).
   - Severidad: `urgency` de `ecosystem_specific` (`high` → ALTA, `medium` →
     MEDIA, `low`/`unimportant` → BAJA, resto → sin dato). Se guarda como
     opinión de la distro, no se fusiona con NVD.
   - Versión que corrige: primer evento `fixed` del rango del ecosistema
     consultado; vacío si no hay fix.
   - Alternativa descartada: bajar el JSON completo del Debian Security Tracker
     (~98 MB) en cada corrida. OSV evita ese peso y ya hace la comparación.

2. **Arch Linux Security Tracker para Arch.**
   - `GET https://security.archlinux.org/issues/all.json` (~900 KB) una vez al
     día; se filtra por los paquetes fuente del mapping.
   - Cada grupo (`AVG-*`) aporta severidad (`Critical|High|Medium|Low|Unknown`),
     `issues[]` con CVEs, `affected` y `fixed`.
   - Un CVE afecta si la versión instalada es menor que `fixed` cuando existe;
     si `fixed` es nulo, afecta si es menor o igual a `affected`.
   - Comparación con `vercmp` de ALPM implementado en Go y cubierto con tests:
     epoch, pkgrel, separadores, `alpha`/`beta`/`rc`, `~` y versiones mixtas.
   - Alternativa descartada: invocar `vercmp` del sistema. No existe en CI ni en
     contenedores mínimos y agrega una dependencia de runtime.

3. **Caché local única y explícita.**
   - Se reutiliza `source_cache` del SQLite del historial (`CacheStore`).
   - OSV: clave `osv:<ecosistema>:<paquete>:<versión>`; se guarda la respuesta
     ya filtrada y la fecha de consulta.
   - Arch: clave `arch-asa:all`; se guarda el JSON completo y la fecha de
     descarga.
   - TTL 24 h. Sin red se usa el caché vencido con un aviso que incluye la fecha;
     sin caché se omite la fuente y los conteos quedan en `—`. Un formato
     inesperado es un error explícito, no un cero.
   - No se agregan variables de entorno: el caché vive en `--db`.

4. **Contenedores por `podman exec`, solo familias soportadas.**
   - Para cada contenedor activo: `podman exec <nombre> cat /etc/os-release` y,
     según la familia, `dpkg-query` o `pacman -Q` para los paquetes del mapping.
   - Debian/Ubuntu usan OSV; Arch usa el tracker.
   - Un contenedor RPM/Oracle Linux (`mysql:8`) no tiene fuente nativa: queda en
     `—` con un aviso que nombra la familia no soportada. No se inventa un cero.
   - Alternativa descartada: exportar la imagen con `podman save` y parsear
     `dpkg`/`apk`/RPM. Es más código y no cubre mejor el caso Oracle Linux.

5. **`catalog.Store` se conserva.**
   - `detect.Store` se construye desde los hallazgos nativos y mantiene
     `Load`, `Snapshot`, `ByProducts`, `Counts`, `Cover`, `Reports`.
   - Los consumidores (prioridad, KEV/EPSS, CSIRT, historial, TUI, watch) no
     cambian.
   - Nombres de fuente: `osv` y `arch-asa`; `msrc` para Windows. `Snapshot` es la
     fecha de la fuente usada (no la de una base de Trivy).

6. **Resolución de producto con el mapping existente.**
   - Cada servicio expone el paquete fuente que resolvió su versión; la consulta
     usa ese nombre y no el nombre del binario.
   - Para contenedores se usa el producto del mapping por repositorio de imagen.
   - Las CVEs se agrupan por producto y CVE, conservando la severidad más alta y
     la primera versión que corrige, como hace hoy `detect.NewStore`.

7. **Respaldo y compatibilidad.**
   - `--fixtures` no cambia: host sintético y `demo/catalog.json`.
   - `--catalog` explícito sigue disponible en cualquier familia.
   - Si la fuente nativa falla en Debian, se mantiene el fallback al catálogo
     JSON con aviso; en Arch no se carga el catálogo Debian implícitamente.
   - No hay migración de base ni cambio de contrato salvo `sources[].name`.

8. **Sin delta de `runtime-config`.**
   - No hay variables nuevas y ninguna validación de arranque cambia.
     `TRIVY_CACHE_DIR` solo aparecía en documentación y en el scanner, no en
     `config.Load`; su eliminación es parte del cambio de código y docs.

## Risks / Trade-offs

- **Cobertura de OSV.** Puede faltar un CVE sin fix o llegar con retraso.
  Mitigación: fecha de fuente visible, aviso de caché y tests con fixtures
  reales recortados.
- **Semántica de `vercmp`.** Un error produce falsos positivos/negativos.
  Mitigación: implementación table-driven con casos de ALPM y revisión contra
  `vercmp` cuando esté disponible.
- **Regresión en contenedores RPM.** `mysql:8` deja de mostrar CVEs. Mitigación:
  aviso explícito y límite documentado; una fuente RPM queda para otro change.
- **Cambio de `sources[].name`.** Los consumidores de Wazuh o paneles que
  filtren por `trivy` deben usar `osv`/`arch-asa`. Mitigación: documentarlo en
  README y `docs/wazuh.md`.
- **Latencia del tracker de Arch.** El JSON tarda en responder. Mitigación:
  caché diaria y timeout con degradación.
- **Fixtures de Trivy eliminados.** Los tests de detección se reescriben con
  respuestas OSV/Arch recortadas; la demo sigue usando el catálogo JSON.

## Migration Plan

No hay migración de datos. El primer escaneo crea las claves nuevas de caché.
Rollback: revertir el commit del change; el catálogo de fixtures y Postgres no
se tocan.

## Open Questions

Ninguna. Las decisiones de alcance, fuente, contenedores y orden se confirmaron
con el usuario el 2026-12-06.
