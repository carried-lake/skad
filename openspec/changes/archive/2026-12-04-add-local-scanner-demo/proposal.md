# Proposal

> Estado 2026-12-04: C0 (estructura + SQLite), C1 (ámbito de escucha), C2
> (detección con Trivy), C3 (KEV/EPSS), C4 (exposición del host), C5
> (historial y diff) y C6 (TUI priorizada y filtro de severidad) están
> implementados. La primera demo usable queda cerrada.

## Why

La demo de inventario local (`add-local-inventory-tui`, archivada el
2026-12-03) responde "qué corre en esta máquina y cuántas CVEs del catálogo
afectan", pero no responde la pregunta que importa: **qué de lo que está
expuesto está en riesgo hoy y si alguien lo está explotando**.

Límites al proponer el cambio (2026-12-03); C0 y C1 ya los corrigieron:

- `internal/discovery/ports.go` (`parseListening`) guardaba solo el puerto; no
  distinguía un servicio en `0.0.0.0` de uno en `127.0.0.1`.
- El catálogo sigue siendo un snapshot fijo del Debian Security Tracker
  generado por `scripts/gen-demo-catalog.sh`, solo para trixie y para 12
  productos curados. Los contenedores quedan sin catálogo
  (`compras-mysql8` muestra `—`).
- No hay marcas de explotación (KEV, EPSS) ni revisiones de configuración sin
  CVE (Telnet, SSH sin uso).
- No se guarda historial, así que no se puede decir qué cambió.
- El binario era único: la TUI arrastraba el driver de Postgres. C0 lo separó
  en `cmd/tui` y `cmd/server`.

## What Changes

- **Estructura (C0, hecho):** `cmd/tui` y `cmd/server`; lógica compartida en
  `internal/`; interfaz `store.Store` con SQLite para la TUI. `cmd/tui` no
  importa `pgx`.
- **Descubrimiento (C1, hecho):** cada puerto lleva su ámbito de escucha
  (`loopback`, `red` o `todas`) en el nuevo campo `listening` de
  `inventory --json`; `ports` se conserva.
- **Detección:** `internal/detect` usa Trivy (`rootfs` para el host, `image`
  por contenedor) con versión fijada; el catálogo JSON queda como respaldo
  offline y para `--fixtures`.
- **Enriquecimiento:** KEV de CISA y EPSS de FIRST, con caché local diario.
- **Exposición del host:** Telnet en TCP 23, accesos SSH sin uso y servicios
  en todas las interfaces, con severidad y evidencia.
- **Historial:** cada escaneo se guarda y se compara con el anterior.
- **TUI (C6, hecho):** la pantalla principal pasa a dos listas, **Actuar
  ahora** y **Revisar después**, con filtro de severidad, detalle por fuente y
  vista de novedades. El inventario por servicio queda en la tecla `v`.

## Capabilities

### New Capabilities

- `vuln-detection`: detección de CVEs por versión exacta con Trivy y
  enriquecimiento con KEV y EPSS.
- `host-exposure`: revisiones de configuración del host sin CVE.
- `scan-history`: persistencia local de escaneos y diff.

### Modified Capabilities

- `local-inventory`: ámbito de escucha, detección con Trivy en vez del
  catálogo fijo, almacenamiento SQLite y nuevos campos en `inventory --json`.
- `inventory-tui`: pantalla priorizada, detalle por fuente y novedades.

## Out of Scope

- Noticias por CVE y contexto de país (CSIRT Nacional): ROADMAP C7.
- Ejecución continua, alertas y envío a Wazuh: ROADMAP C8.
- Watchlist y panel web: ROADMAP F2 y F3.
- Revisiones de exposición fuera de las tres de la demo (FTP, SNMP, TLS, EOL,
  secretos, cuentas locales, reinicios pendientes).
- Saber si un puerto es alcanzable desde internet (firewall, NAT, IP pública).
- Leer trivy-db directamente desde Go.
- Cambios en la API HTTP (`api-contract` no se modifica).

## Impact

- **Código:** `main.go` se dividió en `cmd/tui/main.go` y
  `cmd/server/main.go`; paquetes movidos a `internal/`; nuevos
  `internal/detect`, `internal/enrich`, `internal/exposure`, `internal/store`.
- **Dependencias:** driver de SQLite sin CGO; binario externo de Trivy
  (fijado, no vendorizado).
- **Contrato:** `inventory --json` agrega campos; no quita ninguno.
- **CI:** compila ambos binarios y verifica que `cmd/tui` no dependa de `pgx`.
- **Seguridad:** Trivy v0.69.4, v0.69.5 y v0.69.6 fueron versiones maliciosas
  (GHSA-69fq-xp46-6x23); la instalación se fija por checksum o digest.
