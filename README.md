# skad

Escáner local de servicios expuestos y sus CVEs, con una API en Go que agrega
noticias de Hacker News y CVEs de NVD.

- **`skad`**: descubre los servicios de la máquina (Debian/Ubuntu, Arch y Windows), los cruza contra CVEs con fuentes nativas (OSV, Arch Security Tracker, MSRC), completa los metadatos con una cadena CIRCL → NVD (con `NVD_API_KEY`) → EUVD con procedencia por campo, los marca con KEV, EPSS y alertas del CSIRT, y revisa la exposición del host (Telnet, SSH sin uso, servicios en todas las interfaces). Incluye TUI, historial local, triage y vigilancia continua hacia Wazuh.
- **`skad-server`**: API HTTP con JSON paginado por cursor, sync programado y manual, ingesta de escaneos y un panel web opcional con watchlist.

Estado: operativo en local. Lo pendiente está en [docs/resumen.md](docs/resumen.md).

## Instalación

Los releases (tag `vX.Y.Z`) publican `skad` y `skad-server` para linux/amd64, linux/arm64 y windows/amd64, junto a `SHA256SUMS`. El binario no necesita Go ni el repositorio.

```bash
sha256sum -c --ignore-missing SHA256SUMS
tar -xzf skad_<versión>_linux_amd64.tar.gz
install -m 0755 skad skad-server ~/.local/bin/
skad --version
```

Windows (experimental), instalación desde el código y migración desde el nombre
anterior: [docs/instalacion.md](docs/instalacion.md).

## Uso rápido del escáner

No necesita base de datos.

```bash
skad --demo                  # TUI con un host Debian de ejemplo (desde el repo)
skad                         # TUI con el host real
skad inventory --json        # inventario y hallazgos en JSON
skad triage                  # ver y cambiar el estado de los hallazgos
skad watch --once --webhook http://127.0.0.1:9000/hook
```

Tutorial completo: [docs/tutorial-skad.md](docs/tutorial-skad.md).

## Teclas de la TUI

El pie es contextual y solo muestra los botones que funcionan en la pestaña
activa:

| Pestaña | Botones del pie |
| --- | --- |
| Prioridad | `mover`, `panel`, `abrir`, `severidad`, `ayuda`, `salir` |
| Inventario | `mover`, `panel`, `abrir`, `filtrar`, `ver todas`, `ayuda`, `salir` |
| Cambios | `recargar`, `volver`, `ayuda`, `salir` |
| Tecnologías | `mover`, `panel`, `abrir`, `editar`, `ayuda`, `salir` |
| Agente | `ayuda`, `salir` |

`/` y `a` (ver todas) solo actúan en Inventario; `s` rota la severidad solo en
Prioridad. `v` alterna Prioridad e Inventario y `n` abre Cambios como alias de
teclado, pero no se dibujan en el pie. `enter`/`abrir` abre el popup del panel
enfocado: detalle para cualquier hallazgo (CVE o exposición sin CVE), pasos
completos en Solución y noticias con enlaces en Noticias; en Cambios y Agentes
no hace nada. En la encuesta `WATCHLIST`, `alt+e`/`g` guardan y
`esc`/`q` descartan (con confirmación si hay cambios) y muestran "Sin cambios en
la watchlist". El detalle completo de paneles, atajos y encuesta está en
[docs/demo/README.md](docs/demo/README.md).

## Fuentes de CVEs

La detección por versión exacta usa OSV.dev en Debian/Ubuntu, el tracker de Arch
y MSRC en Windows. Sobre ese resultado, cada CVE se resuelve con una cadena de
metadatos que registra qué aportó cada campo:

1. **CIRCL**: primera consulta, API rápida sin límites duros (registros CVE 5.x).
2. **NVD**: completa CPE y CVSS cuando existe `NVD_API_KEY`; sin key se omite.
3. **EUVD (ENISA)**: respaldo cuando CIRCL o NVD fallan, con match exacto por alias.

El orden se cambia con `CVE_SOURCE_ORDER` (`circl,nvd,euvd` por defecto), el
resultado se cachea por CVE (`CVE_SOURCE_CACHE_TTL`, 24 h) y las fuentes
degradadas se declaran en el JSON en vez de presentar datos viejos como frescos.
El catálogo base local (`cvelistV5`) queda como pendiente. Detalle y variables:
[docs/escaner.md](docs/escaner.md) y [docs/configuracion.md](docs/configuracion.md).

## Arranque rápido de la API

Requiere Go 1.26+ y Postgres 14+ (probado con 16 y Supabase).

```bash
cp .env.example .env         # completar DATABASE_URL y API_KEY
sqlx migrate run
go run ./cmd/server
curl http://127.0.0.1:8080/health   # {"status":"ok"}
```

`.env` mínimo:

```env
DATABASE_URL=postgresql://usuario:password@127.0.0.1:5432/api_noticias?sslmode=disable
API_KEY=cambiame-por-un-token-largo   # openssl rand -hex 32
SERVER_BIND=127.0.0.1
```

Los GET son públicos; los POST piden `Authorization: Bearer <API_KEY>`. Los
agentes de escaneo pueden usar un token propio emitido con
`skad-server agent-token issue --host <host>` y enviar con
`skad inventory --push` o `skad watch` configurando `SKAD_SERVER_URL`,
`SKAD_API_KEY` y `SKAD_HOST`. Detalle en [docs/api.md](docs/api.md) y
[docs/configuracion.md](docs/configuracion.md).

## Desarrollo

```bash
./scripts/run --demo         # igual que skad, pero con go run
go test ./...
go vet ./...
```

## Documentación

| Tema | Documento |
|---|---|
| Resumen funcional y estado | [docs/resumen.md](docs/resumen.md) |
| Instalación (Linux, Windows, desde código) | [docs/instalacion.md](docs/instalacion.md) |
| Variables de entorno, migraciones y seed | [docs/configuracion.md](docs/configuracion.md) |
| API: endpoints, paginación, filtros, ingesta | [docs/api.md](docs/api.md) |
| Panel web: login, watchlist, rutas | [docs/panel.md](docs/panel.md) |
| Escáner: distros, Windows, detección, fuentes de metadatos, KEV/EPSS/CSIRT, prioridad | [docs/escaner.md](docs/escaner.md) |
| Vigilancia continua y triage | [docs/vigilancia.md](docs/vigilancia.md) |
| Integración con Wazuh | [docs/wazuh.md](docs/wazuh.md) |
| Demo y teclas de la TUI | [docs/demo/README.md](docs/demo/README.md) |
| Tests, CI, logs y estructura del código | [docs/desarrollo.md](docs/desarrollo.md) |
| Límites conocidos y problemas comunes | [docs/problemas.md](docs/problemas.md) |
