# skad

> El centro del proyecto es la transparencia y sinceridad.

Escáner local de servicios expuestos y sus CVEs, con una API en Go para
noticias de Hacker News, CVEs de NVD, ingesta de escaneos y un panel web.

- **`skad`**: escanea la máquina (Debian/Ubuntu, Arch y Windows), cruza
  servicios contra CVEs (OSV, Arch Security Tracker, MSRC; metadatos CIRCL,
  NVD y EUVD), marca KEV, EPSS y alertas CSIRT, y revisa la exposición del
  host. Incluye TUI, triage y vigilancia continua hacia Wazuh.
- **`skad-server`**: API HTTP con paginación por cursor, sync programado,
  ingesta de escaneos y panel opcional con watchlist.

Estado y pendientes: [docs/resumen.md](docs/resumen.md).

## Instalación

Los releases publican `skad` y `skad-server` para linux/amd64, linux/arm64 y
windows/amd64, con `SHA256SUMS`.

```bash
sha256sum -c --ignore-missing SHA256SUMS
tar -xzf skad_<versión>_linux_amd64.tar.gz
install -m 0755 skad skad-server ~/.local/bin/
skad --version
```

Windows, instalación desde código y migración: [docs/instalacion.md](docs/instalacion.md).

## Uso rápido

El escáner no necesita base de datos.

```bash
skad --demo                  # TUI con un host de ejemplo
skad                         # TUI con el host real
skad inventory --json        # inventario y hallazgos en JSON
skad triage                  # ver y cambiar el estado de hallazgos
skad watch --once --webhook http://127.0.0.1:9000/hook
```

Tutorial: [docs/tutorial-skad.md](docs/tutorial-skad.md) · Teclas de la TUI:
[docs/demo/README.md](docs/demo/README.md).

## Arranque rápido de la API

Requiere Go 1.26+ y Postgres 14+.

```bash
cp .env.example .env         # completar DATABASE_URL y API_KEY
sqlx migrate run
go run ./cmd/server
curl http://127.0.0.1:8080/health
```

Los GET son públicos salvo `/metrics`, que pide `Authorization: Bearer <API_KEY>`;
los POST piden la misma `API_KEY`. Los agentes usan un token propio emitido con
`skad-server agent-token issue --host <host>` y envían con `skad inventory --push`
o `skad watch`. Detalle en [docs/api.md](docs/api.md) y
[docs/configuracion.md](docs/configuracion.md).

Para producción con `systemd`, proxy HTTPS, backup/restore y métricas:
[docs/despliegue.md](docs/despliegue.md).

## Desarrollo

```bash
./scripts/run --demo
go test ./...
go vet ./...
```

## Documentación

| Tema | Documento |
|---|---|
| Resumen funcional y estado | [docs/resumen.md](docs/resumen.md) |
| Instalación | [docs/instalacion.md](docs/instalacion.md) |
| Despliegue del servidor | [docs/despliegue.md](docs/despliegue.md) |
| Configuración | [docs/configuracion.md](docs/configuracion.md) |
| API | [docs/api.md](docs/api.md) |
| Panel web | [docs/panel.md](docs/panel.md) |
| Escáner y fuentes de CVEs | [docs/escaner.md](docs/escaner.md) |
| Vigilancia y triage | [docs/vigilancia.md](docs/vigilancia.md) |
| Wazuh | [docs/wazuh.md](docs/wazuh.md) |
| Demo y TUI | [docs/demo/README.md](docs/demo/README.md) |
| Desarrollo | [docs/desarrollo.md](docs/desarrollo.md) |
| Problemas comunes | [docs/problemas.md](docs/problemas.md) |
