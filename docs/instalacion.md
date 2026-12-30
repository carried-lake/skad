# Instalación

`skad` y `skad-server` se publican como binarios: no necesitan Go, bash ni el
repositorio en la máquina destino. El mapping curado viaja embebido.

## Requisitos

| Requisito | Detalle |
| --- | --- |
| Go | 1.26+ solo para instalar desde el código (`go.mod` fija `go 1.26.0`). Verificá con `go version`. |
| Postgres | 14+ solo para `skad-server`; probado con 16 y Supabase. La migración inicial crea `pgcrypto`, así que el usuario necesita permiso para `CREATE EXTENSION` o la extensión ya instalada. |
| `sqlx-cli` | Opcional pero recomendado para migraciones: `cargo install sqlx-cli --no-default-features --features postgres`. Alternativa: `psql`. |
| Red | Opcional en el escáner. La detección consulta OSV (Debian/Ubuntu), el tracker de Arch, CIRCL/EUVD y NVD; con el caché local de SQLite funciona sin conexión. |
| `dpkg` o `pacman` | Opcional. El inventario detecta Debian o Arch y lee paquetes/versiones; sin backend sigue con systemd, puertos y contenedores. |
| NVD API key | Opcional. Sin key, NVD limita a ~5 requests cada 30 s y el cliente espera 6 s entre páginas. Con key, 1 s. |

En Debian/Ubuntu el paquete `golang` puede instalar un `gccgo` viejo que no
entiende `go 1.26.0`. Si `go version` muestra menos de 1.26, instalá el
toolchain oficial desde <https://go.dev/dl/>.

## Linux

Descargá `skad_<versión>_linux_amd64.tar.gz` (o `arm64`) y `SHA256SUMS` de los
artefactos del pipeline del tag (`vX.Y.Z`):

```bash
sha256sum -c --ignore-missing SHA256SUMS
tar -xzf skad_<versión>_linux_amd64.tar.gz
install -m 0755 skad skad-server ~/.local/bin/
export PATH="$HOME/.local/bin:$PATH"
skad --version
```

`skad` guarda su historial en `$XDG_DATA_HOME/skad/scans.db` o,
sin esa variable, en `~/.local/share/skad/scans.db`.
`skad-server` sigue exigiendo `DATABASE_URL` con Postgres.

Si ya tenías instalada la unidad con el nombre anterior, pará el servicio y mové
sus datos antes de reinstalarlo:

```bash
sudo systemctl stop skad-watch
sudo mv /var/lib/api-noticias-y-cves /var/lib/skad
sudo mkdir -p /etc/skad
sudo cp -a /etc/api-noticias-y-cves/. /etc/skad/
```

Si `/var/lib/skad` ya existe, mové el contenido con
`sudo cp -a /var/lib/api-noticias-y-cves/. /var/lib/skad/` en vez de `mv`, para
no anidar el directorio. El historial del usuario está en
`~/.local/share/api-noticias-y-cves/scans.db` o `~/.local/share/skad/scans.db`;
mientras no exista la ruta nueva, `skad` sigue usando la vieja (lectura y
escritura). Para completar la migración del servicio, pará la unidad y llevá la
base a la ruta canónica `/var/lib/skad/skad/scans.db` (creá el directorio con el
dueño de `scanner`), verificá el `triage` y recién entonces borrá la copia
vieja.

La demo (`--demo` y `--fixtures`) lee `demo/`: ejecutala desde el repo o copiá
esa carpeta junto al binario. El resto de los comandos no necesita el
repositorio.

## Windows

Windows 11 amd64 tiene aceptación manual PASS (C10, 2026-12-29) en VM real,
con y sin administrador. No hay instalador: descomprimí
`skad_<versión>_windows_amd64.zip` en una carpeta, agregala al `PATH` e invocá
`skad.exe`.

```powershell
Expand-Archive skad_<versión>_windows_amd64.zip -DestinationPath "$env:LOCALAPPDATA\skad"
$env:PATH = "$env:LOCALAPPDATA\skad;$env:PATH"
skad.exe --version
```

## Operación como servicio

### Linux (systemd)

La unidad de ejemplo del agente está en
[`deploy/systemd/skad-watch.service`](../deploy/systemd/skad-watch.service).
Guardá las variables en `/etc/skad/watch.env` con dueño del usuario del
servicio y permisos `0600` porque contiene el token del agente:

```ini
# /etc/skad/watch.env (chown scanner:scanner, chmod 600)
WATCH_WEBHOOK_URL=http://127.0.0.1:9000/hook
SKAD_SERVER_URL=http://127.0.0.1:8080
SKAD_API_KEY=skad_agent_...
SKAD_HOST=ci-web-01
```

```bash
sudo install -d -o root -g scanner -m 0750 /etc/skad
sudo install -o scanner -g scanner -m 600 /dev/null /etc/skad/watch.env
# completar /etc/skad/watch.env
sudo cp deploy/systemd/skad-watch.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now skad-watch
journalctl -u skad-watch -f
```

La unidad del servidor está en
[`deploy/systemd/skad-server.service`](../deploy/systemd/skad-server.service) y
se instala con `EnvironmentFile=/etc/skad/server.env` (modo `0600`) con el
`DATABASE_URL`/`API_KEY` administrativo; el agente no usa `API_KEY` sino su
token de `agent-token issue`. La guía completa de servicio, proxy HTTPS,
backup/restore y métricas está en [despliegue.md](despliegue.md). El archivo de
entorno de cada servicio debe quedar fuera del repositorio y solo legible por su
usuario.

### Windows

En Windows podés registrar el agente como Windows Service con NSSM o `sc.exe`
apuntando a un proceso que invoque
`skad.exe watch --once`/`skad.exe watch` y cargue las variables
`SKAD_SERVER_URL`, `SKAD_API_KEY`, `SKAD_HOST` y `WATCH_WEBHOOK_URL` desde el
entorno del servicio (por ejemplo un archivo `.env` con ACL restringida al
usuario del servicio). El servidor se registra igual con `skad-server.exe run`.
Ejemplo orientativo con NSSM:

```powershell
nssm install skad-agent "C:\Program Files\skad\skad.exe" "watch --once"
nssm set skad-agent AppEnvironmentExtra "SKAD_SERVER_URL=http://servidor:8080" "SKAD_HOST=win-lab"
# definir SKAD_API_KEY en las variables del servicio o en un .env restringido
nssm start skad-agent
```

La instalación nativa como Windows Service sin wrapper (`skad service
install` con `kardianos/service`) queda como opción futura fuera de este
change; no se agrega esa dependencia. Hasta entonces usá NSSM o el Programador
de tareas con la misma configuración y ACL restringida para el archivo de
variables.

## Desde el código (desarrollo)

```bash
./scripts/install              # compila y copia a ~/.local/bin
./scripts/install /usr/local/bin --force
SKAD_BIN_DIR=/opt/skad ./scripts/install
```

`./scripts/install [directorio] [--force]` compila `skad` y `skad-server` al
directorio indicado, a `SKAD_BIN_DIR` o a `~/.local/bin`, en ese orden, y
rechaza pisar un binario existente sin `--force`.

Para ejecutar sin instalar, `./scripts/run` corre la TUI con `go run` y acepta
los mismos subcomandos:

```bash
./scripts/run --demo
./scripts/run inventory --fixtures --json
```

## Servidor

```bash
cp .env.example .env         # completar DATABASE_URL y API_KEY
sqlx migrate run
go run ./cmd/server
curl http://127.0.0.1:8080/health   # {"status":"ok"}
```

`.env` mínimo:

```dotenv
DATABASE_URL=postgresql://usuario:password@127.0.0.1:5432/api_noticias?sslmode=disable
API_KEY=cambiame-por-un-token-largo   # openssl rand -hex 32
SERVER_BIND=127.0.0.1
```

Si `API_KEY` queda vacía, la API arranca y los `GET` siguen públicos, pero todo
`POST` responde `503`. Con `PANEL_ENABLED=true` es obligatoria porque es la
credencial del panel: sin ella el arranque falla.

Las migraciones y el seed están en [configuracion.md](configuracion.md).
