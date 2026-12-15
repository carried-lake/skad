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

## Windows (experimental)

El soporte de Windows es **experimental** hasta completar la aceptación en
hardware real (C10). No hay instalador: descomprimí
`skad_<versión>_windows_amd64.zip` en una carpeta, agregala al `PATH` e invocá
`skad.exe`.

```powershell
Expand-Archive skad_<versión>_windows_amd64.zip -DestinationPath "$env:LOCALAPPDATA\skad"
$env:PATH = "$env:LOCALAPPDATA\skad;$env:PATH"
skad.exe --version
```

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
