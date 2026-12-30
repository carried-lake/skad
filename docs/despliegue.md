# Despliegue del servidor

Guía para operar `skad-server` como servicio Linux (`systemd`) detrás de un
proxy HTTPS, con backup/restore de Postgres, métricas y detalle técnico
protegido (T13). El agente `skad watch` se despliega en cada máquina monitoreada
y empuja escaneos al servidor; ver [vigilancia.md](vigilancia.md).

## Requisitos

- Linux con `systemd` (probado en Debian/Ubuntu).
- Binarios de release `skad` y `skad-server` para `linux/amd64` o `linux/arm64`.
- Postgres 14+ o Supabase. Para DDL usá la conexión directa si el pooler de
  Supabase rechaza migraciones.
- `pg_dump` y `pg_restore` compatibles con el servidor (paquete
  `postgresql-client`) y `bash` para el backup.
- Un dominio con DNS apuntando al host para el proxy HTTPS (Caddy en la
  configuración de referencia).

## 1. Usuario y directorios

```bash
sudo useradd --system --user-group --home-dir /var/lib/skad --shell /usr/sbin/nologin skad
sudo install -d -o root -g skad -m 0750 /etc/skad
sudo install -d -o root -g skad -m 0750 /opt/skad
sudo install -d -o skad -g skad -m 0755 /var/lib/skad
```

## 2. Binarios y migraciones

Desde el directorio del release (o del repo con los binarios compilados):

```bash
sudo install -m 0755 skad skad-server /usr/local/bin/
sudo install -m 0755 scripts/backup-db.sh /usr/local/bin/skad-backup-db
sudo install -D -m 0644 docs/despliegue.md /opt/skad/docs/despliegue.md
```

Aplicá las migraciones con `sqlx` o `psql` antes de arrancar el servidor
(mismas instrucciones que [configuracion.md](configuracion.md#migraciones)):

```bash
sqlx migrate run
# o, sin sqlx:
for f in migrations/*.up.sql; do psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f "$f"; done
```

El seed de watchlist es opcional:

```bash
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/seed_watchlist.sql
```

## 3. Servicio systemd del panel

La unidad está en [`deploy/systemd/skad-server.service`](../deploy/systemd/skad-server.service)
y ejecuta `skad-server run` como usuario `skad`, con `LOG_DIR=/var/log/skad`,
`LogsDirectory=skad`, `Restart=on-failure` y hardening (`NoNewPrivileges`,
`ProtectSystem=strict`, `ProtectHome=read-only`, `PrivateTmp`).

Creá `/etc/skad/server.env` con permisos `0600`:

```ini
# /etc/skad/server.env (root:root, chmod 600)
DATABASE_URL=postgresql://usuario:password@host:5432/postgres
API_KEY=<salida de: openssl rand -hex 32>
PANEL_ENABLED=true
PANEL_COOKIE_SECURE=true
SERVER_BIND=127.0.0.1
SERVER_PORT=8080
TZ=America/Santiago
LOG_LEVEL=info
LOG_DIR=/var/log/skad
```

El servidor exige `API_KEY` no vacía cuando el panel está activo; la misma
`API_KEY` autentica mutaciones de la API, el login del panel y el scrape de
`/metrics`. No la escribas en la unidad ni en el repositorio.

```bash
sudo install -o root -g root -m 600 /dev/null /etc/skad/server.env
sudo editor /etc/skad/server.env
sudo cp deploy/systemd/skad-server.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now skad-server
systemctl status skad-server
journalctl -u skad-server -f
curl -fsS http://127.0.0.1:8080/health
```

El token de agente se emite desde el mismo entorno del servidor:

```bash
sudo -u skad bash -c 'set -a; . /etc/skad/server.env; set +a; \
  skad-server agent-token issue --host ci-web-01'
```

Los logs JSON salen por `journalctl -u skad-server` y rotan por día en
`/var/log/skad` (`LOG_DIR`).

## 4. Proxy HTTPS (TLS)

El servidor escucha solo en `127.0.0.1:8080`; el proxy termina TLS. La
configuración de referencia para Caddy está en
[`deploy/caddy/Caddyfile`](../deploy/caddy/Caddyfile):

```caddyfile
panel.example.com {
	@metrics path /metrics
	# Descomentar para no exponer /metrics a través del proxy.
	# respond @metrics 404
	reverse_proxy 127.0.0.1:8080
}
```

Pasos en Debian/Ubuntu:

```bash
sudo apt install caddy
sudo cp deploy/caddy/Caddyfile /etc/caddy/Caddyfile
sudo editor /etc/caddy/Caddyfile   # reemplazar panel.example.com por el dominio real
sudo systemctl reload caddy
curl -I https://panel.example.com/login
```

Caddy obtiene y renueva el certificado automáticamente y redirige HTTP a HTTPS.
Abrí solo `80/tcp` y `443/tcp` en el firewall; no publiques `SERVER_BIND` fuera
de loopback sin TLS. Con `PANEL_COOKIE_SECURE=true` la cookie de sesión viaja
solo por HTTPS. Cualquier reverse proxy con TLS (nginx, Traefik) es válido.

Detrás del proxy, el rate limit del panel ve la IP del proxy en `RemoteAddr` si
el proxy no reescribe el origen; el límite de login sigue protegiendo. Bloquear
`/metrics` en el proxy es opcional porque el endpoint ya exige Bearer.

## 5. Métricas para Prometheus

`GET /metrics` expone texto Prometheus (`text/plain; version=0.0.4`) y exige
`Authorization: Bearer <API_KEY>`; sin token responde `401`, con `API_KEY`
vacía `503` y con otro método `405`:

```bash
curl -fsS -H "Authorization: Bearer $API_KEY" https://panel.example.com/metrics | head
```

Series disponibles: `skad_http_requests_total{method,route,status}`,
`skad_http_request_duration_seconds_sum{route}` y `_count{route}`,
`skad_scans_ingested_total{result}`, `skad_health_db_ping_seconds` y
`skad_health_db_up`. La etiqueta `route` usa el patrón del mux
(`/maquinas/{host}`, `/cves/{cve_id}`, `/api/scans`, `other`), nunca valores
crudos; `/metrics` no se auto-cuenta. Las métricas viven en memoria y se
reinician al reiniciar el proceso.

Ejemplo de scrape con el token en un archivo legible solo por Prometheus:

```yaml
scrape_configs:
  - job_name: skad-server
    scheme: https
    metrics_path: /metrics
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/skad.token
    static_configs:
      - targets: ["panel.example.com"]
```

## 6. Backup de Postgres

`scripts/backup-db.sh` (instalado como `/usr/local/bin/skad-backup-db`) usa
`pg_dump --format=custom`, verifica el dump con `pg_restore --list`, lo escribe
con permisos `0600` de forma atómica como
`skad-<UTC YYYYMMDDTHHMMSSZ>.dump` y aplica retención. Variables:
`DATABASE_URL` (obligatoria), `BACKUP_DIR` (default `./backups`) y
`BACKUP_RETENTION_DAYS` (default `7`). Nunca imprime la cadena de conexión; si
algo falla borra el temporal y conserva los backups previos.

```bash
sudo install -d -o skad -g skad -m 0750 /var/backups/skad
sudo -u skad env DATABASE_URL="postgresql://..." BACKUP_DIR=/var/backups/skad \
  /usr/local/bin/skad-backup-db
```

Para programarlo a diario con `systemd`:

`/etc/systemd/system/skad-backup.service`:

```ini
[Unit]
Description=Backup de Postgres de skad
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
User=skad
Group=skad
EnvironmentFile=/etc/skad/server.env
Environment=BACKUP_DIR=/var/backups/skad
Environment=BACKUP_RETENTION_DAYS=7
ExecStart=/usr/local/bin/skad-backup-db
```

`/etc/systemd/system/skad-backup.timer`:

```ini
[Unit]
Description=Timer diario de backup de skad

[Timer]
OnCalendar=*-*-* 03:15:00
Persistent=true

[Install]
WantedBy=timers.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now skad-backup.timer
sudo systemctl start skad-backup.service
journalctl -u skad-backup.service -n 20
```

Si el pooler de Supabase rechaza `pg_dump`, usá la cadena de conexión directa
para el backup. Para el backup se requiere acceso de lectura al dump y espacio
libre suficiente en `BACKUP_DIR`.

## 7. Restore

El restore se hace sobre una base vacía o una instancia descartable; no
sobrescribas producción sin verificar el dump:

```bash
pg_restore --list /var/backups/skad/skad-<UTC>.dump | head
psql "$ADMIN_URL" -v ON_ERROR_STOP=1 -c 'CREATE DATABASE skad_restore;'
pg_restore --no-owner --no-privileges \
  -d "postgresql://usuario:password@host:5432/skad_restore" \
  /var/backups/skad/skad-<UTC>.dump
psql "postgresql://usuario:password@host:5432/skad_restore" -v ON_ERROR_STOP=1 -c "
  SELECT (SELECT count(*) FROM cves) AS cves,
         (SELECT count(*) FROM watchlist_items) AS watchlist_items,
         (SELECT count(*) FROM scans) AS scans;"
```

Verificá `/health` contra la base restaurada antes de cambiar producción:

```bash
DATABASE_URL="postgresql://usuario:password@host:5432/skad_restore" \
  API_KEY=revision SERVER_BIND=127.0.0.1 SERVER_PORT=18080 \
  SYNC_INTERVAL='' CVE_SYNC_INTERVAL='' PANEL_ENABLED=false \
  skad-server run
curl -fsS http://127.0.0.1:18080/health
```

El procedimiento se validó en un Postgres descartable: migraciones + seed,
backup, `pg_restore` en base nueva, conteos iguales de `cves`,
`watchlist_items` y `scans`, y `/health` respondiendo `{"status":"ok"}`.

## 8. Detalle técnico y bind (T13)

El `<details>Detalle técnico</details>` del panel solo se muestra cuando
`SERVER_BIND` es loopback (`127.0.0.0/8`, `::1`, `[::1]` o `localhost`). Con
`SERVER_BIND` vacío (todas las interfaces), `0.0.0.0` o una IP/hostname no
loopback, el HTML omite el detalle crudo aunque conserva el mensaje en español
y el código de error; el detalle queda en el log del servidor. La unidad de
referencia usa `SERVER_BIND=127.0.0.1`: no la cambies a una interfaz pública sin
TLS y `PANEL_COOKIE_SECURE=true`.

## Archivos de referencia

- [`deploy/systemd/skad-server.service`](../deploy/systemd/skad-server.service)
- [`deploy/caddy/Caddyfile`](../deploy/caddy/Caddyfile)
- [`scripts/backup-db.sh`](../scripts/backup-db.sh)
- [`docs/configuracion.md`](configuracion.md)
- [`docs/panel.md`](panel.md)
