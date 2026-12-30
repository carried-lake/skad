# Proposal

Tipo: negocio.

## Why

El panel ya tiene auth, CSRF, rate limit y headers, pero no un despliegue
operativo reproducible: la unit systemd del servidor solo existe como ejemplo
inline en la documentación, no hay configuración de proxy/TLS, ni backup
probado de Postgres, ni métricas para observar el servicio. Además, con el
panel fuera de loopback los errores siguen mostrando el detalle técnico crudo
(T13), lo que filtra información interna.

## What Changes

- Unit systemd `deploy/systemd/skad-server.service` para el panel/servidor con
  usuario dedicado, `EnvironmentFile=/etc/skad/server.env`, hardening básico,
  reinicio automático y directorio de logs. La instalación y operación quedan
  documentadas paso a paso y reproducibles desde el README.
- Configuración de referencia de reverse proxy HTTPS (`deploy/caddy/Caddyfile`)
  y guía para exponer el panel con `SERVER_BIND=127.0.0.1` y
  `PANEL_COOKIE_SECURE=true`, incluyendo bloqueo de `/metrics` desde el proxy si
  se desea.
- Script `scripts/backup-db.sh` que genera un dump custom de Postgres/Supabase
  con `pg_dump`, lo verifica con `pg_restore --list`, lo escribe de forma
  atómica con permisos `0600`, aplica retención configurable y nunca imprime la
  cadena de conexión. Procedimiento de restore documentado y probado.
- Endpoint `GET /metrics` con formato de exposición Prometheus y autenticación
  Bearer con `API_KEY`: contadores de requests HTTP por método/ruta/estado,
  suma y conteo de duración por ruta, contador de ingesta de escaneos
  aceptada/rechazada y gauge de latencia del ping de base en `/health`. Sin
  dependencias externas.
- T13: cuando el bind no es loopback (`SERVER_BIND` vacío, `0.0.0.0`, IP o
  hostname no loopback), ninguna vista del panel SHALL renderizar el detalle
  técnico `ErrorDetail`; el mensaje en español y el código de estado se
  conservan y el detalle se registra en el log del servidor. Con bind loopback
  se mantiene el comportamiento actual.

## Capabilities

### New Capabilities

- `server-operations`: operación del servidor como servicio systemd, despliegue
  detrás de proxy HTTPS, backup/restore de Postgres y guía reproducible.
- `server-metrics`: endpoint `/metrics` autenticado con métricas HTTP, de
  ingesta de escaneos y de salud de base.

### Modified Capabilities

- `panel-auth`: regla transversal de T13: detalle técnico visible solo con bind
  loopback; fuera de loopback se omite del HTML y se registra en logs.
- `local-panel`: el escenario de error de base en la página principal distingue
  bind loopback (detalle expandible) de bind público (sin detalle crudo).
- `panel-machines`: los errores de store en máquinas aplican la misma regla de
  T13 y la descripción de CSP/estilos se alinea para convivir con el script
  propio de `add-panel-live-monitoring`.

## Impact

- `cmd/server`: registro de `/metrics`, middleware de medición HTTP, inyección
  de si el bind es loopback en los handlers del panel y exposición del gauge de
  `/health`.
- `internal/handlers`: handler de métricas y protectores Bearer, medición de
  requests/ingesta, sanitización de `ErrorDetail` en todas las vistas del panel.
- `internal/config`: clasificación de `SERVER_BIND` como loopback o no loopback
  (reutilizada por handlers y tests); sin variables de entorno nuevas.
- `internal/handlers/metrics.go` (nuevo), tests de handlers, config, `cmd/server`.
- `deploy/systemd/skad-server.service`, `deploy/caddy/Caddyfile`,
  `scripts/backup-db.sh`, tests del script y `docs/despliegue.md`.
- Documentación: `README.md`, `docs/instalacion.md`, `docs/configuracion.md`,
  `docs/panel.md`, `docs/api.md`, `docs/problemas.md`, `.env.example`.
- Sin dependencias Go ni npm nuevas; sin cambios en el contrato de ingesta.

## Fuera de alcance

- Dockerfile, Docker Compose u orquestación de contenedores.
- Alta disponibilidad, múltiples instancias o almacenamiento compartido de
  sesiones/eventos SSE.
- Backup remoto/offsite, cifrado de backups o gestor de secretos.
- Servidor Prometheus, scrape config y reglas de alerta (solo se expone la
  métrica y se documenta el scrape).
- Request ID, retención explícita de logs y otros pendientes de B4.
- Configuración de NSSM/Windows Service para el servidor (el deploy es Linux).
