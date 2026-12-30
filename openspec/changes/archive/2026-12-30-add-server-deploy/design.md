# Design

## Context

Ver `proposal.md` (Why). Estado actual relevante:

- `cmd/server/main.go` sirve API, `/health`, panel y schedulers en un binario;
  el bind sale de `SERVER_BIND` + `SERVER_PORT`, con `SERVER_BIND` vacío =
  todas las interfaces. No hay variable de versión en `skad-server`.
- `PanelAuth` exige `API_KEY` con el panel activo; `RequireAuth` protege
  mutaciones Bearer pero deja pasar GET/HEAD. No existe endpoint de métricas.
- `PanelHandler.render` escribe HTML con `layout.html`; el bloque
  `{{if .ErrorDetail}}<details>...` se renderiza siempre. Los handlers de
  panel/máquinas asignan `err.Error()` directo a `ErrorDetail`.
- El repo solo tiene `deploy/systemd/skad-watch.service`; el servidor aparece
  como ejemplo inline en `docs/instalacion.md`. No hay script de backup ni
  dependencias de métricas.
- Existe el change activo `add-panel-live-monitoring` que modifica
  `cmd/server/http.go` (`statusRecorder` con `Unwrap` para SSE) y la CSP
  (`script-src 'self'; connect-src 'self'`). Este change se diseña para
  convivir con él y se implementa/archiva después.

## Goals / Non-Goals

**Goals:**

- Hacer reproducible el despliegue Linux del panel: systemd, TLS por proxy,
  backup/restore probado y métricas Prometheus autenticadas.
- Cerrar T13: el detalle técnico solo se renderiza con bind loopback.
- Mantener el binario único, sin dependencias nuevas y sin procesos extra.

**Non-Goals:**

- Dockerfile, compose, HA, sesiones compartidas o multi-instancia.
- Offsite/backup cifrado, gestor de secretos, Prometheus server o alertas.
- Request ID, retención de logs, cambios en `/health` distintos del gauge de
  métricas (B4 queda fuera).
- Separar el panel en otro binario.

## Decisions

### D1: Unit systemd instalable en `deploy/systemd/skad-server.service`

La unidad ejecuta `/usr/local/bin/skad-server run` como usuario/group `skad`,
carga `EnvironmentFile=-/etc/skad/server.env`, fija
`Environment=LOG_DIR=/var/log/skad`, `LogsDirectory=skad`,
`Restart=on-failure`, `RestartSec=5s` y endurece con `NoNewPrivileges`,
`PrivateTmp`, `ProtectSystem=strict`, `ProtectHome=read-only`. Las variables
sensibles (`DATABASE_URL`, `API_KEY`, tokens) viven solo en
`/etc/skad/server.env` con `0600`; la unit no las repite.

- Alternativa descartada: Dockerfile/compose; agrega imagen, build y secretos
  de contenedor fuera del alcance pedido y el repo ya distribuye binarios.
- Alternativa descartada: `User=root`; innecesario para escuchar en `8080`
  detrás del proxy.

Se documenta en `docs/despliegue.md` (nuevo) con alta en `README.md` y
`docs/instalacion.md`; la guía cubre requisitos, usuario, migraciones, unit,
env, proxy, backup/restore y métricas, y verifica que los archivos referenciados
existan.

### D2: Proxy HTTPS de referencia con Caddy

`deploy/caddy/Caddyfile` muestra el sitio con dominio de ejemplo y
`reverse_proxy 127.0.0.1:8080`; Caddy provee TLS automático y redirección
HTTP→HTTPS. El servidor queda con `SERVER_BIND=127.0.0.1`,
`PANEL_ENABLED=true`, `PANEL_COOKIE_SECURE=true`. El rate limit del panel sigue
usando `RemoteAddr` (IP del proxy): se documenta la limitación existente y que
bloquear `/metrics` en el proxy es opcional porque el endpoint ya exige Bearer.

- Alternativa descartada: nginx/certbot como referencia; más piezas y pasos.
  La guía aclara que cualquier reverse proxy con TLS es válido.

### D3: T13 con clasificación de bind en `internal/config`

Nueva función `BindEsLoopback(bind string) bool`: trim de espacios; acepta
`localhost` (case-insensitive), `127.0.0.0/8`, `::1` y `[::1]`; vacío es
público (todas las interfaces). `cmd/server` pasa el resultado a
`PanelHandler` (campo/opción `MostrarDetalleTecnico`). Todos los sitios que
asignan `ErrorDetail` usan un helper del handler que:

- con bind loopback devuelve el texto actual;
- con bind público registra el error con `slog` (sin `API_KEY`/cookies) y
  devuelve cadena vacía.

El layout conserva `{{if .ErrorDetail}}`; el HTML público no contiene
`<details>` ni el texto crudo, y el mensaje/status no cambian.

- Alternativa descartada: decidir en la plantilla con un campo extra en cada
  vista; obliga a tocar todas las vistas y duplica la regla.
- Alternativa descartada: usar `r.Host` o `X-Forwarded-For`; se puede falsificar
  y el proxy habla por loopback: manda el bind real configurado.

### D4: Métricas propias en `internal/handlers` sin dependencias

`Metrics` es un registro en memoria con mutex:

- `skad_http_requests_total{method,route,status}`;
- `skad_http_request_duration_seconds_sum{route}` y
  `skad_http_request_duration_seconds_count{route}`;
- `skad_scans_ingested_total{result="accepted|rejected"}`;
- `skad_health_db_ping_seconds` y `skad_health_db_up`.

`GET /metrics` usa `RequireMetricsAuth` con `API_KEY` en tiempo constante
(misma comparación que `validAPIKey`), responde 401/503/405 según spec y
expone texto Prometheus con `# HELP`/`# TYPE`, etiquetas escapadas y orden
determinista. No usa `prometheus/client_golang` para no sumar dependencia.

La instrumentación HTTP envuelve el mux en `cmd/server`: mide con
`statusRecorder` extendido (preservando `Unwrap`/flush del change de SSE),
deriva `route` del patrón del mux (`r.Pattern`, p. ej. `/maquinas/{host}`) o
`other`, y excluye `/metrics`. La ingesta se instrumenta con un wrapper
alrededor de `ScansHandler.Ingest` dentro de `registrarScans` (solo después de
`RequireScanAuth`): 2xx = `accepted`, resto = `rejected`. `HealthHandler` gana
un callback opcional `OnPing(d, ok)` que `cmd/server` conecta al gauge; sin
callback (tests existentes) el comportamiento no cambia.

- Alternativa descartada: `client_golang`; una métrica de proceso no justifica
  una dependencia y el formato de exposición es acotado.
- Alternativa descartada: `expvar` o `/debug/vars`; formato no Prometheus y
  sin control de etiquetas/cardinalidad.
- Alternativa descartada: `/metrics` público o solo loopback; detrás de proxy
  loopback sería alcanzable desde internet. Bearer con `API_KEY` reutiliza la
  credencial administrativa y permite scrape remoto autenticado.

### D5: Backup con `scripts/backup-db.sh`

Script bash `set -euo pipefail`, `umask 077`:

1. Valida `DATABASE_URL` no vacía, `BACKUP_RETENTION_DAYS` entero positivo y
   presencia de `pg_dump`/`pg_restore`.
2. Crea `BACKUP_DIR` (default `./backups`) si falta.
3. `pg_dump --format=custom --no-owner --no-privileges` a un temporal
   `mktemp` en el mismo directorio; la salida de las herramientas se captura y
   ante fallo se informa un mensaje genérico con código de salida, nunca la
   cadena de conexión ni el stderr crudo con credenciales.
4. `pg_restore --list` valida el dump; `chmod 600`; `mv` atómico a
   `skad-<UTC YYYYMMDDTHHMMSSZ>.dump`.
5. Solo tras éxito, borra `skad-*.dump` con antigüedad mayor a
   `BACKUP_RETENTION_DAYS`.
6. `trap` borra temporales en cualquier fallo; backups previos intactos.

El restore se prueba con un Postgres descartable local: migrar + seed, backup,
restaurar con `pg_restore --no-owner --no-privileges` en base vacía, comparar
conteos y `/health`. `docs/despliegue.md` documenta el procedimiento y la
programación (cron o timer systemd de ejemplo) sin agregar unidad obligatoria.
Para Supabase se recomienda conexión directa si el pooler rechaza `pg_dump`.

- Alternativa descartada: `pg_dumpall` o dump plano SQL; custom permite
  verificación con `pg_restore --list` y restore selectivo.
- Alternativa descartada: borrar backups viejos antes de crear el nuevo;
  ante fallo dejaría sin backup.

### D6: Dominio y lenguaje ubicuo

Entidades/operaciones: **Servicio del panel**, **Bind loopback/público**,
**Detalle técnico**, **Métrica**, **Dump verificado**, **Retención**.

Invariantes:

- una sola instancia del servidor conoce sus métricas en memoria; reiniciar
  las reinicia;
- con bind no loopback el HTML del panel nunca contiene el texto crudo del
  error;
- un dump solo se publica si pasó `pg_restore --list`;
- un fallo de backup no borra backups previos ni deja temporales;
- `/metrics` nunca responde datos sin Bearer válido y nunca incluye secretos,
  hosts ni rutas crudas.

Límites: el proxy/TLS es responsabilidad de la infraestructura documentada;
el script de backup no administra el motor Postgres ni sube archivos remotos;
las métricas no reemplazan el servidor de monitoreo.

## Risks / Trade-offs

- **Solapamiento con `add-panel-live-monitoring` en `statusRecorder`/CSP** →
  implementar y archivar ese change primero; el wrapper de métricas debe
  preservar `Unwrap` y no romper SSE; los tests de ambos se corren juntos.
- **Cardinalidad de métricas** → `route` sale del patrón o `other`; prohibido
  usar `r.URL.Path` crudo; tests con hosts y CVE distintos.
- **`API_KEY` compartida para panel, API y scrape** → documentado; rotarla
  invalida cookie y scrape; el proxy puede bloquear `/metrics` si no se usa.
- **Métricas en memoria se pierden al reiniciar** → aceptado para métricas
  básicas; el historial persistente no es objetivo.
- **`pg_dump` en Supabase/pooler** → documentar conexión directa; backup de
  tablas grandes puede tardar y ocupar disco; retención configurable.
- **Errores de base en logs** → podrían contener detalles internos; quedan solo
  del lado servidor y no se imprimen secretos ni cookies.
- **Falso sentido de seguridad con `localhost`** → `localhost` se clasifica
  loopback como pide T13; si el host resolviera raro es responsabilidad del
  operador.

## Migration Plan

1. Implementar y archivar `add-panel-live-monitoring` (si se mantiene el orden
   de MRs); este change se hará sobre esa base.
2. Sin migración de base de datos.
3. Desplegar: instalar binario, `/etc/skad/server.env` (`SERVER_BIND=127.0.0.1`,
   `PANEL_ENABLED=true`, `PANEL_COOKIE_SECURE=true`), unit systemd y Caddyfile;
   habilitar el servicio.
4. Configurar backup programado y scrape autenticado; probar restore en una
   base descartable.
5. Rollback: volver al binario anterior y detener el scrape; los backups
   generados y el archivo de proxy no rompen la versión previa. La única
   regresión funcional sería volver a mostrar `ErrorDetail` con bind público,
   por lo que no se recomienda quedarse atrás en un deploy expuesto.
