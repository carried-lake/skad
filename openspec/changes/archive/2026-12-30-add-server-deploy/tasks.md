# Tasks

## 1. T13: detalle técnico solo con bind loopback

- [x] 1.1 Escribir tests rojos y luego implementar en `internal/config` la clasificación `BindEsLoopback(bind)` con `localhost`, `127.0.0.0/8`, `::1`, `[::1]` como loopback y vacío/`0.0.0.0`/IP no loopback/hostname como público. Verificación: `go test ./internal/config -run TestBindEsLoopback -count=1` en verde.
- [x] 1.2 Escribir tests rojos y luego implementar en `internal/handlers` el flag de `PanelHandler` y el helper que devuelve `ErrorDetail` solo con bind loopback, registra el error con `slog` sin secretos y lo omite en bind público en home, detalle, sync, baja, 404 y máquinas. Verificación: `go test ./internal/handlers -run 'TestDetalleTecnico|TestError' -count=1` en verde.
- [x] 1.3 Conectar la clasificación en `cmd/server` al construir `PanelHandler` y cubrir con tests de servidor que `SERVER_BIND=127.0.0.1` muestra detalle y `SERVER_BIND` vacío o `0.0.0.0` no lo muestra. Verificación: `go test ./cmd/server -run TestDetalleTecnico -count=1` en verde.

## 2. Métricas Prometheus autenticadas

- [x] 2.1 Escribir tests rojos y luego implementar en `internal/handlers` el registro en memoria de métricas y la exposición de texto Prometheus con contadores HTTP, duración suma/conteo, ingesta aceptada/rechazada, gauge de ping y up; verificar formato, orden y escapado. Verificación: `go test ./internal/handlers -run TestMetricsRegistro -count=1` en verde.
- [x] 2.2 Escribir tests rojos y luego implementar `GET /metrics` con Bearer `API_KEY` en tiempo constante: 200 con headers correctos, 401 sin token o inválido, 503 con `API_KEY` vacía y 405 en otros métodos. Verificación: `go test ./internal/handlers -run TestMetricsHandler -count=1` en verde.
- [x] 2.3 Instrumentar en `cmd/server` el middleware HTTP con patrón de ruta como etiqueta (nunca host/CVE crudo), excluyendo `/metrics`; contar ingesta autenticada en `registrarScans` y conectar el callback `OnPing` de `HealthHandler` a los gauges, preservando `Unwrap`/flush del wrapper de respuesta. Verificación: `go test ./cmd/server -run 'TestMetrics|TestHealth' -count=1` y `go test ./internal/handlers -run TestHealth -count=1` en verde.

## 3. Backup y restore

- [x] 3.1 Crear `scripts/backup-db.sh` (bash estricto, `umask 077`, `pg_dump --format=custom`, verificación con `pg_restore --list`, `chmod 600`, `mv` atómico, retención por días, trap de limpieza y salida sin credenciales) y `scripts/backup-db_test.sh` con stubs de `pg_dump`/`pg_restore` para backup exitoso, verificación fallida, retención y fallo sin fuga de `DATABASE_URL`. Verificación: `bash -n scripts/backup-db.sh scripts/backup-db_test.sh && bash scripts/backup-db_test.sh`.
- [x] 3.2 Agregar `bash scripts/backup-db_test.sh` a `checks` en `.gitlab-ci.yml` y ejecutar el restore real con un Postgres descartable: migrar+seed, backup, restaurar en base nueva con `pg_restore --no-owner --no-privileges`, comparar conteos de `cves`, `watchlist_items` y `scans` y probar `/health`. Verificación: `bash -n .gitlab-ci.yml` (o revisión YAML) y registrar la salida del restore comparado.

## 4. Artefactos de despliegue y documentación

- [x] 4.1 Crear `deploy/systemd/skad-server.service` con usuario dedicado, `EnvironmentFile`, `LOG_DIR`/`LogsDirectory`, `Restart` y hardening, y `deploy/caddy/Caddyfile` con TLS y `reverse_proxy` a `127.0.0.1:8080`. Verificación: `systemd-analyze verify deploy/systemd/skad-server.service` (o comprobación estructural si no está disponible) y revisión de que no hay secretos en ambos archivos.
- [x] 4.2 Escribir `docs/despliegue.md` con requisitos, usuario, migraciones, unit, `.env`, proxy/TLS, `SERVER_BIND=127.0.0.1`, `PANEL_COOKIE_SECURE=true`, programación del backup, restore y scrape autenticado de `/metrics` con bloqueo opcional en el proxy; enlazarlo desde `README.md` y actualizar `docs/instalacion.md`, `docs/panel.md`, `docs/configuracion.md`, `docs/api.md`, `docs/problemas.md` y `.env.example` (comentario de `/metrics` y T13). Verificación: revisar que todos los archivos referenciados existan y `grep -rn "docs/despliegue.md\|skad-server.service\|/metrics" README.md docs/` muestra las referencias vigentes.

## 5. Verificación final

- [x] 5.1 Ejecutar la verificación completa: `go test ./... -count=1`, `go vet ./...`, `gofmt -l .`, `bash -n scripts/backup-db.sh scripts/backup-db_test.sh && bash scripts/backup-db_test.sh` y `openspec validate add-server-deploy --strict`; registrar salida en cada tarea.

## Workflow follow-up

- Implementar y archivar `add-panel-live-monitoring` antes de este change si ambos siguen activos.
- Archivar este change con `/opsx-archive` una vez completa la verificación.
