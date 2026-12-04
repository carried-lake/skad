# Tasks: panel local de watchlist y CVEs

## 1. Configuración del panel

- [x] 1.1 Agregar `PanelSince` y `Timezone` a `Config`; escribir antes
  `TestLoadPanelSinceInvalido`, `TestLoadTimezoneInvalida` y
  `TestLoadPanelConfigValida` (rojo) y validar `PANEL_SINCE` como
  `YYYY-MM-DD` en `TZ` y `TZ` con `time.LoadLocation`. Verificación:
  `go test ./internal/config -run 'TestLoadPanel|TestLoadTimezone'`.
- [x] 1.2 Importar `time/tzdata` en `cmd/server` y verificar que `TZ` carga en
  un entorno sin zoneinfo. Verificación:
  `env -i PATH="$PATH" TZ=America/Santiago go test ./internal/config` y
  `go test ./cmd/server`.
- [x] 1.3 Documentar `PANEL_SINCE` y `TZ` en `.env.example` y en la sección de
  variables del `README.md`. Verificación: los nombres y defaults coinciden con
  `Config` (`go test ./internal/config`).

## 2. Consultas del panel en el store

- [x] 2.1 Definir `PanelFilter` (severidad, desde, hasta, cursor, límite) y
  `CVEDetalle` en `internal/watchlist`; escribir tests de normalización del
  filtro y de codificación/decodificación del cursor opaco (rojo). Verificación:
  `go test ./internal/watchlist -run 'TestPanelFilter|TestCursorPanel'`.
- [x] 2.2 Implementar `MatchesPanel` con filtros combinados, orden de F2 y
  cursor `(ranking, fecha, cve_id)`; tests con `pgxmock` para consulta, args,
  total real y dos páginas sin repetir filas (rojo → verde). Verificación:
  `go test ./internal/watchlist/postgres -run 'TestMatchesPanel'`.
- [x] 2.3 Implementar `DetalleCVE`, `ContarMatchesEtiqueta`,
  `ContarCVEsSinProducto` y `UltimaSync`; tests con `pgxmock` para CVE
  existente, inexistente, conteos y sync nunca/ok/error. Verificación:
  `go test ./internal/watchlist/postgres -run 'TestDetalle|TestContar|TestUltimaSync'`.
- [x] 2.4 Cubrir las consultas nuevas contra Postgres real con
  `TEST_DATABASE_URL`: filtros combinados, paginación de 150 CVEs y detalle.
  Verificación:
  `TEST_DATABASE_URL=... go test -tags integration ./internal/watchlist/postgres -run TestIntegracionPanel`.

## 3. Registro de `sync_runs`

- [x] 3.1 Escribir `TestRunRegistraSyncRunOK` y
  `TestRunRegistraSyncRunError` para `CVESyncHandler.Run` (rojo). Verificación:
  `go test ./internal/handlers -run TestRunRegistraSyncRun`.
- [x] 3.2 Insertar la fila al empezar y completarla con `status`, `items` y
  `error` al terminar; un fallo al registrar se loguea y no cambia el
  resultado del sync. Verificación: los dos tests anteriores y
  `go test ./internal/handlers -run 'TestCVESync|TestPersist'`.
- [x] 3.3 Verificar que `POST /panel/sync` reutiliza el `TryLock` y responde
  aviso de sync en curso sin lanzar una segunda ingesta. Verificación:
  `go test ./internal/handlers -run TestPanelSync`.

## 4. Handler y rutas del panel

- [x] 4.1 Crear `internal/handlers/panel.go` con la interfaz `PanelStore` y el
  handler de `GET /`; escribir `TestPanelDesactivado` y `TestPanelActivoListaWatchlist`
  con un store falso (rojo). Verificación:
  `go test ./internal/handlers -run TestPanel`.
- [x] 4.2 Montar las rutas en `cmd/server`: con `PANEL_ENABLED=false` solo `/`
  responde 404 explicativo; con `true`, `GET /`, `POST /watchlist`,
  `GET|POST /watchlist/{id}/delete`, `GET /cves/{cve_id}` y
  `POST /panel/sync`. Verificación:
  `go test ./cmd/server -run 'TestPanel|TestNewHTTPServer'`.
- [x] 4.3 Implementar y probar el alta `POST /watchlist` con normalización,
  errores por campo, 303 y `return_to` relativo. Verificación:
  `go test ./internal/handlers -run 'TestPanelAlta|TestReturnTo'`.
- [x] 4.4 Implementar y probar la confirmación y la baja con conteo, 303 y 404
  de id inexistente. Verificación:
  `go test ./internal/handlers -run TestPanelBaja`.
- [x] 4.5 Implementar y probar los filtros de severidad/desde/hasta, incluida
  fecha inválida y eco de valores en el HTML. Verificación:
  `go test ./internal/handlers -run TestPanelFiltros`.

## 5. Página principal, templates y CSS

- [x] 5.1 Crear `layout.html`, `panel.html` y `panel.css` embebidos con
  `//go:embed`; servir `/static/panel.css` con `Cache-Control: no-store`.
  Verificación: `go test ./internal/handlers -run TestPanelCSS`.
- [x] 5.2 Renderizar veredicto, watchlist, tabla (`CVE · etiquetas ·
  severidad · CVSS · fecha`), estados vacío/error y línea de CVEs sin producto.
  Verificación: `go test ./internal/handlers -run 'TestPanelRender|TestPanelVacio|TestPanelError'`.
- [x] 5.3 Codificar severidad como palabra en español (`CRÍTICA`…`SIN DATOS`)
  y cumplir landmarks, labels, `role="alert"`, `aria-invalid` y foco visible.
  Verificación: `go test ./internal/handlers -run TestPanelAccesibilidad`.
- [x] 5.4 Mostrar la fila divisoria `Nuevas desde el <fecha>` solo cuando
  `PANEL_SINCE` está definido y formatear fechas en `TZ`. Verificación:
  `go test ./internal/handlers -run 'TestPanelNuevas|TestPanelFechas'`.

## 6. Detalle de CVE

- [x] 6.1 Renderizar `GET /cves/{cve_id}` con severidad, CVSS, fecha,
  productos, descripción, enlace a NVD y matches por etiqueta/modo/CPE.
  Verificación: `go test ./internal/handlers -run TestPanelDetalle`.
- [x] 6.2 Normalizar el id a minúsculas, responder 404 si no existe y conservar
  la query string en "Volver al panel". Verificación:
  `go test ./internal/handlers -run 'TestPanelDetalleInexistente|TestPanelVolver'`.

## 7. Paginación por cursor

- [x] 7.1 Escribir `TestPanelPaginacionSinRepetirNiOmitir` con 150 CVEs de
  severidades mezcladas y dos páginas (rojo). Verificación:
  `go test ./internal/handlers -run TestPanelPaginacion`.
- [x] 7.2 Mostrar `Mostrando N de M`, enlace `Ver más` con el cursor y sin
  enlace en la última página. Verificación:
  `go test ./internal/handlers -run TestPanelPaginacion`.

## 8. Performance y plan de consulta

- [x] 8.1 Medir la consulta con 1.000 CVEs y 20 etiquetas usando
  `EXPLAIN (ANALYZE, BUFFERS)` y registrar el plan y el tiempo. Verificación:
  salida del comando en `docs/` o en la evidencia de la tarea.
- [x] 8.2 Si el plan lo justifica, agregar migración aditiva `000006` con los
  índices necesarios y su `.down.sql`; si no, documentar por qué no hace falta.
  Verificación: `sqlx migrate run` y `sqlx migrate revert` en Postgres 16.
- [x] 8.3 Verificar la aceptación de menos de 1 segundo con
  `TestIntegracionPanelPerformance` (skip sin `TEST_DATABASE_URL`). Verificación:
  `TEST_DATABASE_URL=... go test -tags integration ./internal/handlers -run TestIntegracionPanelPerformance -v`.

## 9. Documentación y cierre del alcance

- [x] 9.1 Documentar en `README.md` cómo activar el panel, las rutas, los
  filtros, el límite de 100 filas y que sigue sin auth. Verificación: seguir la
  sección en una base local y obtener `GET /` 200 y `POST /watchlist` 303.
- [x] 9.2 Actualizar `TODO.md` y `ROADMAP.md`: marcar los cinco ítems de F3 con
  evidencia y dejar C8/F4 como siguiente. Verificación: revisión del diff.

## 10. Integración final

- [x] 10.1 Correr `go test ./... -race -count=1`, `go vet ./...`,
  `go build ./cmd/...` y `gofmt -l cmd internal`. Verificación: los cuatro
  comandos sin errores.
- [x] 10.2 Prueba manual con Postgres 16: panel activo en loopback, alta y baja
  de una etiqueta, filtros, detalle, sync manual y panel desactivado en 404.
  Verificación: salida de `curl` y captura de la página.
- [x] 10.3 Validar el cambio con `openspec validate add-local-panel --strict`.
  Verificación: validación sin errores.

## Workflow follow-up

- Archivar el cambio después de la revisión y el merge.
- Sincronizar los specs con `/opsx-sync` antes de archivar.
