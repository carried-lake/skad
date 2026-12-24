# Design

## Context

Ver `proposal.md` para la motivación y las specs delta para el contrato observable.
Hoy el push v3 (`internal/scanpush/payload.go`) arma hallazgos solo desde
`Priority.Actuar`/`Revisar` filtrando `KindCVE`; `ingest.Finding` y la tabla
`findings` guardan CVE, servicio, versión, corregida, severidad, evidencia y fuente.
La exposición queda en `inventory.Output.Findings` sin viajar. La prioridad y
KEV/EPSS se calculan localmente y no tienen columnas en Postgres.

El triage vive solo en SQLite (`triage_states`, clave sin host) y `watch` lo usa
para filtrar alertas locales. El servidor no tiene triage ni el panel lo muestra.
`POST /api/scans` se autentica con `API_KEY` administrativa o token de agente
(`agent_tokens.host`); `RequireScanAuth` ya deja el host del token en el contexto y
el handler compara con el host del payload. `scans` tiene `scanned_at` y
`received_at`, pero no hay último contacto que sobreviva a ingestas rechazadas.

## Goals / Non-Goals

**Goals:**

- Extender el contrato v3 de forma aditiva y compatible con agentes v3 previos y v2.
- Reflejar el snapshot local de hallazgos, exposición y triage sin recalcular nada
  en el servidor.
- Mantener `last_seen` por host actualizado en cualquier contacto autenticado.
- Mostrar la información en las vistas de máquinas con el sistema visual actual,
  sin JavaScript ni formularios de triage.

**Non-Goals:**

- Triage bidireccional, edición desde el panel o resolución de conflictos.
- Sincronizar KEV/EPSS o recalcular prioridad en el servidor.
- Nuevo heartbeat o seguimiento de contactos en endpoints que no sean la ingesta
  de escaneos.
- Historial de hallazgos, retención, paginación o filtros nuevos de la tabla de
  hallazgos.

## Decisions

1. **Extender v3, no crear v4.** Se agregan campos opcionales a `ingest.Finding`:
   `kind`, `priority`, `exposed`, `kev`, `kev_added`, `epss` y `epss_percentile`.
   Un agente v3 previo sigue siendo válido: `kind` vacío se normaliza a `cve`,
   `priority` vacío se conserva y las métricas quedan vacías/nulas. Para `cve` se
   mantienen `cve_id` y `version` obligatorios; para `telnet`, `ssh-unused` y
   `all-interfaces` se aceptan vacíos. Se validan `priority` (`actuar`/`revisar`),
   `epss`/`epss_percentile` en [0,1] y valores acotados. Alternativa descartada:
   v4, que rompería el despliegue mixto servidor/agentes del contrato v3.

2. **El agente arma el snapshot sin duplicar detección.** En `scanpush.BuildPayload`,
   los CVE siguen saliendo de `Priority.Actuar`/`Revisar` con los campos nuevos del
   `priority.Candidate`. La exposición sale de `Out.Findings` (todos los hallazgos,
   no solo los visibles por `--min-severity`) usando `ID`, `Kind`, `Severity`,
   `Service`, `Evidence`, `Source` y `Priority`; si `Priority` viene vacía se deriva
   con `priority.Decide` para no depender del reporte filtrado. Se deduplican por
   `key` y se conserva orden estable. Alternativa descartada: cambiar
   `inventory.Output()` para incluir los candidatos ocultos de CVE; ampliaría el
   alcance de visibilidad del agente sin necesidad para este cambio.

3. **Triage como puntero en el payload.** `ingest.Payload` lleva
   `Triage *[]triage.Entry` (puntero para distinguir campo ausente de lista vacía).
   `Decode` acepta `triage` ausente (compatibilidad) o una lista completa. Cada
   entrada exige `key` no vacía y única, estado válido con `triage.Parse`, nota
   acotada (se recorta y se rechazan controles salvo salto de línea/tab) y
   `updated_at` RFC 3339. En el agente, `inventory --push` lee `TriageAll(ctx)` de
   SQLite y `watch` pasa el mismo mapa de estados que ya lee `RunCycle` a su
   función de push; se ordena por clave para JSON determinista y se envía `[]`
   cuando no hay filas. El contrato `inventory --json` no cambia.

4. **Reemplazo atómico del snapshot de triage en Postgres.** Dentro de la
   transacción de `IngestScan`, si `payload.Triage != nil`, se borran las filas de
   `triage_states` de ese host y se insertan las del snapshot; si es nil no se toca
   nada. Un escaneo rechazado (400/409) no modifica triage porque la transacción se
   revierte. Alternativa descartada: aplicar el triage antes de validar el escaneo;
   rompería la atomicidad y permitiría cambios con payload inválido.

5. **Una tabla `findings` unificada, con columnas nulables para exposición.** La
   migración aditiva `000012_panel_findings_triage_seen` agrega a `findings`
   `kind` (default `cve`), `priority`, `exposed`, `kev`, `kev_added`, `epss` y
   `epss_percentile`, y quita `NOT NULL` a `cve_id` y `version`. Los `kind` de
   exposición guardan `cve_id`/`version` nulos y comparten la unicidad `(host,key)`
   con los CVE. El `down` elimina primero las filas de exposición y restaura
   `NOT NULL` antes de quitar columnas, para poder revertir sin fallar. Alternativa
   descartada: tabla `exposure_findings` separada; duplicaría el reemplazo por host
   y complicaría el join con triage.

6. **`host_status` y contacto autenticado fuera de la transacción del escaneo.** La
   migración crea `host_status(host PRIMARY KEY, last_seen)` y hace backfill con
   `max(received_at)` de `scans`, usando `GREATEST` en conflicto para no retroceder
   un valor más nuevo si se reaplica. El store expone `TouchHostSeen(ctx, host)`
   con upsert a `now()` del servidor. En `POST /api/scans`, si el principal es un
   token de agente se llama antes de leer el cuerpo (el host ya es conocido); si es
   `API_KEY` administrativa se llama después de decodificar y validar el payload.
   Un error de actualización responde 500. Alternativa descartada: actualizar
   `last_seen` dentro de `IngestScan`; un escaneo rechazado o un cuerpo inválido no
   dejaría rastro del contacto.

7. **Lectura de panel sin recalcular reglas.** `UltimosEscaneos` y `DetalleMaquina`
   hacen `LEFT JOIN host_status` y devuelven `LastSeen` junto al resumen (fallback a
   `received_at` si no hubiera fila). `HallazgosHost` lee las columnas nuevas y
   devuelve `ingest.Finding` completo. Se agrega `TriageHost(ctx, host)` que
   devuelve `map[string]triage.Entry`; `PanelStore` lo incorpora. El handler arma
   las filas con `triage.State.Label()` y `NUEVO` por defecto. Alternativa
   descartada: incrustar el triage en `findings`; el triage sobrevive a hallazgos
   ausentes en el snapshot y debe poder reflejarse por separado.

8. **Umbral configurable y presentación en el panel.** Se agrega
   `HOST_STALE_AFTER` con default `24h`, validado como duración positiva en
   `internal/config`, y se pasa a `PanelHandler` (si es cero en tests, default
   `24h`). El panel muestra `last_seen` en `/maquinas`, `/maquinas/{host}` y el
   bloque «Escaneos» de `/`; si `now - last_seen > HOST_STALE_AFTER` agrega la
   marca `Sin reportar` con el tiempo transcurrido, sin ocultar el host. Las tablas
   reutilizan los tokens y clases existentes de `DESIGN.md`; KEV, EPSS, prioridad
   y triage se muestran como texto/marcas accesibles, con `—` para ausentes, sin
   JavaScript ni estilos inline. En el detalle v3 se agrega la sección/columnas de
   exposición, KEV/EPSS, prioridad y triage; el detalle v2 mantiene su fallback de
   matching actual.

9. **Compatibilidad del panel con hosts sin datos nuevos.** Un host v3 previo sin
   métricas muestra `—`, y un host sin fila de triage muestra `NUEVO`. Un host v2
   conserva la tabla por producto/CPE y no intenta leer hallazgos v3; igual muestra
   su `last_seen` si lo tiene. Las migraciones y el panel no borran ni reescriben
   hosts existentes.

## Risks / Trade-offs

- **Triage atado al éxito del escaneo** → Un escaneo rechazado no actualiza el
  snapshot de triage; mitigación: el estado local sigue siendo la verdad y se
  reenvía completo en el siguiente escaneo aceptado. Documentado en la spec.
- **Crecimiento del payload** → exposición y triage aumentan el cuerpo, acotado
  por el límite de 8 MiB y la validación de longitudes; mitigación: notas y claves
  acotadas y sin historial en el snapshot.
- **`last_seen` con API key sin host válido** → Si el cuerpo no permite validar el
  host no hay a quién atribuir el contacto; solo se actualiza con token (host
  conocido) o payload válido con API key. Mitigación: cubierto por escenarios y
  documentado.
- **Umbral de inactividad arbitrario** → Un agente con push manual poco frecuente
  puede marcarse `Sin reportar`; mitigación: `HOST_STALE_AFTER` configurable y
  default amplio de 24 h.
- **Migración `down` con exposición** → Restaurar `NOT NULL` puede fallar si hay
  filas de exposición; mitigación: el `down` borra esas filas proyectadas antes de
  restaurar, y el próximo escaneo las recrea.
- **Consultas por host en listados** → `/maquinas` ya consulta hallazgos por host;
  con triage se agrega una lectura por host. Con pocos hosts es aceptable;
  optimizar con agregación es trabajo posterior.

## Migration Plan

1. Aplicar `migrations/000012_panel_findings_triage_seen.up.sql` (aditiva e
   idempotente): columnas de `findings`, tablas `triage_states` y `host_status`, y
   backfill de `last_seen`.
2. Desplegar primero el servidor nuevo: acepta v2/v3 previos, persiste campos
   nuevos si llegan y muestra `—`/`NUEVO` cuando faltan.
3. Desplegar agentes nuevos: `inventory --push` y `watch` envían el snapshot
   enriquecido, exposición y triage. Los agentes viejos siguen funcionando.
4. Verificar con `go test ./...`, `go vet ./...`, `gofmt -l .` y una prueba manual
   con payloads v3 previo y nuevo, exposición, triage y un contacto rechazado.
5. Rollback: revertir binarios; si se revierte el esquema, aplicar el `down` de
   `000012`, que elimina tablas/columnas nuevas y las filas de exposición
   proyectadas. Los escaneos y el resto de la watchlist se conservan.
