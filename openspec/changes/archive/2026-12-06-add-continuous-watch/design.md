# Design: ejecución continua y envío al SIEM

## Context

C5 guarda cada escaneo en SQLite y `history.Compare` ya produce `nuevo`,
`resuelto` y `cambiado`. C6 clasifica los hallazgos con `priority.Decide` y
`priority.Build`, y `inventory.Load` publica el diff y las dos listas. C7 sumó
las alertas del CSIRT. Falta que el binario corra solo y avise a Wazuh.

El escáner vive en `cmd/tui`, no depende de Postgres y se copia a la máquina
vigilada. `cmd/server` es otro producto (API y panel) y su scheduler solo
sincroniza fuentes; no escanea ni conoce Trivy. Por eso C8 se implementa en el
binario local y no reutiliza el scheduler del servidor.

## Goals / Non-Goals

**Goals:**

- Un ciclo reutilizable y testeable sin reloj real: escanear, comparar,
  clasificar, filtrar triage, encolar y entregar.
- Aviso inmediato solo para lo nuevo o cambiado que está en "Actuar ahora",
  una vez por episodio y por canal.
- Resumen diario con el resto, también cuando no hay hallazgos.
- Estados de triage persistentes que silencien lo mitigado o aceptado.
- Entrega por webhook y/o syslog con reintento y sin duplicados entre
  reinicios.
- Apagado ordenado y errores de ciclo que no matan el proceso.

**Non-Goals:**

- Auth del panel (F4), email o Slack (F5), reglas/decoders de Wazuh.
- Multihost o escaneo remoto.
- Editar triage desde la TUI.
- Backoff, prioridades de cola o poda de eventos entregados.

## Decisions

### Comando `tui watch`

Se agrega como subcomando de `cmd/tui`, junto a `tui`, `inventory` y `triage`.
El ciclo inicial corre al arrancar; luego un `time.Ticker` con el intervalo
configurado. `--once` ejecuta un ciclo y sale, para cron, systemd timer y
verificación manual.

El loop vive en `cmd/tui/watch.go` (señales, ticker, drenaje) y la lógica pura
en `internal/watch` (`Cycle`, `Plan`, `Enqueue`, `Drain`). Así los tests no
necesitan reloj ni red: reciben un `Loader`, un `store.Store` y transportes
falsos. Se inyecta el reloj (`now func() time.Time`) para probar el resumen
diario y las fechas.

### Separación de paquetes

| Paquete | Responsabilidad |
| --- | --- |
| `internal/watch` | Un ciclo: decidir alertas, resumen, filtrado por triage, encolar y drenar |
| `internal/alert` | `Event`, `Summary`, validación del contrato, emisores webhook/syslog y compuesto |
| `internal/triage` | Estados, normalización y `Entry`; sin I/O |
| `internal/store` | `Event` de outbox, `TriageEntry` y métodos del contrato |
| `internal/store/sqlite` | Tablas, upserts y consultas de outbox/triage |
| `internal/inventory` | Expone `ScanID` y `Saved` del escaneo recién guardado |
| `internal/tui` | Muestra el estado de triage en el detalle |

`internal/alert` no importa `internal/inventory`: recibe campos explícitos y
`internal/watch` arma el evento. Así el contrato del SIEM se testea con
structs planos y sin escaneo.

### Flujo del ciclo

1. `inventory.Load` con `Saver`, `Enricher`, `News` y `Exposure` como hoy.
2. Si `Bundle.Saved` es falso: log de error y fin del ciclo (no se encola
   nada). Esto evita alertar sobre un estado que no quedó persistido.
3. Construir el conjunto de claves alertables: `Diff.New ∪ Diff.Changed`
   intersectado con las claves de `Priority.Actuar`. Con
   `has_previous:false` el conjunto es vacío y el log dice "sin escaneo
   anterior".
4. Leer el triage de esas claves. `nuevo` sigue; `en_revision`, `mitigado` y
   `riesgo_aceptado` no generan alerta inmediata.
5. Construir un `alert.Event` por clave y encolarlo una vez por canal con la
   clave `alerta:<key>:<scan_id>`.
6. Decidir el resumen: si la hora local es mayor o igual a `WATCH_SUMMARY_HOUR`
   y no existe la clave `resumen:<YYYY-MM-DD>`, encolarlo con los conteos del
   ciclo actual.
7. Drenar pendientes (máximo `WATCH_MAX_DELIVERIES`, default 100) en orden de
   inserción. Cada entrega exitosa se marca; la fallida queda con intentos y
   último error.
8. Loguear un resumen del ciclo: escaneo, alertas nuevas, encoladas,
   entregadas, pendientes y resumen sí/no.

### Episodios, dedupe y recuperación

El `id` del evento incluye el `scan_id`, que es único e incremental. Eso hace
que un mismo hallazgo solo se avise cuando el diff lo marca y que un
reaparecimiento posterior sea un episodio nuevo. La tabla de outbox tiene
`UNIQUE (clave, canal)`, así que encolar dos veces el mismo episodio no duplica
filas.

La outbox cubre el corte entre guardar el escaneo y entregar: si el proceso
muere después del `SaveScan`, el evento queda pendiente y el siguiente arranque
lo envía aunque el diff ya no lo marque como nuevo. No se usa solo el diff como
prueba de entrega porque eso perdería avisos ante un corte.

Un `Changed` (por ejemplo, la CVE entra al KEV) genera un episodio nuevo y
puede avisar otra vez. Es un cambio de estado real, no un duplicado de la misma
corrida.

### Outbox en SQLite

Tablas nuevas, creadas con `CREATE TABLE IF NOT EXISTS` al abrir el archivo:

```sql
CREATE TABLE alert_outbox (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  clave TEXT NOT NULL,
  tipo TEXT NOT NULL,              -- alerta | resumen
  canal TEXT NOT NULL,
  payload BLOB NOT NULL,
  creado_en TEXT NOT NULL,
  entregado_en TEXT,
  intentos INTEGER NOT NULL DEFAULT 0,
  ultimo_error TEXT NOT NULL DEFAULT '',
  UNIQUE (clave, canal)
);
CREATE INDEX idx_alert_outbox_pendientes ON alert_outbox (entregado_en, id);

CREATE TABLE triage_states (
  clave TEXT PRIMARY KEY,
  estado TEXT NOT NULL,
  nota TEXT NOT NULL DEFAULT '',
  actualizado_en TEXT NOT NULL
);
```

Métodos nuevos en `store.Store` (solo los implementa `internal/store/sqlite`):

- `EnqueueEvent(ctx, store.OutboxEvent) (int64, error)`: inserta o ignora por
  `(clave, canal)`; devuelve el id existente si ya estaba.
- `PendingEvents(ctx, limit int) ([]store.OutboxEvent, error)`.
- `MarkEventDelivered(ctx, id int64, at time.Time) error`.
- `MarkEventFailed(ctx, id int64, reason string, at time.Time) error`.
- `Triage(ctx, key string) (store.TriageEntry, error)` con `ErrNotFound`.
- `TriageAll(ctx) (map[string]store.TriageEntry, error)`.
- `SetTriage(ctx, entry store.TriageEntry) error`.

SQLite ya abre con `MaxOpenConns(1)`; el ciclo es secuencial, así que no hay
escrituras concurrentes. El payload se congela al encolar: un reintento envía
lo mismo que se generó, aunque el catálogo haya cambiado.

### Contrato del evento

Webhook y syslog comparten el mismo cuerpo JSON:

```json
{
  "schema": "scanner.event/v1",
  "id": "alerta:cve:apache2:CVE-2026-0001:42",
  "tipo": "alerta",
  "ocurrido_en": "2026-12-06T12:00:00Z",
  "host": "vm-scan-01",
  "triage": "nuevo",
  "sources": [{"name": "trivy", "updated_at": "2026-12-06T08:00:00Z"}],
  "hallazgo": {
    "key": "cve:apache2:CVE-2026-0001",
    "kind": "cve",
    "service": "apache2",
    "port": "80 (todas)",
    "cve_id": "CVE-2026-0001",
    "severity": "ALTA",
    "exposed": true,
    "kev": true,
    "epss": 0.91,
    "fixed_version": "2.4.66-1",
    "evidence": "…",
    "source": "trivy"
  }
}
```

El resumen usa `tipo:"resumen"` y un bloque `resumen` con
`actuar`, `revisar`, `silenciados` y `total`. No hay campos libres que el
consumidor tenga que adivinar.

### Webhook y syslog

- Webhook: `http.Client{Timeout: 10s}`, `POST`, `Content-Type:
  application/json`, `Authorization: Bearer` solo si hay token. Éxito es 2xx.
  Se registran método, URL sin credenciales, código y hasta 512 bytes del
  cuerpo; el token nunca se loguea.
- Syslog: se arma el mensaje RFC 5424 (`<14>1 TIMESTAMP HOST scanner - MSGID -
  JSON`). UDP con `net.Dialer`, TCP con conexión y cierre por mensaje. El
  esquema es obligatorio para no adivinar el transporte.
- Compuesto: cada canal tiene nombre estable (`webhook`, `syslog`). El drenaje
  intenta todos los pendientes de todos los canales; el fallo de uno no impide
  el otro. `MarkEventFailed` incrementa `intentos` y guarda el motivo, que el
  log del ciclo resume.

### Resumen diario

La decisión usa la hora local del proceso (`time.Local`), no UTC, para que
"las 8" signifique la mañana de la máquina. La clave `resumen:YYYY-MM-DD` hace
que un reinicio después de la hora no repita el resumen. Se encola aunque los
conteos sean cero: es el latido que distingue "no hay hallazgos" de "el
escáner dejó de correr".

El resumen lista solo conteos, no todos los hallazgos: el detalle ya está en
los eventos de alerta y en SQLite. Si hay demasiados silenciados, el conteo
alcanza para que el SIEM muestre el ruido que se está evitando.

### Configuración y prioridad de flags

| Variable | Flag | Default | Validación |
| --- | --- | --- | --- |
| `WATCH_INTERVAL` | `--interval` | `1h` | duración > 0 |
| `WATCH_SUMMARY_HOUR` | `--summary-hour` | `8` | entero 0–23 |
| `WATCH_SHUTDOWN_TIMEOUT` | `--shutdown-timeout` | `10s` | duración > 0 |
| `WATCH_MAX_DELIVERIES` | `--max-deliveries` | `100` | entero > 0 |
| `WATCH_WEBHOOK_URL` | `--webhook` | vacío | `http(s)://` con host |
| `WATCH_WEBHOOK_TOKEN` | `--webhook-token` | vacío | opcional |
| `WATCH_SYSLOG_ADDR` | `--syslog` | vacío | `udp://` o `tcp://` con puerto |

`ConfigFromEnv(getenv)` parsea el entorno y `Config.Validate()` valida; los
flags pisan el resultado antes de validar, igual que `--min-severity` pisa
`TUI_MIN_SEVERITY`. Al menos un canal es obligatorio para `watch`.

### Apagado ordenado

Se replica el patrón del scheduler del servidor: un contexto para los ticks y
otro para el ciclo en curso. Con SIGINT/SIGTERM se cancela el primero, se
espera el `WaitGroup` del ciclo hasta `WATCH_SHUTDOWN_TIMEOUT` y, si vence, se
cancela el segundo. SQLite se cierra con `defer` después de esa espera. Un
segundo SIGINT fuerza la salida con el comportamiento por defecto del sistema.

### Triage visible

`cmd/tui` lee `TriageAll` una vez por carga y lo pasa en `tui.Options.Triage`.
El detalle muestra `Triage: MITIGADO — nota` o `Triage: nuevo`. La TUI no
cambia estados; el comando `tui triage` es la interfaz de escritura. Esto evita
inventar edición modal y mantiene el alcance de C8.

### Alternativas descartadas

- Poner el loop en `cmd/server`: obliga a Postgres en la máquina escaneada y
  mezcla dos productos con dependencias distintas.
- Un cron que ejecute `inventory --json` y parsee la salida: sin outbox, sin
  dedupe entre reinicios y con un contrato frágil.
- `log/syslog` de la biblioteca estándar: arma RFC 3164, no permite elegir
  msgid ni JSON limpio, y depende de la configuración local del sistema.
- Alertar todo "Actuar ahora" en cada ciclo: ruido y duplicados, justo lo que
  el criterio de C8 prohíbe.
- Usar solo la tabla de escaneos como prueba de entrega: se pierden avisos si
  el proceso muere entre guardar y enviar.

## Risks / Limits

- UDP puede perder datagramas; para Wazuh en la misma red se documenta TCP como
  opción. La entrega UDP se marca como exitosa al escribir, sin ack.
- Un cambio de reloj o DST puede mover la hora del resumen; la clave por fecha
  local evita duplicados y un salto de día puede adelantarlo.
- Si un ciclo dura más que el intervalo, el ticker coalesce y se salta ticks;
  el log muestra la duración del ciclo.
- La outbox no se poda: crece con eventos nuevos/cambiados y un resumen diario.
  Es un límite aceptado y documentado; la poda queda como mejora.
- El token del webhook viaja en claro si la URL es `http://`; se documenta usar
  HTTPS o loopback.
- Las claves de hallazgo dependen del nombre de servicio y del CVE; un cambio
  de mapping puede hacer que un hallazgo parezca nuevo una vez.

## Migration Plan

- No hay migración de datos: las tablas se crean al abrir SQLite. Una base
  existente sigue funcionando y las tablas viejas no cambian.
- El despliegue es copiar el binario y un archivo de entorno; se documenta la
  unidad systemd con `Restart=on-failure` y `ExecStart=... tui watch`.
- `inventory` y `tui` no cambian su contrato JSON; solo el detalle de la TUI
  agrega la línea de triage.

## Test Strategy

- `internal/alert`: JSON estable, campos obligatorios, webhook con `httptest`
  (200, 500, token, timeout, cuerpo acotado), syslog UDP/TCP con listener local,
  redacción del token, validación de direcciones.
- `internal/triage`: normalización de los cuatro estados y rechazo de basura.
- `internal/store/sqlite`: outbox (encolar dos veces, pendientes, marcar
  entregado/fallido, persistencia al reabrir) y triage (upsert, listado,
  persistencia, estado inválido).
- `internal/watch`: plan de alertas con diff falso (nuevo, cambiado, revisar,
  primer escaneo, mitigado, en revisión), resumen (misma fecha, día siguiente,
  cero hallazgos, hora), fallo de guardado, drenaje con transporte falso
  (éxito, fallo, un canal caído), reintento al ciclo siguiente.
- `internal/inventory`: `ScanID`/`Saved` con saver falso y con `SaveScan`
  fallido.
- `cmd/tui`: prioridad flag > entorno, configuración inválida, `triage --set`
  y `--json`, y una corrida `watch --once --fixtures` contra un webhook
  `httptest` que verifica un solo POST en dos ciclos.
- `internal/tui`: detalle con estado y nota; actualización del golden 100x30.

## Open Questions

Ninguna bloqueante. Las reglas y decoders de Wazuh se documentan como ejemplo y
no se versionan en este repo.
