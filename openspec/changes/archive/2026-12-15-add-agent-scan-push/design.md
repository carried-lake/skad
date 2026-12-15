# Design

## Context

Ver `proposal.md` para la motivación. Estado actual relevante:

- `POST /api/scans` existe y usa `handlers.RequireAuth` con una `API_KEY`
  compartida que también sirve para el panel. `ingest.ContractVersion` es 1.
- `internal/ingest/postgres` reemplaza la watchlist `scan` de un host con un
  `DELETE` físico y no guarda identidad de agente.
- `cmd/tui` no tiene cliente HTTP de push; `watch` solo habla con el SIEM
  (webhook/syslog).
- SQLite local no guarda identidad de agente.

## Goals / Non-Goals

**Goals:**

- Un agente configurado empuja su escaneo por CLI y por `watch`, con identidad
  persistente y token propio revocable.
- La ingesta sigue siendo atómica, idempotente y resistente a clones/renames de
  host mediante `agent_id`.
- Las bajas y reemplazos de watchlist quedan auditables con soft-delete sin
  cambiar la experiencia del panel.

**Non-Goals:**

- Watchlist local sincronizada, origen `agent` y precedencia por máquina.
- Cola de reintentos, retención/purga de soft-deleted, mTLS o UI de tokens.
- Compatibilidad con `contract_version=1`.

## Decisions

### 1. Cliente HTTP en `internal/scanpush`

Un paquete nuevo con:

- `ConfigFromEnv(getenv)` que lee y valida `SKAD_SERVER_URL`,
  `SKAD_API_KEY` y `SKAD_HOST`. Si `SKAD_SERVER_URL` está vacía el push está
  deshabilitado. URL debe ser absoluta `http`/`https` con host; token no vacío
  si hay URL. `--host` gana a `SKAD_HOST`.
- `Client` con `BaseURL`, `Token` y `*http.Client` (timeout 10 s, sin
  reintentos). `Push(ctx, ingest.Payload)` hace `POST /api/scans` con
  `Content-Type: application/json` y `Authorization: Bearer <token>`, lee un
  cuerpo de error acotado y devuelve `ingest.Result`.
- Construcción del payload a partir de `inventory.Output`: reutiliza
  `ingest.Payload`, `ingest.Service` e `ingest.Source` para que el contrato no
  se duplique. Solo se mapean `contract_version`, `host`, `agent_id`,
  `scanned_at`, `services` y `sources`; se descartan `findings`, `priority`,
  `changes` y `warnings`. El CPE opcional se convierte de `discovery.CPE`.

Alternativa descartada: definir structs JSON propios en `scanpush`; duplicaría
el contrato y permitiría que cliente y servidor diverjan. Alternativa
descartada: mandar el `Output` completo; el servidor lo ignora y aumenta el
cuerpo sin necesidad.

El `Client` no importa `internal/ingest/postgres` ni `pgx`, así que `cmd/tui`
sigue sin dependencias de Postgres.

### 2. Identidad de agente en SQLite y contrato v2

Tabla SQLite aditiva `agent_identity` con una única fila (`id INTEGER PRIMARY
KEY CHECK (id = 1)`, `agent_id TEXT NOT NULL`, `created_at TEXT NOT NULL`).
`sqlite.Store.AgentID(ctx)` lee la fila; si no existe genera 16 bytes con
`crypto/rand`, arma un UUID v4 con bits de versión/variante y hace
`INSERT OR IGNORE` seguido de `SELECT` para tolerar dos procesos abriendo la
base a la vez. No se agrega dependencia de UUID.

`inventory.Options` y `inventory.Bundle` ganan `AgentID`; los comandos lo
resuelven desde el store y lo pasan. `inventory.ContractVersion` e
`ingest.ContractVersion` pasan a 2; `inventory.Output` e `ingest.Payload`
incluyen `agent_id`. Los tests de contrato actuales se actualizan para validar
que `inventory.Output()` v2 es aceptado por `ingest.Decode`.

Alternativas descartadas: derivar de hostname (colisiona en clones),
`/etc/machine-id` (privacidad y no uniforme en Windows), guardar el ID solo en
memoria (no sobrevive reinicios) o aceptar v1 en el servidor (duplica ramas y
deja escaneos sin identidad).

### 3. Contrato y conflicto de identidad en servidor

`ingest.Decode` exige `agent_id` no vacío con el mismo patrón de caracteres que
host, y rechaza cualquier versión distinta de 2 con `ErrVersionDesconocida`.
Nuevos errores tipados: `ErrAgenteInvalido` (400) y `ErrAgenteConflicto`
(409).

En la transacción de `IngestScan`, después del lock por host y del control de
fecha:

- Si el último escaneo del host tiene `agent_id` no nulo y distinto al recibido
  → `409`.
- Si existe algún escaneo con el mismo `agent_id` en otro host → `409`.

`scans.agent_id` es nullable solo por los escaneos históricos anteriores a la
migración; los nuevos escaneos v2 siempre lo escriben. Se agrega un índice
parcial sobre `scans(agent_id) WHERE agent_id IS NOT NULL` para la
verificación de renames.

Alternativa descartada: aceptar el mismo `agent_id` en otro host; permitiría
que un clon o un backup restaurado se presente como otra máquina sin aviso.
Operacionalmente, un rename legítimo requiere regenerar la identidad local
(procedimiento documentado) y emitir un token para el host nuevo.

### 4. Tokens de agente separados de `API_KEY`

Migración `000008_agent_push` agrega `agent_tokens`:

- `id uuid PRIMARY KEY DEFAULT gen_random_uuid()`
- `host text NOT NULL` con `CHECK` de patrón de host
- `token_hash text NOT NULL UNIQUE` (SHA-256 en hex)
- `created_at timestamptz NOT NULL DEFAULT now()`
- `revoked_at timestamptz`

El token se genera con 32 bytes aleatorios (`crypto/rand`) y prefijo
`skad_agent_`; se imprime una vez en la salida de
`skad-server agent-token issue --host H` junto con su `id` y `host`. Solo se
persiste el SHA-256. `revoke --id` fija `revoked_at`; repetir la revocación es
idempotente y conserva la fecha original. `issue`/`revoke` usan `DATABASE_URL`
y fallan con código distinto de 0 ante error de base o host/id inválido.

Auth de `POST /api/scans` (`RequireScanAuth`):

- Si `API_KEY` está vacía → 503 (se conserva el contrato de auth existente).
- Si el Bearer coincide en tiempo constante con `API_KEY` → admin, puede
  ingerir cualquier host (uso manual/operador).
- Si no, se hashea el Bearer y se busca en `agent_tokens` activo
  (`revoked_at IS NULL`). Ausente/desconocido/revocado → 401 con challenge
  Bearer. Válido → el contexto lleva el host vinculado; si el `host`
  normalizado del payload no coincide → 403 sin escribir.
- El token de agente no pasa por `PanelAuth` ni por `RequireAuth` de las demás
  mutaciones, así que no inicia sesión ni autoriza otros endpoints.

El handler de scans recibe el principal de auth en el contexto; la
comparación de host se hace después de `ingest.Decode` para comparar el host
normalizado. Los tests de auth usan un store de tokens falso; los de
integración cubren el store Postgres.

Alternativa descartada: cambiar la contraseña del panel a una variable nueva;
`API_KEY` sigue siendo panel/admin y los agentes dejan de usarla. Alternativa
descartada: guardar el token en claro o compararlo directo en SQL; se prefiere
hash y búsqueda por hash.

### 5. Soft-delete en `watchlist_items`

Migración `000008_agent_push` agrega `deleted_at timestamptz`. Se elimina la
restricción única global de `label` y se crea un índice único parcial
`ON watchlist_items (label) WHERE deleted_at IS NULL`; el `CHECK` de etiqueta
no vacía se conserva.

- Reemplazo de escaneo: `UPDATE watchlist_items SET deleted_at = now() WHERE
  origin = 'scan' AND host = $1 AND deleted_at IS NULL` dentro de la misma
  transacción, seguido de los inserts nuevos.
- Baja manual: marca `deleted_at` en ítems manuales activos; la baja de un
  `scan` sigue rechazada con `ErrScanItemReadOnly`.
- Todas las consultas de `internal/watchlist/postgres` y
  `internal/ingest/postgres` filtran `deleted_at IS NULL`: listado, matches
  del panel, detalle de CVE, conteos, conflictos de etiqueta/alias y
  `revisarEscaneoPrevio`/`revisarEtiquetasManuales`.
- La tabla `scans` no se soft-deletea: hoy no se borran escaneos y su historial
  es append-only; la retención queda fuera de este change.

Alternativa descartada: conservar DELETE físico y auditar en otra tabla; más
complejo y no evita perder la fila original. Costo asumido: repetir la misma
ingesta puede acumular filas reemplazadas con `deleted_at`; la watchlist activa
sigue siendo idempotente.

### 6. Migración y rollback

La migración `000008_agent_push.up.sql` es aditiva e idempotente (patrón
`000006`): `ALTER TABLE ... ADD COLUMN IF NOT EXISTS`, `CREATE TABLE IF NOT
EXISTS`, bloque `DO` para soltar la constraint única vieja si existe y crear el
índice parcial. La `.down.sql` elimina índice, constraint parcial, columnas y
tabla nuevas; antes de restaurar la unicidad global borra filas con
`deleted_at` no nulo para no fallar con etiquetas duplicadas.

Orden de despliegue: migrar base → desplegar servidor → emitir tokens por host
→ actualizar agentes y configurar `SKAD_*`. Un agente v1 falla con 400 hasta
actualizarse.

### 7. Disparadores y host en CLI

- `inventory`: agrega `--push`; si está activo, exige `SKAD_SERVER_URL`,
  `SKAD_API_KEY` y host explícito (`--host` o `SKAD_HOST`). Guarda/escribe el
  inventario local y luego hace el push; el resultado va a stderr para no
  contaminar `--json`. Devuelve 0 solo si push responde 200.
- `watch`: agrega `--host` y resuelve host con la misma precedencia. Si
  `SKAD_SERVER_URL` está definida, el host explícito es obligatorio y se usa
  también como `Host` del inventario y de los eventos del ciclo, para que el
  host del panel y el del SIEM coincidan. Sin push se conserva el fallback al
  hostname.
- Integración en `internal/watch`: `Deps` gana `Push func(context.Context,
  *inventory.Bundle) error`; `RunCycle` lo invoca solo si `bundle.Saved`,
  después de `Drain` de alertas/resumen. Un error de `Push` se guarda en el
  `Result` (p. ej. `PushErr`) y `logResult` lo emite como warning; no se
  devuelve como error del ciclo ni toca la outbox. Sin `Push` el ciclo no
  cambia.

Alternativa descartada: hacer el push dentro de `Load`; mezclaría persistencia
local con red y rompería la garantía de guardar antes de avisar. Alternativa
descartada: goroutine asíncrona sin espera; complicaría el apagado ordenado.

### 8. Documentación y proceso

Actualizar `README.md`, `docs/configuracion.md`, `docs/api.md`,
`docs/escaner.md`, `docs/vigilancia.md`, `docs/panel.md` y
`docs/problemas.md` con `SKAD_*`, emisión/revocación de tokens, ejemplos de
`inventory --push`, curl con token y operación con `systemd`/Windows Service.
`kardianos/service` y `skad service install` quedan como nota futura fuera de
este change.

## Risks / Trade-offs

- [Contrato v2 rompe agentes viejos] → desplegar servidor y agentes juntos;
  error 400 nombra la versión recibida; documentar en guía de actualización.
- [Soft-delete acumula filas en reescaneos repetidos] → aceptado por
  auditoría; la watchlist activa no duplica y la purga queda para un change de
  retención.
- [Mismo par host/agent_id en un clon que copió el SQLite] → no se detecta por
  identidad; mitigación operativa: no clonar la base local con `agent_id`, y
  documentar que cada máquina debe generar su propia base/identidad.
- [Rename legítimo de host da 409] → procedimiento documentado para regenerar
  la identidad local y emitir token nuevo; no se automatiza en este change.
- [Push de 10 s retrasa el cierre del ciclo de watch] → se ejecuta después de
  la outbox local, el timeout es acotado y el resultado es warning; el
  apagado espera el ciclo hasta `WATCH_SHUTDOWN_TIMEOUT`.
- [Token filtrado en logs o shell history] → no se loguea, se imprime una sola
  vez en `issue`, solo se guarda hash y se puede revocar por id.
- [`API_KEY` vacía bloquea tokens] → se mantiene el 503 existente para no
  confundir servidor mal configurado; documentar que `API_KEY` debe estar
  definida aunque el panel esté apagado.
