# Design: ingestión de escaneos en el servidor

## Context

Ver `proposal.md` para la motivación y `specs/` para el contrato. El punto de
partida relevante:

- `internal/inventory` produce `Output`, que embebe `discovery.Inventory` y se
  serializa tal cual en `inventory --json`. Hoy no incluye host ni fecha de
  escaneo, y `discovery.Service` no conoce el CPE NVD.
- `demo/mapping.json` resuelve unidad/paquete/imagen a una clave de producto y
  una etiqueta; no tiene vendor/product NVD.
- `cmd/server` ya tiene `pgx`, la migración `000005` con `watchlist_items`,
  `cve_products` y `sync_runs`, y el store de panel en
  `internal/watchlist/postgres`.
- `watchlist_items.label` es único global; no hay noción de origen ni de host.
- El escáner ya calcula servicios, fuentes, hallazgos y diff, pero no los envía
  a ningún lado.

## Goals / Non-Goals

**Goals:**

- Un contrato aditivo y versionado que el escáner pueda emitir y el servidor
  validar sin compartir el modelo interno del escáner.
- Ingesta síncrona, autenticada y atómica por host, idempotente ante el mismo
  escaneo y protegida contra escaneos retrocedidos.
- Watchlist `exact` por servicio mapeado, con separación limpia de la manual.
- Frescura por host visible en el panel, distinta de la frescura global de CVEs.

**Non-Goals:**

- Portar caches, triage u outbox a Postgres.
- Ingesta automática desde `tui watch` o escaneo remoto.
- Resolver CPE por heurística o ML: solo mapping curado.
- Editar o borrar entradas de escaneo desde el panel.
- Retención/compacción del historial de `scans`.

## Decisions

### 1. Contrato aditivo con `cpe` anidado

`inventory --json` agrega en el nivel superior `contract_version` (entero, hoy
`1`), `host` (string) y `scanned_at` (RFC 3339 UTC), y cada servicio agrega
`cpe: {vendor, product}` opcional. Los campos existentes no cambian.

Se eligió un objeto `cpe` y no campos planos `vendor`/`product` porque
`Service.product` ya significa la clave del mapping (`apache2`, `samba`) y
reutilizar `product` para el nombre NVD rompería el contrato y los conteos del
catálogo.

Alternativas descartadas: campos planos (confunde dos productos distintos), un
archivo de contrato separado generado por el escáner (más piezas y riesgo de
deriva), o que el servidor infiera el CPE desde la unidad (duplica el mapping).

### 2. El escáner resuelve el CPE

`demo/mapping.json` agrega `cpe: {vendor, product}` por producto cuando se
conoce el equivalente NVD. `discovery.Product` lo carga y `fillProduct` lo
copia al servicio; el JSON lo expone. Un producto sin CPE sigue existiendo para
conteos locales, pero no genera entrada de watchlist.

El escáner es quien tiene unidad, paquete e imagen, y el mapping ya es la única
fuente curada. El servidor no gana una tabla de equivalencias que mantener.

Alternativas descartadas: tabla `package_cpe` en Postgres (duplica curación y
requiere actualizarla por distro), o matching solo por alias (menor recall y
peor explicabilidad).

### 3. Endpoint síncrono `POST /api/scans`

Se registra siempre en `cmd/server`, junto a las otras rutas `/api/*`, sin
depender de `PANEL_ENABLED`, y se envuelve con `handlers.RequireAuth` para heredar
503/401. Acepta `application/json`, limita el cuerpo a 8 MiB
(`http.MaxBytesReader`) y responde JSON con conteos.

Es síncrono porque la transacción es corta y el operador necesita saber si el
escaneo quedó ingestado. Una cola o worker agrega estado y reintentos que F7 no
necesita.

Respuesta 200:

```json
{
  "host": "ci-web-01",
  "scanned_at": "2026-12-06T18:00:00Z",
  "services": 10,
  "mapped": 7,
  "unmapped": 3,
  "replaced": 7,
  "warnings": ["servicio duplicado: ci-web-01/nginx"]
}
```

### 4. Adaptador de ingesta, no port completo de `store.Store`

Se crea `internal/ingest` con el contrato (`Payload`, `Service`, `CPE`,
`Source`, `Version`, validación y errores tipados) y la orquestación. La
persistencia vive en `internal/ingest/postgres` con un `Store` que expone solo
`IngestScan(ctx, payload) (Result, error)`.

`store.Store` (SQLite) resuelve historial, caches, triage y outbox del escáner.
`cmd/server` no consume esas operaciones. Portarlas sería código sin llamador y
una migración más grande. El roadmap permite explícitamente un "adaptador
equivalente".

Alternativa descartada: implementar `store.Store` completo en Postgres y hacer
que el servidor lo use; se reevalúa cuando el servidor necesite caches o triage.

### 5. Migración `000006_scan_ingestion`

Aditiva e idempotente:

```sql
ALTER TABLE public.watchlist_items
    ADD COLUMN IF NOT EXISTS origin text NOT NULL DEFAULT 'manual',
    ADD COLUMN IF NOT EXISTS host   text;

ALTER TABLE public.watchlist_items
    ADD CONSTRAINT watchlist_items_origin_check
        CHECK (origin IN ('manual', 'scan')),
    ADD CONSTRAINT watchlist_items_scan_host_check
        CHECK ((origin = 'manual' AND host IS NULL)
            OR (origin = 'scan' AND host IS NOT NULL));

CREATE TABLE IF NOT EXISTS public.scans (
    id               bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    host             text NOT NULL CHECK (host ~ '^[A-Za-z0-9._-]+$'),
    scanned_at       timestamptz NOT NULL,
    received_at      timestamptz NOT NULL DEFAULT now(),
    contract_version integer NOT NULL,
    services         integer NOT NULL,
    mapped           integer NOT NULL,
    unmapped         integer NOT NULL,
    payload          jsonb NOT NULL
);

CREATE TABLE IF NOT EXISTS public.scan_sources (
    scan_id    bigint NOT NULL REFERENCES public.scans(id) ON DELETE CASCADE,
    name       text NOT NULL,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (scan_id, name)
);

CREATE INDEX IF NOT EXISTS idx_scans_host_scanned
    ON public.scans (host, scanned_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_watchlist_origin_host
    ON public.watchlist_items (origin, host);
```

`watchlist_items.label` sigue siendo único global: las etiquetas de escaneo
llevan el host como prefijo, así que dos hosts no colisionan. No se relaja ni se
reemplaza la restricción existente.

Alternativa descartada: tabla `host_services` separada (más joins y una segunda
fuente de matches); o quitar el unique de `label` (abre duplicados manuales).

### 6. Una entrada por servicio con CPE

Cada servicio con `cpe` genera un ítem `exact` con etiqueta
`<host>/<service.name>` y `vendor`/`product` del CPE. Si dos servicios producen
la misma etiqueta (caso raro: unidad y contenedor con el mismo nombre), se
conserva el primero y se agrega un aviso. Los servicios sin CPE no se guardan y
alimentan el conteo `unmapped`.

La etiqueta incluye el servicio y no solo el CPE para que el operador vea qué
unidad produjo el match (`ci-web-01/smbd`, no `ci-web-01/samba`). El costo son
filas repetidas cuando dos unidades comparten CPE; el agrupamiento por CVE del
panel ya las colapsa en una fila con varias etiquetas.

Alternativa descartada: una entrada por CPE (menos filas, se pierde el servicio),
o solo alias (menor recall).

### 7. Transacción y orden de la ingesta

`IngestScan` ejecuta, en una transacción:

1. `pg_advisory_xact_lock(hashtext('scan:' || host))` para serializar ingestas
   del mismo host.
2. Leer `max(scanned_at)` del host. Si el nuevo es menor, devolver
   `ErrStale` (409). Si es igual, continuar (idempotencia).
3. Insertar `scans` y `scan_sources`.
4. Verificar que ninguna etiqueta nueva choque con un ítem `origin='manual'`;
   si choca, devolver `ErrLabelConflict` con la etiqueta.
5. `DELETE FROM watchlist_items WHERE origin='scan' AND host=$1`.
6. Insertar los ítems nuevos y sus aliases (si se agregan en el futuro).
7. Commit.

Cualquier error revierte todo. La colisión con un manual se detecta antes del
borrado para devolver el nombre de la etiqueta; además, la unique constraint es
la red de seguridad ante carreras.

### 8. Panel: origen, host y frescura separada

`PanelStore` gana métodos para listar la watchlist con `origin`/`host`, los
últimos escaneos por host y sus fuentes. La página:

- muestra un badge `manual` o `scan · <host>` en cada ítem;
- no renderiza el enlace de baja para `scan`;
- agrega un bloque "Escaneos" con último escaneo por host, mapeados/sin mapear y
  fecha de cada fuente (`trivy`, `kev`, `epss`, `csirt`), separado del veredicto
  global de sync de CVEs.

El store rechaza `Delete` sobre ítems `scan` con `ErrScanItemReadOnly`. La
frescura se lee del último `scans` por host (`ORDER BY scanned_at DESC`) y de
sus `scan_sources`.

### 9. Validación del contrato

`internal/ingest` valida sin depender de `discovery`:

- `contract_version` debe ser `1`;
- `host` debe cumplir `^[A-Za-z0-9._-]{1,253}$`;
- `scanned_at` debe venir y parsear como RFC 3339;
- `service.name` no vacío, sin `/` ni caracteres de control, máximo 200;
- `cpe.vendor` y `cpe.product` no vacíos cuando `cpe` está presente;
- se normalizan a minúsculas y espacios colapsados con la misma regla de
  `watchlist.Normalizar`.

La coincidencia de tags JSON entre `inventory.Output` y `ingest.Payload` se
protege con un test de contrato que ejecuta `inventory --fixtures --json` (o
serializa el `Output` de fixture) y lo decodifica con `ingest.Decode`.

## Risks / Trade-offs

- **Divergencia de contrato entre escáner y servidor** → test de contrato que
  decodifica el JSON real; versión explícita y rechazo de versiones futuras.
- **Etiquetas repetidas por servicios que comparten CPE** → el panel agrupa por
  CVE; se puede migrar a una entrada por CPE si molesta, sin cambiar el contrato.
- **Ingestas concurrentes del mismo host** → advisory lock por host y transacción
  única.
- **Escaneo viejo reemplaza datos nuevos** → rechazo por `scanned_at` anterior;
  el igual se acepta para idempotencia.
- **Cuerpo grande o malicioso** → `MaxBytesReader` de 8 MiB, auth Bearer y
  validación de host/servicio antes de tocar la base.
- **Curación incompleta de CPE** → los servicios sin CPE se cuentan y se avisan;
  no se inventan matches.
- **Crecimiento de `scans`** → F7 no borra historial; el índice por host hace
  barata la consulta del último. Retención queda para una fase posterior.

## Migration Plan

1. Aplicar `000006_scan_ingestion.up.sql` en el entorno de desarrollo; es
   aditiva y no requiere parar el servidor.
2. Desplegar el servidor con la ruta nueva; las filas existentes quedan con
   `origin='manual'` y `host NULL` por el default.
3. Desplegar el escáner que emite `contract_version`, `host`, `scanned_at` y
   `cpe`; los escáneres viejos no pueden ingerir (400), pero siguen funcionando
   como CLI.
4. Rollback: la ruta puede dejar de invocarse; las columnas nuevas y las tablas
   `scans`/`scan_sources` se pueden dejar sin uso. El `down` elimina solo lo
   agregado por esta migración.

## Open Questions

Ninguna: las decisiones de modelo de datos, mapeo y contrato se resolvieron en
la encuesta del 2026-12-06 y quedan fijadas en `specs/`.
