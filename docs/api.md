# API

Base local: `http://127.0.0.1:8080`. Todas las respuestas son JSON excepto los
errores, que usan `text/plain` mediante `http.Error`, y `GET /metrics`, que
expone texto Prometheus (`text/plain; version=0.0.4`).

## Autenticación

| Situación | Respuesta |
| --- | --- |
| `GET`, `HEAD`, `OPTIONS` | Públicos, sin token, salvo `GET /metrics` que exige Bearer `API_KEY`. |
| `POST` con `Authorization: Bearer <API_KEY>` correcta | Continúa. |
| `POST /api/scans` con token de agente activo | Solo autoriza el `host` vinculado al token. |
| `POST` sin token o con token inválido/revocado | `401` + `WWW-Authenticate: Bearer realm="api"`. |
| `POST` con `API_KEY` vacía en el servidor | `503` (`API_KEY no configurada`). |

La `API_KEY` sigue siendo la credencial administrativa y del panel. Los agentes
usan tokens propios emitidos por CLI, guardados solo como hash SHA-256 y
revocables por id; un token de agente no sirve para `/api/cves`, otras
mutaciones ni para loguearse en el panel.

### Tokens de agente

```bash
# Emitir (imprime id, host y token una sola vez)
skad-server agent-token issue --host ci-web-01

# Revocar por id (idempotente; conserva la fecha original)
skad-server agent-token revoke --id <uuid>
```

Ambos subcomandos usan `DATABASE_URL` y salen con código distinto de 0 ante un
host/id inválido o un fallo de base. En `POST /api/scans` el token va como
`Authorization: Bearer <token-del-agente>`; si el `host` del payload no coincide
con el host vinculado responde `403` sin escribir. Un token ausente,
desconocido o revocado responde `401`. `API_KEY` debe estar configurada aunque
el panel esté apagado: si está vacía, el endpoint responde `503`.

## Endpoints

| Método | Ruta | Auth | Descripción |
| --- | --- | --- | --- |
| `GET` | `/health` | No | Liveness + readiness. Hace `pool.Ping` con timeout de 2 s: `200 {"status":"ok"}` si la base responde, `503 {"status":"unavailable"}` si no. |
| `GET` | `/metrics` | Bearer `API_KEY` | Métricas Prometheus: requests HTTP por patrón de ruta/estado, duración, ingesta de escaneos y ping de base. Sin token `401`; sin `API_KEY` `503`; otro método `405`. |
| `GET` | `/api/noticias` | No | Lista noticias con cursor y filtros. |
| `POST` | `/api/noticias` | Bearer | Crea una noticia por `hn_id` (`409` si ya existe). |
| `GET` | `/api/cves` | No | Lista CVEs con cursor y filtros. |
| `POST` | `/api/cves` | Bearer | Crea un CVE por `cve_id` (`409` si ya existe). |
| `POST` | `/api/noticias/sync` | Bearer | Ejecuta un sync de HN y devuelve el resumen. |
| `POST` | `/api/cves/sync` | Bearer | Ejecuta un sync de CVEs y devuelve el resumen por fuente. |
| `POST` | `/api/scans` | Bearer | Ingiere un `inventory --json` y reemplaza la watchlist `exact` del host. |

Códigos habituales: `200`, `201`, `400` (JSON o fecha inválida), `401`, `405`,
`409` (registro o sync ya existente), `413` (body demasiado grande), `500`,
`503` (falta `API_KEY` o base caída en `/health`).

Los `POST` que leen cuerpo aceptan hasta **1 MiB**; un body mayor devuelve
`413`. `POST /api/scans` es la excepción: acepta hasta **8 MiB** porque un
escaneo completo pesa más que una noticia o un CVE. El servidor HTTP usa
`ReadHeaderTimeout=5s`, `ReadTimeout=30s`, `WriteTimeout=5m` e
`IdleTimeout=60s`. El timeout de escritura es amplio a propósito: los syncs
manuales corren dentro del handler y NVD puede paginar con rate limit.

## Sync de CVEs

```bash
curl -X POST http://127.0.0.1:8080/api/cves/sync \
  -H "Authorization: Bearer $API_KEY"
```

Respuesta:

```json
{
  "sincronizados": 812,
  "fuentes": {"nvd": 812},
  "degradado": false
}
```

- `sincronizados` se conserva para clientes existentes.
- `fuentes` cuenta cuántas CVEs aportó cada fuente. Si NVD no responde, el sync
  usa el listado de CIRCL como respaldo (`{"circl": N}`).
- `degradado` es `true` cuando una fuente falló o se usó el respaldo, y
  `avisos` nombra la causa.

El sync puede tardar minutos la primera vez: NVD devuelve hasta 2000 resultados
por página y el cliente respeta el rate limit. Un segundo `POST` mientras corre
devuelve `409`.

### Enriquecimiento y backfill

Cada lote del sync guarda en `cves` las columnas históricas y las nuevas
(`vendor`, `product`, `cvss_score`, `cvss_vector`, `updated_at`), reemplaza
`cve_products` del CVE con todos los CPE de NVD y anota la procedencia
(`source`, `source_updated_at`, `provenance`). El score y el vector usan la
primera métrica disponible con prioridad v3.1, v4.0, v3.0, v2. `producto`
conserva el primer producto para no romper `GET /api/cves`.

Las CVEs nuevas sin productos se completan consultando la API oficial de
CVE.org (`CNA_BASE_URL`) con un presupuesto por lote derivado de
`CVE_SOURCE_TIMEOUT`; si se agota, la sync persiste lo obtenido y las corridas
siguientes completan el resto. Los productos CNA se reportan en `fuentes` bajo
la clave histórica `circl`.

Las CVEs guardadas antes de `000005` no tienen vendor/product. El comando
`backfill-cves` selecciona esas filas, consulta NVD por id respetando el rate
limit, completa productos CNA y cae a la cadena de fuentes (CIRCL/EUVD) si
hace falta, sin tocar las que ya están completas:

```bash
DATABASE_URL=... go run ./cmd/server backfill-cves --limit 100
```

Cada corrida imprime `CVEs enriquecidas: N`. Si NVD no responde, CNA, CIRCL o
EUVD pueden aportar descripción, severidad y productos; los CPE previos se
conservan. Si una fila falla, queda sin cambios, el error se registra
y el comando termina con código 1 después de procesar el resto. Cada corrida del
sync deja una fila en `sync_runs` (estado, ítems y error) que el panel usa para
mostrar la frescura.

## Ingesta de escaneos

`POST /api/scans` recibe el JSON versionado del escáner. Acepta
`contract_version=2` (formato histórico, también el de `inventory --json`) y
`contract_version=3` (payload de push con hallazgos CVE). Valida `host`,
`agent_id` y fecha, y reemplaza en una transacción las entradas `scan` del
host. Acepta `API_KEY` administrativa o un token de agente activo vinculado a
ese host, y está disponible aunque `PANEL_ENABLED=false`.

```bash
# Agente con su propio token (recomendado)
SKAD_SERVER_URL=http://127.0.0.1:8080 SKAD_API_KEY=skad_agent_... \
  skad inventory --json --push --host=ci-web-01 > scan.json

# O envío manual con curl usando el token del agente
curl -sS -X POST http://127.0.0.1:8080/api/scans \
  -H "Authorization: Bearer <token-agente>" \
  -H "Content-Type: application/json" \
  --data @scan.json
```

Respuesta `200`:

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

- `400`: JSON inválido, `contract_version` distinta de 2, `host` o `agent_id`
  fuera de `[A-Za-z0-9._-]`, `agent_id` vacío, `scanned_at` ausente o servicio
  sin nombre/CPE válido.
- `401`/`503`: Bearer faltante, desconocido o revocado, o `API_KEY` sin
  configurar.
- `403`: token de agente válido para otro `host` que el del payload; no
  modifica datos.
- `409`: escaneo más antiguo que el último aceptado, conflicto de identidad
  (`host` con otro `agent_id` o `agent_id` usado en otro host) o etiqueta en
  conflicto con un ítem manual activo. No se reemplaza nada.
- `413`: cuerpo mayor a 8 MiB.

Los servicios sin `cpe` no generan entradas y se informan en `unmapped`. El
reemplazo del host marca `deleted_at` en las entradas `scan` anteriores (no las
borra físicamente) y luego inserta las nuevas; los ítems con `deleted_at` no
cuentan para conflictos ni aparecen en la watchlist activa. La misma ingesta
repetida no duplica la watchlist activa y deja el mismo conjunto.

### Contrato v3 y hallazgos

`inventory --json` conserva `contract_version=2` y su bloque `findings` de
exposición para la TUI. El push del agente (`inventory --push` y `skad watch`
con `SKAD_SERVER_URL`) usa `contract_version=3` y agrega un bloque `findings`
con CVEs visibles y hallazgos de exposición; cada hallazgo incluye `kind`,
`priority`, `exposed`, `kev`, `kev_added`, `epss` y `epss_percentile` cuando
corresponden. También envía `triage` con el snapshot completo de estados
locales (`key`, `state`, `note`, `updated_at`).

```json
{
  "contract_version": 3,
  "host": "ci-web-01",
  "findings": [
    {
      "key": "cve:CVE-2026-0001:apache2",
      "kind": "cve",
      "cve_id": "CVE-2026-0001",
      "service": "apache2",
      "version": "2.4.62-1~deb13u1",
      "fixed_version": "2.4.66-1~deb13u1",
      "severity": "ALTA",
      "evidence": "escucha en 0.0.0.0:80",
      "source": "osv",
      "priority": "actuar",
      "exposed": true,
      "kev": true,
      "kev_added": "2025-05-01",
      "epss": 0.91,
      "epss_percentile": 0.98
    },
    {
      "key": "exposure:telnet:tcp/23",
      "kind": "telnet",
      "cve_id": "",
      "service": "tcp/23",
      "version": "",
      "severity": "media",
      "evidence": "ss: 0.0.0.0:23 (todas)",
      "priority": "revisar"
    }
  ],
  "triage": [
    {
      "key": "cve:CVE-2026-0001:apache2",
      "state": "mitigado",
      "note": "parche pendiente",
      "updated_at": "2026-12-06T17:00:00Z"
    }
  ]
}
```

| Campo | Obligatorio | Descripción |
| --- | --- | --- |
| `key` | sí | Identidad estable del hallazgo en el host. |
| `kind` | no | `cve` por defecto, o `telnet`, `ssh-unused`, `all-interfaces`. |
| `cve_id` | solo `cve` | Identificador CVE reportado por el agente; vacío en exposición. |
| `service` | sí | Servicio o producto afectado. |
| `version` | solo `cve` | Versión instalada detectada por el agente; vacía en exposición. |
| `fixed_version` | no | Versión que corrige el CVE; vacío si no hay versión publicada. |
| `severity` | sí | Severidad reportada por el agente. |
| `evidence` | sí | Evidencia que sostiene el hallazgo. |
| `source` | no | Fuente de detección (`osv`, `arch-asa`, `msrc`, etc.). |
| `priority` | no | `actuar` o `revisar`; vacío solo en agentes v3 previos. |
| `exposed` | no | El servicio está alcanzable fuera de loopback. |
| `kev` / `kev_added` | no | Marca KEV de CISA y fecha de alta si existe. |
| `epss` / `epss_percentile` | no | Score EPSS y percentil en [0,1]. |

Los escaneos v3 se persisten completos en `scans.payload` y sus hallazgos en la
tabla `findings`, reemplazando por host en la misma transacción. Un escaneo v3
previo sin los campos nuevos se acepta con `kind=cve`, prioridad vacía y
métricas nulas; un escaneo v2 no trae hallazgos v3 y deja al host sin hallazgos
vigentes, por lo que el panel de máquinas mantiene el matching por producto. El
bloque `triage` es un snapshot completo por host: si viene vacío borra las filas
del host y si se omite conserva las existentes. El servidor lo refleja para el
panel en modo solo lectura; los agentes no reciben estados de vuelta.

Todo contacto autenticado a `POST /api/scans` actualiza `last_seen` con la hora
del servidor: con token de agente se registra el host del token antes de validar
el cuerpo (incluso si el payload falla o el escaneo se rechaza); con `API_KEY`
administrativa se registra el host del payload validado aunque la ingesta
posterior devuelva `409` o `500`. Una credencial ausente, inválida o revocada no
actualiza ningún host. El panel usa `last_seen` y `HOST_STALE_AFTER` para marcar
hosts sin reportar, sin ocultar su último escaneo.

## Voz determinista en `/api/noticias`

`GET /api/noticias` conserva sus campos, filtros, paginación y `next_cursor`, y
agrega de forma aditiva `voz` a cada noticia: un arreglo con una
`Interpretacion` por cada CVE distinto encontrado en `titulo` o `url`. Los
identificadores se normalizan a mayúsculas (`CVE-AAAA-NNNN`); una noticia sin
CVE devuelve `"voz": []` y nunca `null`. `POST /api/noticias` no cambia y no
incluye `voz`.

```json
{
  "cve_id": "CVE-2026-93546",
  "severidad": "ALTA",
  "producto": "apache2",
  "afirmaciones": [
    {
      "clave": "expuesto",
      "tipo": "hecho_local",
      "estado": "si",
      "fuente": {"nombre": "ultimo_escaneo", "fecha": "2026-12-23"},
      "valor": "red"
    },
    {
      "clave": "actualizacion",
      "tipo": "hecho",
      "estado": "si",
      "fuente": {"nombre": "catalogo", "fecha": "2026-12-23"},
      "valor": "2.4.67-1"
    },
    {
      "clave": "kev",
      "tipo": "oficial",
      "estado": "si",
      "fuente": {"nombre": "kev", "fecha": "2026-12-23"},
      "valor": "2025-05-01"
    },
    {
      "clave": "epss",
      "tipo": "senal",
      "estado": "si",
      "fuente": {"nombre": "epss", "fecha": "2026-12-23"},
      "valor": "91.00%"
    },
    {
      "clave": "mencion_hn",
      "tipo": "comunidad",
      "estado": "si",
      "fuente": {"nombre": "hacker_news", "fecha": "2026-12-19"},
      "valor": "1"
    }
  ]
}
```

Estados posibles de cada afirmación: `si`, `no`, `sin_datos` y
`dato_antiguo`. `no` solo aparece con evidencia vigente; `sin_datos` cubre la
fuente no disponible o el dato ausente (por ejemplo EPSS sin puntaje o
`fixed_version` vacía); `dato_antiguo` aparece cuando el único hallazgo que
sostiene la afirmación supera `HOST_STALE_AFTER` y conserva la fecha del
escaneo. Entre varios hosts, una evidencia positiva vigente gana; una positiva
antigua impide afirmar `no`.

El servidor emite solo las afirmaciones que puede sostener con sus datos:
`expuesto`, `actualizacion`, `kev`, `epss` y `mencion_hn` (esta última con la
fecha de publicación de la noticia, o de creación si falta). Mientras el
servidor no ingiera alertas CSIRT ni referencias NVD por CVE, no emite
`alerta_csirt` ni `referencia_proveedor`. Los metadatos de `cves` y los
hallazgos de `findings`/`scans` se consultan en lote para la página ya recortada,
sin N+1.

## Paginación

Ambos listados devuelven:

```json
{
  "data": [],
  "next_cursor": null
}
```

- `limit`: 1–200, default 50. Valores inválidos o fuera de rango caen al default
  o al máximo.
- `cursor`: cadena opaca que devuelve `next_cursor`. No se construye a mano.
- Orden: `fecha_publicacion DESC NULLS LAST, id DESC`.
- Las filas sin fecha van al final. El cursor maneja ese caso: una página puede
  terminar en una fila sin fecha y la siguiente continúa por `id`, sin perder ni
  repetir filas.
- Cuando no hay más páginas, `next_cursor` es `null`.

Ejemplo de recorrido completo:

```bash
cursor=""
while :; do
  url="http://127.0.0.1:8080/api/cves?limit=100"
  [ -n "$cursor" ] && url="$url&cursor=$cursor"
  page=$(curl -s "$url")
  echo "$page" | jq -r '.data[].cve_id'
  cursor=$(echo "$page" | jq -r '.next_cursor // empty')
  [ -z "$cursor" ] && break
done
```

## Filtros

`GET /api/noticias`:

| Parámetro | Ejemplo | Efecto |
| --- | --- | --- |
| `tipo` | `top` | Categoría (`top`, `new`, `best`). |
| `fuente` | `Hacker News` | Igualdad exacta con `fuente`. |
| `desde` | `2026-12-01` | `fecha_publicacion >= desde`. |
| `hasta` | `2026-12-31T23:59:59Z` | `fecha_publicacion <= hasta`. |
| `limit`, `cursor` | | Paginación. |

`GET /api/cves`:

| Parámetro | Ejemplo | Efecto |
| --- | --- | --- |
| `severidad` | `HIGH` | Compara sin distinguir mayúsculas ni espacios (`high` también vale). |
| `producto` | `php` | Igualdad exacta con `producto`. |
| `desde`, `hasta` | | Rango de `fecha_publicacion`. |
| `limit`, `cursor` | | Paginación. |

Formatos de fecha aceptados en body y query:

- `2006-01-02` → `2026-12-01`
- RFC3339 → `2026-12-01T10:00:00Z`
- RFC3339Nano → `2026-12-01T10:00:00.123456Z`
- Sin zona → `2026-12-01T10:00:00`
- Con espacio → `2026-12-01 10:00:00`

Se interpretan y devuelven como instantes; el JSON puede mostrar el offset local
del servidor. Una fecha vacía en el body significa `NULL`.

## Ejemplos

Listar CVEs:

```bash
curl 'http://127.0.0.1:8080/api/cves?severidad=HIGH&limit=20'
```

Crear un CVE (sin fecha):

```bash
curl -X POST http://127.0.0.1:8080/api/cves \
  -H "Authorization: Bearer $API_KEY" \
  -H 'Content-Type: application/json' \
  -d '{
    "cve_id": "CVE-2026-0001",
    "descripcion": "Ejemplo",
    "severidad": "high",
    "producto": "php"
  }'
```

Respuesta `201`:

```json
{
  "id": "99cce9d6-3434-430d-bf96-9114626d9eba",
  "cve_id": "cve-2026-0001",
  "descripcion": "Ejemplo",
  "severidad": "HIGH",
  "producto": "php",
  "fecha_publicacion": null,
  "creado_en": "2026-12-03T15:09:27-03:00"
}
```

`cve_id` se guarda en minúsculas y `severidad` en mayúsculas. Un `cve_id`
repetido devuelve `409`.

Crear una noticia:

```bash
curl -X POST http://127.0.0.1:8080/api/noticias \
  -H "Authorization: Bearer $API_KEY" \
  -H 'Content-Type: application/json' \
  -d '{
    "hn_id": 424242,
    "titulo": "Ejemplo",
    "url": "https://example.com",
    "autor": "alguien",
    "puntuacion": 10,
    "fecha_publicacion": "2026-12-01T10:00:00Z",
    "categorias": ["top", "new"]
  }'
```

`hn_id` y `titulo` son obligatorios. Un `hn_id` repetido devuelve `409`.
