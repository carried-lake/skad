# API

Base local: `http://127.0.0.1:8080`. Todas las respuestas son JSON excepto los
errores, que usan `text/plain` mediante `http.Error`.

## Autenticación

| Situación | Respuesta |
| --- | --- |
| `GET`, `HEAD`, `OPTIONS` | Públicos, sin token. |
| `POST` con `Authorization: Bearer <API_KEY>` correcta | Continúa. |
| `POST` sin token o con token inválido | `401` + `WWW-Authenticate: Bearer realm="api"`. |
| `POST` con `API_KEY` vacía en el servidor | `503` (`API_KEY no configurada`). |

## Endpoints

| Método | Ruta | Auth | Descripción |
| --- | --- | --- | --- |
| `GET` | `/health` | No | Liveness + readiness. Hace `pool.Ping` con timeout de 2 s: `200 {"status":"ok"}` si la base responde, `503 {"status":"unavailable"}` si no. |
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

Las CVEs guardadas antes de `000005` no tienen vendor/product. El comando
`backfill-cves` selecciona esas filas, consulta la cadena de fuentes (NVD
primero) respetando el rate limit y las enriquece sin tocar las que ya están
completas:

```bash
DATABASE_URL=... go run ./cmd/server backfill-cves --limit 100
```

Cada corrida imprime `CVEs enriquecidas: N`. Si NVD no responde, CIRCL o EUVD
pueden aportar descripción y severidad, pero solo NVD aporta CPE; los CPE
previos se conservan. Si una fila falla, queda sin cambios, el error se registra
y el comando termina con código 1 después de procesar el resto. Cada corrida del
sync deja una fila en `sync_runs` (estado, ítems y error) que el panel usa para
mostrar la frescura.

## Ingesta de escaneos

`POST /api/scans` recibe el JSON versionado de `inventory --json`
(`contract_version=1`), valida host y fecha, y reemplaza en una transacción las
entradas `scan` de ese host. Exige el mismo Bearer que las otras mutaciones y
está disponible aunque `PANEL_ENABLED=false`.

```bash
skad inventory --json --host=ci-web-01 > scan.json
curl -sS -X POST http://127.0.0.1:8080/api/scans \
  -H "Authorization: Bearer $API_KEY" \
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

- `400`: JSON inválido, `contract_version` desconocida, `host` fuera de
  `[A-Za-z0-9._-]`, `scanned_at` ausente o servicio sin nombre/CPE válido.
- `401`/`503`: Bearer faltante o incorrecto, o `API_KEY` sin configurar.
- `409`: escaneo más antiguo que el último aceptado o etiqueta en conflicto con
  un ítem manual. No se reemplaza nada.
- `413`: cuerpo mayor a 8 MiB.

Los servicios sin `cpe` no generan entradas y se informan en `unmapped`. La
misma ingesta repetida no duplica la watchlist y deja el mismo conjunto.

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
