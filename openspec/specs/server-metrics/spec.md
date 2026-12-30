# server-metrics Specification

## Purpose

Exposición autenticada de métricas operativas de `skad-server` en formato
Prometheus para observar tráfico HTTP, ingesta de escaneos y latencia de base,
sin dependencias externas ni datos sensibles.

## Requirements

### Requirement: Endpoint `/metrics` autenticado

`GET /metrics` SHALL responder 200 con
`Content-Type: text/plain; version=0.0.4; charset=utf-8` y
`Cache-Control: no-store` solo cuando la petición incluye
`Authorization: Bearer <API_KEY>` comparado en tiempo constante. Sin cabecera o
con token inválido SHALL responder 401 con `WWW-Authenticate: Bearer` y no
exponer métricas. Con `API_KEY` vacía SHALL responder 503. Otros métodos SHALL
responder 405.

#### Scenario: Scrape autorizado

- **WHEN** se pide `GET /metrics` con `Authorization: Bearer <API_KEY>` válida
- **THEN** responde 200 con `Content-Type` de exposición Prometheus y
  `Cache-Control: no-store`
- **AND** el cuerpo contiene al menos las métricas HTTP, de ingesta y de salud

#### Scenario: Scrape sin credencial

- **WHEN** se pide `GET /metrics` sin cabecera o con un Bearer inválido
- **THEN** responde 401 con `WWW-Authenticate: Bearer`
- **AND** el cuerpo no contiene nombres de métricas ni valores del servidor

#### Scenario: Servidor sin `API_KEY`

- **WHEN** se pide `GET /metrics` con `API_KEY` vacía
- **THEN** responde 503
- **AND** no expone métricas

#### Scenario: Método no permitido

- **WHEN** se envía `POST /metrics` con un Bearer válido
- **THEN** responde 405

### Requirement: Métricas HTTP básicas

El servidor SHALL exponer `skad_http_requests_total{method,route,status}` y
`skad_http_request_duration_seconds_sum{route}` junto con
`skad_http_request_duration_seconds_count{route}`. Cada request atendido, salvo
`/metrics`, SHALL incrementar una sola vez los contadores correspondientes. La
etiqueta `route` SHALL usar el patrón de ruta (por ejemplo `/maquinas/{host}`,
`/cves/{cve_id}`, `/api/scans`) o `other`, nunca valores crudos como hosts, ids
o CVE.

#### Scenario: Request de API contabilizado

- **WHEN** se completa un `GET /health` con 200
- **THEN** `skad_http_requests_total{method="GET",route="/health",status="200"}`
  aumenta en uno
- **AND** la suma y el conteo de duración de `/health` aumentan en uno

#### Scenario: Ruta de panel normalizada

- **WHEN** se pide `GET /maquinas/ci-web-01` con sesión válida
- **THEN** la métrica usa `route="/maquinas/{host}"`
- **AND** ninguna etiqueta contiene `ci-web-01`

#### Scenario: Ruta desconocida

- **WHEN** se pide una ruta inexistente como `GET /no-existe/123`
- **THEN** la métrica usa `route="other"`
- **AND** no crea una serie nueva con la ruta cruda

#### Scenario: Scrape no se auto-cuenta

- **WHEN** se pide `GET /metrics`
- **THEN** esa petición no modifica `skad_http_requests_total` ni los resúmenes
  de duración

### Requirement: Métricas de ingesta y salud

El servidor SHALL exponer `skad_scans_ingested_total{result}` con valores
`result="accepted"` y `result="rejected"`, incrementado una vez por cada
`POST /api/scans` autenticado que llega al handler: `accepted` si persiste y
`rejected` ante error de validación, conflicto o error interno. También SHALL
exponer `skad_health_db_ping_seconds` (gauge con la duración del último ping de
base observado en `/health`) y `skad_health_db_up` (1 si el último ping fue
exitoso, 0 si falló).

#### Scenario: Escaneo aceptado

- **WHEN** un agente autenticado envía un escaneo válido y la ingesta responde
  200
- **THEN** `skad_scans_ingested_total{result="accepted"}` aumenta en uno
- **AND** el contador `rejected` no cambia

#### Scenario: Escaneo rechazado

- **WHEN** un agente autenticado envía un escaneo con contrato inválido y la
  ingesta responde 400
- **THEN** `skad_scans_ingested_total{result="rejected"}` aumenta en uno
- **AND** el contador `accepted` no cambia

#### Scenario: Salud con base disponible

- **WHEN** se pide `GET /health` y el ping a la base responde bien
- **THEN** `skad_health_db_up` vale 1
- **AND** `skad_health_db_ping_seconds` es mayor o igual a cero y refleja la
  duración del ping

#### Scenario: Salud con base caída

- **WHEN** se pide `GET /health` y el ping a la base falla
- **THEN** `/health` sigue respondiendo 503
- **AND** `skad_health_db_up` vale 0
- **AND** la duración del intento queda reflejada en el gauge

### Requirement: Métricas sin datos sensibles

Ninguna métrica SHALL incluir en etiquetas o valores `DATABASE_URL`,
`API_KEY`, tokens de agente, contraseñas, hosts, IPs de clientes ni rutas
crudas con parámetros. Las series SHALL tener cardinalidad acotada por los
patrones de ruta conocidos y los estados HTTP.

#### Scenario: Petición con credenciales no filtra secretos

- **WHEN** se envían requests a la API y al panel con Bearer, cookies y hosts
  distintos, y luego se scrapea `/metrics`
- **THEN** el cuerpo no contiene `API_KEY`, tokens, cookies ni nombres de host
- **AND** todas las series usan los patrones de ruta definidos
