# Design

## Context

Ver `proposal.md` (Why). Puntos del código que condicionan el diseño:

- `cmd/server` corre API, ingesta, panel y schedulers en un solo proceso; las
  sesiones (`PanelAuth`) y el rate limit ya viven en memoria, así que el modelo
  asume una única instancia.
- `http.Server` tiene `WriteTimeout = 5m` y `logRequests` envuelve el
  `ResponseWriter` en `statusRecorder` sin `Unwrap` ni `Flush`.
- `PanelAuth.Protect` redirige con 303 en GET sin sesión; `EventSource` no
  distingue ese redirect de un 200 HTML. La CSP actual es `default-src 'none'`
  y el panel no carga scripts.
- `ScansHandler.Ingest` llama a `Store.IngestScan`; la transacción de
  `internal/ingest/postgres` ya reemplaza `triage_states` por host conservando
  `updated_at` del snapshot. No hay historial de transiciones.
- `scans` guarda todas las filas con `received_at`; el panel solo consulta la
  última por host (`UltimosEscaneos`).
- Las vistas usan `html/template` embebido y `edadRelativa` para fechas.

## Goals / Non-Goals

**Goals:**

- Aviso de escaneo aceptado en segundos por SSE en el mismo binario.
- Recarga automática del navegador sin pisar formularios ni pestañas ocultas.
- Historial append-only de altas y cambios de triaje en la ingesta.
- Bloque «Actividad reciente» en `GET /` con scans y cambios de triaje.
- Mantener CSP estricta: solo un script propio y conexión al mismo origen.

**Non-Goals:**

- Multi-instancia o compartir eventos entre réplicas.
- Refresco parcial de fragmentos o frameworks JS.
- Edición de triaje desde el panel.
- Backfill de transiciones históricas.
- Retención/purga de `scans` o `triage_history`.

## Decisions

### D1: SSE en el mismo binario, sin proceso ni dependencia nueva

Se agrega `GET /panel/events` al mux de `cmd/server` y un hub en memoria en
`internal/handlers` (`ScanHub`). `ScansHandler` recibe un callback opcional
`OnScan func(host string)` que se invoca solo tras `IngestScan` exitoso; en
`cmd/server` se conecta a `scanHub.Publish(host)`. La conexión SSE se registra
con sesión válida y se desuscribe al cerrar.

- Alternativa descartada: otro proceso Node/PM2 o binario `cmd/panel`; duplica
  runtime, auth o sesiones y no aporta para eventos unidireccionales.
- Alternativa descartada: WebSocket; bidireccional innecesario y más código.
- Alternativa descartada: `<meta http-equiv="refresh">`; recarga ciega, pisa
  formularios y no distingue actividad.

El hub usa un canal bufferizado de tamaño 1 por suscriptor: si el cliente está
lento se descarta el aviso repetido, porque al recargar la página consulta el
estado completo. `Publish` nunca bloquea la respuesta HTTP de ingesta.

### D2: Stream compatible con los timeouts y el logging actuales

`statusRecorder` implementa `Unwrap() http.ResponseWriter`; el handler SSE usa
`http.NewResponseController(w)` para `SetWriteDeadline(time.Time{})` al abrir
el stream y `Flush()` tras cada escritura. Envía `event: scan` con
`data: {"host":"..."}` y un comentario `: ping` cada 25 s. El handler termina
cuando se cancela el request, vence la sesión o se hace logout.

- Alternativa descartada: subir `WriteTimeout` global; afectaría a todos los
  handlers y no resuelve el flush.

### D3: Autenticación y ciclo de vida del stream

`PanelAuth` expone un wrapper para SSE que aplica el mismo rate limit por IP,
valida la cookie y, si no hay sesión, responde **401** (no 303). La sesión en
memoria suma un canal `done` que se cierra en logout o al detectar expiración;
el handler SSE lo selecciona junto al contexto y al canal del hub. Al cerrarse
el stream, `EventSource` reintenta y recibe 401 si la sesión ya no vale, con lo
que deja de reconectar.

- Alternativa descartada: validar sesión solo en el handshake; dejaría streams
  abiertos tras logout y hasta 12 h después del vencimiento.

### D4: CSP mínima con script y conexión propios

La política pasa a `default-src 'none'; script-src 'self'; connect-src 'self';
style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none';
base-uri 'none'`. `connect-src 'self'` es obligatorio porque `EventSource` cae
bajo `connect-src` y sin él `default-src 'none'` bloquearía `/panel/events`.
`GET /static/panel-live.js` se sirve embebido como el CSS, es público y solo
contiene lógica de conexión y recarga.

### D5: Script de refresco con debounce y guardas

`panel-live.js` se incluye en el layout autenticado (no en login) con `defer`.
Abre un único `EventSource('/panel/events')`. Al recibir `scan`:

1. Reinicia un debounce de 1 s para agrupar ráfagas.
2. Si `document.hidden`, marca recarga pendiente y la ejecuta al volver a
   visible (`visibilitychange`).
3. Si no, recarga salvo que el foco esté en un campo editable
   (`input`, `textarea`, `select` o `isContentEditable`).

No hay reintento manual: se usa la reconexión nativa de `EventSource`. La página
de sync manual conserva su meta refresh actual.

### D6: `triage_history` append-only con diff en la transacción

Migración `000014_triage_history` (aditiva e idempotente) crea:

- `triage_history(id bigint identity pk, host text not null, key text not null,
  from_state text null, to_state text not null, note text not null default '',
  changed_at timestamptz not null, received_at timestamptz not null default
  now())`.
- Índices `(received_at DESC, id DESC)` y `(host, received_at DESC)`.
- Índice `scans (received_at DESC, id DESC)` para el feed global.

Dentro de `IngestScan`, si el payload trae `triage`, se lee el snapshot previo
del host antes de reemplazarlo y se comparan por `key`:

- clave ausente antes → fila con `from_state` nulo;
- estado o nota distintos → fila con `from_state` anterior y `to_state`/nota
  nuevos;
- iguales → sin fila;
- claves que desaparecen → sin fila (solo se borran de `triage_states`).

`changed_at` es el `updated_at` de la entrada del snapshot; `received_at` lo pone
la base. Todo ocurre en la misma transacción: un rollback no deja historia.

- Alternativa descartada: historial en el agente/SQLite; no sería visible para
  el panel central y complicaría el contrato.
- Alternativa descartada: tabla `activity` genérica con scans copiados; duplica
  datos y agranda filas que ya viven en `scans`.

### D7: Lectura de actividad reciente

Nuevo método de lectura del store del panel:

```text
ActividadReciente(ctx, limite) -> []Actividad
Actividad { Tipo: scan|triaje, Host, Fecha, Servicios, Mapeados,
            Clave, EstadoAnterior, EstadoNuevo, Nota }
```

Consulta los últimos `limite` scans (`ORDER BY received_at DESC, id DESC`) y los
últimos `limite` cambios de `triage_history`, los une y ordena por `Fecha`
(`received_at`) descendente, con `id` como desempate, y recorta a `limite`.
`GET /` pide 10 y renderiza el bloque debajo de «Escaneos». Un error de lectura
sigue el tratamiento de error de base del panel (500 con detalle expandible,
oculto por T13 en el change de deploy). El host de cada scan enlaza a
`/maquinas/{host}`.

- Alternativa descartada: ordenar por `scanned_at`/`changed_at`; relojes de
  hosts distintos distorsionan el orden y los reenvíos tardíos saltarían
  puestos. Se usa el reloj del servidor (`received_at`).
- Alternativa descartada: `UNION ALL` en SQL; dos consultas indexadas con tope y
  merge en Go son más simples de testear con fakes.

### D8: Dominio y lenguaje ubicuo

- **Escaneo aceptado**: scan confirmado en `scans`; dispara el aviso `scan`.
- **Cambio de triage**: transición registrada en `triage_history` (alta o
  cambio de estado/nota); nunca se reescribe.
- **Actividad reciente**: vista derivada, no persistida, de hasta 10 eventos
  entre escaneos aceptados y cambios de triage.
- Invariantes: un intento fallido no publica aviso ni deja historia; un
  snapshot idéntico no duplica historia; el feed no muestra dos veces la misma
  fila; el stream solo existe con sesión vigente.
- Límites: el historial es del servidor (Postgres), no del agente; el contrato
  `contract_version` no cambia.

## Risks / Trade-offs

- **Streams colgados consumen recursos** → cierre por `done` de sesión, contexto
  del request, heartbeat y `WriteTimeout` limpiado solo por conexión.
- **Rate limit con reconexiones** → los 120 req/min por IP alcanzan para
  reconexiones normales; el cliente no crea más de un `EventSource` y el backend
  evita mantener conexiones tras 401.
- **Eventos perdidos si el panel está caído o el hub descarta** → al recargar o
  reconectar la vista consulta el estado completo; el evento es solo un aviso.
- **Crecimiento de `triage_history`** → bajo volumen (cambios humanos); queda
  fuera la purga.
- **Crecimiento de `scans` a 60 s** → el feed lee con índice; la retención se
  resolverá en B4/deploy, fuera de este change.
- **Formularios abiertos** → guarda de foco editable evita perder lo escrito;
  si el usuario deja de escribir y llega otro evento, el siguiente sí recarga.
- **`script-src 'self'` amplía la CSP** → solo un archivo embebido y estático;
  sin inline, sin eval, sin orígenes externos.

## Migration Plan

1. Aplicar `000014_triage_history.up.sql` (aditiva, no rompe datos previos).
2. Desplegar el binario con SSE y el script; la CSP nueva y la ruta pública
   viajan juntas.
3. La historia de triage empieza a registrarse con el primer push posterior;
   no hay backfill salvo filas nuevas desde ese momento.
4. Rollback: retirar el binario y la ruta; la tabla y el índice de `scans`
   pueden quedarse sin afectar al panel anterior (migración down disponible).
