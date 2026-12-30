# Panel local

El panel web llega **apagado**. Para verlo, editá `.env` y reiniciá:

```bash
PANEL_ENABLED=true
API_KEY=cambiame-por-un-token-largo   # obligatoria: es la clave del panel
PANEL_COOKIE_SECURE=false             # true si lo servís por HTTPS
SERVER_BIND=127.0.0.1
TZ=America/Santiago
# opcional: fila divisoria "Nuevas desde…"
PANEL_SINCE=2026-11-01
# opcional: umbral de inactividad por host (default 24h)
HOST_STALE_AFTER=24h
```

`PANEL_ENABLED=true` exige `API_KEY` no vacía: sin credencial el arranque falla.
El panel puede escuchar fuera de loopback, pero **no lo expongas sin TLS**:
ponelo detrás de un reverse proxy HTTPS (Caddy, nginx, Traefik) y activá
`PANEL_COOKIE_SECURE=true`. El despliegue recomendado está en
[despliegue.md](despliegue.md).

## Login y sesión

1. Abrí `/`; sin sesión te redirige a `/login`.
2. Pegá la `API_KEY` en el formulario. Se compara en tiempo constante.
3. La sesión viaja en una cookie `panel_session` `HttpOnly`, `SameSite=Strict`,
   `Path=/`, `Secure` si `PANEL_COOKIE_SECURE=true` y dura 12 horas.
4. `Salir` (en la cabecera) invalida la sesión y borra la cookie.

La sesión vive en memoria: reiniciar el servidor cierra todas las sesiones y no
hay soporte multi-instancia. La `API_KEY` no se escribe en logs ni se repite en
el HTML.

Todo `POST` del panel exige un token CSRF ligado a la sesión; sin token o con el
token de otra sesión responde `403`. Los formularios de alta, baja, sync y
logout ya lo incluyen.

## Rate limit y headers

- Login: 5 intentos por minuto por IP. Al excederse responde `429` con
  `Retry-After`.
- Panel: 120 requests por minuto por IP, también `429`.
- La IP sale de `RemoteAddr`. Detrás de un proxy todos los clientes comparten la
  IP del proxy salvo que este reescriba el origen; el límite de login sigue
  protegiendo.
- Todas las respuestas del panel llevan CSP estricta con `script-src 'self'` y
  `connect-src 'self'`, `nosniff`, `X-Frame-Options: DENY`,
  `Referrer-Policy: no-referrer`, `Permissions-Policy` y `Cache-Control:
  no-store`. El único script es `/static/panel-live.js`, embebido y del mismo
  origen; no hay scripts inline ni recursos externos.

## Watchlist manual y escaneos

La watchlist distingue el origen de cada entrada: las creadas a mano muestran
`manual` y conservan el enlace **Quitar** con confirmación; las que llegan por
`POST /api/scans` muestran `scan · <host>` y no ofrecen baja desde el panel. El
store también rechaza la baja manual de una entrada `scan`.

Las bajas y los reemplazos de escaneo son lógicos: la fila queda con
`deleted_at` para auditoría y todas las consultas del panel (listado, matches,
detalle de CVE y conteos) ignoran filas con `deleted_at` definido. La etiqueta
de una fila borrada puede reutilizarse en una fila activa nueva; la unicidad de
`label` aplica solo a ítems activos (`deleted_at IS NULL`).

El bloque **Escaneos** de la barra lateral muestra la frescura por host: el
último escaneo aceptado, hace cuánto fue, el último contacto (`last_seen`) y si
el host superó `HOST_STALE_AFTER` (marca **Sin reportar**), cuántos servicios
quedaron mapeados y sin mapear, y la fecha de cada fuente informada por el
escáner (`osv`, `kev`, `epss`, `csirt`, y las fuentes de metadatos cuando
corresponda). Cada host enlaza a su detalle en `/maquinas/{host}`. Si todavía no
se ingirió ningún escaneo, el bloque dice **Sin escaneos**.

## Actividad reciente y refresco en vivo

Debajo de **Escaneos**, la página principal muestra **Actividad reciente** con
hasta 10 entradas combinadas, ordenadas por fecha de recepción descendente:
- **Escaneo**: host enlazado a `/maquinas/{host}`, hace cuánto se recibió y
  conteos de servicios y mapeados.
- **Triaje**: host, clave del hallazgo, estado anterior y nuevo (`— → estado`
  para altas), nota si existe y hace cuánto se recibió. El historial es
  append-only en `triage_history`: registra altas y cambios de estado o nota;
  un snapshot idéntico o una clave que desaparece no agregan filas.

Sin entradas el bloque muestra `Sin actividad reciente`. Ante un escaneo
aceptado, `POST /api/scans` publica un evento en `GET /panel/events` (SSE con
sesión de panel, latido cada 25 s y cierre por logout o vencimiento de sesión;
sin sesión responde `401`). El script `/static/panel-live.js` escucha el evento,
agrupa avisos con un debounce de 1 s y recarga la página una sola vez, salvo
que el foco esté en un `input`, `textarea`, `select` o campo editable; si la
pestaña está oculta, recarga al volver a visible. Para que la actividad llegue
en segundos, el agente puede usar `WATCH_INTERVAL=60s` (o `30s`); el default
sigue siendo `1h`.

## Máquinas

La cabecera del panel autenticado navega entre **Panel** (`/`) y **Máquinas**
(`/maquinas`); la sección activa se marca con `aria-current="page"`.

- `GET /maquinas` lista una fila por host con al menos un escaneo aceptado
  (ordenados por escaneo más reciente y host ascendente): SO, último escaneo,
  último contacto con marca **Sin reportar** si supera `HOST_STALE_AFTER`,
  servicios mapeados/sin mapear y resumen de hallazgos de esa máquina (total,
  críticas, altas, exposición y cuántos en `actuar`), con enlace al detalle.
  Sin escaneos muestra un estado vacío que explica cómo enviar uno y no dibuja
  una tabla vacía.
- `GET /maquinas/{host}` muestra el detalle de una sola máquina: `← Volver a
  máquinas`, identidad del host con SO, familia/backend, build, arquitectura,
  último escaneo y último contacto; frescura, servicios mapeados/sin mapear y
  fuentes; tabla de tecnologías con nombre, tipo, versión, producto y CPE
  (`Sin mapear` si el servicio no tiene CPE); y tabla paginada de CVEs que
  coinciden solo con las entradas `scan` de ese host, con `return_to` hacia la
  máquina. Un contacto reciente con un escaneo viejo muestra ambas fechas y no
  se marca **Sin reportar**. El host se normaliza a minúsculas y un host
  inválido o inexistente responde `404` en español con enlace a `/maquinas`.

Si el último escaneo del host declara `contract_version=3`, el listado y el
detalle usan los **hallazgos v3** reportados por el agente (`findings`) en vez
del matching por producto: el listado cuenta hallazgos, críticas/altas,
exposición y cuántos están en `actuar`; el detalle muestra una tabla con CVE,
tipo (`CVE`, `Telnet`, `SSH sin uso`, `Todas las interfaces`), servicio, versión
instalada, versión corregida, severidad, KEV con fecha de alta, EPSS, prioridad
(`Actuar`/`Revisar`), triage y evidencia. Los campos ausentes se muestran como
`—` y la exposición de severidad media se lista igual aunque el agente tenga un
nivel mínimo alto. Para ese host no se consulta la watchlist ni se cae al cruce
por producto. Si un escaneo v3 llega con `findings` vacío, el detalle muestra
`Sin hallazgos reportados para esta máquina.` y el listado informa cero
hallazgos, sin inventar CVEs.

El **triage** reflejado por host se muestra en la columna de solo lectura del
detalle v3: estado legible (`NUEVO`, `EN REVISIÓN`, `MITIGADO` o `RIESGO
ACEPTADO`) y nota si existe. El panel no ofrece formulario, botón ni enlace para
cambiarlo, y no existe una ruta de escritura de triage: la edición sigue en
`skad triage`/TUI local y llega al servidor en el siguiente snapshot del agente.

Los hosts cuyo último escaneo es `contract_version=2` (o anterior) conservan el
fallback de CVEs por producto/CPE y la paginación de 25 filas descrita arriba.
Una ingesta v2 posterior a un escaneo v3 limpia los hallazgos vigentes del host
y el panel vuelve a ese fallback.

Los escaneos antiguos sin metadatos de SO siguen siendo válidos y muestran
**SO no informado**, conservando sus tecnologías, fuentes y CVEs. Las entradas
manuales de la watchlist y los escaneos de otros hosts no suman en los conteos
ni en la tabla de una máquina. Las vistas reutilizan los componentes y tokens
de `DESIGN.md`, sin scripts inline ni estilos inline; solo cargan el script
estático `/static/panel-live.js`.

La frescura por host es distinta de la sync global de CVEs del veredicto
principal: la primera describe cuándo se escaneó cada máquina y qué fuentes
trajo ese escaneo; la segunda describe la última corrida de NVD registrada en
`sync_runs`. Un host puede tener un escaneo reciente y una sync de CVEs vieja, o
al revés; el panel muestra ambos datos por separado.

## Sync manual

`Sincronizar ahora` arranca la ingesta en segundo plano y redirige a
`GET /panel/sync`, una página propia sin formularios y que usa solo el script
mínimo de refresco del panel; deshabilita el botón con `Sincronizando…`,
anuncia el inicio con
`role="status"` y se recarga sola cada 2 segundos. Mientras tanto, el panel
principal muestra el botón deshabilitado y `Sync en curso` sin recargarse por
el estado de sync, para no borrar etiquetas o fechas que se estén escribiendo;
si llega un escaneo nuevo, el refresco en vivo solo recarga cuando no hay foco
en un campo editable. Un segundo envío durante
la sync reutiliza la misma espera y no lanza otra ingesta. Al terminar, el panel
vuelve a `return_to` con el resumen `Sincronización de CVEs completada: N nuevos
· M nuevos en tu stack`, calculado contra los totales previos al inicio. Si la
sync falla, se muestra el banner de error con el detalle y el botón vuelve a
quedar disponible.

Las CVEs nuevas y las existentes sin datos de producto se completan con los
productos `affected` de su registro CVE 5.x aunque NVD todavía no publique CPE;
así pueden cruzar contra la watchlist sin esperar el análisis de NVD. Esa
consulta usa la API oficial de CVE.org (`CNA_BASE_URL`) con concurrencia acotada
y un presupuesto derivado de `CVE_SOURCE_TIMEOUT`: una ola por cada 8 CVEs más
una de holgura. Si se agota, la sync persiste lo obtenido y las CVEs restantes
se completan en corridas posteriores. Las CVEs ya guardadas conservan sus
productos CNA cuando una re-sync de NVD no trae productos.

## Rutas

Solo con el panel activo:

| Método | Ruta | Auth | Qué hace |
| --- | --- | --- | --- |
| `GET` | `/login` | pública | Formulario de login. |
| `POST` | `/login` | pública (rate limit) | Valida `API_KEY`, crea sesión y `303` a `return_to`. |
| `POST` | `/logout` | sesión + CSRF | Cierra la sesión y `303` a `/login`. |
| `GET` | `/` | sesión | Veredicto, watchlist, alta y tabla de CVEs. |
| `POST` | `/watchlist` | sesión + CSRF | Alta de etiqueta; responde `303` a `return_to`. |
| `GET` | `/watchlist/{id}/delete` | sesión | Confirmación con el conteo de CVEs afectadas. |
| `POST` | `/watchlist/{id}/delete` | sesión + CSRF | Baja y `303` a `return_to`. |
| `GET` | `/cves/{cve_id}` | sesión | Detalle con CVSS, productos y explicación del match. |
| `GET` | `/maquinas` | sesión | Listado de máquinas escaneadas con SO, frescura, servicios y CVEs o hallazgos v3 por host. |
| `GET` | `/maquinas/{host}` | sesión | Detalle de una máquina: SO, tecnologías, frescura y CVEs v2 o hallazgos v3 acotados al host; `404` si no existe o el host es inválido. |
| `POST` | `/panel/sync` | sesión + CSRF | Inicia la sync manual en segundo plano y `303` a la página de progreso. |
| `GET` | `/panel/sync` | sesión | Progreso con recarga automática; al terminar redirige a `return_to` con el resultado. |
| `GET` | `/panel/events` | sesión SSE | Stream `text/event-stream` con eventos `scan` y latido; sin sesión responde `401`. |
| `GET` | `/static/panel.css` | pública | Hoja de estilos embebida (`no-store`). |
| `GET` | `/static/panel-live.js` | pública | Script mínimo de refresco en vivo, embebido (`no-store`). |
| `GET` | `/static/mascota.css` | pública | Animaciones de la mascota Ping (`no-store`). |

Sin sesión, un `GET` responde `303` a `/login?return_to=...` (salvo
`/panel/events`, que responde `401`) y un `POST` responde `303` a `/login` sin
ejecutar la acción. `/login`, el CSS, el SVG de Ping y `panel-live.js` son
públicos para poder autenticarse.

La mascota Ping del panel se renderiza como SVG inline reutilizable
(`templates/mascota.html`): `idle` en el login y el resumen tranquilo,
`loading` durante la sincronización, `success` cuando no hay CVEs que afecten
el stack y `error` cuando hay críticas o altas. Las animaciones viven en
`static/mascota.css`, no usan JavaScript y se desactivan con
`prefers-reduced-motion`.

Filtros de `GET /`: `?severidad=CRITICAL|HIGH|MEDIUM|LOW|SIN_DATO`,
`?desde=YYYY-MM-DD` y `?hasta=YYYY-MM-DD`. Se combinan con `AND` y se aplican
al veredicto y a la tabla. Una fecha sin hora cubre el día completo en `TZ`.
`SIN_DATO` filtra las CVEs sin severidad; la barra del resumen incluye esa
categoría y los totales distinguen coincidencias del stack de CVEs sincronizados
en total. Cuando faltan datos de producto se muestra un aviso de cruce parcial
junto al título; la ausencia de CPE de NVD no lo marca si la CVE tiene productos
CNA o `affected`, porque el cruce también usa esos nombres de producto.

La tabla muestra como máximo **25 filas** con `Mostrando N de M`. Cuando hay
más, `Siguiente` usa un cursor propio con el ranking de severidad, la fecha y el
`cve_id`: no usa `hasta`, para no omitir CVEs de severidad menor publicadas
después. La frescura sale de `sync_runs` (`Nunca se sincronizó`, `Última sync
hace 3 h (4458)` o última fallida). Con `PANEL_SINCE` aparece una fila divisoria de
novedades; el estado de lectura no se guarda.

Con el panel apagado, `/` y cualquier ruta no-API responden `404` con la página
que explica cómo activarlo. Los endpoints de `/api/*` y `/health` no cambian.

## Límites

- **Auth en memoria.** Las sesiones viven en el proceso: reiniciar cierra
  sesiones y no hay multi-instancia ni roles.
- **Una sola `API_KEY` para administración.** Es el Bearer de la API y la
  contraseña del panel; rotarla invalida ambas credenciales. Los agentes de
  escaneo usan tokens propios emitidos con `skad-server agent-token issue
  --host <host>`, limitados a `POST /api/scans` para su host y revocables con
  `revoke --id`; esos tokens no inician sesión ni autorizan otras rutas.
- **Paginación propia.** El cursor del panel combina ranking de severidad, fecha
  y `cve_id`; no reutiliza el keyset de la API.
- **Frescura y contacto.** `last_seen` se actualiza en cualquier contacto
  autenticado de la ingesta, incluso si el escaneo se rechaza; el panel compara
  contra `HOST_STALE_AFTER` (default `24h`) y marca `Sin reportar` sin ocultar
  el host. El umbral no cambia el escaneo ni la watchlist.
- **Sin ventana por defecto.** `desde` y `hasta` son opcionales; no hay ventana
  de 30 días.
- **Detalle técnico según bind (T13).** `<details>Detalle técnico</details>` se
  muestra solo con `SERVER_BIND` loopback (`127.0.0.0/8`, `::1`, `[::1]` o
  `localhost`); con bind vacío o público el HTML omite el detalle crudo y lo
  registra en el log del servidor. La guía de despliegue, proxy/TLS, backup y
  `/metrics` está en [despliegue.md](despliegue.md).
- **Entradas `scan` de solo lectura.** La ingestión de escaneos alimenta la
  watchlist `exact` por host; no se edita ni se borra desde el panel.
