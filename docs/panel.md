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
```

`PANEL_ENABLED=true` exige `API_KEY` no vacía: sin credencial el arranque falla.
El panel puede escuchar fuera de loopback, pero **no lo expongas sin TLS**:
ponelo detrás de un reverse proxy HTTPS (Caddy, nginx, Traefik) y activá
`PANEL_COOKIE_SECURE=true`.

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
- Todas las respuestas del panel llevan CSP sin JavaScript, `nosniff`,
  `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`,
  `Permissions-Policy` y `Cache-Control: no-store`.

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
último escaneo aceptado, hace cuánto fue, cuántos servicios quedaron mapeados y
sin mapear, y la fecha de cada fuente informada por el escáner (`osv`,
`kev`, `epss`, `csirt`, y las fuentes de metadatos cuando corresponda). Si
todavía no se ingirió ningún escaneo, el bloque dice **Sin escaneos**.

La frescura por host es distinta de la sync global de CVEs del veredicto
principal: la primera describe cuándo se escaneó cada máquina y qué fuentes
trajo ese escaneo; la segunda describe la última corrida de NVD registrada en
`sync_runs`. Un host puede tener un escaneo reciente y una sync de CVEs vieja, o
al revés; el panel muestra ambos datos por separado.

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
| `POST` | `/panel/sync` | sesión + CSRF | Sync manual de CVEs; hereda el `409` si ya hay una en curso. |
| `GET` | `/static/panel.css` | pública | Hoja de estilos embebida (`no-store`). |

Sin sesión, un `GET` responde `303` a `/login?return_to=...` y un `POST`
responde `303` a `/login` sin ejecutar la acción. `/login` y el CSS son públicos
para poder autenticarse.

Filtros de `GET /`: `?severidad=CRITICAL|HIGH|MEDIUM|LOW`, `?desde=YYYY-MM-DD`
y `?hasta=YYYY-MM-DD`. Se combinan con `AND` y se aplican al veredicto y a la
tabla. Una fecha sin hora cubre el día completo en `TZ`.

La tabla muestra como máximo **100 filas** con `Mostrando N de M`. Cuando hay
más, `Ver más` usa un cursor propio con el ranking de severidad, la fecha y el
`cve_id`: no usa `hasta`, para no omitir CVEs de severidad menor publicadas
después. La frescura sale de `sync_runs` (`Nunca se sincronizó`, última sync
correcta o última fallida). Con `PANEL_SINCE` aparece una fila divisoria de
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
- **Sin ventana por defecto.** `desde` y `hasta` son opcionales; no hay ventana
  de 30 días.
- **Detalle técnico visible.** Hoy `<details>Detalle técnico</details>` se
  muestra siempre; con bind público debería ocultarse (T13).
- **Entradas `scan` de solo lectura.** La ingestión de escaneos alimenta la
  watchlist `exact` por host; no se edita ni se borra desde el panel.
