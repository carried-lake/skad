# Límites conocidos y problemas comunes

## Límites conocidos

- **Panel con auth en memoria.** Login con `API_KEY`, cookie HttpOnly, CSRF,
  rate limit por IP y headers de seguridad. Las sesiones viven en el proceso:
  reiniciar cierra sesiones y no hay multi-instancia ni roles. Deploy fuera de
  localhost exige TLS y `PANEL_COOKIE_SECURE=true`.
- **Paginación del panel por cursor propio.** No reutiliza el keyset de la API
  porque el orden empieza por severidad; el cursor combina ranking, fecha y
  `cve_id`.
- **Panel sin ventana por defecto.** `desde` y `hasta` son filtros opcionales; no
  aplica una ventana de 30 días. El sync del panel es síncrono con `TryLock`.
- **Ingestión de escaneos acotada.** Persiste escaneos y alimenta la watchlist
  `exact` por host. No porta caches, triage ni outbox a Postgres, no escanea
  máquinas remotas y no permite editar ni borrar entradas `scan` desde el panel.
  El historial de `scans` no se compacta.
- **Sync exclusivo por proceso.** El mutex evita dos syncs en la misma
  instancia, pero no coordina varias instancias contra la misma base.
- **NVD cubre una ventana.** Cada sync pide `CVE_SYNC_DAYS` días; las CVEs
  anteriores se completan con `backfill-cves`, que consulta NVD, completa
  productos CNA y cae a la cadena de fuentes por id respetando el rate limit.
- **Metadatos sin registro base local.** CIRCL, NVD (con key) y EUVD cubren la
  consulta en línea; `cvelistV5` como catálogo de disco todavía no está
  implementado. Sin red y sin caché, severidad/CVSS quedan como no disponibles
  (nunca se inventan). Las CVEs sin severidad (`sin dato`) que estén en KEV o
  tengan EPSS se priorizan dentro del límite de metadatos para completarse y
  registrar su procedencia; si ninguna fuente responde, conservan `sin dato`.
- **Demo aislada de archivos reales.** Con `--fixtures` o `--demo`, la revisión
  de exposición no lee `authorized_keys`, `lastlog`, `lastlog2` ni `wtmp` del
  host y no emite avisos de permisos del host real; solo usa los hallazgos de
  exposición derivados del inventario de fixtures.
- **GET públicos.** No hay rate limit ni auth para lectura; si se expone fuera
  de loopback, conviene poner un reverse proxy.
- **La detección nativa cuenta hallazgos.** `afectan/revisadas` cuenta las CVEs
  que la fuente reportó para el producto, no todos los paquetes auditados. OSV
  cubre Debian/Ubuntu; Arch usa su tracker; en contenedores solo se soportan
  familias con fuente nativa (RPM/Oracle Linux queda en `—`).
- **Prioridad solo admite CVEs `afecta`.** Una CVE `no_afecta` no aparece en
  Prioridad ni en `priority` de `inventory --json`; el detalle y el popup
  muestran su estado real del catálogo. Solución no recomienda bajar de versión:
  si la versión instalada es igual o posterior a la corregida, informa que ya
  cubre el hallazgo.
- **Relevantes incluye hallazgos priorizados.** En Inventario, la lista de
  relevantes muestra los servicios mapeados y aquellos con al menos un hallazgo
  en Prioridad (por nombre, producto, etiqueta o puerto escuchado); `a` sigue
  mostrando todas las unidades no internas.
- **Exposición local, no alcance desde internet.** `todas` significa que el
  socket escucha en `0.0.0.0`, `::` o `*`; no prueba que sea alcanzable desde
  fuera (firewall, NAT o IP pública). La revisión de SSH sin uso depende de
  permisos y de que exista `lastlog`, `lastlog2` o `wtmp`; si no, queda
  incompleta con un aviso.
- **Deploy Linux documentado.** El servidor se opera con la unit systemd,
  proxy HTTPS de referencia, backup/restore y `/metrics` descritos en
  [despliegue.md](despliegue.md); Dockerfile y orquestación de contenedores
  quedan fuera de alcance.
- **Push best-effort y tokens por CLI.** `inventory --push` y `watch` envían
  el escaneo con `authorization: Bearer <token-agente>`; no hay cola de
  reintentos programados ni historial completo en el servidor: el siguiente
  ciclo de `watch` reintenta. Los tokens se emiten/revocan solo por CLI
  (`skad-server agent-token`), no desde el panel ni por HTTP. `SKAD_SERVER_URL`
  vacía desactiva el push automático; `SKAD_API_KEY` no debe quedar vacía si la
  URL está definida y `SKAD_HOST`/`--host` es obligatorio en modo push.
- **Unicidad de etiqueta solo activa.** Las bajas y reemplazos de watchlist son
  lógicos (`deleted_at`); no hay purga automática de filas borradas y una
  etiqueta puede reutilizarse entre filas activas.
- **Una sola `API_KEY` administrativa.** Es el Bearer de la API y la contraseña
  del panel; rotarla invalida ambas credenciales. Los tokens de agente solo
  autorizan `POST /api/scans` para su host.
- **Detalle de error del panel (T13).** El `<details>Detalle técnico</details>`
  se muestra solo con `SERVER_BIND` loopback; con bind vacío o público el HTML
  omite el error crudo y queda registrado en el log del servidor.
- **Schedulers con primer tick diferido.** No sincronizan al arrancar; usá el
  endpoint manual si necesitás datos de inmediato.

## Problemas comunes

| Síntoma | Causa / solución |
| --- | --- |
| `invalid go version '1.26.0'` | El `go` instalado es viejo (a veces `gccgo`). Instalá Go 1.26+. |
| `config: ... inválido` al arrancar | Revisá la variable que nombra el error. `SERVER_PORT` debe ser 1–65535, `HN_MAX_ITEMS`/`HN_WORKERS`/`CVE_SYNC_DAYS` mayores que 0, `HN_RPS` un número positivo y los intervalos duraciones de Go (`1h`, `30m`). Vaciar `SYNC_INTERVAL` o `CVE_SYNC_INTERVAL` desactiva ese scheduler. |
| `config: CIRCL_BASE_URL debe ser una URL absoluta http o https` | Corregí `CIRCL_BASE_URL`, `CNA_BASE_URL` o `EUVD_BASE_URL`; no se aceptan rutas relativas. |
| `config: CVE_SOURCE_TIMEOUT debe estar entre 1s y 120s` | Usá una duración como `20s`; el máximo es 120 s. |
| `config: CVE_SOURCE_ORDER contiene una fuente desconocida` | Usá solo `circl`, `nvd` y `euvd`, sin duplicados. |
| `PANEL_ENABLED=true exige API_KEY no vacía` | Definí `API_KEY` (por ejemplo `openssl rand -hex 32`) o dejá `PANEL_ENABLED=false`. |
| `429 Demasiados intentos de login` | Esperá el `Retry-After` (hasta 60 s); el límite es 5 intentos por minuto por IP. |
| `403 CSRF inválido` | Recargá el formulario; el token está ligado a la sesión y no sobrevive a un reinicio. |
| `config: PANEL_COOKIE_SECURE debe ser true o false` | Usá un booleano estricto; vacío usa `false`. |
| `Error conectando a Supabase` | `DATABASE_URL` incorrecta, base caída o pooler mal elegido. Probá la conexión directa. |
| `permission denied to create extension "pgcrypto"` | El usuario no puede ejecutar `CREATE EXTENSION`. Usá un rol con permisos o instalá la extensión antes. |
| `503 Servicio no disponible: API_KEY no configurada` | Falta `API_KEY` en `.env` o en el entorno del proceso. |
| `/health` responde `503 {"status":"unavailable"}` | La API está viva pero el `pool.Ping` contra Postgres falló: revisá `DATABASE_URL`, que la base esté arriba y la red. |
| `401 No autorizado` | El header debe ser exactamente `Authorization: Bearer <API_KEY>`. |
| `409 Ya hay una sincronización ... en curso` | Esperá a que termine el sync actual; el scheduler y los `POST` comparten el lock. |
| `--min-severity: valor inválido` | Usá `critica`, `alta`, `media`, `baja` o `todas`; el mensaje también lo indica. `--min-severity` gana sobre `TUI_MIN_SEVERITY`. |
| `413 Cuerpo de la petición demasiado grande` | El body supera 1 MiB (8 MiB en `/api/scans`). Mandá solo los campos del registro. |
| `detección nativa no disponible` | Revisá la red y el caché local. En Debian/Ubuntu la fuente es OSV; en Arch, `security.archlinux.org`. Sin caché, los conteos quedan en `—`; usá `--fixtures` o `--catalog` para la demo. |
| El inventario marca `fuente circl/euvd/nvd no disponible` | La cadena no obtuvo metadatos y no hay caché vigente. Revisá la red o `CVE_SOURCE_ORDER`; el inventario conserva servicios y CVEs detectadas. |
| `degradado: true` en `POST /api/cves/sync` | NVD falló o se usó el listado de CIRCL; mirá `avisos` y `fuentes` en la respuesta. |
| El panel no aparece en `/` | Con `PANEL_ENABLED=false` es correcto. Con el panel activo, sin sesión `/` redirige a `/login`; entrá con la `API_KEY`. |
