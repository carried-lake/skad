# Tutorial: del primer `skad` a la primera vigilancia

Recorrido guiado en siete pasos para usar `skad`: ver la TUI con datos
fijos, leer el inventario real, clasificar un hallazgo y dejar una corrida de
vigilancia funcionando. Cada paso indica el comando, qué mirar y qué queda
aprendido.

Esto no reemplaza la referencia de flags ni las explicaciones del
[`README.md`](../README.md#instalación); solo muestra el orden en que conviene
usarlos.

Requisitos: Go 1.26 o superior y el repo clonado para instalar o ejecutar desde
el código. El escáner no necesita Postgres; solo `skad-server` lo requiere.

## Paso 0: instalar `skad`

```bash
./scripts/install
skad --version
skad --help
```

`./scripts/install` compila `skad` y `skad-server` y los copia a `~/.local/bin`
(o a `SKAD_BIN_DIR`, o al directorio que pases como argumento). Avisa si el
destino no está en `PATH` y se niega a pisar un binario existente sin `--force`.

Si preferís no instalar nada, `./scripts/run` ejecuta la TUI desde el código con
`go run` y acepta los mismos subcomandos (`./scripts/run --demo`,
`./scripts/run inventory --fixtures`). No se enlaza en el `PATH` con el nombre
`skad`, así que nunca hay dos programas homónimos.

## Paso 1: la pantalla que no depende de tu máquina

```bash
skad --demo
```

Es la TUI con el host sintético de `demo/` (`snapshot=2026-12-03`) y sin red, sin
Postgres y sin permisos especiales. Esperá cuatro servicios, `0/261` en
`apache2` y `—` en `ssh`. La demo lee `demo/`, así que ejecutala desde el repo
(o copiá esa carpeta junto al binario); fuera del repo el resto de los comandos
sigue funcionando con el mapping embebido.

Teclas que vas a usar:

| Tecla | Acción |
| --- | --- |
| `j` / `k` o flechas | moverte en el panel activo |
| `tab` | cambiar entre lista y detalle |
| `enter` | abrir el popup de la CVE |
| `/` | filtrar por nombre o producto |
| `a` | alternar relevantes / todas |
| `s` | rotar severidad mínima |
| `v` | alternar prioridad / inventario por servicio |
| `n` | ver novedades del último diff |
| `r` | volver a descubrir |
| `?` | ayuda |
| `q` | salir |

Recordá la leyenda de la propia ayuda: `0/N` significa «0 afectan de N
revisadas en este catálogo», no «servicio seguro».

**Aprendido:** `--demo` es la única forma de pedir la demo Debian; ya no hace
falta preparar nada en el `PATH`.

## Paso 2: la TUI contra tu máquina

```bash
skad
```

Sin argumentos equivale a `skad --run`. Detecta la familia y usa `dpkg` en
Debian/Ubuntu o `pacman` en Arch y derivadas. Si el backend falla, la TUI sigue
con systemd, puertos y contenedores, y deja las versiones vacías con un aviso:
no cae a la demo por su cuenta.

Si querés otra familia sobre los mismos fixtures, el flag existe:

```bash
skad --run --distro=windows --fixtures
```

**Aprendido:** `--run` muestra tu host; `--demo` muestra el host de mentira.
Nunca se mezclan.

## Paso 3: el mismo inventario, legible por máquina

```bash
skad --inventory --fixtures
```

La salida de texto trae la tabla de servicios, las revisiones de exposición y la
lista priorizada en `ACTUAR AHORA` / `REVISAR DESPUÉS`. Para guardarla o
procesarla:

```bash
skad --inventory --fixtures --json > /tmp/opencode/inventario.json
jq '{totals, hidden, findings: (.findings | length)}' /tmp/opencode/inventario.json
```

El JSON trae `services`, `findings`, `priority.actuar`, `priority.revisar`,
`hidden`, `changes` y `sources`. Los conteos dependen de tu host; en fixtures los
totales son `reviewed=576` y `affecting=0`.

**Aprendido:** `--inventory --json` es el contrato estable para scripts; la TUI
es la misma información presentada.

## Paso 4: obtener la clave de un hallazgo

El triage y la vigilancia identifican cada hallazgo por una clave con forma
`cve:<CVE>:<producto>` o `exposure:<tipo>:<puerto>`. La sacás del JSON:

```bash
skad --inventory --fixtures --json \
  | jq -r '.priority.actuar[], .priority.revisar[] | [.key, .severity] | @tsv' \
  | head -5
```

Salida esperada (recortada):

```
exposure:telnet:tcp/23	alta
cve:CVE-2002-2196:samba	ALTA
cve:CVE-2007-2446:samba	ALTA
```

Para ver también lo que la severidad mínima oculta, agregá `--min-severity
todas`.

**Aprendido:** la clave no se inventa; siempre sale del inventario.

## Paso 5: clasificar el hallazgo

Un estado de triage evita que el mismo hallazgo aparezca en cada resumen. Los
estados válidos son `nuevo`, `en_revision`, `mitigado` y `riesgo_aceptado`.

```bash
skad --triage --set cve:CVE-2021-41773:apache2 --state en_revision \
  --note "revisando con el equipo"
skad --triage
skad --triage --json
```

Salida esperada:

```
CLAVE                       ESTADO       NOTA                     ACTUALIZADO
cve:CVE-2021-41773:apache2  EN REVISIÓN  revisando con el equipo  2026-12-07T12:07:49Z
```

`mitigado` y `riesgo_aceptado` silencian el hallazgo en la vigilancia; `nuevo` y
`en_revision` lo siguen contando. El estado vive en el mismo SQLite que el
historial (`~/.local/share/api-noticias-y-cves/scans.db`, o `$XDG_DATA_HOME/...`),
así que `--db` sirve para aislar una prueba:

```bash
skad --triage --db /tmp/opencode/prueba.db --set exposure:telnet:tcp/23 \
  --state riesgo_aceptado --note "telnet cerrado en el firewall"
```

**Aprendido:** el triage es una nota persistente por clave, no una edición del
inventario.

## Paso 6: una corrida de vigilancia

`watch` no arranca sin un canal de entrega: webhook o syslog. Para probar sin
SIEM, escuchá un syslog local en otra terminal:

```bash
python3 -c "
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(('127.0.0.1', 5514))
while True:
    print(s.recvfrom(65535)[0].decode())
"
```

Y en la primera terminal:

```bash
skad --watch --once --fixtures --syslog udp://127.0.0.1:5514 \
  --db /tmp/opencode/vigilancia.db --log /tmp/opencode/watch.log
tail -1 /tmp/opencode/watch.log
```

La terminal del emisor no imprime nada: el resultado queda en el log como una
línea JSON con `"resumen":true` y los contadores `alertas`, `encolados`,
`entregados` y `silenciados`. El receptor del syslog muestra el evento
`scanner.event/v1`.

Repetí el mismo comando con la misma `--db` y compará las dos líneas del log: el
resumen ya enviado no se reenvía, así que `entregados` baja a `0` aunque
`encolados` siga en `1`. `alertas` cuenta hallazgos nuevos que matchean la
watchlist, y en fixtures sin cambios se mantiene en `0`.

**Aprendido:** `--once` hace un ciclo y sale; sin `--once` la vigilancia se
repite cada `--interval` hasta `Ctrl+C`.

## Paso 7: cerrar el servidor (opcional)

```bash
export DATABASE_URL='postgres://usuario:clave@127.0.0.1:5432/api?sslmode=disable'
skad-server
```

Es la API con panel; necesita Postgres y `API_KEY` si el panel está habilitado.
Si no vas a usar el servidor, este paso no hace falta para el escáner.

## Limpiar lo que dejó la prueba

```bash
rm -f /tmp/opencode/inventario.json /tmp/opencode/vigilancia.db \
  /tmp/opencode/watch.log /tmp/opencode/prueba.db
```

El historial real queda en `~/.local/share/api-noticias-y-cves/scans.db`; borralo
solo si querés perder el diff y el triage.

## Problemas comunes

| Síntoma | Causa y salida |
| --- | --- |
| `comando desconocido: bogus` | El comando no existe; imprime la ayuda y sale con código 2 |
| `install: … ya existe; usá --force` | Hay otro `skad` en el destino; agregá `--force` o instalá en otro directorio |
| `config: watch necesita WATCH_WEBHOOK_URL o WATCH_SYSLOG_ADDR` | Falta `--webhook` o `--syslog` |
| `invalid go version '1.26.0'` | Hay un `go` viejo en el `PATH` (a veces `gccgo`) |
| La TUI no dibuja nada en CI | No hay TTY; usá `skad --inventory --json` |
| `aviso: SSH: no se pudo leer /root/.ssh/authorized_keys` | Corré como el usuario dueño o aceptá la revisión incompleta |
| `exit status 1` después de un error de `skad` | el mensaje real está en la línea anterior; `./scripts/run` además propaga el código de `go run` |

## Siguiente lectura

- [`docs/demo/GUION.md`](demo/GUION.md): la demo de 90 segundos.
- [`docs/wazuh.md`](wazuh.md): qué recibe el SIEM y con qué esquema.
- [`README.md`](../README.md#lanzador-skad): referencia de flags y límites.
