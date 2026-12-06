# Guion de la demo (90 s)

Objetivo: mostrar en 90 segundos que la TUI descubre los servicios reales de la
máquina, los cruza con un catálogo de CVEs de Debian y explica por qué el
resultado es **0 afectan de 831 revisadas**. La pantalla principal ya está
priorizada: **Actuar ahora** y **Revisar después**, con el inventario por
servicio en la tecla `v`. El detalle también incluye las revisiones de
exposición del host (Telnet, SSH sin uso y servicios en todas las interfaces).

La demo es honesta: la máquina está al día. No hay un contenedor vulnerable
artificial ni se descargan CVEs en vivo.

## Antes de empezar (fuera de cámara)

1. Terminal de 120x32, tema oscuro y fuente monoespaciada.
2. Postgres de la demo parado. La TUI debe arrancar con `--fixtures`.
3. Compilar el binario para no perder segundos en el arranque:

   ```bash
   go build -o /tmp/opencode/inventario-demo ./cmd/tui
   ```

4. Comprobar los números una vez:

   ```bash
   env -u DATABASE_URL /tmp/opencode/inventario-demo inventory --fixtures --json \
     | jq '{snapshot, totals, priority: .priority.min_severity, hidden}'
   ```

   Debe salir `snapshot=2026-12-03`, `reviewed=831`, `affecting=0` y
   `priority="ALTA"`. Los totales `services`/`all` dependen de las unidades del
   host: en la grabación son `16` y `39`, pero pueden cambiar sin que la demo
   esté rota. `hidden` resume los hallazgos que el nivel ALTA deja fuera.

5. Cerrar notificaciones y comprobar que el contenedor `compras-mysql8` sigue
   arriba (`podman ps`). Es el ejemplo de servicio sin catálogo.

## Storyboard

Los tiempos son orientativos; la grabación de respaldo dura 61 s.

| Tiempo | Acción | Qué decir |
| --- | --- | --- |
| 0:00–0:06 | Arrancar `tui --fixtures` | “Esto es un inventario local: no hay nube ni agente instalado.” |
| 0:06–0:14 | Pantalla **Actuar ahora / Revisar después** | “La pantalla responde primero qué hacer: con severidad ALTA no hay urgencias, y la línea de ocultos dice cuántos hallazgos quedan debajo del umbral.” |
| 0:14–0:20 | `v`, `/apache2` + `enter`, `tab` | “`v` vuelve al inventario por servicio. Descubre systemd y contenedores y cruza cada uno contra 831 CVEs de Debian trixie, snapshot del 3 de diciembre.” |
| 0:20–0:29 | `enter` en la primera CVE | “`0/261` significa cero que afectan de 261 revisadas; no significa que sea seguro. El popup explica la CVE, la versión que la corrige y la opinión de cada fuente.” |
| 0:29–0:34 | `esc` ×3, `a`, `/mysql` | “La vista ‘todas’ incluye todas las unidades, también las que no están en el catálogo curado.” |
| 0:34–0:41 | Detalle del contenedor | “El contenedor de MySQL muestra imagen, tag y `—`: no tiene catálogo, así que no inventamos un cero.” |
| 0:41–0:47 | `?` y `esc` | “La ayuda recuerda las teclas, la rotación de severidad con `s` y la lectura correcta de los números.” |
| 0:47–0:49 | `q` | “Salgo de la TUI.” |
| 0:49–1:01 | `inventory --json` + `jq` | “El mismo inventario en JSON: totales, 0 afectan, 831 revisadas, los hallazgos de exposición, la prioridad y los ocultos.” |

## Secuencia exacta de teclas

```text
# 1. Arranque en la pantalla priorizada
env -u DATABASE_URL /tmp/opencode/inventario-demo tui --fixtures

# 2. Inventario por servicio y Apache
v
/apache2 <enter>
<tab>
j j

# 3. Detalle de una CVE
<enter>
j j
<esc>          # cierra el popup

# 4. Todas las unidades y el contenedor
<esc>          # vuelve del detalle a la lista
<esc>          # limpia el filtro /apache2
a              # relevantes -> todas (39)
/mysql <enter>

# 5. Ayuda y salida
?
<esc>
q
```

En cualquier momento `s` rota la severidad mínima y `n` abre las novedades del
diff. Con `--fixtures` la pantalla priorizada suele no tener urgencias; la línea
de ocultos explica cuántos hallazgos quedan bajo el umbral.

## Cierre en JSON

```bash
env -u DATABASE_URL /tmp/opencode/inventario-demo inventory --fixtures --json \
  | jq '{snapshot, totals}'

env -u DATABASE_URL /tmp/opencode/inventario-demo inventory --fixtures --json \
  | jq -r '.services[]
      | select(.name == "apache2" or .name == "compras-mysql8")
      | [.name, .kind, .version, .cves, .reviewed] | @tsv'
```

Salida esperada:

```text
apache2         systemd    2.4.71-1~deb13u1    0    261
compras-mysql8  container  8.0.31              0    0
```

En la TUI, el contenedor se presenta con `—` porque no hay catálogo para
`mysql`; el JSON conserva `0/0` para que el contrato sea estable.

```bash
env -u DATABASE_URL /tmp/opencode/inventario-demo inventory --fixtures --json \
  | jq '{snapshot, totals, priority: .priority.min_severity, hidden}'
```

La respuesta JSON también incluye los hallazgos de exposición y su prioridad:

```bash
env -u DATABASE_URL /tmp/opencode/inventario-demo inventory --fixtures --json \
  | jq '.findings[] | {severity, kind, service, evidence, source, priority}'
```

## Sin base de datos

La TUI no abre Postgres: usa `demo/catalog.json`. La vista de inventario
conserva los totales del host (en la grabación, `16/39 relevantes · 0 afectan ·
831 revisadas`), la línea de snapshot termina en `(fixtures)` y aparece un banner
de una línea:

```text
⚠ catálogo JSON (fixtures) · sin base de datos
```

Si el catálogo no se puede leer, la TUI muestra el aviso y no se queda en
blanco.

## Detección nativa (opcional)

La grabación usa `--fixtures`, pero el binario detecta sin binarios externos
cuando se omite ese flag. Para mostrarlo en vivo:

```bash
go run ./cmd/tui inventory
go run ./cmd/tui
```

La cabecera muestra la fecha de la fuente usada: OSV en Debian/Ubuntu, el
tracker de Arch en Arch y MSRC en Windows. Sin red se usa el caché local y se
avisa; si no hay caché, los conteos quedan en `—`. Los contenedores
RPM/Oracle Linux, como `compras-mysql8` con `mysql:8`, muestran `—` hasta que se
agregue una fuente RPM; no se inventa un cero.

## Exposición del host (opcional)

En el detalle de cualquier servicio, la sección **Exposición (N)** aparece antes
de las CVEs. Para mostrarla en 10 segundos:

1. Seleccionar Apache (`/apache2`, `tab`).
2. Bajar hasta la sección y leer en voz alta un hallazgo, por ejemplo
   `MEDIA Escucha en todas · apache2 · ss: *:80 (todas)` o, si existe,
   `MEDIA SSH sin uso · host · lastlog · authorized_keys /home/<usuario>/...`.
3. Aclarar que `todas` es una señal local, no una prueba de acceso desde
   internet.

Los hallazgos de SSH son del host y aparecen en cualquier detalle. Si la corrida
no tiene permisos para leer `/root/.ssh/authorized_keys` o no encuentra
`lastlog`, `lastlog2` ni `wtmp`, la TUI muestra un aviso de revisión incompleta:
es el comportamiento esperado, no un fallo de la demo.

## Si falla algo

- **No arranca la TUI**: comprobar que se ejecuta desde la raíz del repo, donde
  viven `demo/mapping.json` y `demo/catalog.json`.
- **Salen menos contenedores**: el ejemplo de MySQL depende de que
  `compras-mysql8` esté arriba; si no, usar cualquier unidad sin mapeo (`—`).
- **La terminal es más chica**: la TUI avisa y el footer se reparte en dos
  líneas; no se cortan atajos. Para la demo, 120x32 es el tamaño cómodo.
- **Se cortó la demo**: está la grabación de respaldo
  [`demo-respaldo.mp4`](demo-respaldo.mp4).

## Límites que hay que decir en voz alta

- `0/261` es “0 afectan de 261 revisadas en este catálogo”, no “seguro”.
- El catálogo son CVEs con parche en Debian trixie, snapshot 2026-12-03.
- La severidad es la urgencia de Debian, no una puntuación CVSS.
- El estado se calculó al generar el snapshot con `dpkg --compare-versions`.
- Los contenedores muestran imagen y tag; sin catálogo, `—`.
- Los puertos muestran su ámbito: `80 (todas)`, `631 (loopback)`.
- `todas` es una señal de exposición local, no una prueba de alcance desde
  internet.
- Si SSH no puede leer `authorized_keys` o no hay fuente de últimos accesos, la
  revisión queda incompleta y con aviso; no se inventan usuarios inactivos.
- No hay sincronización en vivo ni llamadas de red durante la demo.
