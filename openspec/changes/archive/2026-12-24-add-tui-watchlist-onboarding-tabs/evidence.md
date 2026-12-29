# Evidencia manual (tarea 6.3)

Fecha: 2026-12-09

## `--no-survey`

Comando, con una pseudo-terminal para que Bubble Tea arranque:

```bash
( sleep 6; printf 'q' ) | timeout 30 script -qec \
  "go run ./cmd/tui --fixtures --no-color --no-survey" \
  /tmp/opencode/tui-nosurvey.log
```

Resultado: la TUI arrancó sin encuesta y la barra mostró `Prioridad`,
`Inventario`, `Cambios`, `Tecnologías` y `Agente (en trabajo)`. El log no
contiene `ENCUESTA`.

## Encuesta, alta y pestañas

Comando, enviando `i`, `php`, `tab`, `php8`, `enter`, `esc`, `4`, `5` y `q`:

```bash
( sleep 6; printf 'i'; sleep 0.4; printf 'php'; sleep 0.4; printf '\t'; \
  sleep 0.4; printf 'php8'; sleep 0.4; printf '\r'; sleep 0.8; \
  printf '\x1b'; sleep 0.8; printf '4'; sleep 1.2; printf '5'; sleep 1.2; \
  printf 'q' ) | timeout 35 script -qec \
  "go run ./cmd/tui --fixtures --no-color" /tmp/opencode/tui-survey.log
```

Resultado observado en el log:

- `ENCUESTA DE INICIO` con las listas `Detectadas` y `Seguidas`.
- El alta dejó `php · php8` en la watchlist local.
- `4` mostró `TECNOLOGÍAS (1)` con el ítem `php` y una CVE asociada.
- `5` mostró el cuerpo `AGENTE` con la leyenda `en trabajo`.

El ítem `php` agregado durante la prueba se borró al terminar para no dejar
datos de prueba en la base local.

## Envío y omisión con pantalla de resultado

Prueba con el binario instalado y una pseudo-terminal.

Omitir con `q`, continuar con `enter` y salir:

```bash
( sleep 4; printf 'q'; sleep 1.2; printf '\r'; sleep 1; printf 'q' ) | \
  timeout 30 script -qec "skad --fixtures --no-color" /tmp/opencode/skad-omit-result.log
```

El log contiene "Encuesta omitida", "Se ha omitido la encuesta" y "default
encontrados". La watchlist local no cambia.

Enviar un alta de prueba con `g`:

```bash
( sleep 4; printf 'i'; sleep 0.3; printf 'zz-test-send2'; sleep 0.3; \
  printf '\r'; sleep 0.5; printf 'g'; sleep 1.5; printf '\r'; sleep 1.2; \
  printf 'q' ) | timeout 35 script -qec \
  "skad --fixtures --no-color" /tmp/opencode/skad-send2-result.log
```

El log contiene "Datos enviados", "han actualizado la base de datos" y
"1 altas"; la base local pasa a 4 ítems y la pestaña Tecnologías los muestra.
El ítem `zz-test-send2` se borró al terminar.
