# Demo: inventario local y CVEs en la TUI

Spike de demo sobre `api-noticias-y-cves`. Descubre los servicios systemd y los
contenedores de la máquina, busca su versión y cruza el resultado contra un
catálogo curado de CVEs de Debian (snapshot `2026-12-03`).

La demo es honesta por diseño: la máquina está al día, así que el resultado
esperado es **0 CVEs con parche pendiente** y **831 revisadas**.

## Arranque

```bash
# TUI con el catálogo JSON de fixtures (no necesita base de datos)
go run ./cmd/tui --fixtures

# Igual, pero sin colores
go run ./cmd/tui --fixtures --no-color
NO_COLOR=1 go run ./cmd/tui --fixtures

# Inventario en texto o JSON, para comparar con la TUI
go run ./cmd/tui inventory
go run ./cmd/tui inventory --fixtures --json
```

`tui` e `inventory` usan `demo/catalog.json`; `--fixtures` lo fuerza. La base
Postgres queda para `cmd/server`. Cada corrida guarda el escaneo en SQLite
(`~/.local/share/api-noticias-y-cves/scans.db`, o `$XDG_DATA_HOME/...`): no hace
falta Postgres y el binario usa un driver sin CGO.

## Guion y grabación

- [`GUION.md`](GUION.md) — guion de 90 s con tiempos, teclas y contingencias.
- [`demo-respaldo.mp4`](demo-respaldo.mp4) — grabación real de 61 s en una
  terminal de 120x32, por si falla la demo en vivo.

## Flags

| Flag | Efecto |
| --- | --- |
| `--fixtures` | Fuerza el catálogo JSON y falla si no se puede cargar. |
| `--no-color` | Fuerza el perfil ASCII: elimina color, conserva texto y negritas. |
| `--mapping` | Ruta alternativa para `demo/mapping.json`. |
| `--catalog` | Ruta alternativa para `demo/catalog.json`. |
| `--db` | Archivo SQLite del historial; vacío usa el directorio de datos del usuario. |

`NO_COLOR=1` también desactiva los colores, de acuerdo con la convención de
[no-color.org](https://no-color.org/).

## Teclas

| Tecla | Acción |
| --- | --- |
| `j` / `k`, `↑` / `↓` | Mover en el panel activo. |
| `tab` | Cambiar entre servicios y detalle. |
| `enter` | Abrir el popup de la CVE seleccionada. |
| `esc` | Cerrar popup, volver al panel o limpiar el filtro. |
| `/` | Filtrar por nombre o producto. |
| `a` | Alternar relevantes / todas las unidades. |
| `r` | Volver a descubrir y recargar el catálogo. |
| `?` | Mostrar u ocultar la ayuda. |
| `q` | Salir. |

En el popup, `j`/`k` y `pgup`/`pgdown` desplazan la descripción completa. El
footer reparte las teclas en varias líneas cuando la terminal es angosta, en vez
de truncar atajos.

## Lectura de los números

- `0/261` significa **0 afectan de 261 revisadas** en este catálogo; no
  significa que el servicio sea seguro.
- El catálogo contiene CVEs con parche publicado en Debian trixie, snapshot
  `2026-12-03`.
- La severidad es la urgencia de Debian, no una puntuación CVSS.
- El estado se calculó al generar el snapshot con `dpkg --compare-versions`.
- Los contenedores muestran imagen y tag; si no tienen catálogo, muestran `—`,
  nunca `0`.
- No hay sincronización en vivo ni llamadas de red durante la demo.

## Verificación

```bash
go test ./... -count=1
go vet ./...
gofmt -l .
```

La TUI y `inventory --json` comparten el mismo inventario y catálogo. El detalle
de las tareas y la evidencia de cada bloque están en
[`TODO-DEMO.md`](TODO-DEMO.md).
