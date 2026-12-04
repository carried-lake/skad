# Demo: inventario local y CVEs en la TUI

Spike de demo sobre `api-noticias-y-cves`. Descubre los servicios systemd y los
contenedores de la máquina, busca su versión y cruza el resultado contra CVEs.
Con `--fixtures` usa el catálogo JSON curado de Debian (snapshot `2026-12-03`);
sin ese flag y con Trivy 0.77.0 usa detección real del host y de cada imagen.

La demo de respaldo es honesta por diseño: con `--fixtures` la máquina está al
día, así que el resultado esperado es **0 CVEs con parche pendiente** y **831
revisadas**. La detección real muestra lo que Trivy encuentra en la base de
vulnerabilidades del día (incluido el contenedor `compras-mysql8`).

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

`tui` e `inventory` usan `demo/catalog.json` cuando reciben `--fixtures`. Sin
`--fixtures` ejecutan Trivy: `rootfs /` para el host y `image` por contenedor.
La base Postgres queda para `cmd/server`. Cada corrida guarda el escaneo en
SQLite (`~/.local/share/api-noticias-y-cves/scans.db`, o `$XDG_DATA_HOME/...`):
no hace falta Postgres y el binario usa un driver sin CGO.

## Detección real con Trivy

```bash
./scripts/install-trivy.sh          # Trivy 0.77.0, checksum verificado
go run ./cmd/tui inventory          # host + contenedores
go run ./cmd/tui                    # la misma detección en la TUI
```

- La versión está fijada: `0.77.0`, SHA-256
  `c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6`.
  Se rechazan `0.69.4`, `0.69.5` y `0.69.6` (GHSA-69fq-xp46-6x23).
- El host se escanea con `--pkg-types os`; los contenedores incluyen paquetes
  del sistema y de lenguaje.
- La cabecera muestra la fecha de la base de Trivy (`snapshot`). Si no hay red
  pero el caché existe, se reintenta con `--skip-db-update` y se avisa.
- Si Trivy falta o falla, el inventario sigue visible con el catálogo JSON y un
  warning; no se inventa un cero.
- Los JSON reales de referencia están en `demo/trivy-rootfs.json` y
  `demo/trivy-image-mysql8.json`.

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
- Con `--fixtures`, el catálogo contiene CVEs con parche publicado en Debian
  trixie, snapshot `2026-12-03`; la severidad es la de Debian y el estado se
  calculó al generar el snapshot con `dpkg --compare-versions`.
- Sin `--fixtures`, `afectan/revisadas` cuenta los hallazgos que Trivy reportó
  para el producto. La severidad conserva la fuente (Debian, NVD, GHSA) y la
  fecha del snapshot es la de la base de Trivy.
- Los contenedores muestran imagen y tag. Con `--fixtures` no tienen catálogo y
  muestran `—`, nunca `0`; con detección real muestran los hallazgos de su
  imagen (por ejemplo, `compras-mysql8`).
- Cada puerto lleva su ámbito: `todas` (`0.0.0.0`, `::`, `*`), `red` (IP
  concreta no loopback) o `loopback`; en texto se ve como `80 (todas)`.
- En `inventory --json`, `ports` sigue siendo la lista numérica y `listening`
  agrega `{port, scope, addresses}` por puerto.
- La demo con `--fixtures` no hace llamadas de red; la detección real usa o
  actualiza la base de Trivy según haya conexión y caché.

## Verificación

```bash
go test ./... -count=1
go vet ./...
git ls-files -z '*.go' | xargs -0 gofmt -l
```

La TUI y `inventory --json` comparten el mismo inventario y catálogo. El detalle
de las tareas y la evidencia de cada bloque están en
[`TODO-DEMO.md`](TODO-DEMO.md).
