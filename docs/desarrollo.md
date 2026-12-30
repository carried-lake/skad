# Desarrollo

## Comandos

```bash
./scripts/run --demo         # TUI con fixtures, igual que skad --demo
./scripts/run inventory --fixtures --json
go run ./cmd/server          # API + schedulers
go run ./cmd/server backfill-cves --limit 100
```

`./scripts/run` no se enlaza en el `PATH`; ejecuta desde el código con `go run`.

## Flujo de cambios

### Clasificación

- Negocio: reglas, dominio, contratos o persistencia.
- Negocio: auth, seguridad, estados o varios paquetes.
- Negocio: supera aproximadamente diez archivos.
- Técnico: CI, build, docs, estilos o refactor.
- En duda, tratar como negocio.
- Cargar skill local `cambio-negocio`.

### Fases SDD

1. Specify: `proposal.md` y `spec.md`.
2. Design: `design.md` con dominio y alternativas.
3. Plan: `tasks.md` pequeñas y verificables.
4. Implement: código según spec y tareas.
5. Verify: tests, diff y criterios.
6. Archive: consolidar specs permanentes.

### Reglas

- DDD: dominio con lenguaje ubicuo.
- Dominio sin detalles de HTTP o SQL.
- BDD: cada escenario tiene test.
- TDD: rojo, verde y refactor.
- Cada tarea indica test y comando.
- Sin evidencia, no marcar tarea.
- Un change OpenSpec equivale a un MR.

```go
type Estado string

const (
	Nuevo          Estado = "nuevo"
	Mitigado       Estado = "mitigado"
	RiesgoAceptado Estado = "riesgo_aceptado"
)

func (h Hallazgo) Activo() bool {
	return h.Estado != Mitigado && h.Estado != RiesgoAceptado
}
```

## Tests y checks

No hace falta base de datos: los handlers usan `pgxmock` y clientes falsos.

```bash
go test ./...
go test ./... -race
go vet ./...
git ls-files -z '*.go' | xargs -0 gofmt -l   # no debe imprimir nada
go build ./cmd/tui ./cmd/server
```

### Integración opcional con Postgres

Los tests de integración validan el SQL real del upsert, del backfill, de la
paginación del panel, de las migraciones (incluidas `000007_cve_sources` y
`000014_triage_history`), de la ingesta de escaneos y sus lecturas. Se saltan
si `TEST_DATABASE_URL` no está definida; con `REQUIRE_INTEGRATION=1` fallan de
forma explícita para no
confundir una base ausente con una suite verde. Apuntala a una base descartable
con las migraciones aplicadas:

```bash
TEST_DATABASE_URL='postgresql://postgres:postgres@127.0.0.1:5432/cvetest?sslmode=disable' \
  REQUIRE_INTEGRATION=1 go test -p 1 -tags integration ./... -v
```

Usá `-p 1`: los paquetes comparten el esquema `public` y algunos tests aíslan
tablas completas, así que correrlos en paralelo puede pisar datos de otro
paquete.

### CI

`.gitlab-ci.yml` corre en merge requests y en la rama por defecto con la imagen
`golang:1.26`. Cachea `.go/pkg/mod` y ejecuta, en orden:

```bash
go test ./... -count=1
go vet ./...
git ls-files -z '*.go' | xargs -0 gofmt -l   # el job falla si imprime archivos
go build ./cmd/tui ./cmd/server
CGO_ENABLED=0 go build -o /tmp/tui-static ./cmd/tui
go list -deps ./cmd/tui | grep 'jackc/pgx'   # el job falla si aparece
```

El job se llama `checks`. Un archivo sin `gofmt` hace fallar el pipeline, y
`cmd/tui` no debe depender de `pgx`.

El job `integration-postgres` corre en la misma etapa y reglas (merge requests y
rama por defecto). Aprovisiona un servicio `postgres:16` descartable, espera que
esté disponible, aplica `migrations/0*.up.sql`, exporta `TEST_DATABASE_URL` y
`REQUIRE_INTEGRATION=1`, y ejecuta:

```bash
go test -p 1 -tags integration -count=1 \
  ./internal/watchlist/postgres ./internal/ingest/postgres ./internal/handlers
```

Si la base no está disponible o algún test de integración se omite, el job
falla.

### Preflight de aliases duplicados

Antes de desplegar la política global de nombres activos, ejecutá esta consulta
de preflight en PostgreSQL y resolvé manualmente los conflictos:

```sql
SELECT 'alias_duplicado' AS conflicto, a.alias AS nombre,
       string_agg(DISTINCT i.label, ', ' ORDER BY i.label) AS etiquetas
FROM watchlist_aliases a
JOIN watchlist_items i ON i.id = a.watchlist_item_id
WHERE i.deleted_at IS NULL
GROUP BY a.alias
HAVING count(DISTINCT a.watchlist_item_id) > 1
UNION ALL
SELECT 'alias_igual_a_etiqueta', a.alias, i.label || ' / ' || l.label
FROM watchlist_aliases a
JOIN watchlist_items i ON i.id = a.watchlist_item_id AND i.deleted_at IS NULL
JOIN watchlist_items l ON l.deleted_at IS NULL
  AND l.label = a.alias AND l.id <> i.id;
```

Detecta aliases repetidos entre ítems activos y aliases que coinciden con la
etiqueta de otro ítem activo. Las filas con `deleted_at` no participan. Corregí
cada conflicto renombrando el alias o dando de baja el ítem; no hay migración
destructiva.

## Logs

- La API escribe JSON a **stdout** y a `LOG_DIR/app-YYYY-MM-DD.log`.
- La TUI escribe a `LOG_DIR/tui.log`.
- No romper la interfaz de terminal.
- `skad watch` escribe a `logs/watch.log`.
- `--log` cambia el archivo de salida.
- No mezclar ciclos con salida estándar.
- Registrar request: método, ruta, status y duración.

## Estructura

```
cmd/server/                 API, schedulers, rutas y backfill-cves
cmd/tui/                    TUI e inventario local
internal/config/            carga y defaults de variables de entorno
internal/handlers/          endpoints HTTP, auth, paginación, syncs
internal/hackernews/        cliente de Hacker News con rate limit
internal/nvd/               cliente de NVD y mapeo de CVEs
internal/cvesources/        cadena de metadatos: CVE 5.x, CIRCL, EUVD, NVD y caché
internal/cvecontext/        contexto externo por CVE: HN y referencias NVD con caché local
internal/models/            modelos JSON/DB
internal/supabase/          pool de pgx
internal/log/               slog JSON con rotación diaria
internal/inventory/         orquestación del inventario local (demo)
internal/history/           diff de escaneos: nuevo, resuelto y cambiado (demo)
internal/store/             contrato de persistencia (escaneos, cachés, triage y outbox)
internal/store/sqlite/      implementación SQLite sin CGO del historial local
internal/triage/            estados de triage de un hallazgo (demo)
internal/watch/             ciclo de vigilancia: plan, resumen y outbox (demo)
internal/alert/             contrato de evento y canales webhook/syslog (demo)
internal/discovery/         descubrimiento de servicios y ámbito de puertos (demo)
internal/detect/            detección nativa: OSV, tracker de Arch y caché local (demo)
internal/enrich/            KEV y EPSS con caché local (demo)
internal/news/              alertas del CSIRT y cruce por CVE (demo)
internal/exposure/          Telnet, SSH sin uso y servicios expuestos (demo)
internal/catalog/           catálogo JSON de CVEs (demo)
internal/tui/               interfaz de terminal (demo)
migrations/                 esquema sqlx (up/down)
deploy/systemd/             unidad de ejemplo para `skad watch`
scripts/                    run (go run en desarrollo) e install (compila e instala)
docs/                       guías, demo, Wazuh y revisiones
```

## Demo local

`skad` es el binario instalado; en desarrollo, `./scripts/run` ejecuta el mismo
código con `go run`. Uso con el binario instalado:

```bash
skad --run                 # TUI con el backend nativo (dpkg o pacman)
skad --demo                # TUI con el host Debian de fixtures
skad --inventory --json    # inventario JSON
skad --watch --once        # una corrida de vigilancia (requiere webhook/syslog)
skad --triage --json       # estados de triage
skad --version             # versión inyectada en el build (dev sin tag)
```

`skad --run` detecta la familia y usa el backend nativo: `dpkg` en Debian,
`pacman` en Arch/CachyOS y derivadas. No hay fallback automático a la demo: si
el backend falla, la TUI sigue con systemd, puertos y contenedores, muestra un
aviso y deja las versiones vacías. `skad --demo` es la única forma de pedir el
host sintético y solo agrega `--fixtures`.

Con `--fixtures` no necesita base de datos ni red, y el resultado es idéntico
en Arch, Debian o macOS:

```bash
skad --fixtures
skad inventory --fixtures
```

La demo descubre servicios `systemd` y contenedores, los cruza contra
`demo/catalog.json` y muestra cuántas CVEs revisadas los afectan. Cada servicio
lleva `ports` (números) y `listening` (puerto, ámbito y direcciones), para
distinguir `80 (todas)` de `631 (loopback)`. Detalle, teclas y guion en
[demo/README.md](demo/README.md).

## Pestañas, watchlist y encuesta

La TUI tiene cinco pestañas: Prioridad, Inventario, Cambios, Tecnologías y
Agente. Las teclas `1`–`5` las seleccionan; `v` y `n` siguen funcionando como
alias de Inventario y Cambios. La pestaña Agente está marcada `en trabajo` y
solo muestra un placeholder, sin acciones ni datos simulados.

Tecnologías (`4`) lista la watchlist local guardada en SQLite, cruza cada
etiqueta o alias con el catálogo y muestra las CVEs que la afectan. Distingue
"producto fuera de catálogo" (ausente del snapshot) de "0 CVEs". `enter` abre el
detalle de la CVE y `e` reabre la encuesta.

Al arrancar, la TUI muestra una encuesta con las tecnologías detectadas en el
host y la watchlist actual. Permite añadir una etiqueta con aliases y borrar un
ítem en un borrador. `alt+e` o `g` envían el borrador a SQLite; `esc` o `q`
omiten y descartan el borrador. Tras enviar aparece "Datos enviados" y, tras
omitir, "Encuesta omitida" con el aviso de que se usan los datos por defecto.
`--no-survey` omite la encuesta en arranques automatizados y deja la watchlist
disponible en la pestaña Tecnologías. No requiere Postgres ni el panel web.

La watchlist local es por dispositivo y vive solo en SQLite de la TUI; la
watchlist central es la del panel en PostgreSQL (manuales e ítems `origin=scan`
derivados de servicios con CPE). No hay sincronización entre ambas: el push
envía inventario, fuentes, hallazgos y triage, y nunca la watchlist local. La
frontera completa está en
[designs/watchlist-panel.md](designs/watchlist-panel.md).
