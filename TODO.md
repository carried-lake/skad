# TODO: skad

Actualizado: 2026-12-15
Leyenda: `[ ]` pendiente, `[x]` hecho, `[~]` en curso.

Lista accionable: solo lo pendiente. El historial de ítems cerrados con su
evidencia vive en
[`docs/done/2026-12-06-historial.md`](docs/done/2026-12-06-historial.md) y el
estado por fase en [`ROADMAP.md`](ROADMAP.md).

Ordenado por prioridad. Un ítem no se marca hecho sin evidencia: test que falla
antes, test que pasa después o comando ejecutado con su salida.

## Release 0.0.1: `skad` instalable y matriz de release

Objetivo: un solo `skad` (binario) para quien usa el escáner y `./scripts/run`
para desarrollo; `./scripts/install` compila e instala. Un nombre, un
comportamiento. Windows cuenta con aceptación manual PASS (C10, 2026-12-29).

Decisiones: stage shell (sin GoReleaser), mapping embebido como respaldo, tags
`vX.Y.Z` a mano, primer release `v0.0.1` y unidad systemd renombrada a
`skad-watch.service`. Orden R1 → R2 → R3 → R4, un solo MR y el tag después del
merge. El plan completo vive en
[`openspec/changes/add-skad-install-and-release/`](openspec/changes/add-skad-install-and-release/).

### [ ] R1 CLI único y binario instalado

- **Alcance:** `cmd/tui/main.go` con `parseCommand` (alias `--run`, `--demo`,
  `--inventory`, `--watch`, `--triage`, `--help`, `--version`) y comando
  `demo`; `var version = "dev"`; `scripts/skad` → `scripts/run`, que solo hace
  `go run`; `scripts/install` compila `skad` y `skad-server` en el `PATH` con
  `[directorio] [--force]`; `deploy/systemd/tui-watch.service` →
  `skad-watch.service`; `dist/` en `.gitignore`.
- **Fuera de alcance:** subcomando `install` dentro del binario.
- **Aceptación:** `go test ./... -count=1`, `go vet ./...`, `gofmt -l`,
  `bash -n scripts/run && bash -n scripts/install`; `scripts/install` dos veces en un
  `HOME` temporal, conflicto sin y con `--force`; `skad --version` con
  `PATH=/usr/bin:/bin`; `./scripts/run inventory --fixtures --json` conserva
  `reviewed=576`.

### [ ] R2 Mapping embebido como fallback

- **Alcance:** `discovery.ParseMapping` separado de `LoadMapping`;
  `internal/inventory/mapping.default.json` con `//go:embed`;
  `inventory.Load` usa el embebido solo si no se pasó `--mapping` y el archivo
  por defecto no existe.
- **Aceptación:** `TestEmbeddedMappingIgualAlDemo` (bytes iguales a
  `demo/mapping.json`) y `TestLoadSinMappingEnDisco` con `t.Chdir`; desde un
  directorio vacío `skad inventory --json` resuelve los productos con el mapping
  embebido (`--fixtures` necesita `demo/` y no aplica fuera del repo).

### [ ] R3 Matriz de release por tag

- **Alcance:** stage `release` con `rules` de tag `^v\d+\.\d+\.\d+$`; targets
  linux/amd64, linux/arm64 y windows/amd64; `CGO_ENABLED=0`, `-trimpath` y
  `-ldflags "-s -w -X main.version=$VERSION"`; `.tar.gz` en Linux y `.zip` en
  Windows con `skad`, `skad-server` y `README.md`; `SHA256SUMS`; smoke del
  archivo descomprimido en un directorio vacío; `bash -n` de los scripts en el
  job `checks`.
- **Aceptación:** el tag `v0.0.1` produce 3 paquetes y `SHA256SUMS` (4 archivos), y el `.zip`
  de Windows corre sin Go instalado (experimental). La evidencia se completa
  después del merge y del push del tag.

### [ ] R4 Documentación de instalación

- **Alcance:** README con sección «Instalación» (Windows experimental, Linux,
  `PATH`) y separación instalado / desarrollo; ejemplos `go run ./cmd/tui` →
  `./scripts/run` y `tui watch` → `skad watch`; tutorial con
  `./scripts/install`; `docs/resumen.md`, estructura del README y este archivo.
- **Aceptación:** `grep -rn "scripts/skad\|scripts/dev\|tui watch"` no devuelve
  referencias vigentes fuera del historial, los cambios archivados y las notas
  de ítems ya cerrados.

## C11: detección nativa sin Trivy

Cerrado 2026-12-06 y mergeado en `main` (`0f3edeb`), con el change
`remove-trivy-native-detection`. Se retiraron el binario, el instalador
`scripts/install-trivy.sh` y los fixtures de Trivy; la detección usa OSV en
Debian/Ubuntu, el tracker de Arch y MSRC en Windows, y `scripts/skad` queda como
único lanzador. Evidencia en
[`docs/done/2026-12-06-historial.md`](docs/done/2026-12-06-historial.md) y el
plan archivado en
[`openspec/changes/archive/2026-12-06-remove-trivy-native-detection/`](openspec/changes/archive/2026-12-06-remove-trivy-native-detection/).

## C10: escáner nativo en Windows

Implementado 2026-12-06 con el change `add-windows-scanner` (descubrimiento
nativo, MSRC, fixtures, TUI y CI de compilación cruzada). La aceptación manual
en VM Windows 11 amd64 se cerró el 2026-12-29 tras corregir los hallazgos de la
primera corrida. Evidencia:
[`docs/done/2026-12-29-c10-vm-windows.md`](docs/done/2026-12-29-c10-vm-windows.md)
(primera corrida en
[`docs/done/2026-12-24-c10-vm-windows.md`](docs/done/2026-12-24-c10-vm-windows.md)).

### [x] Aceptación manual en VM Windows 11 amd64

- **Alcance:** ejecutar `tui.exe inventory --json`, la TUI, `--fixtures
  --distro=windows`, `triage` y dos escaneos para el diff; repetir una corrida
  sin administrador. Guardar comandos y salida como evidencia, incluida la
  prueba de los lectores nativos de llaves y `wevtutil` (tarea 5.4).
- **Fuera de alcance:** portar el panel/Postgres a Windows, escaneo remoto,
  Windows Containers, WSL y CVEs de software no-Microsoft u Office/M365.
- **Criterio de aceptación:** servicios, software y puertos aparecen con
  `distro=windows` y `package_backend=registry`; MSRC cuenta CVEs por build;
  sin administrador la revisión SSH se declara incompleta y el inventario sigue.
- **Prerrequisito:** C9.
- **Nota:** no bloquea el resto de F4/F5; cerrada con evidencia en
  [`docs/done/2026-12-29-c10-vm-windows.md`](docs/done/2026-12-29-c10-vm-windows.md).

## F7: ingestión de escaneos en el servidor

Cerrado 2026-12-06 con el change `add-scan-ingestion`. Cerró la parte pendiente
de F2: `POST /api/scans`, watchlist `scan` por host, migración `000006` y
frescura por host en el panel. Ver
[`ROADMAP.md`](ROADMAP.md#f7--ingestión-de-escaneos-en-el-servidor).

## Ingestión central de escaneos (colector)

Escenario B: varias máquinas corren el agente y un `skad-server` central
concentra inventario, watchlist y frescura. Dos changes separados (un change =
un MR).

### [ ] Push de escaneos del agente

- **Alcance:** cliente HTTP chico y reutilizable en `internal/`; `inventory
  --push` manual y `watch` automático cuando hay URL configurada. En `watch` el
  push es best-effort (warning, timeout acotado): no aborta el ciclo ni la
  outbox local de alertas; el servidor recupera con el siguiente escaneo.
- **Configuración:** env propias del cliente (`SKAD_SERVER_URL`,
  `SKAD_API_KEY` y `SKAD_HOST`), con validación de URL absoluta `http`/`https`
  y token obligatorio si hay URL. El token no se loguea.
- **Contrato v2:** `agent_id` persistente (UUID aleatorio generado una vez en
  SQLite local) y `host` explícito obligatorio en modo push (`--host`/`SKAD_HOST`);
  el payload lleva solo `contract_version`, `host`, `agent_id`, `scanned_at`,
  `services` y `sources`. El servidor guarda `agent_id` con el escaneo y
  responde `409` si un `host` aparece con otro `agent_id` (detecta clones y
  renames).
- **Tokens por agente:** hash y host vinculado en migración nueva; permite
  revocar uno sin rotar todos. Separar la credencial del panel de la de
  ingestión.
- **Proceso:** documentar unidades `systemd` y Windows Service. `kardianos/service`
  queda anotado como opción futura para un `skad service install` (instala,
  arranca y detiene el programa como servicio en Linux/systemd, Windows Service
  Manager y macOS/launchd); es una dependencia y funcionalidad nueva, no entra
  en este primer change. No usar PM2.
- **Soft-delete:** reemplazar los `DELETE` de entradas `watchlist_items`
  (`scan`/`agent`) y, si aplica, el historial de `scans` por borrado lógico
  (`deleted_at`); filtrar `deleted_at IS NULL` en panel y consultas, ajustar
  índices únicos para que no choquen con filas borradas y definir retención.
- **Aceptación:** un agente con URL empuja un `inventory --json` y el panel
  muestra el escaneo y los conteos; con el servidor caído el ciclo de `watch`
  termina igual y deja warning; un `host` con otro `agent_id` da `409`; los
  tokens por agente se pueden revocar; las entradas borradas quedan con
  `deleted_at` y fuera de las lecturas.

### [ ] Sync de watchlist del agente

- **Prerrequisito:** push de escaneos del agente.
- **Alcance:** bloque `watchlist` dentro del payload del scan, atómico con el
  escaneo y con la misma idempotencia; ítem local `{label, aliases}` mapeado a
  modo `alias` incluyendo `label` entre los aliases.
- **Procedencia:** origen `agent` con `host` para distinguir lo que manda un
  agente de lo que carga el panel.
- **Conflicto y borrado:** gana el proceso que corre en la máquina; borrado
  lógico (`deleted_at`) solo de lo del host, nunca de lo manual ajeno.
- **Uno por máquina:** la watchlist sincronizada se aísla por `host`; revisar
  la unicidad global actual de `watchlist_items.label` y reemplazarla por una
  regla por máquina (`(host, label)` o equivalente).
- **Aceptación:** un ítem local aparece en el servidor atribuido al host; un
  ítem local borrado queda soft-deleted; dos máquinas con etiquetas iguales no
  se pisan; un ítem manual sin conflicto se conserva.

## F4: deploy operativo (opcional)

### [ ] Dockerfile, systemd, backup y métricas

- **Alcance:** Dockerfile, systemd del panel, backup de Supabase y métricas
  básicas.
- **Prerrequisito:** auth (hecha).
- **Aceptación:** un deploy reproducible desde el README, con backup probado y
  métricas expuestas.
- **Nota:** no bloquea F5; solo aplica si se decide exponer el panel.

## F5: alertas por email

### [ ] Alertas por email

- **Alcance:** canal email sobre el outbox, dedupe y triage de C8 (no se
  reimplementan webhook ni syslog); preferencias por etiqueta y severidad;
  plantillas; historial de entregas.
- **Prerrequisito:** F2 (cerrada por F7), F3 y C8.
- **Aceptación:** una CVE nueva que matchea genera un email, sin duplicados, y
  el historial muestra qué se envió y cuándo.

## F3: seguimiento de accesibilidad y seguridad

F3 está cerrado; quedan la verificación manual de T11 y el endurecimiento T13.

### [ ] T11 Verificación manual de accesibilidad

- **Alcance:** recorrido con teclado y lector de pantalla; 375px, 900px y
  1440px sin scroll lateral de página.
- **Prerrequisito:** T11 implementado (breakpoints y criterios de a11y en HTML).
- **Aceptación:** el recorrido no encuentra controles sin foco ni etiquetas
  inaccesibles; los tres anchos no generan scroll horizontal.

### [ ] T13 Ocultar el detalle técnico con bind público

- **Alcance:** no renderizar `<details>Detalle técnico</details>` ni la cadena
  cruda cuando el bind no es loopback.
- **Aceptación:** con bind público el HTML no incluye `ErrorDetail`; con loopback
  sí.

## Track B: pendientes

### [ ] B4 Observabilidad

- **Alcance:** request ID, conteos de sync en el log, retención explícita y
  latencia de base en `/health`.
- **Aceptación:** un fallo se puede rastrear desde el log con su request ID.

### [ ] B7 Documentación

- **Alcance:** medir el arranque desde cero y cerrar los huecos que aparezcan.
- **Aceptación:** alguien que no conoce el repo lo corre en menos de 10 minutos.

## Deuda técnica

### [ ] D1 Endurecer el fallback de historial de `DefaultPath`

- **Origen:** revisión del rename a `skad` (2026-12-07).
- **Problema:** el fallback solo consulta la ruta vieja si la nueva no existe; un
  archivo nuevo vacío (primera corrida abortada, `touch`, backup) oculta para
  siempre una base vieja poblada, sin aviso: el triage vuelve a `nuevo` (riesgos
  aceptados se re-alertan) y el diff pierde su baseline. Además, un error de
  `os.Stat` distinto de `IsNotExist` saltea el fallback y el candidato viejo se
  acepta aunque no sea un archivo regular.
- **Alcance propuesto:** detectar base nueva vacía junto a una vieja poblada y
  avisar o adoptar; exigir `Mode().IsRegular()` para el candidato viejo; cubrir
  los branches de error con tests.
- **Aceptación:** test que arranca con base nueva vacía y vieja poblada y verifica
  el aviso o la adopción; `go test ./internal/store -count=1`.
- **Flujo:** planificar con `/opsx-propose` (change `harden-defaultpath-fallback`)
  antes de implementar.

## Combinación práctica para skad

Conjunto de fuentes para cubrir casi todo sin depender de una sola:

| Fuente | Rol | Estado |
| --- | --- | --- |
| `cvelistV5` clonado local | Registro base completo y offline | Pendiente (change aparte; el decodificador CVE 5.x ya existe) |
| CIRCL | API rápida sin límites duros, primera consulta | Implementado |
| KEV + EPSS | Panel de priorización y marcas de explotación | Ya existía; se conserva con su fuente y fecha |
| NVD con key | Enriquecer CPE y CVSS | Implementado |
| EUVD | Respaldo si CVE.org o NVD fallan | Implementado |

Decisiones:

- La cadena se ordena con `CVE_SOURCE_ORDER` (`circl,nvd,euvd` por defecto) y
  registra la fuente de cada campo (`provenance`).
- Sin `NVD_API_KEY` no se consulta NVD: se omite con aviso y se sigue con CIRCL
  o EUVD.
- Nada se presenta como fresco si viene de caché vencida; TUI y servidor
  declaran las fuentes degradadas.
- La TUI resuelve hasta 200 CVEs por corrida, priorizando severidad.

### [ ] cvelistV5 como registro base local

- **Alcance:** clonar/actualizar el repositorio CVE List v5, indexarlo en
  SQLite (`cve_source_cache` o tabla propia) y usarlo como primera fuente de
  disco cuando exista; CIRCL queda para novedades y NVD solo para CPE/CVSS.
- **Prerrequisito:** `add-cve-source-fallback-chain` mergeado (decodificador
  CVE 5.x, cadena y procedencia).
- **Aceptación:** con el clon presente, `inventory --json` resuelve
  descripción y severidad sin red; sin el clon, la cadena actual sigue
  funcionando igual.

El resto de la combinación está implementado en
[`openspec/changes/add-cve-source-fallback-chain/`](openspec/changes/add-cve-source-fallback-chain/).

## Notas de planificación

- F7 quedó cerrado; F5 puede empezar sobre el outbox de C8.
