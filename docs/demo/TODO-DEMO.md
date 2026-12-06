# TODO-DEMO: TUI de inventario local

Fecha: 2026-12-03
Estado: **cerrado** el 2026-12-03; nota de alineación agregada el 2026-12-04.
Rama: `demo/tui-inventory`, mergeada a `main` en `61ee491`; el resto del trabajo
continuó en `main`.
Origen: plan de sesión del 2026-12-03. Este TODO es autocontenido.
Guía de uso de la demo: [`README.md`](README.md).

> Los comandos `go run .` de este documento son históricos (anteriores a C0.1).
> Desde C0.1: `go run ./cmd/tui` y `go run ./cmd/server`. Las rutas de paquetes
> (`discovery/`, `catalog/`, `tui/`, etc.) también son históricas: hoy viven en
> `internal/`. C1 reemplazó `TestParseListeningDedupYOrden` por
> `TestParseListeningAmbitoYDedupe`; la evidencia de D2.5 queda como registro.
> C2 agregó `internal/detect`; sin `--fixtures` el catálogo JSON se reemplaza
> por detección nativa (OSV en Debian/Ubuntu y tracker de Arch; Trivy se retiró
> el 2026-12-06); el resto de este documento describe la demo offline con
> `--fixtures`. C4 agregó `internal/exposure`: el detalle de la TUI y el JSON
> incluyen `findings` de Telnet, SSH sin uso y servicios en todas las
> interfaces. C5 agregó el historial y el diff: `inventory --json` incluye
> `changes` con los hallazgos nuevos, resueltos y cambiados respecto del
> escaneo anterior. C6 agregó la pantalla priorizada (Actuar ahora / Revisar
> después), el filtro de severidad (`--min-severity`, `TUI_MIN_SEVERITY`, `s`) y
> la vista de novedades (`n`), con el inventario por servicio en `v`.

Leyenda: `[ ]` pendiente, `[~]` en curso, `[x]` hecho.
Regla: ningún ítem se marca `[x]` sin evidencia ejecutada (comando + salida, test
o captura). Los tiempos son de trabajo efectivo, no de reloj.

## Objetivo

Una TUI que descubre los servicios de esta máquina (systemd + contenedores),
muestra su versión y los cruza contra un catálogo real de CVEs, explicando por
qué afectan o no. Demo honesta: la máquina está al día, así que el resultado
esperado es **0 CVEs con parche pendiente**, con 831 revisadas.

## D0 · Preparación (20 min)

- [x] **D0.1** Crear la rama `demo/tui-inventory` desde `main`.
  - Evidencia: `git branch --show-current` → `demo/tui-inventory`.
- [x] **D0.2** Levantar Postgres 16 en podman y aplicar migraciones.
  - Comando: `podman run -d --name demo-pg --rm -e POSTGRES_PASSWORD=demo -e POSTGRES_DB=noticias -p 127.0.0.1:5433:5432 docker.io/library/postgres:16`.
  - Migraciones: `000001_init`, `000002_categorias`, `000003_cves_indexes`.
  - Evidencia: `podman exec -e PGPORT=5433 demo-pg psql -U postgres -d noticias -c 'select 1'` → `1`; las tres migraciones aplicaron sin error.
  - Nota: el host no tiene `pasta` y el bridge de podman no arranca. Se usó
    `--network host` con `-c port=5433`; Postgres escucha en `127.0.0.1:5433`,
    equivalente funcional del mapeo pedido.
- [x] **D0.3** Descargar el snapshot del Debian Security Tracker.
  - Destino: `/tmp/opencode/debian-cves.json` (96 MB).
  - Evidencia: `jq 'keys | length' /tmp/opencode/debian-cves.json` → `4256`;
    `stat -c %s` → `96401747` bytes.
- [x] **D0.4** Crear `demo/mapping.json` con los 12 productos curados.
  - Claves: apache2, samba, nfs-utils, clamav, cups, exim4, openssh,
    postgresql, mysql, mariadb, nginx, httpd.
  - Evidencia: `jq 'keys | length' demo/mapping.json` → `12`. Cada producto
    declara `sources`, `units`, `images` y `catalog`; solo los seis del catálogo
    llevan `"catalog": true`.

## D1 · Catálogo (45 min)

- [x] **D1.1** Escribir `scripts/gen-demo-catalog.sh`.
  - Lee el tracker y `dpkg-query`; filtra `trixie` con estado `resolved` y
    `fixed_version`; calcula `afecta`/`no_afecta` con
    `dpkg --compare-versions "$instalada" lt "$fixed"`.
  - Emite `demo/catalog.json` y `demo/seed.sql`.
  - Evidencia: `./scripts/gen-demo-catalog.sh` → genera ambos y resume
    `831 revisadas, 0 afectan`. Además de `fixed_version` vacío se descarta
    `fixed_version == "0"` (necesario para cuadrar con el snapshot actual).
- [x] **D1.2** Verificar los conteos del catálogo.
  - Esperado: apache2 261, samba 206, clamav 174, cups 109, exim4 73,
    nfs-utils 8; total 831; `afecta` = 0.
  - Evidencia: `jq -r '.cves | group_by(.product) | map({product: .[0].product, revisadas: length, afectan: (map(select(.status == "afecta")) | length)}) | .[] | [.product, .afectan, .revisadas] | @tsv' demo/catalog.json` →
    apache2 `0/261`, clamav `0/174`, cups `0/109`, exim4 `0/73`,
    nfs-utils `0/8`, samba `0/206`; total `831`.
- [x] **D1.3** Crear `demo_cves` y cargar el seed.
  - Tabla: `cve_id`, `product`, `severity`, `summary`, `fixed_version`,
    `status`, `source`.
  - Evidencia: `podman exec -i -e PGPORT=5433 demo-pg psql -U postgres -d noticias < demo/seed.sql` → `INSERT 0 831`;
    `SELECT product, count(*), count(*) FILTER (WHERE status='afecta') FROM demo_cves GROUP BY 1;`
    devuelve los seis productos con 0 afectan.
- [x] **D1.4** Implementar `catalog/catalog.go`.
  - Backends: JSON (`demo/catalog.json`) y Postgres (`DATABASE_URL`).
  - API: `Load(ctx)`, `ByProducts(ctx, []string)`, conteos por producto.
  - Los CVEs se ordenan por año del identificador descendente.
  - Evidencia: `go vet ./catalog` limpio; backend Postgres probado contra
    `demo-pg` (`snapshot=2026-12-03`, apache2 261, orden por año correcto).
- [x] **D1.5** Tests de `catalog`.
  - JSON de fixture, filtro por producto, conteo afectan/revisadas, producto
    inexistente devuelve vacío y no error.
  - Evidencia: `go test ./catalog -v` → 7 tests PASS (`TestJSON*` y
    `TestYearOf`); `go test ./...` mantiene verdes los paquetes previos.

## D2 · Discovery (75 min)

- [x] **D2.1** `discovery/runner.go`: interfaz `Runner` + implementación con
  `exec.CommandContext` y timeout de 5 s.
  - Evidencia: `go vet ./discovery` limpio; `DefaultTimeout = 5s` y, si el
    comando falla, `Run` devuelve stdout parcial (necesario para `dpkg -S`).
- [x] **D2.2** `discovery/systemd.go`: parsear
  `systemctl list-units --type=service --state=running --output=json` y
  `systemctl show <units> -p Id -p ExecStart` en una sola llamada.
  - Evidencia: `TestParseUnitShowAcumulaExecStart`; corrida real con 45
    unidades resueltas usando una sola invocación de `systemctl show`.
- [x] **D2.3** `discovery/dpkg.go`: parsear `dpkg-query -W` (paquete, fuente,
  versión) y `dpkg-query -S` (ruta → paquete).
  - Evidencia: `TestParsePackageListYSourceName`,
    `TestParseSearchOwnersVariosPaquetes` y
    `TestReadOwnersUsaSalidaParcialConError`.
- [x] **D2.4** `discovery/podman.go`: parsear `podman ps --format json`
  (`Names[0]`, `Image`, `State`); separar repo y tag.
  - Evidencia: `TestParseContainersSinPuertos` y `TestSplitImage`; el
    contenedor real `compras-mysql8` se resuelve como `mysql` `8.0.31`.
- [x] **D2.5** `discovery/ports.go`: parsear `ss -ltnH` y devolver el set de
  puertos a la escucha.
  - Evidencia: `TestParseListeningDedupYOrden` (hoy
    `TestParseListeningAmbitoYDedupe`; IPv4, IPv6, `*:80`, duplicados y orden
    ascendente).
- [x] **D2.6** `discovery/mapping.go`: cargar `demo/mapping.json`; resolver
  unidad → `ExecStart` → `dpkg -S` → fuente → producto. Fallback por nombre de
  unidad (`nfs-server` → `nfs-utils`) y por repo de imagen (`httpd`).
  - Evidencia: `TestMappingLookups` y `TestDemoMappingCargaPuertos`. El
    mapping ganó el campo `ports` (17 declaraciones en 12 productos) que exige
    la intersección de D2.7; los fallbacks `nfs-server` y `httpd` están
    cubiertos.
- [x] **D2.7** `discovery/inventory.go`: merge, dedupe y filtros.
  - Relevantes: `Mapped=true`.
  - Todas: las 45 unidades menos internas (`systemd-*`, `dbus`, `polkit`,
    `user@*`).
  - Puertos mostrados = intersección mapping ∩ `ss`.
  - Evidencia: corrida real → `relevantes=16 todas=39` (38 unidades no
    internas + 1 contenedor), `totals={Services:16 All:39 Mapped:16
    Reviewed:831 Affecting:0}`, `warnings=[]`. Puertos: apache2 `[80]`, samba
    `[139 445]`, cups `[631]`, exim4 `[25]`, NFS `[2049 111]`, mysql
    contenedor `[]` (sin publicar). Nota: `nfs-server` está `active (exited)`
    y no aparece en `--state=running`; NFS queda representado por `fsidd`,
    `nfs-mountd`, `nfs-idmapd`, `nfsdcld`, `nfs-blkmap`, `rpc-statd` y
    `rpcbind`.
- [x] **D2.8** Tests de discovery con fixtures de texto.
  - Casos: Apache con `ExecStart` real, NFS con wrapper `/bin/sh`, Samba con
    epoch en la versión, contenedor mysql sin puertos publicados, unidad sin
    mapeo.
  - Evidencia: `go test ./discovery -v` → 20 tests PASS
    (`TestDiscover*`, `TestParse*`, `TestMapping*`, `TestShortVersion`), sin
    ejecutar systemctl ni podman (todo pasa por `fakeRunner`).

## D3 · CLI y arranque (20 min)

- [x] **D3.1** Dispatch en `main.go`: `run` (API), `inventory`, `tui`.
  - `tui` e `inventory` no deben exigir `DATABASE_URL`; si falta, usan
    `--fixtures`.
  - Evidencia: `env -u DATABASE_URL go run . inventory --json` sale con 0 y
    usa el catálogo JSON; sin argumentos, `go run .` conserva el error de
    `DATABASE_URL` de la API. `tui` enruta al arranque de D4 y ya deja los
    logs fuera de stdout.
- [x] **D3.2** `inventory --json` y `--fixtures`.
  - Contrato: `{snapshot, services:[{name,kind,version,product,ports,cves,reviewed}], totals}`.
  - Evidencia: `env -u DATABASE_URL go run . inventory --fixtures --json | jq`
    → `snapshot=2026-12-03`, `totals={services:16,all:39,mapped:16,reviewed:831,affecting:0}`,
    `apache2` `0/261` con puerto `[80]`, `compras-mysql8` `0/0` (sin catálogo).
- [x] **D3.3** En modo TUI, `slog` escribe a `logs/tui.log`, no a stdout.
  - Evidencia: `env -u DATABASE_URL go run . tui --fixtures` no escribe logs en
    stdout; `tail logs/tui.log` → `{"msg":"TUI preparada","hostname":"fabian","fixtures":true}`
    seguido de `{"msg":"TUI finalizada"}` al salir con `q`.
- [x] **D3.4** Verificar que TUI y JSON muestran lo mismo.
  - Evidencia: `env -u DATABASE_URL go run . inventory --fixtures --json`
    → `16/39 relevantes · 0 afectan · 831 revisadas · snapshot 2026-12-03`,
    `apache2 0/261` con `[80]` y `compras-mysql8 0/0` con `[]`.
  - Captura real de `tui --fixtures` en tmux 120x32 → misma cabecera
    (`16/39 … 831 … 2026-12-03`), `apache2 0/261` y contenedor con `—`.
  - `go test ./tui -run 'TestHeaderReflejaTotales|TestGolden100x30'` PASS.

## D4 · TUI (120 min)

- [x] **D4.1** `tui/model.go`: estado (`services`, `cves`, `cursor`, `focus`,
  `filter`, `all`, `loading`, `err`, `width`, `height`).
  - Evidencia: `go vet ./tui` limpio; estado adicional `totals`, `snapshot`,
    `source`, `warnings`, `cveCursor` y `popup` para el detalle.
- [x] **D4.2** `tui/update.go`: transiciones puras + tests.
  - Flechas/`jk`, `tab`, `enter`, `esc`, `/`, `a`, `r`, `?`, `q`.
  - Test: el modelo original no se muta.
  - Evidencia: `go test ./tui -run 'TestUpdateNoMuta|TestNavegacion|TestFiltro|TestRecargar|TestMensajes|TestEnter' -v`
    → 8 tests PASS; `TestUpdateNoMutaElModeloOriginal` verifica cursor, foco,
    filtro, toggle y cursor de CVE.
- [x] **D4.3** `tui/view.go`: layout de dos paneles, header y footer.
  - Evidencia: `TestGolden100x30` PASS; `tui/testdata/model_100x30.golden`
    muestra header de 2 líneas, banner, paneles redondeados y footer de teclas.
- [x] **D4.4** `tui/commands.go`: `discoverCmd`, `catalogCmd`, `refreshCmd`.
  - Todo el I/O acá; `update.go` no importa `os`, `exec` ni `pgx`.
  - Evidencia: `grep -E '"(os|os/exec|github.com/jackc/pgx)' tui/update.go` sin
    resultados; `go test ./tui -run 'TestDiscoverCmd|TestRefreshCmd|TestCatalogCmd' -v`
    → 5 tests PASS (`inventoryMsg`, `cvesMsg`, `errMsg`).
- [x] **D4.5** Lista y detalle.
  - Lista: nombre, versión corta, `afectan/revisadas`, ícono.
  - Detalle: kind, unidad, versión completa, producto, puertos, resumen de
    catálogo y hasta 15 CVEs.
  - Evidencia: captura real 120x32 → `apache2 2.4.71 0/261`; detalle con
    `Tipo`, `Unidad`, `Versión` completa, `Producto`, `Puertos 80`,
    `Estado: 0 afectan / 261 revisadas` y `CVEs recientes (15 de 261)`; el
    contenedor `compras-mysql8` muestra `—`.
- [x] **D4.6** Interacción.
  - `/` filtra por nombre o producto; `a` alterna relevantes/todas; `tab`
    cambia panel; `enter` abre popup de CVE; `esc` vuelve; `q` sale.
  - Evidencia: en tmux, `/samba` deja `nmbd` y `smbd` con
    `filtro: /samba`; `enter` abre el popup de `CVE-2026-6949`; `?` abre la
    ayuda y `q` cierra. Cubierto por `TestFiltroYToggleTodas`,
    `TestNavegacionTabYPopup`, `TestEnterDesdeServiciosAbreLaPrimeraCVE`.
- [x] **D4.7** Estados: cargando, sin base (banner amarillo), sin mapeo (`—`),
  sin CVEs, filtro sin resultados, terminal chica.
  - Evidencia: `TestVistaCargando`, `TestVistaSinMapeoYSinCatalogo`,
    `TestVistaSinCVEs`, `TestVistaFiltroSinResultados` y
    `TestVistaTerminalChica` PASS. Con `DATABASE_URL` apuntando a un puerto
    cerrado, la cabecera conserva `16/39 … 831` y aparece
    `⚠ base de datos no disponible: …` en una sola línea.
- [x] **D4.8** Tests de `commands` y `view`.
  - `msg := cmd()` devuelve `inventoryMsg`/`cvesMsg`/`errMsg`.
  - Un golden 100x30 con `tea.WithColorProfile(colorprofile.ASCII)`.
  - Evidencia: `go test ./tui -v` → 23 tests PASS; `TestGolden100x30` genera y
    compara el golden con el perfil `colorprofile.ASCII` y stripping ANSI.
    `go test ./... -count=1` → 80 PASS; `go vet ./...` y `gofmt -l .` limpios.

## D5 · Estilo lazygit (45 min)

- [x] **D5.1** `tui/styles.go` con la paleta del plan (foco verde, header azul,
  selección `#2a2e3a`, ok/ALTA/MEDIA/BAJA/sin dato).
  - Evidencia: `tui/styles.go` concentra las constantes `palette*` y los estilos
    semánticos; `view.go` ya no declara colores. `go test ./tui -run
    'TestPaletaSemantica|TestSeveridadTieneColorPropio' -v` → 2 tests PASS
    (header `#7aa2f7`, foco/ok `#9ece6a`, selección `#2a2e3a`, ALTA/MEDIA/BAJA/
    S-D con danger/warning/info/muted).
- [x] **D5.2** Bordes redondeados, borde verde en panel activo y gris en el
  inactivo.
  - Evidencia: `panelStyle(active)` usa `lipgloss.RoundedBorder()` y alterna
    `#9ece6a`/`#565f89`; `TestPanelActivoVerdeEInactivoGris` PASS. Capturas de
    tmux a 120x32 y 80x24 muestran `╭─╮`/`╰─╯` en ambos paneles.
- [x] **D5.3** Header con hostname y conteos; footer con teclas en verde y
  etiquetas en gris.
  - Evidencia: `TestHeaderReflejaTotales` y `TestFooterConTeclasYEtiquetas`
    PASS. Captura real 120x32 → `INVENTARIO LOCAL · fabian` y
    `16/39 relevantes · 0 afectan · 831 revisadas · snapshot 2026-12-03
    (fixtures)`; footer `[j/k] mover … [q] salir`. A 80 columnas el footer se
    reparte en dos líneas en vez de truncar atajos.
- [x] **D5.4** Popup de CVE con descripción completa y `esc` para cerrar; modal
  de ayuda con `?`.
  - Evidencia: `TestPopupDescripcionCompletaConScroll` PASS: un resumen largo se
    envuelve, `j/k` lo desplaza hasta el final y `esc` cierra/resetea. Captura
    real 80x24 de `CVE-2026-93546` → resumen completo, `Versión corregida:
    2.4.69-1~deb13u1` y `esc cerrar`; `?` abre `AYUDA` con la nota `0/N`.
- [x] **D5.5** Resize y `NO_COLOR`/`--no-color` sin perder información.
  - Evidencia: `TestResizeConservaLaVista` y `TestNoColorConservaInformacion`
    PASS (120x32 → 80x24 → 40x10 → 120x32; la vista ASCII conserva host,
    totales, `apache2`, `0/261` y estado).
  - En tmux 80x24, `tui --fixtures --no-color` emite `0` códigos SGR de color
    frente a `160` sin el flag; `NO_COLOR=1` también emite `0`. Se mantienen
    `\x1b[0m`/`\x1b[1m` (reset y negrita), sin perder texto ni estructura.
- [x] **D5.6** Revisar a 120x32 y 80x24; sin cortes ni panic.
  - Evidencia: `go test ./tui -run 'TestViewNoCortaConAnchosRaros' -v` PASS.
    Capturas reales en tmux: 120x32 → exactamente 32 líneas, 80x24 → 24 líneas,
    con paneles, detalle, CVEs y footer completos (el footer pasa a 2 líneas a
    80 columnas). Sin panic.

## D6 · Ensayo y demo (30 min)

- [x] **D6.1** Guion de 90 s: abrir, navegar a apache2, mostrar `0/261` y una
  CVE con su versión corregida, abrir popup, `a`, `?`, salir, `inventory --json`.
  - Evidencia: `docs/demo/GUION.md` con storyboard, secuencia exacta de teclas,
    cierre en JSON y contingencias. La secuencia se ensayó en tmux 120x32 y es
    la misma que graba D6.3; la grabación muestra `apache2 2.4.71 0/261`,
    `CVE-2026-93546` con `Versión corregida: 2.4.69-1~deb13u1`, `a` con
    `SERVICIOS · todas (39)`, el contenedor `compras-mysql8` con `—` y
    `inventory --json` con `16/39 · 0 afectan · 831 revisadas`.
- [x] **D6.2** Contingencia: bajar Postgres y verificar el banner; `--fixtures`
  sigue mostrando el catálogo.
  - Evidencia: se levantó `demo-pg` con `--network host` y `PGPORT=5433`, se
    aplicaron las tres migraciones y `demo/seed.sql` (`INSERT 0 831`); con
    `DATABASE_URL` el inventario salió de Postgres (`snapshot 2026-12-03
    (postgres)`, 17/40 porque el propio contenedor aparece como servicio).
    Tras `podman stop demo-pg` y confirmar `PUERTO_CERRADO`, la TUI mostró
    `16/39 relevantes · 0 afectan · 831 revisadas` y el banner
    `⚠ base de datos no disponible: …`; `inventory --fixtures --json` siguió
    devolviendo `snapshot=2026-12-03`, `reviewed=831`, `affecting=0` y el
    contenedor se eliminó al parar (`--rm`).
- [x] **D6.3** Grabar un video de respaldo de 60–90 s.
  - Evidencia: `docs/demo/demo-respaldo.mp4` (533 KB, H.264, 1280x720, 4 fps,
    `00:01:00.75`). Grabado con `tmux capture-pane -e` sobre la TUI real en un
    pane de 120x32 y renderizado a PNG con la paleta del terminal; no es una
    animación sintética. Cubre arranque, apache2, popup de CVE, `a`, contenedor
    MySQL, ayuda, salida y los dos `jq` de cierre.
- [x] **D6.4** Suite completa: `go test ./...`, `go vet ./...`, `gofmt -l .`.
  - Evidencia: `env -u DATABASE_URL go test ./... -count=1` → exit 0, 0 fallos,
    100 tests PASS (incluidos subtests); `go vet ./...` → exit 0;
    `gofmt -l .` → sin salida. `inventory --fixtures --json` sigue en
    `services=16`, `all=39`, `reviewed=831`, `affecting=0`.

## Cierre (2026-12-03)

Verificación final repetida al cerrar, sobre `main` en `15c327f` y con Go 1.27.4
(`/home/fabian/.local/go/bin/go`):

- `env -u DATABASE_URL go test ./... -count=1` → exit 0; `catalog`, `discovery`,
  `handlers`, `inventory`, `models`, `nvd` y `tui` en `ok`.
- `go vet ./...` → exit 0.
- `gofmt -l .` → sin salida.
- `env -u DATABASE_URL go run . inventory --fixtures --json` →
  `snapshot=2026-12-03`,
  `totals={services:16,all:39,mapped:16,reviewed:831,affecting:0}`,
  `apache2 0/261` con `ports=[80]` y `compras-mysql8 0/0` con `ports=[]`.
- `jq '{snapshot, total: (.cves|length)}' demo/catalog.json` →
  `{snapshot:"2026-12-03", total:831}`.

El cambio OpenSpec `add-local-inventory-tui` (24/24 tareas, delta specs ya
sincronizados) se archivó en
`openspec/changes/archive/2026-12-03-add-local-inventory-tui/`. La demo queda
cerrada; cualquier evolución del inventario local se abre como cambio nuevo.

## Definición de terminado

- `go run . tui` abre sin base y muestra al menos 6 servicios systemd con
  versión; con `a`, las 45 unidades.
- `apache2` muestra `0/261`, y el detalle lista CVEs con la versión que las
  corrigió.
- `smbd`, `clamav-daemon`, `cups`, `exim4` y `nfs-server` muestran sus conteos.
- El contenedor `mysql` muestra `—` y `sin mapeo`/`sin catálogo`, nunca `0`.
- `inventory --json` coincide con la TUI.
- Con Postgres caído, la TUI sigue mostrando el inventario y un banner.
- `go test ./...`, `go vet ./...` y `gofmt -l .` verdes; los 27 tests previos
  siguen pasando.
- Demo ensayada y grabación de respaldo lista.

## Límites que la UI debe decir

- `0/261` = 0 afectan de 261 revisadas en este catálogo; no significa "seguro".
- Catálogo = CVEs con parche en Debian trixie, snapshot 2026-12-03.
- Severidad = urgencia Debian, no CVSS.
- Estado calculado al generar el snapshot con `dpkg --compare-versions`.
- Contenedores: imagen y tag; sin catálogo, `—`.
- Sin sync en vivo.

## Fuera de alcance

- Contenedor vulnerable artificial.
- Sync NVD y llamadas de red durante la demo.
- Edición de watchlist, panel web, alertas.
- Comparación de versiones Debian en runtime.
- Soporte para otras distros o macOS.
- Cambios en `DESIGN.md`/`ROADMAP.md`.
- Mantener el spike sin merge: se mergeó en `61ee491` y el resto del trabajo
  continuó en `main`; la documentación OpenSpec se agregó al cerrar.

## Después de la demo

- [x] Abrir `/opsx-propose "inventario local de servicios y matching de CVEs"`.
  Se materializó como `add-local-inventory-tui` y se archivó el 2026-12-03.
- [x] Decidir si el descubrimiento reemplaza o complementa la watchlist.
  Decidido 2026-12-03: lo complementa; el escaneo alimenta entradas `exact` y la
  watchlist manual cubre lo que no se escanea. Ver `ROADMAP.md` (F2).
- [ ] Evaluar comparación de versiones en runtime y sync real de CVEs.
