# Tasks

## 1. Catálogo de CVEs

- [x] 1.1 Crear `demo/mapping.json` con los 12 productos curados, sus fuentes,
  unidades, imágenes, puertos y marca de catálogo; verificar con
  `jq 'keys | length' demo/mapping.json` → `12`.
- [x] 1.2 Escribir `scripts/gen-demo-catalog.sh` para leer el Debian Security
  Tracker y `dpkg-query`, filtrar `trixie`, descartar `fixed_version` vacío o
  `"0"` y calcular `afecta`/`no_afecta`; verificar la corrida con
  `831 revisadas, 0 afectan`.
- [x] 1.3 Generar `demo/catalog.json` y `demo/seed.sql`; verificar los conteos
  por producto y el total `831` con `jq` sobre `demo/catalog.json`.
- [x] 1.4 Implementar `catalog/catalog.go` con backend JSON y Postgres, API
  `Load`, `ByProducts`, `Counts` y orden por año descendente; verificar
  `go test ./catalog -v` y el backend Postgres contra `demo-pg`.
- [x] 1.5 Crear la tabla `demo_cves`, cargar `demo/seed.sql` y comprobar con
  `SELECT product, count(*), count(*) FILTER (WHERE status='afecta')` que los
  seis productos quedan con 0 afectan.

## 2. Descubrimiento local

- [x] 2.1 Implementar `discovery/runner.go` con `exec.CommandContext`, timeout
  de 5 s y stdout parcial ante error; verificar con `go test ./discovery -run Runner`.
- [x] 2.2 Parsear `systemctl list-units`, `systemctl show`, `dpkg-query -W`,
  `dpkg-query -S`, `podman ps` y `ss -ltnH`; verificar cada parser con fixtures
  de texto en `go test ./discovery -v`.
- [x] 2.3 Cargar `demo/mapping.json` y resolver unidad → `ExecStart` → `dpkg -S`
  → fuente → producto, con fallbacks por unidad (`nfs-server`) e imagen
  (`httpd`); verificar `TestMappingLookups` y `TestDemoMappingCargaPuertos`.
- [x] 2.4 Implementar `discovery/inventory.go` con merge, dedupe, filtro de
  relevantes/todas y puertos por intersección mapping ∩ `ss`; verificar una
  corrida real con `relevantes=16`, `todas=39`, `warnings=[]`.
- [x] 2.5 Cubrir Apache, NFS con wrapper, Samba con epoch, contenedor mysql sin
  puertos y unidad sin mapeo; verificar `go test ./discovery -v` con 20 PASS y
  sin ejecutar `systemctl` ni `podman`.

## 3. CLI e inventario

- [x] 3.1 Agregar dispatch `run`, `inventory` y `tui` en `main.go`, sin exigir
  `DATABASE_URL` para los dos últimos; verificar `run` conserva el error de la
  API y `inventory` funciona sin base.
- [x] 3.2 Implementar `inventory --json` y `--fixtures` con el contrato
  `{snapshot, services:[{name,kind,version,product,ports,cves,reviewed}], totals}`;
  verificar con `env -u DATABASE_URL go run . inventory --fixtures --json | jq`.
- [x] 3.3 Escribir los logs de la TUI en `logs/tui.log` y no en stdout; verificar
  que `tui --fixtures` deja stdout limpio y registra preparación/finalización.
- [x] 3.4 Documentar arranque, flags, teclas, lectura de conteos y límites en
  `docs/demo/README.md`; verificar que los comandos documentados se ejecutan tal
  como están escritos.

## 4. TUI

- [x] 4.1 Implementar `tui/model.go`, `tui/update.go` y `tui/view.go` con estado
  puro, layout de dos paneles, header y footer; verificar `go vet ./tui` y
  `go test ./tui -run 'TestUpdateNoMuta|TestNavegacion|TestHeaderReflejaTotales'`.
- [x] 4.2 Implementar navegación `j/k`, `tab`, `enter`, `esc`, `/`, `a`, `r`,
  `?`, `q`; verificar filtros, toggle relevantes/todas, recarga y salida con
  `go test ./tui -v`.
- [x] 4.3 Mostrar lista con versión corta y conteos, detalle con unidad/imagen,
  versión completa, producto, puertos, estado y hasta 15 CVEs; verificar con la
  captura real de `apache2 0/261` y el contenedor `—`.
- [x] 4.4 Implementar popup de CVE con descripción completa y scroll, y modal de
  ayuda con `?`; verificar `TestPopupDescripcionCompletaConScroll` y
  `TestPopupYAyuda`.
- [x] 4.5 Cubrir estados de carga, base caída, sin mapeo, sin catálogo, sin CVEs,
  filtro vacío y terminal chica; verificar los tests `TestVista*` y `TestBannerSinBase`.
- [x] 4.6 Centralizar la paleta en `tui/styles.go`, usar bordes redondeados,
  borde verde/gris, header azul y footer con teclas verdes; verificar
  `TestPaletaSemantica`, `TestPanelActivoVerdeEInactivoGris` y
  `TestFooterConTeclasYEtiquetas`.
- [x] 4.7 Agregar `--no-color` y soporte de `NO_COLOR`, y hacer footer y popup
  adaptables al resize; verificar `TestNoColorConservaInformacion`,
  `TestResizeConservaLaVista` y `TestViewNoCortaConAnchosRaros`.
- [x] 4.8 Mantener un golden 100x30 y la suite de la TUI verde; verificar
  `go test ./tui -v` con 30 PASS.

## 5. Integración y verificación final

- [x] 5.1 Comparar TUI e `inventory --json`: mismos totales `16/39`, `0 afectan`,
  `831 revisadas`, `apache2 0/261` y contenedor con `—`; verificar la corrida
  real y la captura en tmux 120x32 y 80x24.
- [x] 5.2 Ejecutar la suite completa con `go test ./... -count=1`, `go vet ./...`
  y `gofmt -l .`; verificar todo verde y sin archivos sin formatear.

## Workflow follow-up

- Revisar y sincronizar los delta specs con `/opsx-sync` cuando la persona
  confirme que el alcance refleja la demo implementada.
- Archivar el cambio con `/opsx-archive` después de la revisión; no archivarlo
  automáticamente.
- El ensayo, la contingencia y la grabación de respaldo (D6) quedan fuera de
  este cambio y se documentan en `docs/demo/TODO-DEMO.md`.
