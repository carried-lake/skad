# Design

## Context

Ver `proposal.md` para la motivación. El repositorio ya tiene la API de noticias
y CVEs con Postgres; esta demo agrega un camino de solo lectura que reutiliza el
catálogo de CVEs sin tocar los handlers existentes. La máquina de demo está al
día y no debe depender de red ni de NVD durante la presentación.

Restricciones relevantes:

- El descubrimiento debe funcionar en la máquina real, sin contenedores
  artificiales ni cambios de sistema.
- La demo debe poder correr sin `DATABASE_URL`.
- Los conteos deben ser deterministas y explicables.
- La TUI tiene que ser testeable sin ejecutar `systemctl`, `podman` ni Postgres.

## Goals / Non-Goals

**Goals:**

- Separar descubrimiento, catálogo e inventario en paquetes con interfaces
  pequeñas.
- Mantener el I/O fuera de las transiciones de la TUI.
- Degradar con información visible cuando falta Postgres o un mapping.
- Producir el mismo resultado por CLI y por TUI.

**Non-Goals:**

- Sincronización en vivo de CVEs o comparación de versiones en runtime.
- Soporte para otras distribuciones o macOS.
- Edición de watchlist, panel web o alertas.
- Contenedor vulnerable artificial.
- Ensayo, grabación y contingencias de la presentación (D6).

## Decisions

### Orquestación en `inventory.Load`

`inventory.Load` recibe rutas, `DATABASE_URL`, `Fixtures` y un `Runner`
opcional; devuelve un `Bundle` con inventario, catálogo, snapshot, origen,
warnings y una función de cierre. La TUI y la CLI consumen el mismo bundle.

**Alternativa descartada:** que la TUI llame a discovery y al catálogo por
separado. Duplicaría la orquestación y haría más fácil que CLI y TUI divergieran.

### Catálogo detrás de una interfaz `Store`

El catálogo expone `Load`, `Snapshot`, `ByProducts` y `Counts`. Los backends son
JSON para fixtures y Postgres para la demo con base. La selección prefiere
Postgres cuando hay `DATABASE_URL`, pero cae a JSON con warning si la conexión o
la carga fallan.

**Alternativa descartada:** consultar Postgres directamente desde la TUI. Ataría
la interfaz a `pgx`, impediría tests puros y rompería la demo sin base.

### Descubrimiento con `Runner` inyectable y timeout

`discovery.Runner` envuelve `exec.CommandContext` con timeout de 5 s. En tests se
usa un `fakeRunner` con fixtures de texto; en producción se ejecuta systemd,
`dpkg-query`, `podman` y `ss`. Si un comando falla, se conserva la salida parcial
porque `dpkg -S` la necesita.

**Alternativa descartada:** leer archivos de sistema directamente. Es más
frágil entre versiones y no cubre contenedores ni puertos.

### Mapping curado en JSON

`demo/mapping.json` declara por producto `sources`, `units`, `images`, `ports` y
`catalog`. La resolución prueba unidad, `ExecStart`, paquete `dpkg` y repositorio
de imagen, con fallback por nombre de unidad (`nfs-server` → `nfs-utils`) y por
repo (`httpd`). Un servicio sin coincidencia queda `Mapped=false`.

**Alternativa descartada:** heurísticas automáticas por nombre. Producen falsos
positivos y harían que la demo explique mal por qué un servicio no tiene CVEs.

### Conteos calculados al generar el snapshot

`scripts/gen-demo-catalog.sh` lee el Debian Security Tracker y `dpkg-query`,
filtra `trixie` con estado `resolved` y `fixed_version`, y calcula
`afecta`/`no_afecta` con `dpkg --compare-versions`. El resultado se congela en
`demo/catalog.json` y `demo/seed.sql`.

**Alternativa descartada:** comparar versiones Debian en runtime. Agregaría una
dependencia de `dpkg` a la TUI y haría que el resultado cambiara según la máquina.

### TUI con arquitectura Elm de Bubble Tea

`Model` guarda estado puro; `Update` devuelve copias y no importa `os`, `exec` ni
`pgx`; `commands.go` concentra el I/O y devuelve `inventoryMsg`, `cvesMsg` o
`errMsg`. Esto permite probar navegación, filtros, popup y resize sin terminal.

**Alternativa descartada:** mutar el modelo y ejecutar comandos dentro de
`Update`. Es más corto al principio, pero imposible de testear de forma aislada.

### Estilo centralizado, footer adaptable y popup con scroll

`tui/styles.go` define la paleta y `panelStyle`; `view.go` solo usa nombres
semánticos. El footer se reparte en varias líneas si no cabe, y el popup calcula
las líneas visibles de la descripción y ofrece scroll. `--no-color` fuerza el
perfil ASCII; `NO_COLOR` lo aplica automáticamente Bubble Tea.

**Alternativa descartada:** recortar el footer y la descripción. A 80x24 se
perdían atajos y el final de resúmenes largos.

## Risks / Trade-offs

- **Mapping desactualizado** → los servicios no mapeados se muestran como tales y
  queda el warning; el mapping es un archivo versionado y fácil de corregir.
- **Snapshot de CVEs antiguo** → el snapshot se muestra siempre en cabecera y
  detalle; la demo declara que no hay sync en vivo.
- **Contenedores sin catálogo** → se muestra imagen/tag y `—`; nunca se traduce
  el tag en un conteo de CVEs.
- **Terminales y anchos variables** → se usan mediciones ANSI y tests de resize
  a 120x32, 80x24, 60x14 y 200x60; el footer y el popup se adaptan.
- **Postgres caído** → fallback a fixtures con banner de una línea; la demo sigue
  mostrando inventario y catálogo.
- **Dependencia de Go 1.26 y Bubble Tea v2** → quedó fijada en `go.mod` y la
  suite completa corre en CI local con `go test ./...`.

## Open Questions

Ninguna que cambie el alcance o los specs. El ensayo y la grabación de respaldo
pertenecen a D6 y no modifican el comportamiento descrito.
