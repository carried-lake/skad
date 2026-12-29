# Design

## Context

Ver `proposal.md` para la motivación. El estado actual que condiciona el
diseño:

- `internal/remediation` es puro y recibe `Env{Family, Backend}`; `For` elige
  el plan por tipo de hallazgo y familia. Los planes de exposición siempre
  usan `ss`/`ufw`, y el plan CVE nunca distingue si el paquete vive en un
  contenedor.
- `internal/tui/view.go` arma `Env` con `m.distro`/`m.packageBackend` y muestra
  el panel Solución. El modelo ya tiene `m.services` con `Kind` (incluye
  `discovery.KindContainer`), `Image` y `Product`.
- Los candidatos pierden la procedencia de contenedor: `priority.Candidate`
  guarda `Service` con el producto o nombre, no el `Kind` del servicio.
- `discovery.Detect` resuelve familia/backend con `GOOS`, `/etc/os-release` y
  probe, pero no sabe si el proceso corre dentro de un contenedor.
  `detect.ContainerScanner` inspecciona contenedores descubiertos por podman;
  no es lo mismo que el entorno donde corre skad.
- Los tests de la TUI usan fixtures y goldens; el CI puede correr dentro de un
  contenedor, así que la detección real no puede filtrarse a los tests.

## Goals / Non-Goals

**Goals:**

- Resolver un entorno de ejecución inyectable (host/contenedor + runtime) sin
  tocar contratos JSON.
- Hacer que cada plan declare su entorno y use comandos coherentes con él.
- Resolver el objetivo contenedor de un hallazgo a partir del inventario ya
  cargado por la TUI, sin cambiar la priorización.
- Mantener los planes deterministas y testeables con datos, sin ejecutar nada.

**Non-Goals:**

- Detectar runtimes distintos de podman/docker ni orquestadores (Kubernetes,
  WSL, Windows Containers).
- Detectar el firewall real del host (firewalld, nftables) o ejecutar comandos.
- Cambiar `skad triage`, el JSON de inventario o el esquema SQLite.
- Inventar rutas de Dockerfile/compose: los pasos de contenedor nombran el
  contenedor y la imagen que ya están en el inventario.

## Decisions

### 1. Paquete `internal/runtimeenv` con fuentes inyectables

Se agrega `internal/runtimeenv` con:

```go
type Environment struct {
    Kind    string // "host" | "container" | "unknown"
    Runtime string // "podman" | "docker" | ""
}

type Sources interface {
    Getenv(key string) string
    Exists(path string) bool
    ReadFile(path string) ([]byte, error)
    GOOS() string
}

func Detect(src Sources) Environment
```

Orden de evidencia: `container` en el entorno (podman/docker), `/.dockerenv`,
`/run/.containerenv`, y `/proc/1/cgroup`/`/proc/self/mountinfo` como respaldo.
Windows sin marcadores ⇒ `host`. `Sources` permite tests con mapa de archivos
y entorno; producción usa `os.Getenv`, `os.Stat` y `os.ReadFile`.

**Alternativa descartada:** agregar `runtime` a `discovery.Inventory`. Cambia
el contrato JSON y obliga a propagar el dato por el servidor y la API, fuera
del alcance acordado.

### 2. `remediation.Env` extendido y `Plan.Context`

```go
type Env struct {
    Family  string
    Backend string
    Runtime string // "", "podman", "docker", "container"
}

type Target struct {
    Container bool
    Name      string
    Image     string
}

func For(candidate priority.Candidate, env Env, target Target) (Plan, bool)
```

`Plan` gana `Context string` con la línea `familia/backend · host` o
`familia/backend · contenedor podman "<nombre>"`. Se mantiene `For` como única
entrada para no duplicar el despacho por tipo.

**Alternativa descartada:** funciones separadas `ForContainer`/`ForWindows`.
Duplican el despacho y obligan a la TUI a decidir el tipo de plan, que es
justamente la lógica que se quiere centralizar.

### 3. Resolución del objetivo contenedor en la TUI

`Model` gana un helper puro `remediationTarget(candidate)`:

- Busca en `m.services` (o `inventory.All`) servicios con
  `Kind == discovery.KindContainer` y `Product == candidate.Service`.
- Si hay exactamente uno y ningún servicio no-contenedor con el mismo
  producto ⇒ `Container: true`, con nombre e imagen.
- Si hay varios contenedores ⇒ `Container: true` sin nombre, y el plan habla
  de "el contenedor que publica <producto>".
- Si hay un servicio de host con el mismo producto ⇒ se trata como host. Es la
  opción conservadora: no se aconseja reconstruir una imagen cuando el paquete
  afectado también está instalado en el host.

**Alternativa descartada:** marcar el contenedor en `priority.Candidate`.
Cambia el contrato JSON del inventario y la clave de hallazgo; el mismo
hallazgo de producto podría estar en host y contenedor.

### 4. Plantillas por entorno

- **Linux host:** se conservan `apt`/`pacman`, `ss` y `ufw`.
- **Windows host:** exposición con `Get-NetTCPConnection`,
  `New-NetFirewallRule`, `Get-LocalUser`/`Disable-LocalUser` y
  `Set-Service`/`Stop-Service`; las CVEs siguen con MSRC/Windows Update.
- **Objetivo contenedor:** la CVE propone reconstruir la imagen y recrear el
  contenedor (referencias `podman inspect`, `podman pull`, `podman restart`
  con el nombre/imagen reales); la exposición propone ajustar la publicación
  de puertos (`-p 127.0.0.1:<puerto>:<puerto>`) o el firewall del host, y
  verificar dentro del contenedor y en el host.
- **skad dentro de un contenedor:** se omite `ufw`, `systemd` y reinicios del
  host; el plan apunta a la imagen o al despliegue y recuerda que un cambio
  dentro del contenedor es efímero.

Los textos no ejecutan comandos; los placeholders `<producto>`/`<red-interna>`
se mantienen como referencia, igual que hoy.

### 5. Etiqueta de entorno en la TUI

`packageLabel()` se convierte en la fuente de una etiqueta compuesta:
`debian/dpkg · host`, `windows/registry · host`, `fixtures/debian · host`, o
`debian/dpkg · contenedor podman`. La cabecera de la pantalla priorizada ya
usa esa etiqueta, así que el distintivo aparece sin una fila nueva. El detalle
de servicio agrega `(contenedor)` cuando `service.Kind ==
discovery.KindContainer`. En modo fixtures el entorno se fuerza a `host` para
que los goldens no dependan del CI.

### 6. Golden y tests

- `internal/runtimeenv`: tests con `Sources` falso para podman, docker,
  cgroup, host y Windows.
- `internal/remediation`: tests por entorno y objetivo, incluido el caso
  ambiguo host+contenedor.
- `internal/tui`: tests de etiqueta, detalle de contenedor y panel Solución;
  se regeneran `model_100x30.golden` y `model_windows_100x30.golden` con
  `UPDATE_GOLDEN=1` y se revisa el diff.

## Risks / Trade-offs

- **Falso positivo al correr en CI dentro de un contenedor** → los fixtures
  fuerzan `host`; la detección solo cambia la guía, nunca el inventario ni la
  priorización.
- **Producto compartido entre host y contenedor** → se prefiere el plan de
  host; el usuario puede reconstruir la imagen por su cuenta si corresponde.
- **`podman pull` no garantiza el parche** → el paso principal es reconstruir
  la imagen; `pull`/`restart` quedan como referencias explícitas, no como
  promesa de corrección.
- **Comandos Windows sin validación en hardware** → son texto de referencia y
  se cubren con tests deterministas; la aceptación real sigue en C10.
- **Detectar contenedor cambia goldens** → se regeneran solo dos archivos y se
  revisa que el cambio sea la etiqueta esperada.
- **Runtime sin nombre (`docker`/podman no detectable)** → la etiqueta dice
  `contenedor` y el plan usa referencias genéricas de runtime, sin inventar
  `podman` si no se detectó.

## Migration Plan

No hay migración de datos ni de esquema. El cambio se despliega con el binario
y la TUI; revertir es volver al commit anterior. Los planes son texto: no
dejan estado ni efectos. `skad triage`, el JSON de inventario y SQLite quedan
intactos.

## Open Questions

Ninguna que cambie las specs o el desglose de tareas. La lista de backends de
firewall y los runtimes adicionales quedan para un change futuro si aparece la
necesidad.
