# Design: descubrimiento nativo en distribuciones basadas en Arch

## Contexto

`internal/discovery` asume Debian en dos puntos:

1. `readPackages` ejecuta `dpkg-query -W` y aborta si el comando no existe.
2. `readOwners` ejecuta `dpkg-query -S` para relacionar cada `ExecStart` con su
   paquete fuente.

El resto del descubrimiento (`systemctl list-units`, `systemctl show`, `ss`,
`podman ps`) ya es portable. En CachyOS/Arch el inventario real falla en el
primer punto; el lanzador lo evita usando stubs, pero eso muestra un host
Debian falso.

## Decisiones

### 1. Familia de distribución y backend de paquetes

Se separan dos conceptos:

- **Familia**: `debian`, `arch` o `unknown`.
- **Backend**: implementación concreta de lectura de paquetes y dueños.

```go
type PackageBackend interface {
    Family() string
    Name() string // "dpkg" o "pacman"
    Packages(ctx context.Context, runner Runner) ([]Package, error)
    Owners(ctx context.Context, runner Runner, paths []string) (map[string]string, error)
}
```

`Package` conserva `Name`, `Source` y `Version`; `SourceName()` ya resuelve el
fallback al nombre del paquete. Para Arch, `Source` queda vacío y `SourceName()`
devuelve el nombre del paquete, que es lo que usa el mapping.

La selección vive en `internal/discovery/distro.go`:

```go
type Selection struct {
    Family  string // debian | arch | unknown
    Backend PackageBackend
    Source  string // os-release | override | probe | fixtures
}
```

`Discover` recibe la selección y deja de llamar a `readPackages`/`readOwners`
directamente.

### 2. Detección de la familia

Orden:

1. Override explícito `--distro=debian|arch` o `DISTRO=debian|arch`. Gana
   siempre y permite probar un host con el backend equivocado.
2. `/etc/os-release`: `ID` y los tokens de `ID_LIKE`.
   - `debian`, `ubuntu`, `linuxmint`, `pop`, `raspbian` → `debian`.
   - `arch`, `archlinux`, `cachyos`, `manjaro`, `endeavouros`, `artix` → `arch`.
3. Si `os-release` no alcanza, sondear comandos:
   - `dpkg-query --version` responde → `debian`.
   - si no, `pacman --version` responde → `arch`.
4. Si nada responde → `unknown`, sin backend.

`--distro=auto` es el default. Un valor distinto de `auto`, `debian` o `arch`
falla al arrancar con un mensaje que nombra el flag y la variable. La lectura de
`/etc/os-release` se inyecta como ruta o contenido para los tests.

### 3. Backend Arch con `pacman`

Paquetes:

```text
$ pacman -Q
apache 2.4.62-1
openssh 10.6p2-1.1
samba 4.22.3-1
```

Parseo: cada línea es `nombre version`; el nombre puede contener `-`, `.`, `_`,
`+` y `@`. Se corta por el **último** espacio; el nombre es el paquete y la
fuente. Una línea sin versión es un error de formato explícito.

Dueños:

```text
$ pacman -Qo /usr/bin/httpd /usr/bin/sshd
/usr/bin/httpd is owned by apache 2.4.62-1
/usr/bin/sshd is owned by openssh 10.6p2-1.1
```

Se pasan todas las rutas de `ExecStart` en una sola invocación. `pacman -Qo`
puede salir con código 1 si alguna ruta no pertenece a un paquete; si hubo
salida válida, se usa y se ignora el código. Si no hubo salida, se devuelve mapa
vacío y un warning, no un error fatal. El parseo corta por ` is owned by ` y
luego por el último espacio para separar paquete y versión.

### 4. Mapping con nombres Arch

`demo/mapping.json` agrega los nombres reales de Arch a los productos
existentes. No se crean productos nuevos si el CVE corresponde al mismo
software:

| Producto | Sources Debian | Sources Arch | Units Arch |
| --- | --- | --- | --- |
| apache2 | apache2 | apache | httpd |
| openssh | openssh | openssh | sshd, ssh |
| samba | samba | samba | smbd, nmbd |
| cups | cups | cups | cups, cupsd |
| nfs-utils | nfs-utils | nfs-utils | nfs-server |
| postgresql | postgresql-16, postgresql | postgresql | postgresql |
| mariadb | mariadb | mariadb | mariadb, mariadbd |
| nginx | nginx | nginx | nginx |
| clamav | clamav | clamav | clamav-daemon |

La resolución conserva el orden actual: dueño del `ExecStart` → fuente del
paquete → nombre de unidad. El producto sigue siendo la clave estable del
catálogo (`apache2`, no `apache`), para no duplicar CVEs ni romper JSON.

### 5. Fixtures deterministas

`--fixtures` deja de mezclar el host real con el catálogo Debian. Pasa a ser una
demo autocontenida:

- `demo/host-fixtures.json` contiene unidades, `systemctl show`, paquetes,
  dueños, sockets y contenedores del host Debian de ejemplo.
- `discovery.FixtureRunner` responde solo a los comandos de descubrimiento
  (`systemctl`, `dpkg-query`, `ss`, `podman`); para el resto (por ejemplo
  `last` de exposición SSH) delega al `ExecRunner` real, así los avisos de
  permisos siguen siendo honestos.
- `inventory.Options.Fixtures` selecciona el runner de fixtures y el backend
  Debian, independientemente del SO real. La etiqueta es `fixtures/debian`.
- `scripts/demo-stubs` se elimina: la lógica queda en Go y no depende de un
  `PATH` modificado. `skad --demo` solo agrega `--fixtures`.

Con esto, `--fixtures` produce el mismo inventario en Arch, Debian o macOS (si
compila), y nunca muestra el catálogo Debian como datos del host Arch.

### 6. Catálogo según familia

Sin `--fixtures`:

- `loadDetect` intenta Trivy como hoy (host y contenedores).
- Si Trivy falla:
  - Debian: se mantiene el fallback al catálogo JSON con warning.
  - Arch o desconocida: **no** se carga el catálogo JSON Debian por defecto. Se
    dejan los conteos en `—`, con un warning que explica que hace falta Trivy o
    un catálogo explícito.
- `--catalog <ruta>` explícito se respeta en cualquier familia y se marca con
  origen `catalog`, junto a un warning de que el catálogo puede no corresponder
  a la distro.

Así una CVE de Apache en Debian no se presenta como si aplicara a la versión de
Apache de Arch.

### 7. Degradación sin backend

Si la familia es `unknown` o el backend falla:

- `Discover` continúa con `systemctl`, `ss` y contenedores.
- Los paquetes quedan vacíos; la resolución por unidad sigue funcionando para
  mapping con `units`, pero sin versión.
- Se agrega un warning: `sin backend de paquetes (dpkg/pacman); versiones no
  disponibles`.
- No se aborta el inventario. Los conteos de catálogo quedan en `—` salvo
  Trivy, que puede cubrir el host por su cuenta.
- Una unidad mapeada sin versión no se marca como “sin CVEs”; se muestra
  `sin datos`.

### 8. Observabilidad

`inventory --json` agrega dos campos de nivel superior:

```json
{
  "distro": "arch",
  "package_backend": "pacman"
}
```

Opcionalmente `package_source` (`os-release`, `override`, `probe` o `fixtures`)
para explicar cómo se eligió. La TUI muestra `arch/pacman` en la cabecera o en
el detalle del servicio. En Debian el JSON conserva `debian/dpkg`; los clientes
actuales no se rompen porque los campos son aditivos.

## Flujo

```text
inventory/tui/watch
  -> detectar familia (--distro | DISTRO | os-release | probe)
  -> elegir backend: dpkg | pacman | ninguno
  -> systemctl + ss + podman (común)
  -> leer paquetes y dueños con el backend elegido
  -> resolver producto con mapping (Debian/Arch)
  -> catálogo:
       --fixtures -> host fixture + JSON Debian
       Trivy ok   -> trivy
       Debian     -> JSON con warning
       Arch       -> sin catálogo por defecto (—)
  -> inventario + hallazgos + prioridad + diff
```

## Riesgos y mitigaciones

| Riesgo | Mitigación |
| --- | --- |
| `pacman -Qo` con muchas rutas falla si una no existe | Se tolera el exit 1 si hubo salida; rutas desconocidas se omiten |
| Versiones Arch con epoch/pkgrel | Se muestran tal cual y `ShortVersion` recorta para la TUI; Trivy compara |
| Mapping incompleto en Arch | Se agregan aliases Arch y tests por unidad real (`httpd`, `sshd`, `smbd`) |
| Mostrar CVEs Debian en Arch | Catálogo JSON solo con `--fixtures` o `--catalog` explícito; warning |
| `--fixtures` deja de usar el host real | Decisión explícita: demo determinista; el host real se ve con `--run` |
| Backend desconocido aborta | Degradación con warning y servicios por unidad |
| Perder comportamiento Debian | Tests de regresión de dpkg y del flujo Debian; el backend actual se conserva |

## Alternativas descartadas

- **Detectar solo por `exec.LookPath`:** no distingue un host Debian con pacman
  instalado (AUR) ni explica la elección. `os-release` + override es más
  predecible.
- **Usar `pacman -Qi` para fuente:** Arch no separa paquete fuente como Debian;
  el nombre del paquete alcanza para el mapping.
- **Generar un catálogo Arch ahora:** requiere integrar Arch Security Team/AVG y
  comparar versiones por `pkgrel`; es una fase propia. Trivy ya cubre CVEs.
- **Mantener stubs en `scripts/demo-stubs`:** duplica datos y depende del
  `PATH`; el `FixtureRunner` en Go es testeable y portable.

## Pruebas

- `internal/discovery/distro_test.go`: parseo de `os-release`, `ID_LIKE`,
  override, probe y familia desconocida.
- `internal/discovery/pacman_test.go`: `pacman -Q`, `pacman -Qo` multi-ruta,
  ruta desconocida, nombres con guiones/epoch y error de formato.
- `internal/discovery/discovery_test.go`: descubrimiento con backend Arch
  (`httpd` → apache2, `sshd` → openssh, `smbd` → samba) y con backend ausente.
- `internal/inventory/inventory_test.go`: `--fixtures` usa fixture runner y no
  ejecuta comandos del host; Arch sin Trivy no carga JSON Debian; `--catalog`
  explícito sí; Debian conserva el fallback.
- `cmd/tui`: `--distro` válido/ inválido en `inventory`, `tui` y `watch`.
- Manual: en CachyOS, `go run ./cmd/tui inventory --json` muestra servicios
  reales con `distro: arch` y `package_backend: pacman`; `--fixtures` sigue
  mostrando el host Debian; `skad --run` no imprime el aviso de stubs.
