# Design: escáner nativo en Windows

## Contexto

Hoy `cmd/tui` compila para Windows, pero en ejecución el descubrimiento es
Linux-only:

- `inventory.Load` elige la familia con `discovery.Detect` y llama a
  `DiscoverWith`, que ejecuta `systemctl`, `dpkg-query`/`pacman`, `ss` y
  `podman`.
- `loadDetect` intenta Trivy sobre el host y las imágenes; no hay rama para
  Windows.
- `exposure.Review` usa `authorized_keys`, `lastlog`, `lastlog2` y `wtmp`.
- `store.DefaultPath` escribe en `~/.local/share`.

El contrato de `inventory --json` (`contract_version=1`) ya es aditivo y el
ingest del servidor no valida `distro` ni `kind`, así que la extensión no
necesita migraciones ni cambios de rutas del panel.

Restricciones: Go 1.26, un módulo, sin CGO, SQLite con `modernc.org/sqlite`,
`cmd/server` sigue en Linux, TDD y comentarios de código de máximo dos líneas.

## Goals / Non-Goals

**Goals:**

- Descubrimiento nativo Windows con paridad C1–C6 y el mismo modelo
  `discovery.Inventory`, prioridad, historial y contrato JSON.
- Detección por build con MSRC, caché diario y degradación explícita.
- Demo determinista en Linux/CI con fixtures Windows.
- Builds cruzados Windows amd64/arm64 en CI y aceptación manual en una VM.

**Non-Goals:**

- Portar `cmd/server`, Postgres, panel o deploy a Windows.
- Escaneo remoto, WinRM/SSH, Windows Containers, WSL o subsistemas Linux.
- CVEs de software no-Microsoft o de aplicaciones Microsoft cuyo fix no sea un
  build numérico (Office/M365).
- Re-verificar C7/C8 en Windows; `watch` hereda el flujo compartido, pero no es
  criterio de aceptación.

## Decisions

### 1. Familia y selección de plataforma

Se agrega `FamilyWindows = "windows"` y `DistroWindows = "windows"`. El orden de
detección queda:

1. `--distro`/`DISTRO` explícito.
2. `GOOS` de ejecución: `windows` si `runtime.GOOS == "windows"`.
3. `/etc/os-release` (`ID`/`ID_LIKE`).
4. Probe de `dpkg-query`/`pacman`.
5. `unknown`.

`DetectOptions` gana `GOOS string` (vacío usa `runtime.GOOS`) para tests. El
origen nuevo es `SourceGOOS = "goos"`. `--distro` acepta
`auto|debian|arch|windows`.

`Selection.Backend` queda `nil` para Windows: `PackageBackend` está atado a
comandos (`Runner`) y Windows usa APIs nativas. En su lugar,
`DiscoverWindowsWith` fija `package_backend=registry` y
`package_source=goos|override|fixtures`. Se evita una implementación falsa de
`PackageBackend` que devuelva errores.

En un sistema que no es Windows, `--distro=windows` sin fixtures falla con un
error accionable antes de tocar el colector; con fixtures usa los datos
sintéticos. Así la demo funciona en Linux/CI sin simular APIs nativas.

### 2. Modelo y flujo de Windows

El colector nativo y el fixture producen el mismo `WindowsData`; la conversión
a `Inventory` es pura y se testea en Linux:

```go
type HostInfo struct {
    ProductName    string
    DisplayVersion string
    Build          string // CurrentBuildNumber + "." + UBR
    Architecture   string // x64 | ARM64
    Edition        string
}

type WindowsService struct {
    Name        string
    DisplayName string
    State       string
    ImagePath   string
    PID         uint32
}

type WindowsSoftware struct {
    Name            string
    Version         string
    Publisher       string
    InstallLocation string
}

type TCPListener struct {
    Port    int
    Address string
    PID     uint32
}

type WindowsData struct {
    Host      HostInfo
    Services  []WindowsService
    Software  []WindowsSoftware
    Listeners []TCPListener
    Warnings  []string
}
```

`DiscoverWindowsWith(ctx, data, mapping)`:

- Agrega el servicio host `windows` (`KindWindowsHost`) con producto `windows`,
  versión igual al build, CPE del mapping y el puerto más amplio como
  `Ports`/`Listening` si hay un listener en `red`/`todas`.
- Convierte cada servicio Win32 en ejecución (`KindWindowsService`) y resuelve
  producto por servicio → ejecutable → software.
- Usa `InstallLocation` y el directorio del ejecutable para elegir la versión
  del software; si no hay match, deja la versión vacía y `Catalog=false`.
- Cruza los puertos declarados por el mapping con los listeners y asigna el
  dueño por PID; un listener sin servicio queda como `tcp/<puerto>` para
  exposición, no como servicio inventado.
- No lista todo el software como servicio: el software es una tabla de
  versiones/aliases, igual que los paquetes en Linux. Solo servicios + host
  entran al inventario.
- Agrega warnings del colector y de resolución.

La rama de `inventory.Load` queda:

```text
familia windows
  -> fixtures -> LoadWindowsFixture + msrc fixture
  -> real     -> collectWindows (build tag) -> DiscoverWindowsWith
  -> detección -> MSRC (o --catalog explícito)
  -> enriquecer KEV/EPSS
  -> exposición (Telnet, todas las interfaces, SSH Windows)
  -> prioridad + historial
```

### 3. Colectores nativos

Todo el código que toca APIs de Windows queda detrás de `//go:build windows`;
los parsers y conversiones puras no llevan build tag para poder testearse en
Linux. En otros sistemas, un stub devuelve `ErrWindowsOnly`.

**Servicios (SCM).** No se usa `mgr.Connect`, porque abre el SCM con
`SC_MANAGER_ALL_ACCESS` y exige administrador. Se llama a
`windows.OpenSCManager` con `SC_MANAGER_CONNECT|SC_MANAGER_ENUMERATE_SERVICE`,
luego `EnumServicesStatusEx` con `SERVICE_WIN32` y
`SC_ENUM_PROCESS_INFO`. De ahí salen nombre, estado y PID. El `ImagePath` se
obtiene con `QueryServiceConfig`; si falla, se lee
`HKLM\SYSTEM\CurrentControlSet\Services\<name>\ImagePath`. Se excluyen drivers
(`Type` de kernel/FS) y servicios detenidos.

**Software (registro).** `golang.org/x/sys/windows/registry` lee:

- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`
- `HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`
- `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`

Se usan `DisplayName`, `DisplayVersion`, `Publisher`, `InstallLocation`.
Se excluyen `SystemComponent=1`, `ParentKeyName`, `WindowsInstaller` con
`KB######` y entradas sin nombre/versión. Se deduplica por nombre+versión y se
prefiere la entrada con `InstallLocation`.

**Puertos.** `GetExtendedTcpTable` de `iphlpapi.dll` con
`TCP_TABLE_OWNER_PID_LISTENER` para IPv4 (`MIB_TCPROW_OWNER_PID`) e IPv6
(`MIB_TCP6ROW_OWNER_PID`). Se traduce la dirección local con `netip` y la misma
regla de ámbito que Linux (`0.0.0.0`/`::` → `todas`, loopback → `loopback`,
otra → `red`). El PID se resuelve a servicio con el mapa del SCM; si no, se
intenta `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` +
`QueryFullProcessImageName` para el nombre del proceso. Un fallo de permisos
degrada con aviso y no aborta.

**Host.** Se leen de
`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`: `ProductName`,
`DisplayVersion`, `CurrentBuildNumber`, `UBR`, `EditionID` y
`CurrentMajorVersionNumber`. La arquitectura sale de `runtime.GOARCH`
(`amd64`→`x64`, `arm64`→`ARM64`).

### 4. Mapping Windows

`discovery.Product` gana un bloque opcional:

```go
type WindowsHints struct {
    Services    []string `json:"services"`
    Executables []string `json:"executables"`
    Software    []string `json:"software"`
}
```

`Mapping` indexa en minúsculas, sin `.exe` para ejecutables y con
`watchlist.Normalizar` para software. Se agregan:

- `ProductByWindowsService(name)`
- `ProductByWindowsExecutable(path)` (basename)
- `ProductByWindowsSoftware(displayName)`

La resolución de un servicio Windows es servicio → ejecutable → software y
conserva el orden del mapping actual. Los productos siguen siendo la clave
estable del catálogo (`openssh`, `apache2`, `windows`), para no duplicar CVEs.

`demo/mapping.json` agrega el producto `windows` con CPE
`microsoft`/`windows`, y bloques `windows` a los productos existentes
(`openssh` con `sshd`/`OpenSSH for Windows`, `apache2` con `httpd.exe`). El
mapping no pretende cubrir todo el software: lo no mapeado queda `—`.

### 5. MSRC

Nuevo paquete `internal/msrc`.

**Endpoints** (API pública, sin clave, observada el 2026-12-06):

- `GET https://api.msrc.microsoft.com/sug/v2.0/en-US/vulnerability`
  con `$select=cveNumber,cveTitle,severity,baseScore,vectorString,releaseDate,exploited`
  y paginación por `@odata.nextLink`.
- `GET https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct`
  con `$filter=baseProductName eq '<line>' and architecture eq '<arch>'` y
  paginación por `@odata.nextLink`.

Para `Windows 11 Version 24H2` + `x64` la API devolvió 4257 filas, un volumen
manejable. Se limita el body a 64 MiB y el timeout a 60 s.

**Caché.** Se usan dos entradas de `store.Cache`:

- `msrc:meta:v1` con el índice de vulnerabilidades (CVE, título, severidad,
  score, vector, fecha, `exploited`).
- `msrc:affected:<line-slug>:<arch>:v1` con las filas de `affectedProduct`.

Payload JSON comprimido con gzip. TTL 24 h. Sin red se usa el caché, aunque esté
vencido, y se informa su fecha; sin caché se devuelve error explícito. Un JSON
inválido o un HTTP distinto de 200 es error, nunca “sin CVEs”.

**Línea de producto.** Se deriva del registro:

| Registro | Línea MSRC |
| --- | --- |
| `ProductName=Windows 10 Pro`, `DisplayVersion=22H2` | `Windows 10 Version 22H2` |
| `ProductName=Windows 11 Pro`, `DisplayVersion=24H2` | `Windows 11 Version 24H2` |
| `ProductName=Windows Server 2022 Standard` | `Windows Server 2022` |
| `ProductName=Windows Server 2025 Datacenter` | `Windows Server 2025` |

Si no se puede derivar, se devuelve un error de cobertura y el host queda “sin
datos” con aviso. La arquitectura MSRC se mapea `amd64`→`x64`,
`arm64`→`ARM64`; otras arquitecturas quedan fuera de soporte.

**Matching.** Por cada CVE se agrupan las filas de la línea/arquitectura y se
descartan las que no tienen `fixedBuildNumber` numérico (por ejemplo Office, que
trae una URL). Se toma el **menor** build que corrige como referencia y se
compara numéricamente con el build instalado:

- instalado < referencia → `afecta`;
- instalado ≥ referencia → `no_afecta`.

La elección del menor build evita falsos negativos por filas duplicadas de la
misma línea; se documenta como límite para ramas de servicing múltiples.

**Catálogo.** `msrc.Catalog` implementa `catalog.Store`:

- `Snapshot()` = fecha de la última descarga/caché;
- `Counts()` = CVEs únicas revisadas/afectadas del producto `windows`;
- `ByProducts()` devuelve solo `afecta` (a diferencia del catálogo JSON, que
  devuelve todas), para que la prioridad no liste CVEs no aplicables.

Cada `catalog.CVE` lleva `Source=msrc`, `SeverityBySource={"msrc": ...}`,
`Summary=cveTitle`, `FixedVersion="KB<article> (<fixedBuild>)"` y
`Product="windows"`. KEV/EPSS se aplican después con el wrapper existente.

`--catalog` explícito sigue ganando sobre MSRC y se marca `catalog`, con aviso
de que puede no corresponder a Windows.

### 6. Integración en inventory y exposición

`inventory.Options` no cambia; `resolveSelection` y `Load` ramifican por
familia. `loadDetect` no se llama en Windows. `buildPriority`, historial,
triage, watch y noticias reutilizan el `Bundle` existente.

El servicio host `windows` lleva el puerto más amplio en `Listening`; así
`exposureByProduct` lo marca expuesto sin una regla especial en prioridad. Si
solo hay loopback, no se marca.

`enrich` hoy reemplaza `b.Sources`; se corrige para **agregar** las fuentes de
KEV/EPSS sin perder `msrc` (test de regresión). El resto del enriquecimiento no
cambia.

### 7. Exposición Windows

Se refactoriza `loadAccess` a una interfaz inyectable:

```go
type AccessSource interface {
    LastAccess(ctx context.Context, users []string) (Access, []string)
}
```

Linux conserva `lastlog` → `lastlog2` → `wtmp`. Windows usa
`security-log-4624`.

**Llaves.** `WindowsKeys` enumera perfiles con
`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\*` y lee:

- `%ProgramData%\ssh\administrators_authorized_keys` (grupo Administrators);
- `<perfil>\.ssh\authorized_keys`.

**Últimos accesos.** Se consulta el registro de seguridad:
`wevtutil qe Security /q:"*[System[(EventID=4624)]]" /rd:true /c:1000 /f:json`.
Se parsea `TimeCreated` y `TargetUserName`/`TargetDomainName`, se filtran
cuentas de máquina (`$`), `SYSTEM`, `LOCAL SERVICE`, `NETWORK SERVICE`, `DWM-*`
y `UMFD-*`, y se toma el evento más reciente por usuario. Sin auditoría, sin
permiso o con formato inesperado se devuelve warning y la revisión queda
incompleta; no se reporta al usuario como inactivo.

Telnet y “servicios en todas las interfaces” reutilizan los hallazgos por
puerto sin cambios.

### 8. Fixtures y demo

`demo/windows-fixtures.json`:

```json
{
  "host": {"product_name": "Windows 11 Pro", "display_version": "24H2", "build": "26100.9974", "architecture": "x64"},
  "services": [{"name": "sshd", "display_name": "OpenSSH SSH Server", "state": "running", "image_path": "C:\\Program Files\\OpenSSH\\sshd.exe", "pid": 1234}],
  "software": [{"name": "OpenSSH for Windows", "version": "9.5.0.0", "install_location": "C:\\Program Files\\OpenSSH"}],
  "listeners": [{"port": 22, "address": "0.0.0.0", "pid": 1234}],
  "warnings": []
}
```

`demo/msrc-fixtures.json` contiene `vulnerabilities`, `affected_products` y
`fetched_at`. El loader de fixtures implementa el mismo `Downloader` y no toca
la red. `--distro=windows --fixtures` selecciona ambos; `--fixtures` sin
`--distro=windows` conserva el host Debian.

Se agregan CVEs Windows a `demo/kev.json`/`demo/epss.csv` para que la demo tenga
al menos un hallazgo en “Actuar ahora”; como sus IDs no existen en el catálogo
Linux, los golden actuales no cambian. Se agrega un golden Windows de 100x30.

### 9. Ruta del historial en Windows

`store.DefaultPath` se parte en una función pura
`defaultPath(goos, getenv, home string)` y un wrapper por plataforma:

- Linux/macOS: `XDG_DATA_HOME` o `<home>/.local/share/api-noticias-y-cves/scans.db`.
- Windows: `%LocalAppData%\api-noticias-y-cves\scans.db` (`os.UserCacheDir`),
  con fallback a `<home>\AppData\Local\...`.

Los tests de Linux conservan el comportamiento actual; el build Windows
verifica que la ruta no use `~/.local`.

### 10. TUI

- `packageLabel` ya compone familia/backend: `windows/registry`,
  `fixtures/windows`.
- El detalle de servicio elige la etiqueta: contenedor → `Imagen`, systemd →
  `Unidad`, Windows service → `Servicio`, host Windows → `Host`.
- La fecha MSRC se muestra con las fuentes (entrada `msrc` en `Bundle.Sources`
  o vía snapshot); los warnings de MSRC y permisos usan el banner existente.
- Los golden se actualizan solo si el cambio de etiquetas afecta el layout.

### 11. Testing y CI

- Tests puros en Linux: mapping, `DiscoverWindowsWith`, comparación de builds,
  derivación de línea, parseo/paginación MSRC, parseo del evento 4624, ruta por
  SO y fixtures.
- Código `//go:build windows` se valida con:
  `GOOS=windows GOARCH=amd64 go build ./...`,
  `GOOS=windows GOARCH=arm64 go build ./...` y
  `GOOS=windows go vet ./...`.
- Los colectores nativos se prueban en una VM Windows (amd64) con y sin
  administrador; se guarda la salida como evidencia.
- Contrato: `inventory --fixtures --distro=windows --json` pasa por
  `ingest.Decode`, y el panel acepta los `kind` nuevos.
- CI: job Linux actual + job de compilación cruzada Windows amd64/arm64.

## Flujo

```text
inventory/tui
  -> Detect (override | GOOS | os-release | probe)
  -> familia windows?
       fixtures -> WindowsData + MSRC fixture
       real     -> collectWindows (SCM + registry + TCP table + host)
     -> DiscoverWindowsWith
     -> detección: --catalog | MSRC (caché diaria)
     -> KEV/EPSS (por CVE)
     -> exposición (Telnet, todas, SSH 4624)
     -> prioridad + historial
  -> inventory --json / TUI
```

## Risks / Trade-offs

- **MSRC por build puede sobre/sub-reportar** en líneas con varias ramas de
  servicing → se usa el menor `fixedBuildNumber` de la línea/arquitectura, se
  testea con filas múltiples y se documenta el límite.
- **La API MSRC cambia o limita requests** → endpoints y campos aislados en
  `internal/msrc`, fixtures, caché, body/timeout y error explícito.
- **Permisos variables de SCM/registro/registro de seguridad** → cada fuente
  degrada con warning; el inventario sigue. La revisión SSH se declara
  incompleta.
- **Mapeo de software incompleto** → los servicios sin match quedan `sin
  mapeo`/`—`; no se inventan conteos. El mapping es curado y extensible.
- **Office/M365 no se detecta** porque MSRC publica una URL, no un build →
  fuera de alcance declarado; se muestra `—`.
- **`wevtutil` localizado** → se parsea JSON y nombres de evento estables; si
  no se puede, la revisión queda incompleta. Se evalúa la API nativa de eventos
  si el parser falla en la VM.
- **Tests cruzados no ejecutan APIs nativas** → build tags + cross-build + VM
  manual; el CI no simula Windows.
- **Cambios de contrato** → solo valores y `kind` aditivos; test de contrato con
  `ingest.Decode` y `contract_version=1`.

## Migration Plan

- Sin migraciones de base ni cambios de rutas del servidor.
- Nuevo binario `tui.exe`; Linux conserva el comportamiento actual.
- Rollback: usar el binario anterior; Windows no era soportado, no hay datos
  previos que migrar.
- Actualizar README/ROADMAP/TODO y CI en el mismo MR.

## Open Questions

- Ninguna que cambie specs, alcance o tareas. El rate limit exacto de MSRC se
  medirá en implementación; el diseño ya usa caché diaria y una descarga por
  línea/arquitectura.
