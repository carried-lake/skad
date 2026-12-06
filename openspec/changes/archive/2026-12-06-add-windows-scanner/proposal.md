# Proposal: escáner nativo en Windows

## Why

El escáner local solo descubre de verdad en Linux. `cmd/tui` ya compila para
Windows (`GOOS=windows go build ./...` pasa), pero en ejecución depende de
`systemd`, `dpkg`/`pacman`, `ss` y `podman`; en Windows esas fuentes no existen
y el inventario falla o queda vacío. Extender el binario a Windows permite
responder la misma pregunta del north star en las máquinas donde hoy no corre:
qué está expuesto, qué CVEs explotables tiene y qué cambió desde el último
escaneo.

La extensión se implementa como descubrimiento nativo, no como escaneo remoto:
el binario corre en cada máquina, igual que en Linux. La detección de CVEs usa
la fuente nativa de Microsoft (MSRC Security Update Guide), porque Trivy no
cubre el host Windows y el catálogo Debian no aplica.

## Decisiones confirmadas (encuesta 2026-12-06)

1. Alcance: **escáner nativo en Windows** (`cmd/tui`). El servidor/panel
   (`cmd/server`) sigue en Linux; no se porta ni se promete deploy en Windows.
2. Cobertura de la primera iteración: **paridad C1–C6** — servicios, software y
   puertos, detección de CVEs, KEV/EPSS, exposiciones del host, historial/diff y
   TUI priorizada.
3. Fuente de CVEs: **MSRC Security Update Guide** por producto y build, con
   caché local diario. No se usa NVD/CPE como fuente de detección en esta fase.
4. Soporte objetivo: Windows 10 22H2, Windows 11 y Windows Server 2019/2022/2025
   en x64 y ARM64. Una versión no reconocida se degrada con aviso, nunca a un
   “0 CVEs” silencioso.

## What Changes

- Agregar la familia `windows` a la detección de plataforma: por `GOOS` en
  ejecución real, por `--distro=windows`/`DISTRO=windows` como override y por
  fixtures para la demo determinista. `auto` sigue siendo el default.
- Implementar descubrimiento nativo en Windows con APIs del sistema:
  - servicios en ejecución desde el Service Control Manager (SCM);
  - software instalado desde el registro (uninstall keys de 64/32 bits y
    usuario), usado para resolver versiones y aliases;
  - sockets TCP en escucha con `GetExtendedTcpTable`, ámbito
    `loopback`/`red`/`todas` y PID dueño;
  - resolución PID → servicio/ejecutable para asociar puertos a servicios.
- Resolver productos con el mapping curado, extendido con servicios,
  ejecutables y aliases de software Windows. Los servicios mapeados exponen su
  CPE igual que en Linux, para que `POST /api/scans` y la watchlist sigan
  funcionando sin cambios de contrato.
- Agregar el producto host `windows` (sistema operativo) con versión, build,
  arquitectura y CPE. Su exposición se deriva de los puertos del host; así las
  CVEs del sistema pueden entrar a “Actuar ahora” cuando corresponda.
- Implementar la detección con MSRC:
  - descargar metadata de vulnerabilidades y `affectedProduct` de la línea de
    producto instalada (por ejemplo `Windows 11 Version 24H2` + `x64`);
  - comparar el build instalado (`CurrentBuildNumber` + `UBR`) contra
    `fixedBuildNumber` numérico y contar CVEs revisadas/afectan por CVE único;
  - cachear en SQLite con TTL diario y usar el caché sin red, informando su
    fecha; sin caché ni red, degradar con error explícito;
  - mantener KEV/EPSS y la regla “una opinión por fuente”.
- Adaptar las revisiones de exposición: Telnet y servicios en todas las
  interfaces reutilizan los hallazgos por puerto; “SSH sin uso” lee
  `authorized_keys` de OpenSSH for Windows y últimos accesos del registro de
  eventos de seguridad (4624), declarando la revisión incompleta si faltan
  permisos o auditoría.
- Mantener el contrato de `inventory --json` (`contract_version=1`) de forma
  aditiva: `distro=windows`, `package_backend=registry`, `package_source`
  (`goos`, `override` o `fixtures`) y nuevos `kind` de servicio. No se
  renombran campos existentes.
- Agregar fixtures deterministas de Windows (`demo/windows-fixtures.json`,
  `demo/msrc-fixtures.json`) para correr la demo en Linux/CI con
  `--distro=windows --fixtures`, sin comandos del host ni red.
- Guardar el historial SQLite en el directorio de datos del usuario de Windows
  (`%LocalAppData%`) en vez de `~/.local/share`.
- Actualizar TUI, README, ROADMAP/TODO y CI: cabecera `windows/registry`,
  etiquetas de servicio/host, fuente MSRC y job de compilación cruzada para
  Windows.

## Capabilities

### New Capabilities

- `windows-discovery`: descubrimiento nativo de servicios, software, puertos y
  producto del sistema operativo en Windows; mapping/CPE, fixtures y límites
  de permisos y cobertura.

### Modified Capabilities

- `distro-discovery`: la familia detectada incluye `windows`; el override y la
  observabilidad aceptan `windows`; la política de catálogo usa MSRC y no el
  catálogo Debian por defecto.
- `vuln-detection`: Trivy se limita a hosts Linux y contenedores; se agrega la
  detección por build con MSRC para Windows, con caché y degradación.
- `host-exposure`: “SSH sin uso” cubre OpenSSH for Windows y el registro de
  eventos 4624, y declara la revisión incompleta cuando falta permiso.
- `inventory-tui`: la cabecera muestra `windows/registry` y la fuente MSRC; el
  detalle distingue servicio/host de Windows y muestra la fuente `msrc`.
- `local-inventory`: `--fixtures` elige el host sintético según la familia
  (`debian` o `windows`) sin ejecutar comandos del host ni red.

## Impact

- Código: `internal/discovery` (familia, mapping, colectores Windows,
  `DiscoverWindows`), `internal/inventory` (rama Windows y MSRC), nuevo
  `internal/msrc`, `internal/exposure` (SSH Windows), `internal/tui`
  (etiquetas), `internal/store` (ruta por SO), `cmd/tui` (flag/valores) y
  `cmd/server` solo de forma indirecta por el contrato.
- Datos: `demo/mapping.json`, `demo/windows-fixtures.json`,
  `demo/msrc-fixtures.json`, fixtures KEV/EPSS y golden de la TUI.
- Dependencias: `golang.org/x/sys/windows` (ya está en `go.sum` como indirecta)
  y APIs nativas de Windows; no se agrega CGO.
- Contrato: sin `contract_version` nuevo; valores y `kind` aditivos. El server
  no cambia rutas ni validaciones.
- CI: `go test`, `go vet`, `gofmt` y builds cruzados `GOOS=windows` en amd64 y
  arm64. La aceptación funcional requiere una VM Windows real.
- Documentación: README (build/run, permisos, límites), ROADMAP/TODO, demo.

## Fuera de alcance

- Portar `cmd/server`/panel/Postgres a Windows y desplegar el panel en Windows.
- Escaneo remoto de máquinas Windows por SSH/WinRM; el binario corre en cada
  host, como en Linux.
- Detección de CVEs para software no-Microsoft o para aplicaciones Microsoft
  cuyo fix en MSRC no es un build numérico (por ejemplo Microsoft 365/Office:
  el campo es una URL de release notes). Esos productos se inventarían y
  muestran `—`/“sin datos”, nunca 0.
- Trivy sobre el host Windows, NVD/CPE como fuente de detección, Windows
  Containers, WSL y subsistemas Linux.
- C7 (noticias por país) y C8 (watch/SIEM) no se re-verifican en Windows en
  esta fase; `watch` puede heredar el flujo compartido, pero no es criterio de
  aceptación.
- Windows 7/8/8.1, x86 de 32 bits y versiones sin soporte de MSRC.
- Firewall/NAT/IP pública: el ámbito `todas` sigue siendo una señal, no una
  prueba de exposición a internet.
