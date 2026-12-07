# TODO: api-noticias-y-cves

Actualizado: 2026-12-06
Leyenda: `[ ]` pendiente, `[x]` hecho, `[~]` en curso.

Lista accionable: solo lo pendiente. El historial de ítems cerrados con su
evidencia vive en
[`docs/done/2026-12-06-historial.md`](docs/done/2026-12-06-historial.md) y el
estado por fase en [`ROADMAP.md`](ROADMAP.md).

Ordenado por prioridad. Un ítem no se marca hecho sin evidencia: test que falla
antes, test que pasa después o comando ejecutado con su salida.

## C11: detección nativa sin Trivy

En curso 2026-12-06 con el change `remove-trivy-native-detection`. La
documentación y las specs ya están escritas y la detección nativa (OSV en
Debian/Ubuntu, tracker de Arch y MSRC en Windows) ya está implementada; falta la
validación final y el MR. El binario, el instalador y los fixtures de Trivy se
retiraron. El resumen funcional está en
[`docs/resumen.md`](docs/resumen.md) y el plan en
[`openspec/changes/remove-trivy-native-detection/`](openspec/changes/remove-trivy-native-detection/).

### [~] Reemplazo de Trivy por fuentes nativas

- **Alcance:** `internal/detect`, wiring en `internal/inventory`, release y
  paquete fuente en `internal/discovery`, caché en SQLite, contenedores
  Debian/Ubuntu/Arch y limpieza de artefactos.
- **Fuera de alcance:** imágenes RPM/Oracle Linux, NVD/CPE local y escaneo
  remoto.
- **Aceptación:** `go test ./...`, `go vet ./...`, `gofmt`, builds y smoke real
  en Debian/Ubuntu y Arch; sin red se usa el caché y sin caché los conteos
  quedan en `—`. Ver `tasks.md` del change.

## C10: escáner nativo en Windows

Implementado 2026-12-06 con el change `add-windows-scanner` (descubrimiento
nativo, MSRC, fixtures, TUI y CI de compilación cruzada). La verificación
automática está verde; falta la aceptación manual en hardware real. El código
de 5.4 (lectores nativos de llaves y `wevtutil`, elegidos por `runtime.GOOS`)
está cerrado con build y vet cruzados; su prueba en VM se incluye en esta
aceptación.

### [ ] Aceptación manual en VM Windows 11 amd64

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
- **Nota:** no bloquea el resto de F4/F5; es la evidencia pendiente de C10.

## F7: ingestión de escaneos en el servidor

Cerrado 2026-12-06 con el change `add-scan-ingestion`. Cerró la parte pendiente
de F2: `POST /api/scans`, watchlist `scan` por host, migración `000006` y
frescura por host en el panel. Ver
[`ROADMAP.md`](ROADMAP.md#f7--ingestión-de-escaneos-en-el-servidor).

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

## Notas de planificación

- F7 quedó cerrado; F5 puede empezar sobre el outbox de C8.
