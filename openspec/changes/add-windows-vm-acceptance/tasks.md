# Tasks: aceptación manual de C10 en VM Windows 11 amd64

## 1. Preparación de la VM y del artefacto

- [x] 1.1 Confirmar el estado de partida (rojo): el ítem de aceptación sigue
  `[ ]` en `TODO.md` y no existe `docs/done/2026-12-06-c10-vm-windows.md` con
  `Test-Path` (Windows) o `test -f` (Linux). Verificación: ambos comandos
  confirman la ausencia; no se marca nada como hecho todavía.
- [ ] 1.2 Registrar el entorno en la VM: `winver`, `Get-ComputerInfo |
  Select OsName,OsVersion,OsBuildNumber,OsArchitecture`, `go version` y
  `git rev-parse HEAD`. Verificación: la salida confirma Windows 11 amd64 y el
  commit que se va a aceptar; se copia al borrador de evidencia.
- [ ] 1.3 Compilar el binario desde ese commit con `go build -o tui.exe
  ./cmd/tui` y calcular `Get-FileHash .\tui.exe -Algorithm SHA256`.
  Verificación: el build termina sin error y el hash queda registrado junto al
  commit.

## 2. Corrida sin administrador

- [ ] 2.1 Ejecutar `.\tui.exe inventory --json --db .\c10-noadmin.db >
  inv-noadmin.json` en PowerShell no elevado. Verificación (rojo → verde): antes
  el archivo no existe; después el JSON parsea con
  `Get-Content inv-noadmin.json -Raw | ConvertFrom-Json` y muestra
  `distro=windows`, `package_backend=registry` y `package_source=goos`.
- [ ] 2.2 Revisar en ese JSON servicios, software, puertos y producto host:
  al menos un servicio Win32 con PID, paquetes desde registro (64 bits,
  `WOW6432Node` o `HKCU`), listeners con ámbito `loopback`/`red`/`todas` y el
  host `windows` con build y arquitectura. Verificación: los campos existen y
  los conteos no son cero; se citan extractos saneados.
- [ ] 2.3 Abrir la TUI con `.\tui.exe --db .\c10-noadmin.db` y recorrer
  Actuar ahora, Revisar después, inventario (`v`) y detalle. Verificación:
  captura o registro textual donde la cabecera muestre `windows/registry`, la
  fuente MSRC y los avisos de revisión SSH incompleta; se guarda como evidencia
  saneada.
- [ ] 2.4 Ejecutar la demo determinista en la VM con `.\tui.exe inventory
  --fixtures --distro=windows --json --db .\c10-fixtures.db >
  inv-fixtures.json`. Verificación: `distro=windows`,
  `package_source=fixtures`, sin warnings de lectura del host real, y el mismo
  conjunto de campos que en Linux/CI para el fixture Windows 11 24H2.
- [ ] 2.5 Confirmar la degradación esperada sin privilegios: en
  `inv-noadmin.json` o en la TUI, la revisión de accesos SSH se declara
  incompleta si no puede leer 4624/llaves, y el inventario sigue con servicios,
  software y puertos. Verificación: existe el warning accionable y no hay
  aborto ni conteos inventados en `0`.

## 3. MSRC online y caché offline

- [ ] 3.1 Con red, ejecutar de nuevo `.\tui.exe inventory --json --db
  .\c10-msrc.db > inv-msrc-online.json` y registrar los conteos MSRC
  (revisadas/afectadas), la línea de producto y la fecha de fuente.
  Verificación: los conteos son numéricos o `—` con aviso, nunca `0` por
  defecto; la fuente es `msrc`.
- [ ] 3.2 Desconectar la red de la VM y repetir con la misma base:
  `.\tui.exe inventory --json --db .\c10-msrc.db > inv-msrc-offline.json`.
  Verificación: los conteos coinciden con la corrida online, se usa el caché y
  la salida/TUI indica la fecha de la fuente cacheada.
- [ ] 3.3 Restaurar la red y, si no se pudo desconectar, registrar en la
  evidencia "no ejecutado" con el motivo. Verificación: la tabla de criterios
  queda marcada como parcial en ese punto, sin declarar PASS.

## 4. Diff y triage

- [ ] 4.1 Con base nueva, ejecutar el escaneo A:
  `.\tui.exe inventory --json --db .\c10-diff.db > scan-a.json`.
  Verificación: el JSON incluye el bloque `changes` y no aborta.
- [ ] 4.2 Aplicar un cambio controlado y reversible (por ejemplo, detener o
  iniciar un servicio no crítico identificado en la VM) y ejecutar el escaneo
  B con la misma base: `.\tui.exe inventory --json --db .\c10-diff.db >
  scan-b.json`. Verificación: `changes` de B lista el cambio esperado
  (`new`, `resolved` o `changed`) y el servicio se restaura a su estado
  original; si la VM no permite el cambio, se documenta como evidencia
  parcial con dos escaneos y `changes` vacío.
- [ ] 4.3 Ejecutar `.\tui.exe triage --json --db .\c10-diff.db` para listar
  claves y luego `.\tui.exe triage --set "<clave>" --state en_revision --note
  "aceptación C10" --json --db .\c10-diff.db`. Verificación: la lista inicial
  responde y el cambio de estado se refleja al volver a listar; se registran
  ambos JSON saneados.

## 5. Corrida con administrador

- [ ] 5.1 Abrir PowerShell como administrador y ejecutar
  `.\tui.exe inventory --json --db .\c10-admin.db > inv-admin.json` con el
  mismo `tui.exe`. Verificación: el JSON parsea, conserva
  `distro=windows`/`registry` y agrega o completa la revisión SSH (4624 y
  llaves) cuando la auditoría está habilitada.
- [ ] 5.2 Comparar `inv-admin.json` contra `inv-noadmin.json`: servicios,
  software y puertos no deben desaparecer por elevar permisos; la diferencia
  esperada es la revisión SSH completa o un warning distinto. Verificación:
  tabla comparativa en la evidencia con conteos y warnings de ambas corridas.
- [ ] 5.3 Repetir la TUI elevada con `.\tui.exe --db .\c10-admin.db`.
  Verificación: la cabecera y el detalle se mantienen; si cambia el warning de
  SSH, queda documentado como efecto del privilegio.

## 6. Evidencia y cierre documental

- [ ] 6.1 Crear `docs/done/2026-12-06-c10-vm-windows.md` con: commit, hash,
  entorno, comandos ejecutados, salidas saneadas, tabla de criterios PASS/FAIL
  y limitaciones. Verificación: el archivo existe y cada criterio de la
  propuesta tiene fila con evidencia o "no ejecutado" y motivo.
- [ ] 6.2 Sanear la evidencia: hostname, usuario, IP, SID, rutas personales y
  correos reemplazados por marcadores; sin JSON completo ni capturas con
  datos identificables. Verificación: `git diff` del archivo no contiene esos
  datos y la nota de saneo está incluida.
- [ ] 6.3 Agregar el enlace al nuevo archivo en `docs/done/README.md`.
  Verificación: el enlace relativo resuelve al archivo creado.
- [ ] 6.4 Solo si todos los criterios son PASS, actualizar `TODO.md` (cerrar la
  aceptación de C10), `ROADMAP.md` (estado de C10 y Secuenciación) y marcar
  `8.5` en `openspec/changes/archive/2026-12-06-add-windows-scanner/tasks.md`
  con la ruta de la evidencia. Si hay FAIL, dejar los ítems abiertos y anotar
  el defecto en la evidencia. Verificación: los estados coinciden con la tabla
  de criterios y los enlaces resuelven.

## 7. Verificación final

- [ ] 7.1 Ejecutar `openspec validate add-windows-vm-acceptance --strict` y
  `git diff --check`. Verificación: validación sin errores y sin whitespace
  roto; si el change ya se archivó, validar las specs principales en su lugar y
  anotarlo.
- [ ] 7.2 Revisar que no se tocó código: `git diff --stat HEAD` solo lista
  `docs/done/`, `TODO.md`, `ROADMAP.md` y el `tasks.md` archivado. Verificación:
  no aparecen `cmd/`, `internal/`, migraciones ni `.gitlab-ci.yml`.

## Workflow follow-up

- Archivar el change con `/opsx-archive` después de la validación y del MR.
- Si la aceptación encontró defectos, abrir un change nuevo con la evidencia y
  no cerrar C10 hasta que se corrijan y se repita el criterio afectado.
