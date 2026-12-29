# Design: aceptación manual de C10 en VM Windows 11 amd64

## Context

Ver `proposal.md`. El escáner Windows ya tiene verificación automática y
documentación de uso; lo que falta es una corrida real que pruebe las APIs
Win32 (SCM, registro, `GetExtendedTcpTable`, `wevtutil`) y el comportamiento
con y sin privilegios. El repo exige evidencia ejecutable para cerrar un ítem
(`TODO.md`), y la aceptación de 8.5 quedó fuera del change archivado.

Restricciones: un change = un MR; no se toca código en un change de
verificación; la evidencia se versiona sin datos sensibles de la máquina.

## Goals / Non-Goals

**Goals:**

- Producir evidencia reproducible y saneada de la aceptación en Windows 11
  amd64, en dos contextos de permisos.
- Dejar criterios pass/fail explícitos para cerrar C10 sin ambigüedad.

**Non-Goals:**

- Reparar defectos encontrados (van a un change aparte).
- Repetir builds cruzados, `go test ./...`, `go vet` o `gofmt` (cubiertos por
  8.4 y CI).
- Probar Windows Server, ARM64, Windows 10 ni escaneo remoto.
- Versionar el JSON crudo del inventario o capturas con datos de la VM.

## Decisions

1. **Evidencia en Markdown versionado, no JSON crudo.**
   - Se publica `docs/done/<fecha>-c10-vm-windows.md` con comandos, salida
     recortada y una tabla de criterios.
   - Alternativa descartada: commitear `inventory.json` completo; expone
     hostname, usuarios, rutas, SIDs e IP y crece sin aportar revisión.
   - El JSON se conserva fuera del repo durante la corrida para consultar
     campos puntuales; solo se citan extractos saneados.

2. **Dos corridas con bases separadas, sin administrador primero.**
   - Orden: no elevada y luego elevada, con `--db` distintos
     (`c10-noadmin.db`, `c10-admin.db`).
   - Motivo: la corrida elevada puede leer más claves y el registro 4624;
     mezclar bases oculta qué aportó el privilegio.
   - Alternativa descartada: una sola base para ambas corridas; contamina el
     diff y las cachés.

3. **Commit y binario fijados en la evidencia.**
   - Registrar `git rev-parse HEAD`, `go version`, `GOOS`/`GOARCH` y el
     SHA-256 de `tui.exe`.
   - Motivo: la aceptación vale para ese artefacto; sin hash no es
     reproducible.

4. **Diff con cambio controlado y reversible.**
   - Escaneo A con base nueva, cambio controlado (detener o iniciar un
     servicio no crítico identificado en la VM) y escaneo B.
   - Se restaura el servicio al estado original al terminar y se registra el
     comando y el resultado.
   - Si la VM no permite tocar servicios, se acepta como evidencia parcial:
     dos escaneos sin cambios y `changes` vacío, anotando la limitación. No se
     inventa un diff.

5. **MSRC online y caché offline con la misma base.**
   - Primera corrida con red; segunda con la interfaz desconectada, misma base:
     mismos conteos, `source` con fecha y aviso de caché si corresponde.
   - Si no se puede desconectar la red, se registra "no ejecutado" y la
     aceptación queda parcial en ese criterio.

6. **Sin administrador se espera degradación declarada, no fallo.**
   - Criterio: el inventario termina, mantiene servicios/software/puertos y la
     revisión SSH se marca incompleta si no puede leer 4624/llaves.
   - Se compara contra la corrida elevada; si no hay diferencia, se anota que
     la VM tenía auditoría o permisos suficientes, sin declararlo fallo.

7. **Un criterio fallido bloquea el cierre de C10.**
   - La evidencia marca FAIL y `TODO.md`/`ROADMAP.md` siguen abiertos.
   - El arreglo se planifica en un change nuevo enlazado desde la evidencia.

## Risks / Trade-offs

- **VM no disponible o sin admin** → el change queda bloqueado; no se cierra
  C10 con evidencia simulada. Mitigación: registrar el bloqueo y la fecha.
- **MSRC sin red o rate limit** → conteos `—` con aviso. Mitigación: corrida
  online previa y caché; documentar la fecha de fuente.
- **`wevtutil` localizado o auditoría deshabilitada** → revisión SSH
  incompleta. Mitigación: es un resultado aceptable; se documenta el mensaje.
- **Fuga de datos de la VM** → checklist de saneo antes de commitear (hostname,
  usuario, IP, SID, rutas, correos).
- **Evidencia desactualizada** → hash y commit en el encabezado; si el binario
  no coincide, la evidencia no aplica.
- **Diff no reproducible por servicios cambiantes** → usar solo el cambio
  controlado; ignorar ruido del sistema y anotarlo.

## Migration Plan

No hay migración: solo documentación y checklists. Rollback: revertir el commit
de evidencia y dejar C10 abierto.

## Open Questions

- Proveedor y acceso a la VM (Hyper-V, VirtualBox, cloud) se decide al
  ejecutar; no cambia el protocolo ni las tareas.
