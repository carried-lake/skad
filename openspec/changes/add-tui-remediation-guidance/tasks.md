# Tasks

## 1. Planner de remediación

- [x] 1.1 Crear `internal/remediation` con `Env`, `Step`, `Plan` y `For`, y
  escribir `TestForSinTipoDevuelveFalso` que espera `false` para un `Kind`
  desconocido. Rojo: `go test ./internal/remediation -run TestForSinTipoDevuelveFalso`
  falla porque el paquete no existe. Verde: mismo comando pasa.
- [x] 1.2 Implementar la guía de CVE para Debian/Ubuntu y escribir
  `TestCVEDebian` (resumen con paquete y versión, comando `apt install
  --only-upgrade` y comando de verificación). Rojo: `go test
  ./internal/remediation -run TestCVEDebian`; verde con el mismo comando.
- [x] 1.3 Implementar la guía de CVE para Arch y escribir `TestCVEArch`
  (comando `pacman -Syu`, advertencia de actualización completa y verificación
  con `pacman -Q`). Rojo y verde: `go test ./internal/remediation -run
  TestCVEArch`.
- [x] 1.4 Implementar la guía de CVE para Windows/MSRC y escribir
  `TestCVEWindows` (menciona la KB o build de `FixedVersion`, Windows Update y
  reinicio, sin comando de gestor Linux). Rojo y verde: `go test
  ./internal/remediation -run TestCVEWindows`.
- [x] 1.5 Implementar la guía para familia desconocida o backend vacío y
  escribir `TestFamiliaDesconocida` (pasos genéricos, sin `apt` ni `pacman`).
  Rojo y verde: `go test ./internal/remediation -run TestFamiliaDesconocida`.
- [x] 1.6 Implementar el caso de CVE sin `FixedVersion` y escribir
  `TestCVESinVersionCorregida` (dice que no hay versión publicada, propone
  aviso del proveedor y mitigación, y no incluye comando de actualización).
  Rojo y verde: `go test ./internal/remediation -run TestCVESinVersionCorregida`.
- [x] 1.7 Implementar la guía de Telnet y escribir `TestTelnet` (pasos con
  `ss -ltnp 'sport = :23'`, deshabilitar o bloquear y verificar). Rojo y verde:
  `go test ./internal/remediation -run TestTelnet`.
- [x] 1.8 Implementar la guía de SSH sin uso y escribir `TestSSHSinUso` (extrae
  el usuario de `Key`, pide revisar `authorized_keys` como acción manual y
  sugiere deshabilitar la cuenta; no genera un `sed` destructivo). Rojo y
  verde: `go test ./internal/remediation -run TestSSHSinUso`.
- [x] 1.9 Implementar la guía de servicios en todas las interfaces y escribir
  `TestTodasLasInterfaces` (limitar a loopback o red interna, firewall de
  referencia y verificación con `ss`). Rojo y verde: `go test
  ./internal/remediation -run TestTodasLasInterfaces`.
- [x] 1.10 Agregar `TestPlanDeterminista` que llama `For` dos veces y compara
  resumen, pasos y comandos; verificar con `go test ./internal/remediation`.

## 2. Sección "Solución" en el detalle priorizado

- [x] 2.1 Separar el armado de líneas del detalle en
  `priorityDetailLines` y escribir `TestDetallePriorizadoMuestraSolucion`, que
  renderiza el modelo de prueba y espera "Solución", la versión corregida y
  `sudo apt install --only-upgrade apache2` debajo de "Resumen". Rojo: `go test
  ./internal/tui -run TestDetallePriorizadoMuestraSolucion`; verde con el mismo
  comando.
- [x] 2.2 Integrar `remediation.For` con `m.distro`/`m.packageBackend` y
  escribir `TestDetalleExposicionMuestraPasos`, que selecciona el hallazgo de
  Telnet del modelo de prueba y espera `sport = :23` y un paso de verificación.
  Rojo y verde: `go test ./internal/tui -run TestDetalleExposicionMuestraPasos`.
- [x] 2.3 Mostrar "sin recomendación disponible" cuando `For` devuelve `false`
  y escribir `TestDetalleSinRecomendacion` con un `Kind` desconocido. Rojo y
  verde: `go test ./internal/tui -run TestDetalleSinRecomendacion`.
- [x] 2.4 Actualizar el golden del detalle con `UPDATE_GOLDEN=1 go test
  ./internal/tui -run TestGolden100x30` y verificar que el nuevo contenido
  conserva 100x30 sin desbordes con `go test ./internal/tui -run
  TestGolden100x30`.

## 3. Desplazamiento del detalle priorizado

- [x] 3.1 Agregar `detailOffset` y el manejo de `j`/`k`, `pgup`/`pgdown`,
  `home` y `end` cuando el foco está en el detalle. Escribir
  `TestDetallePriorizadoSeDesplaza` en 80x20, enviar `tab` y varios `j`, y
  esperar que el render muestre "Solución". Rojo: `go test ./internal/tui -run
  TestDetallePriorizadoSeDesplaza`; verde con el mismo comando.
- [x] 3.2 Reiniciar el desplazamiento al cambiar de hallazgo y escribir
  `TestCambioDeHallazgoReiniciaScroll` (desplaza, vuelve a la lista, cambia de
  fila y verifica `detailOffset == 0`). Rojo y verde: `go test ./internal/tui
  -run TestCambioDeHallazgoReiniciaScroll`.
- [x] 3.3 Mostrar el atajo contextual en el footer y actualizar la ayuda;
  escribir `TestFooterConFocoEnDetalleMuestraDesplazar` (el footer contiene
  "desplazar" con foco en el detalle y "mover" con foco en la lista). Rojo y
  verde: `go test ./internal/tui -run TestFooterConFocoEnDetalleMuestraDesplazar`.

## 4. Documentación

- [x] 4.1 Actualizar `docs/resumen.md` con el bloque "Solución", qué familias
  cubre y que los comandos son de referencia. Verificación: `grep -n "Solución"
  docs/resumen.md` muestra la sección y `grep -n "desplazar" docs/resumen.md`
  menciona el detalle.
- [x] 4.2 Actualizar `docs/tutorial-skad.md` en la tabla de teclas y en la
  descripción del detalle. Verificación: `grep -n "desplazar" 
  docs/tutorial-skad.md` y `grep -n "Solución" docs/tutorial-skad.md` muestran
  las referencias.

## 5. Verificación de integración

- [x] 5.1 Ejecutar `go test ./...` y confirmar que la suite completa queda en
  verde.
- [x] 5.2 Ejecutar `go vet ./... && gofmt -l .` y confirmar que no hay errores
  ni archivos sin formatear.
- [x] 5.3 Ejecutar `go run ./cmd/tui --fixtures` y comprobar de forma manual que
  el detalle de una CVE y del hallazgo de Telnet muestran "Solución" debajo de
  "Resumen" y que se puede llegar con `tab` + `j`.

## Workflow follow-up

- Archivar el cambio con `/opsx-archive` después de la revisión y el merge.
- Sincronizar los specs delta con `/opsx-sync` si el proyecto lo requiere antes
  de archivar.

## 6. Panel de solución siempre visible

- [x] 6.1 Extraer el bloque a `solutionLines`/`renderSolutionPanel` y quitarlo
  del detalle; escribir `TestPanelSolucionSiempreVisible` que renderiza el
  modelo a 74x30 sin pulsar teclas y espera "Solución", el resumen y un paso de
  verificación. Rojo y verde: `go test ./internal/tui -run
  TestPanelSolucionSiempreVisible`.
- [x] 6.2 Repartir el alto entre la fila superior y el panel
  (`solutionPanelHeight`, `priorityTopHeight`), ajustar los tests de
  desplazamiento y actualizar los goldens; verificar con `UPDATE_GOLDEN=1 go
  test ./internal/tui -run 'TestGolden'` y `go test ./internal/tui`.
- [x] 6.3 Actualizar la documentación al panel propio y verificar `go test
  ./...`, `go vet ./...` y `gofmt -l cmd internal`; reconstruir el binario
  instalado y comprobar en `skad --fixtures` que la solución aparece sin
  pulsar teclas.
