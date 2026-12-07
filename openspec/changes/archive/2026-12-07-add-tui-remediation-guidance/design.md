# Design

## Context

Ver `proposal.md` para la motivación. El estado actual que condiciona el diseño:

- `internal/tui/view.go` arma el detalle priorizado como una lista de líneas y
  la recorta con `fill(lines, contentH, contentW)`. No hay desplazamiento: lo
  que excede la altura del panel se pierde.
- `renderPriorityDetail` ya muestra "Resumen" con `candidate.Summary` como
  último bloque.
- `priority.Candidate` tiene lo necesario para decidir: `Kind`, `Service`,
  `Port`, `CVEID`, `FixedVersion`, `Evidence`, `Source` y `Key`.
- El `Model` de la TUI conserva `distro`, `packageBackend` y `packageSource`
  del `inventory.Bundle`; no hace falta volver a detectar la familia.
- Los hallazgos de exposición usan `Kind` `telnet`, `ssh-unused` y
  `all-interfaces`, con `Evidence` y `Key` que identifican puerto o usuario.
- El popup de CVE ya tiene desplazamiento propio; el detalle no.

## Goals / Non-Goals

**Goals:**

- Producir, sin red ni efectos secundarios, un plan de remediación determinista
  por hallazgo, reutilizable y testeable fuera de la TUI.
- Renderizar ese plan en un panel propio debajo de los dos paneles, con pasos
  numerados y comandos de referencia adaptados a Debian/Ubuntu, Arch y Windows.
- Mantener el desplazamiento del detalle para su contenido largo, aunque la
  solución ya esté siempre visible.

**Non-Goals:**

- Ejecutar comandos, aplicar parches o editar archivos del sistema.
- Cambiar `priority.Candidate`, el contrato de `inventory --json` o el servidor.
- Agregar referencias de NVD/OSV al catálogo o consultar avisos en vivo.
- Reescribir el detalle de la vista de inventario por servicio.

## Decisions

### D1: Paquete `internal/remediation` con función pura

Se crea `internal/remediation` con:

```go
type Env struct {
    Family  string // debian, arch, windows, unknown o vacío
    Backend string // dpkg, pacman, registry o vacío
}

type Step struct {
    Text    string // instrucción breve
    Command string // comando de referencia; vacío si no aplica
}

type Plan struct {
    Summary string
    Steps   []Step
}

func For(candidate priority.Candidate, env Env) (Plan, bool)
```

`For` devuelve `false` cuando el tipo de hallazgo no tiene guía; la TUI usa ese
caso para mostrar "sin recomendación disponible". No importa `internal/tui` ni
lee el entorno: todo entra por parámetros, así los tests no dependen del host.

**Alternativas descartadas:**

- Armar los textos dentro de `view.go`: mezcla presentación con reglas de
  negocio y hace imposible testear la guía sin renderizar la TUI.
- Agregar el plan a `priority.Candidate`: contamina el contrato JSON y obliga a
  recalcular al cambiar la familia.

### D2: Derivar la guía solo de datos existentes

No se agregan fuentes ni campos. El plan se construye con:

| Dato | Uso |
| --- | --- |
| `Kind` | Elegir CVE o el tipo de exposición |
| `Service` | Nombre del paquete o servicio afectado |
| `Port` | Puerto del hallazgo de exposición |
| `FixedVersion` | Versión, KB o build que corrige |
| `Source` | Distinguir MSRC del catálogo de distro |
| `Evidence` | Ruta de `authorized_keys` y contexto mostrado al usuario |
| `Key` | Usuario en los hallazgos `ssh-unused` |
| `Env.Family/Backend` | Elegir `apt`, `pacman` o pasos de Windows |

Si un dato falta (por ejemplo, `FixedVersion` vacía o `Port` vacío), el paso se
degrada a una instrucción verificable, nunca a un valor inventado.

### D3: Matriz de remediación

**CVE con `FixedVersion`:**

| Familia/backend | Comando de actualización | Verificación |
| --- | --- | --- |
| `debian`/`dpkg` | `sudo apt install --only-upgrade <paquete>` | `dpkg-query -W -f='${Version}' <paquete>` |
| `arch`/`pacman` | `sudo pacman -Syu` (actualización completa) | `pacman -Q <paquete>` |
| `windows` o `Source=msrc` | sin comando; instalar la KB/build desde Windows Update | confirmar build y reiniciar |
| desconocida | sin comando; actualizar el paquete a la versión corregida | volver a escanear con `r` |

En todos los casos se agrega un paso para reiniciar el servicio afectado y
volver a escanear con `r`, sin nombrar unidades que el candidato no expone.

**CVE sin `FixedVersion`:**

- Resumen: "La fuente no publica una versión corregida para esta CVE."
- Pasos: revisar el aviso del proveedor, reducir la exposición (cerrar puerto o
  limitar a red interna) y reevaluar el triage. Sin comando de actualización.

**Exposición:**

- `telnet`: `ss -ltnp 'sport = :23'`, deshabilitar el servicio o bloquear
  `23/tcp` en el firewall (`sudo ufw deny 23/tcp` como referencia) y verificar.
- `ssh-unused`: quitar la llave del `authorized_keys` indicado en la evidencia
  como acción manual; si el usuario no se usa, deshabilitar la cuenta. No se
  genera un `sed` destructivo.
- `all-interfaces`: limitar el servicio a loopback o a la red interna
  (`ss -ltnp 'sport = :<puerto>'` para identificarlo); si debe ser público,
  restringir el origen en el firewall y verificar.

### D4: Panel propio de solución

`renderPriorityBody` reparte el alto disponible entre la fila de paneles
(hallazgos + detalle) y un tercer panel "Solución" a todo el ancho, debajo de
ambos. El panel se arma con `solutionLines(width)`:

```text
Solución
Actualizar apache2 a 2.4.67-1.
1. Actualiza el paquete.
   $ sudo apt install --only-upgrade apache2
2. Verifica la versión instalada.
   $ dpkg-query -W -f='${Version}' apache2
3. Reinicia el servicio afectado y vuelve a escanear con r.
```

El alto del panel se deriva de las líneas necesarias, con un mínimo de 5 y un
máximo que deja al menos 7 filas para la fila superior; si no hay espacio
(`bodyHeight < 6`) se mantiene el layout anterior sin panel. Los pasos se
numeran y se envuelven con sangría; los comandos llevan `$` y se envuelven con
sangría de continuación. Si `For` devuelve `false`, se muestra una sola línea
muteada "sin recomendación disponible". La sección deja de dibujarse dentro del
detalle para no duplicar contenido.

**Alternativa descartada:** dejar la solución en el detalle y pedir `tab` + `j`.
Queda fuera de la vista en terminales angostas y el usuario no descubre que hay
contenido debajo.

### D5: Desplazamiento del detalle priorizado

- Se mantiene `detailOffset int` para el panel de detalle.
- `renderPriorityDetail` calcula `maxOffset` con el alto de la fila superior y
  recorta el contenido; el offset guardado se clampea en cada render, así un
  redimensionado nunca deja la pantalla vacía.
- Con `view == viewPriority` y `focus == focusDetail`, las teclas `j`/`k`,
  `pgup`/`pgdown`, `home` y `end` ajustan `detailOffset`. Con el foco en la
  lista, la navegación sigue igual.
- `detailOffset` vuelve a 0 al cambiar de hallazgo (`movePriority`), al rotar
  severidad, al recargar y al entrar un inventario nuevo.
- El footer, cuando el foco está en el detalle, muestra `j/k desplazar` en vez
  de `j/k mover`; la ayuda explica que el detalle se desplaza. El panel de
  solución no requiere foco: está siempre visible debajo.

**Alternativa descartada:** truncar el contenido y confiar en el popup. Deja la
sección inalcanzable para Telnet/SSH y no cumple el objetivo.

### D6: Alcance de la documentación

Actualizar `docs/resumen.md` (sección de priorización y TUI) y
`docs/tutorial-skad.md` (tabla de teclas y descripción del detalle). No se toca
el contrato JSON ni la API.

## Risks / Trade-offs

- **Comandos largos en paneles angostos** → se envuelven con sangría; el texto
  sigue visible aunque no sea copiable en una sola línea. Los comandos se
  mantienen cortos y sin rutas inventadas.
- **Paquete distinto del servicio/unidad** → el plan solo nombra el paquete
  (`candidate.Service`) y pide reiniciar el servicio afectado sin inventar una
  unidad.
- **Actualización parcial en Arch** → se usa `pacman -Syu` y se advierte que es
  completa; no se sugiere `pacman -S <paquete>`.
- **KB de Windows con formato variable** → si `FixedVersion` no contiene un
  `KB`, el plan muestra solo "instalar la actualización" y el build disponible.
- **Parsing de usuario o ruta desde `Key`/`Evidence`** → si no se puede extraer
  con seguridad, el paso queda genérico ("la llave indicada en la evidencia").
- **Guía desactualizada respecto del proveedor** → el texto aclara que son
  comandos de referencia y que la fuente del hallazgo manda; no se presenta
  como ejecución automática.
- **Scroll y selección comparten `j`/`k`** → el comportamiento depende del foco
  y el footer lo indica; los tests cubren ambos modos.

## Migration Plan

- Sin migraciones de datos ni cambios de contrato.
- Cambio aditivo en la TUI: si algo falla en el planner, la sección muestra el
  fallback y el resto de la pantalla no cambia.
- Rollback: revertir el commit del cambio; no queda estado persistido nuevo.

## Open Questions

Ninguna que cambie el alcance o los specs. Exponer el plan en
`inventory --json` queda explícitamente fuera de alcance y puede evaluarse en
otro cambio.
