# Proposal: evidencia auditable y brief para agentes

**Tipo:** negocio.

## Why

Un auditor no acepta una lista de hallazgos como evidencia: pide qué se revisó,
con qué comando, en qué máquina y fecha, con qué versión de skad y de la regla,
y qué quedó fuera. Hoy skad guarda hallazgos con evidencia textual sintetizada,
sin hash, sin versión de regla y sin cobertura del control; el diff solo compara
el último escaneo contra el anterior. Eso sirve para operar, no para auditar.

Este corte junta la evidencia trazable, el catálogo explícito de controles ISO
27001:2022 con lente de uso de IA, las reglas que deciden el estado y el brief
autocontenido que recibe un agente para explicar, verificar y proponer una
corrección. Lo que skad no puede observar se declara como no cubierto o parcial
en vez de aparentar cumplimiento.

## What Changes

- Cada escaneo produce **observaciones inmutables** por chequeo: máquina,
  fecha, comando o fuente, salida saneada, código de salida, versión de skad,
  hash de la observación y hash anterior encadenado.
- Se persisten en SQLite local **catálogo, evaluaciones y observaciones
  append-only** desde el primer escaneo, para poder muestrear un período después.
- Se incorpora un **catálogo curado ISO 27001:2022** con las 19 preguntas de uso
  de IA y los controles base A.8.5 y A.8.20 que cubren los hallazgos actuales.
  Cada entrada declara marco, edición, id, qué se revisa, cuándo cumple, qué
  queda fuera y cobertura (`parcial` o `ninguna`).
- Se implementan **reglas versionadas** y deterministas sobre los chequeos que
  ya existen: exposición Telnet, servicios en todas las interfaces, accesos SSH
  sin uso y CVEs afectadas o ya cubiertas. Cada evaluación registra estado
  (`cumple`, `no cumple`, `sin datos`), evidencia por hash, datos faltantes y
  versión de regla.
- Se agrega `skad brief --key <clave>` para emitir **un brief Markdown
  autocontenido** por evaluación en `no cumple` o `sin datos`, más
  `skad brief --list [--json]` para inventariar las evaluaciones disponibles.
  El brief delimita el texto no confiable, recorta lo innecesario, nunca expone
  valores secretos y deja explícito que el agente no decide el estado.
- Se documenta el modelo de integridad: el hash encadenado detecta cambios
  posteriores y ediciones accidentales en la base local, no impide que un
  administrador con escritura la reescriba. El anclaje externo queda fuera.

## Capabilities

### New Capabilities

- `audit-evidence`: observaciones inmutables con hash encadenado, catálogo de
  controles y reglas versionadas, evaluaciones con cobertura y persistencia
  local append-only del historial.
- `agent-brief`: brief Markdown autocontenido para un hallazgo o brecha, con
  redacción de secretos, delimitación de datos no confiables y estado decidido
  por la regla.

### Modified Capabilities

Ninguna. El contrato de escaneo, la TUI, el triage, el push y el panel
conservan su comportamiento actual; las capacidades nuevas se suman sobre el
almacenamiento local.

## Impact

- **Código:** nuevos paquetes de dominio para catálogo/reglas, evidencia y
  render de brief; integración en el pipeline de `inventory`/`watch`; nuevos
  comandos en `cmd/tui`; almacenamiento SQLite con tablas y migraciones
  aditivas. Sin cambios en Postgres, servidor, panel ni contrato de push.
- **Datos:** la SQLite local crece con observaciones y evaluaciones; no se
  implementa todavía retención, exportación por período ni firma externa.
- **Seguridad:** la salida se sanea en captura; no se guardan valores de claves
  ni contenido crudo de archivos sensibles. Los textos de procesos, CVE y
  fuentes externas se tratan como datos no confiables.
- **Documentación:** guía breve de uso de `skad brief` y del alcance del catálogo
  (mapeo curado, no certificación).

## Fuera de alcance

- Descubrimiento de IA (runtimes, agentes, MCP, modelos, claves): change
  posterior.
- SoA, riesgo, responsable, identidad individual y revisión humana: change
  posterior.
- Acción correctiva, escaneo de verificación y cierre humano del ciclo: change
  posterior.
- Ingesta de la respuesta del agente o del análisis como evidencia.
- Extensión del contrato de push, Postgres, panel web y TUI para mostrar briefs.
- Consulta por período, exportación de paquete de evidencia y anclaje externo
  del hash (firma, commit, SIEM).
- Catálogo ISO/IEC 42001 y controles ISO 27001 no observables por skad.
