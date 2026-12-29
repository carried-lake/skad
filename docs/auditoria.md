# Evidencia auditable y brief para agentes

`skad` guarda, junto a cada escaneo local, observaciones inmutables y
evaluaciones versionadas para que un auditor pueda revisar qué se midió, con
qué comando o fuente, en qué máquina y fecha, y con qué versión de skad y de la
regla.

## Uso

```bash
skad inventory --fixtures --db /tmp/opencode/brief.db
skad brief --list --json --db /tmp/opencode/brief.db
skad brief --key "<clave>" --db /tmp/opencode/brief.db
skad brief --verify --db /tmp/opencode/brief.db
```

En desarrollo, reemplazá `skad` por `./scripts/run`. `--list` lista por defecto
las evaluaciones emitibles del último escaneo (`--scan <id>` elige uno
anterior). Solo `no cumple` y `sin datos` generan brief; `cumple` se excluye.

Cada brief Markdown es autocontenido: control, estado, host, fecha, versiones,
evidencia referenciada por hash, datos faltantes, tarea y reglas. El agente
explica, verifica y propone; no decide el estado ni aplica cambios. Si falta
evidencia, responde `sin datos`.

## Catálogo

El catálogo embebido (`iso27001-2022-ia-v1`) es un mapeo curado de
ISO/IEC 27001:2022 con lente de uso de IA: las 19 preguntas acordadas más los
controles base A.8.5 y A.8.20. Cada entrada declara marco, edición, pregunta,
qué se revisa, cuándo cumple, qué queda fuera y cobertura (`parcial` o
`ninguna`). Los textos son propios y breves; no reproducen texto normativo.

Este catálogo **no es una certificación ni una auditoría**: declara de forma
explícita lo que skad observa y lo que queda fuera. En este corte solo A.8.5,
A.8.20 y A.8.8 tienen regla y cobertura parcial. Las demás entradas figuran con
cobertura `ninguna` para no confundir ausencia de chequeo con cumplimiento. No
hay evidencia retroactiva para escaneos anteriores a esta versión.

## Integridad y límites

- Cada observación registra host, fecha de captura, chequeo, comando o método,
  salida saneada y recortada, código de salida, versión de skad, política de
  redacción (`redaccion-v1`) y hash SHA-256 canónico.
- Observaciones y evaluaciones se encadenan con `hash_anterior`; la base SQLite
  impide `UPDATE` y `DELETE` sobre esas tablas mediante triggers append-only.
- `skad brief --verify` recalcula la cadena y reporta la primera rotura sin
  modificar registros.
- Límite del modelo: la cadena detecta ediciones, borrados o reordenamientos en
  la base local, inclusive después de una copia. No impide que alguien con
  escritura sobre la base reescriba toda la cadena y recalcule los hashes. El
  anclaje externo (firma, commit, SIEM) queda fuera de este corte.
- La retención, exportación por período y el paquete de evidencia para auditor
  quedan para un change posterior.

## Secretos e inyección

- La salida se sanea en captura: no se guardan valores de claves, tokens ni
  contenido crudo de `authorized_keys`; las llaves SSH se referencian por
  usuario, ruta y cantidad.
- Los patrones de `redaccion-v1` reemplazan claves PEM, `Bearer`/`Basic`,
  `password=`, `secret=`, `api_key=` y tokens conocidos por marcas del tipo
  `[omitido:...]`. Una clave expuesta se muestra como archivo, línea y tipo.
- Los datos de servicios, procesos, CVE y salida de comandos se tratan como no
  confiables: el brief los encierra en un bloque cercado con una cerca más larga
  que la racha de backticks del contenido, recorta longitud y líneas, y mantiene
  tarea y reglas como texto fijo del renderer.

## Fuera de alcance

Descubrimiento de IA (runtimes, agentes, MCP, modelos), SoA, riesgo,
responsable, identidad individual, revisión humana, acción correctiva, cierre,
push al servidor y panel web.
