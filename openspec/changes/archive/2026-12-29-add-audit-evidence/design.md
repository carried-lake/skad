# Design: evidencia auditable y brief para agentes

## Context

Ver `proposal.md - Why` y las specs `audit-evidence` y `agent-brief`.

Hoy el pipeline local es: `cmd/tui` llama a `inventory.Load`, que arma un
`Bundle` con inventario, `exposure.Finding`, `priority.Candidate`, CVEs y
`Warnings`; `persistScan` construye `store.Scan` y lo guarda en SQLite con
`SaveScan` en una transacción. La evidencia de un hallazgo es un string
sintetizado (`ss: 0.0.0.0:23 (todas)`), sin comando crudo, hash, versión de
regla ni cobertura. La versión de skad vive solo en `cmd/tui` (`dev` o ldflags)
y no se persiste. Los avisos de revisión incompleta son strings pensados para la
TUI. No hay catálogo de controles, ni evaluaciones, ni salida para agentes.

Restricciones: SQLite local para la TUI, Postgres solo en servidor; dominio sin
dependencias de HTTP ni SQL; migraciones aditivas e idempotentes; un change es
un MR; el servidor, panel y contrato de push no cambian en este corte.

## Goals / Non-Goals

**Goals:**

- Modelo de dominio con observaciones inmutables, catálogo de controles, reglas
  versionadas, evaluaciones con cobertura y datos faltantes.
- Cadena de hashes local verificable que detecte alteraciones y borrados.
- Captura de evidencia estructurada de los chequeos existentes, sin parsear
  textos presentacionales.
- Brief Markdown determinista, autocontenido, sin secretos y resistente a datos
  hostiles.
- Historial append-only persistido desde el primer escaneo con este change.

**Non-Goals:**

- Evidencia retroactiva para escaneos anteriores: no se fabrica ni se rellena.
- Exportación por período, retención automática, firma externa o anclaje del
  hash fuera de la SQLite.
- Colectores de IA (runtimes, agentes, MCP, modelos, claves), SoA, riesgo,
  responsable, revisión humana, acción correctiva o cierre.
- Push al servidor, Postgres, panel web, TUI y contrato v3/v4.
- Ingesta de respuestas de agentes.

## Modelo de dominio

Paquete `internal/audit` (puro, sin SQL ni HTTP):

- **Observacion**: hecho capturado por un chequeo en un escaneo.
  `ID`, `EscaneoID`, `Host`, `CapturadaEn`, `ChequeoID`, `Metodo` (comando o
  API/fuente), `Salida` saneada, `CodigoSalida`, `VersionSkad`,
  `PoliticaRedaccion`, `HashAnterior`, `Hash`.
- **Control**: entrada de catálogo. `Marco`, `Edicion`, `ID`, `Pregunta`,
  `QueSeRevisa`, `CuandoCumple`, `QuedaFuera`, `Cobertura`
  (`parcial` o `ninguna`).
- **Regla**: `ID`, `Version`, `ControlID`, condición pura sobre `Hechos`.
- **Hechos**: datos estructurados del escaneo (puertos y ámbito, usuarios con
  llaves y último acceso, CVEs con versión instalada/corregida/estado/fuente,
  resultados estructurados de cada chequeo).
- **Evaluacion**: `Clave` estable, `EscaneoID`, `Host`, `EvaluadaEn`,
  `ControlID`, `ReglaID`, `ReglaVersion`, `Estado`, `Cobertura`,
  `EvidenciaHashes`, `DatosFaltantes`, `Titulo`, `Sujeto`.
- **Estado**: `cumple`, `no cumple`, `sin datos`.

Invariantes:

- Observación y evaluación son append-only; nunca se actualizan ni borran.
- El estado lo decide una regla; el brief no cambia estado.
- Cobertura y estado son independientes: un chequeo puede dar `cumple` con
  cobertura `parcial`.
- Una evaluación referencia por hash las observaciones que la sostienen.
- `sin datos` nunca se convierte en `cumple` por ausencia de hallazgo.
- Ningún valor secreto entra a una observación.

`Clave` de evaluación: `ev:<escaneo_id>:<regla_id>:<sujeto>`, donde `sujeto` es
la clave del hallazgo o el nombre del chequeo cuando la evaluación es una
brecha de datos. Es determinista para el mismo escaneo y evaluación.

Paquete `internal/brief`: render puro de Markdown desde una evaluación, su
catálogo, sus observaciones y la versión de skad. No toca SQL.

## Decisions

1. **Observación separada de evaluación.**
   - Motivo: reevaluar con una regla nueva no puede reescribir el pasado; la
     observación y su hash se conservan.
   - Alternativa descartada: guardar la evidencia dentro del hallazgo con la
     versión de regla; impedía versionar reglas sin perder la evaluación vieja.

2. **Evidencia estructurada desde la captura, no parseo de strings.**
   - `exposure.Review` y los chequeos de inventario exponen un resultado
     estructurado por chequeo (fuente, comando o API, salida saneada, estado,
     motivo de incompletitud) además de los `Finding` y `Warnings`
     presentacionales. Los warnings actuales se derivan de ese resultado para
     no duplicar ejecución.
   - Las reglas consumen `Hechos`; nunca `Finding.Evidence` ni mensajes.
   - Alternativa descartada: parsear `"ss: 0.0.0.0:23 (todas)"` y los warnings
     de texto; frágil y viola la separación presentación/dominio.

3. **Alcance de la captura: solo chequeos con regla implementada.**
   - Se capturan observaciones de puertos en escucha (método `ss` en Linux o
     `GetExtendedTcpTable` en Windows, o `fixtures`), llaves y último acceso
     SSH (`authorized_keys` por metadatos de usuario/ruta/cantidad, `lastlog`,
     `lastlog2`, `wtmp` o evento 4624/`wevtutil`), y hechos de CVE desde la
     fuente que los aportó (OSV, tracker de Arch, MSRC o catálogo).
   - No se registra un trace de todos los comandos de descubrimiento:
     ampliaría datos sensibles y tamaño sin sostener ninguna regla de este
     corte. Se amplía cuando haya reglas que lo justifiquen.
   - La salida por observación se recorta a un máximo fijo (por ejemplo 4 KiB
     y 80 líneas) con marca de recorte; el recorte ocurre antes del hash.

4. **Saneamiento en captura con política versionada.**
   - Los chequeos actuales no leen ni almacenan contenido de
     `authorized_keys`: registran ruta, usuario, cantidad de llaves y resultado
     del último acceso. Para salidas de comando se aplica allowlist de campos y
     redacción de patrones (`PEM`, `Authorization: Bearer|Basic`, tokens,
     `password=`, `secret=`, `api_key=`) con `PoliticaRedaccion=redaccion-v1`.
   - El hash se calcula sobre la salida ya saneada y recortada.
   - Alternativa descartada: guardar salida cruda y redactar al renderizar; el
     secreto quedaría persistido en SQLite.

5. **Catálogo curado embebido y versionado en código.**
   - 21 entradas: las 19 preguntas de uso de IA y los controles base A.8.5 y
     A.8.20 que cubren los hallazgos actuales. Textos propios y breves; sin
     reproducir texto normativo. `CatalogoVersion` y `ReglaVersion` son
     constantes explícitas.
   - Solo A.8.5, A.8.20 y A.8.8 tienen regla y cobertura `parcial`; las demás
     entradas declaran `ninguna` y qué queda fuera. Se listan igual para que la
     ausencia de chequeo sea explícita.
   - Alternativa descartada: archivo externo configurable; un catálogo editable
     sin control de versiones debilita la auditabilidad y agrega I/O. Se puede
     externalizar más adelante si se versiona.

6. **Reglas como funciones puras sobre hechos estructurados.**
   - `A.8.20`: Telnet o servicio en todas las interfaces → `no cumple`; sin
     exposición con revisión completa → `cumple`; sin observación de puertos →
     `sin datos`. Datos faltantes: firewall/NAT/IP pública.
   - `A.8.5`: usuario con llaves inactivo sobre el umbral → `no cumple`; fuente
     de accesos ausente o ilegible → evaluación `sin datos` que nombra la
     fuente y el permiso.
   - `A.8.8`: CVE afectada con corrección pendiente → `no cumple`; versión
     instalada cubre o estado no es `afecta` → `cumple`; falta versión o fuente
     → `sin datos`. Reutiliza la semántica de `internal/remediation` para no
     contradecir el plan existente.
   - Alternativa descartada: un DSL de reglas interpretado; el proyecto es
     pequeño y las reglas necesitan tests BDD en Go. La prosa del catálogo y la
     condición comparten id y versión.

7. **Cadena de hash única por base local.**
   - Cada registro append-only (observación o evaluación) guarda
     `hash_anterior` = hash del registro previo de la base y su propio hash
     SHA-256 sobre una serialización canónica con orden de campos fijo.
   - El guardado del escaneo, sus observaciones y evaluaciones ocurre en una
     sola transacción SQLite; si falla, no queda escaneo ni cadena parcial.
   - Se expone verificación (`skad brief --verify`) que recalcula y reporta la
     primera rotura sin escribir.
   - Límite explícito: detecta edición o borrado accidental o posterior a una
     copia; no impide que quien controla la base reescriba la cadena completa.
     El anclaje externo queda fuera de alcance.

8. **Persistencia aditiva en SQLite.**
   - Tablas nuevas `audit_observations` y `audit_evaluations` con índices por
     `scan_id` y fecha; columna `version_skad` en `scans` agregada de forma
     idempotente (chequear columna antes de `ALTER TABLE`).
   - `store.Scan` suma `VersionSkad`, `Observations` y `Evaluations`; `SaveScan`
     los persiste en la misma transacción. Sin backfill ni datos sintéticos
     para escaneos viejos.
   - `version` de `cmd/tui` se pasa a `inventory.Options` y llega a las
     observaciones; si no se pasa, queda `dev`.

9. **Brief con secciones fijas y bloque de datos infalsable.**
   - Plantilla fija: título, control, estado, evidencia, datos faltantes,
     tarea y reglas. El estado sale de la evaluación persistida.
   - Los campos no confiables se sanean, se recortan y viven dentro de un
     bloque cercado con una cerca de longitud mayor a la racha de backticks más
     larga del contenido (mínimo tres). Esa cerca es determinista y el
     contenido no puede cerrarla; los encabezados dentro quedan inertes.
   - El título se colapsa a una línea, sin caracteres de control ni `#` ni
     backticks, con tope de longitud. Tarea y reglas son constantes del
     renderer.
   - Alternativa descartada: escapar solo backticks o usar un marcador aleatorio
     por render; un marcador aleatorio rompe el determinismo del brief.

10. **Brief por evaluación emitible, no por hallazgo crudo.**
    - `skad brief --list [--json]` lista las evaluaciones `no cumple` y `sin
      datos` del último escaneo (con `--scan` opcional para uno anterior).
    - `skad brief --key <clave>` imprime solo el Markdown de esa evaluación;
      clave inexistente o `cumple` sale con código distinto de cero sin stdout.
    - `skad brief --verify` verifica la cadena de integridad.
    - Alternativa descartada: un brief por hallazgo; las brechas `sin datos` sin
      hallazgo (por ejemplo SSH sin fuente de accesos) quedarían fuera.

## Risks / Trade-offs

- **Hash local no es prueba de inmutabilidad fuerte** → se documenta el modelo
  de amenaza, se verifica la cadena y se deja el anclaje externo como change
  futuro.
- **La redacción por patrones puede fallar** → se evita capturar contenido
  sensible (llaves, configs crudas), se usa allowlist de campos, se prefiere
  metadatos a salida cruda y se testea con fixtures hostiles.
- **Datos hostiles en brief** → delimitación por cerca calculada, recorte,
  saneo de título, secciones fijas y tests con intentos de cierre e inyección.
- **Crecimiento de la SQLite** → solo se capturan chequeos con regla, salida
  recortada y una observación por chequeo; retención y exportación quedan fuera.
- **Deriva entre prosa del catálogo y regla** → id/versión compartidos y tests
  BDD por escenario; cambiar una regla exige nueva versión.
- **Migración de `store.Store` y tests existentes** → campos aditivos, columna
  nueva idempotente y tests de guardado atómico; los adaptadores que no
  persistan evidencia siguen compilando si el método se extiende con cuidado o
  se agrega interfaz específica local.
- **Sin evidencia retroactiva** → los escaneos previos aparecen sin
  evaluaciones; es correcto y honesto, y se comunica en la documentación.

## Migration Plan

1. Agregar tipos y funciones puras de `audit` y `brief` con tests.
2. Extender la captura estructurada de `exposure` y del pipeline de inventario
   sin cambiar el JSON de inventario ni el push.
3. Crear tablas/columna aditivas en SQLite al abrir la base; sin backfill.
4. Conectar evaluación y guardado atómico en `inventory` y pasar la versión de
   skad desde `cmd/tui`.
5. Agregar `skad brief` (`--list`, `--key`, `--verify`) y documentar uso y límites.

Rollback: volver al binario anterior deja las tablas y columna nuevas sin uso;
no hay migración destructiva ni datos que impidan operar. La evidencia nueva
queda huérfana pero legible por la versión con soporte.

## Open Questions

- Política de retención y formato de exportación por período: se definen con la
  organización y se implementan en un change posterior; no cambian el modelo de
  este corte.
