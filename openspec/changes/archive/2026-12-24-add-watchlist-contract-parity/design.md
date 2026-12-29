# Design

## Context

Ver `proposal.md` — Why. Hoy la validación de conflictos está repartida:

- TUI: `surveyConflict` valida etiquetas y aliases solo en el borrador.
- SQLite: `checkWatchlistConflicts` rechaza alias que pertenecen a otro ítem.
- PostgreSQL: `Create` solo compara aliases contra etiquetas activas; no impide
  el mismo alias en dos ítems activos.
- `internal/watchlist` ya concentra normalización y utilidades puras
  (`Normalizar`, `PrepararAliases`, `PrepararLocal`, `PrepararItem`,
  `CoincideProducto`), pero no la validación de conflictos.
- Hay 14 archivos de test con `//go:build integration`; el CI actual no los
  ejecuta.

Restricción de negocio ya decidida: etiquetas y aliases de ítems activos
comparten un espacio único (política global estricta); `LocalItem` e `Item`
siguen siendo modelos separados.

## Goals / Non-Goals

**Goals:**
- Un único contrato puro en `internal/watchlist` para normalizar, preparar y
  validar conflictos de etiquetas y aliases.
- Que TUI, SQLite y PostgreSQL consuman ese contrato.
- Paridad verificable entre adaptadores y ejecución de integración PostgreSQL
  en CI, con fallo si la base falta o los tests se omiten.

**Non-Goals:**
- Unificar modelos local y remoto, cambios de esquema o de matching.
- Refactorizar `Model`, `inventory` o la ingesta.
- Endurecer auth/multitenancy/rate limiting.

## Domain Model

### Lenguaje ubicuo

- **Ítem de watchlist activo**: ítem sin baja (en SQLite existe; en PostgreSQL
  `deleted_at IS NULL`). Aporta una **etiqueta** y cero o más **aliases**.
- **Etiqueta**: nombre normalizado del ítem; no vacía.
- **Alias**: nombre alternativo normalizado del ítem.
- **Ocupación**: par etiqueta/aliases de un ítem activo.
- **Conflicto**: la etiqueta o un alias de un alta coincide con la etiqueta o
  un alias de otra ocupación activa.

### Invariantes

- Etiqueta normalizada no vacía.
- Aliases normalizados, deduplicados, distintos de la propia etiqueta y máximo
  20.
- Espacio único activo: etiqueta y aliases no colisionan con los de otro ítem
  activo.
- La baja libera etiqueta y aliases: baja lógica en PostgreSQL, borrado en
  SQLite.
- Un conflicto devuelve error tipado del dominio y no deja escrituras parciales.

### Límites

- El dominio no conoce SQL ni HTTP: recibe listas de ocupaciones y devuelve
  error.
- Los adaptadores traducen sus filas a ocupaciones y ejecutan la persistencia.

## Decisions

### D1. Extender `internal/watchlist` con una función pura de conflictos

Agregar un tipo de ocupación activa y una función pura que reciba las
ocupaciones existentes, la etiqueta normalizada y los aliases normalizados, y
devuelva `nil` o error tipado (`ErrEtiquetaDuplicada` / `ErrValidacion`) nombrando
el conflicto. Reutiliza las funciones puras existentes.

- **Alternativas:** repetir la lógica en cada adaptador (estado actual, deriva
  garantizada); validar en SQL con triggers/índices (mayor complejidad y rigidez
  de esquema). Se elige la función pura compartida porque cubre TUI y ambos
  motores y permite testear reglas sin base.

### D2. TUI y SQLite delegan en el contrato y eliminan sus copias

`surveyConflict` y `checkWatchlistConflicts` se reemplazan por llamadas al
contrato, mapeando sus ítems activos a ocupaciones. La UI conserva sus mensajes
visibles; los errores tipados permiten mapear duplicado de etiqueta vs conflicto
de alias. No cambia la interfaz ni el flujo de la encuesta.

- **Alternativas:** dejar la validación de la UI como "prechequeo" (puede
  divergir); mover validación solo al store (el borrador no daría feedback).
  Delegar en el contrato mantiene feedback temprano y una sola verdad.

### D3. PostgreSQL valida dentro de una transacción con bloqueo de escritura

`watchlist/postgres.Store.Create` abre transacción, toma un advisory lock de
escritura de watchlist, lee las ocupaciones activas (etiquetas y aliases),
aplica el contrato puro y luego inserta ítem y aliases; si hay conflicto hace
rollback y devuelve el error tipado. Se amplía la interfaz `DB` del paquete con
`Begin` (pgxpool y pgxmock ya lo soportan).

- **Alternativas:** índice único global sobre aliases (no puede considerar
  `deleted_at` de otra tabla), tabla unificada de nombres/triggers (migración
  invasiva), validar sin transacción (carrera entre lectura e inserción). La
  transacción con advisory lock reutiliza el patrón de `ingest` y hace atómica
  la invariante.
- **Concurrencia:** el lock serializa escrituras de watchlist; el volumen es
  bajo y las lecturas de matching no se bloquean.

### D4. Matriz de paridad compartida

Crear un paquete auxiliar de pruebas (`internal/watchlist/wlparity`) con una
tabla de casos y una interfaz mínima de adaptador (preparar ocupaciones, intentar
alta, listar activos). La misma tabla se ejecuta contra:

1. contrato puro (casos sin persistencia);
2. adaptador SQLite en tests normales (base temporal);
3. adaptador PostgreSQL en test con `//go:build integration`.

Casos mínimos: alta válida, etiqueta vacía, etiqueta duplicada, alias igual a
etiqueta ajena, alias igual a alias ajeno, deduplicación de aliases, más de 20
aliases, baja/liberación de alias y normalización de mayúsculas/espacios. El
matching queda fuera de la matriz porque sus modelos son distintos por diseño.

- **Alternativas:** duplicar la tabla en cada paquete (deriva); testear solo
  dominio (no detecta adaptadores divergentes). La matriz ejecutada contra ambos
  stores cubre las tres capas.

### D5. CI con servicio PostgreSQL y guardia contra omisiones

Agregar un job `integration-postgres` en la etapa `test`, con imagen de servicio
`postgres:16` descartable y las variables de conexión. El job:

- exporta `TEST_DATABASE_URL` y `REQUIRE_INTEGRATION=1`;
- espera disponibilidad de PostgreSQL;
- ejecuta `go test -p 1 -tags integration -count=1 ./internal/watchlist/postgres ./internal/ingest/postgres ./internal/handlers`.

Los helpers `integrationPool` de los tests con tag dejan de hacer `Skip` cuando
`REQUIRE_INTEGRATION=1`: fallan si no hay base. Así una configuración rota no
termina en verde por omisión. Las reglas del job replican las de `checks` (MR y
rama por defecto).

- **Alternativas:** solo ejecutar localmente (estado actual, sin red de
  seguridad); parsear salida `-json` en busca de `skip` (frágil). La variable
  explícita de guardia es simple y determinista.

### D6. CI conserva los checks actuales

`checks` sigue corriendo `go test ./... -count=1`, `go vet`, `gofmt`, builds y
el chequeo de que `cmd/tui` no importa `pgx`. El job de integración es adicional.

## Risks / Trade-offs

- **[Datos PostgreSQL existentes con alias duplicado entre ítems]** → antes de
  desplegar, ejecutar consulta de preflight sobre etiquetas y aliases activos;
  resolver duplicados manualmente (renombrar alias o borrar ítem). No se agrega
  migración destructiva.
- **[Serialización de altas de watchlist en PostgreSQL]** → volumen bajo;
  el lock es transaccional y acotado a escrituras de watchlist.
- **[Job de CI más lento o servicio inestable]** → `-p 1` solo en paquetes de
  integración, espera activa de Postgres y base descartable; los tests normales
  no cambian.
- **[Cambio de comportamiento en PostgreSQL]** → pasa a rechazar alias
  duplicados que antes aceptaba; es el objetivo de la política global estricta
  y queda cubierto por tests de paridad y documentación en `docs/desarrollo.md`.
- **[Doble fuente de error tipado]** → el contrato mantiene
  `ErrEtiquetaDuplicada` y `ErrValidacion`; los adaptadores no crean errores
  nuevos de conflicto.

## Migration Plan

1. Tests rojos de la matriz de paridad y casos del contrato puro.
2. Implementar el contrato en `internal/watchlist` y migrar TUI/SQLite.
3. Implementar la transacción de validación en PostgreSQL y verde de paridad.
4. Agregar guardia `REQUIRE_INTEGRATION` y job CI; verificar en local con
   Postgres descartable si está disponible.
5. Actualizar `docs/desarrollo.md` (ejecución de integración y CI).
6. Rollback: revertir el cambio; no hay migración de esquema ni datos
   modificados automáticamente.

## Open Questions

Ninguna pendiente que cambie alcance, contrato o tareas.
