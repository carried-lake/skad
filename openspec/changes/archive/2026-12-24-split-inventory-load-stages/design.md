# Design

## Context

Ver `proposal.md` — Why. `inventory.Load`
(`internal/inventory/inventory.go:211-292`) encadena mapping/selección,
descubrimiento, detección nativa/fallback, carga de catálogo, enriquecimiento
KEV/EPSS, noticias CSIRT, resolución de metadata, exposición, prioridad y
`saveScan`. La función concentra 12 imports internos y ramas de degradación.

## Goals / Non-Goals

**Goals:**
- Expresar el pipeline como etapas nombradas con entradas/salidas explícitas.
- Permitir tests de cada etapa con fakes de sus dependencias.
- Preservar exactamente `Load`, `Bundle`, warnings, orden y errores.

**Non-Goals:**
- Cambiar reglas de detección, prioridad, exposure, enriquecimiento o guardado.
- Cambiar `inventory.Options`, `Output`, JSON o formatos persistidos.
- Introducir un framework de pipelines o interfaces genéricas.

## Domain Model

**Etapas del caso de uso "cargar inventario":**

1. **Resolver origen**: mapping y selección (familia del host).
2. **Descubrir inventario**: servicios, contenedores y puertos.
3. **Resolver detección/catálogo**: fuente nativa o catálogo explícito/fixtures,
   con fallback a catálogo JSON si la nativa falla.
4. **Enriquecer fuentes**: KEV/EPSS, noticias CSIRT y metadata de CVEs.
5. **Revisar exposición**: hallazgos Telnet/SSH/servicios expuestos.
6. **Priorizar**: candidatos, reporte `Actuar`/`Revisar` y acciones.
7. **Persistir escaneo**: guardar `Scan` y calcular `Diff` si hay `Saver`.

Invariantes: el orden de etapas no cambia; los fallos recuperables agregan
warnings sin abortar; los fallos de mapping/selección/descubrimiento sí
abortan; `Bundle` devuelto conserva los mismos campos.

## Decisions

### D1. Funciones de etapa y un coordinador delgado dentro de `inventory`

Mantener el paquete `internal/inventory` y dividir `Load` en funciones/métodos
pequeños con structs de entrada/salida (p. ej. `loadContext`, `resolveInputs`,
`discover`, `detect`, `enrich`, `review`, `prioritize`, `persist`). `Load`
solo orquesta y decide la degradación.

- **Alternativas:** nuevos paquetes por etapa (excesivo y obliga a exportar
  tipos internos); mantener la función y solo extraer helpers privados sin
  contrato (poco testeable). Las etapas privadas con parámetros explícitos
  permiten tests con fakes sin cambiar la API pública.

### D2. Fakes inyectados por etapa, no un contenedor DI

Cada función de etapa recibe las dependencias concretas ya existentes
(`Options`, interfaces actuales como `Saver`, `CacheStore`, `Enricher`,
`news.Loader`, `*cvesources.Chain`, `exposure.Options`, `discovery.Runner`).
Los tests llaman las etapas con fakes locales.

- **Alternativas:** registrar etapas en un map (indirección innecesaria);
  sustituir interfaces por mocks globales (menos claro). Parámetros explícitos
  son idiomáticos y mínimos.

### D3. Persistencia separada del cálculo

`saveScan` (`inventory.go:755`) se mueve a una etapa de persistencia con
`bundle`, `Saver` y `Diff`; no modifica `store.Store` ni el formato de `Scan`.
El error se sigue degradando a warning.

- **Alternativas:** delegar a `internal/store` (mezcla persistencia con el
  cálculo de diff); dejarlo inline (mantiene acoplamiento). La etapa conserva
  ambos dominios pero aislados.

### D4. Red de seguridad antes del corte

Primero ampliar tests de caracterización de `Load` con fakes/opciones que
cubran: ruta feliz, fallo de detección nativa con fallback, warnings de
enrich/news/metadata/exposure, fallo de `Saver`, fixtures y mapping explícito.
Luego extraer manteniendo esos tests y los actuales.

- **Alternativas:** refactor directo y revisar tests existentes (hay pruebas
  amplias pero no necesariamente fijan todos los warnings). La caracterización
  acota las regresiones sutiles.

## Risks / Trade-offs

- **[Cambio de orden o de warning]** → tests de caracterización por etapa y de
  `Load`; comparar `Bundle`/warnings en cada paso.
- **[Etapas con demasiados parámetros]** → agrupar en structs privados de
  entrada, no en nuevos paquetes.
- **[Tests lentos por fixtures]** → usar fakes/unitarios; reservar los tests
  actuales con fixtures como integración del módulo.
- **[Scope creep a mejoras de pipeline]** → tareas solo de extracción; hallazgos
  se documentan fuera del change.

## Migration Plan

1. Tests de caracterización de `Load` verdes.
2. Extraer persistencia y resolver/gestionar warnings.
3. Extraer detección/catálogo y enriquecimiento.
4. Extraer exposición y prioridad; eliminar el cuerpo monolítico.
5. `go test ./...`, `go vet`, `gofmt`, `go build ./cmd/tui`.
6. Rollback: revertir MR; sin cambios en datos ni API.
