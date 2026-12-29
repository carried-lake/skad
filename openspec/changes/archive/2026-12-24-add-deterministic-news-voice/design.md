# Design

## Context

Ver `proposal.md` para el problema y el alcance. Hoy la evidencia de un CVE vive
repartida en dos lugares que la TUI muestra por separado:

- El candidato del inventario trae exposición, versión corregida, KEV, EPSS,
  alertas CSIRT y fuente del hallazgo.
- `cvecontext` trae menciones de Hacker News y referencias de NVD por CVE, con
  `UpdatedAt` y avisos de caché en texto libre.
- Las fuentes del escaneo (`store.Source`) solo guardan nombre y fecha; los
  estados de respaldo se pierden en `[]string` de advertencias. La TUI tampoco
  conserva `ScannedAt` del bundle.
- `cmd/server` lista `noticias_hn` (solo Hacker News, identidad `hn_id`) sin
  vínculo a CVE. Tiene `cves` de NVD y `findings` del último escaneo por host
  con `exposed`, `kev`, `kev_added`, `epss` y `fixed_version`; no tiene alertas
  CSIRT ni referencias NVD persistidas.

El principio rector es la transparencia y sinceridad: afirmar solo lo que tiene
respaldo y declarar lo que no se sabe.

## Goals / Non-Goals

**Goals:**

- Un modelo de dominio único de afirmaciones deterministas, reutilizado por la
  TUI y por el servidor, sin lógica de presentación duplicada.
- Estados de fuente estructurados que hagan imposible confundir `no` con `sin
  datos` o con `dato antiguo`.
- Voz propia del CVE en la TUI y bloque aditivo `voz` en `/api/noticias`.

**Non-Goals:**

- Generar texto con LLM, plantillas libres o resúmenes no verificables.
- Cambiar `internal/priority`, la regla D6 o las marcas de la lista priorizada.
- Incorporar CSIRT o referencias NVD al servidor.
- Modificar columnas o contratos de Postgres o SQLite; solo se añade un índice
  aditivo para la consulta de hallazgos.

## Decisions

### 1. Dominio `internal/voz`

Paquete puro, sin HTTP ni SQL, con estas entidades e invariantes:

- `Afirmacion`: `Clave` (`expuesto`, `actualizacion`, `kev`, `alerta_csirt`,
  `referencia_proveedor`, `epss`, `mencion_hn`), `Tipo` (`hecho_local`, `hecho`,
  `oficial`, `senal`, `comunidad`), `Estado` (`si`, `no`, `sin_datos`,
  `dato_antiguo`), `Fuente{Nombre, Fecha}` y `Valor` opcional.
- `Evidencia`: hechos de entrada ya obtenidos por cada adaptador (inventario,
  fuentes externas, hallazgos del servidor). `Interpretar(Evidencia)` devuelve
  una `Interpretacion{CVE, Severidad, Producto, []Afirmacion}` ordenada.
- `EstadoFuente`: `vigente`, `respaldo`, `caida`, por fuente consultada.

Invariantes:

1. `no` solo existe si la fuente está `vigente` y respondió; `sin_datos` es
   fuente `caida` o dato ausente; `dato_antiguo` es fuente `respaldo` usada con
   su fecha original.
2. EPSS sin puntaje es `sin_datos`, incluso con la fuente en `respaldo`; con
   puntaje y fuente en `respaldo` es `dato_antiguo`.
3. `FixedVersion` vacía es `sin_datos`, nunca `no`.
4. Una alerta CSIRT es `oficial`; no se redacta como explotación confirmada.
5. La voz no infiere nada del texto libre, de los puntos de HN ni de una
   ausencia de menciones.
6. Orden estable: hechos locales y oficiales, luego señal, y `mencion_hn` al
   final. Ante empate, orden de la tabla de claves.

**Alternativas descartadas:** redactar frases en cada render/handler (reglas
duplicadas y deriva de copy); parsear `Warning` para deducir frescura (frágil y
dependiente del idioma); generar resúmenes con LLM (no verificable, fuera de
alcance).

### 2. Frescura estructurada por fuente

Los cargadores (`enrich`, `news`, `cvecontext`) exponen el estado de la fuente
según la rama que ya ejecutan: respuesta descargada o caché vigente →
`vigente`; `fallbackCached`/`degraded*` → `respaldo`; error sin caché →
`caida`. La TUI consume el estado estructurado y `ScannedAt` del bundle; no
interpreta textos de advertencia. Los campos nuevos de fuente son internos y no
alteran `inventory --json`; en `cvecontext` el estado viaja en el resultado
cacheado, con cero interpretado como `vigente` solo si hay `UpdatedAt`.

Para `Referencia del proveedor`, `analyzeReferences` ordena las referencias y
calcula la existencia de `Vendor Advisory` sobre todas las válidas antes de
recortar a tres, exponiendo la URL de la primera referencia ordenada con esa
etiqueta. Las entradas de caché NVD anteriores a este dato no se asumen `no`: se
versiona la clave o se trata como desconocidas y se refrescan.

### 3. TUI

`contextLines` deja de hardcodear las secciones `Hacker News` y `NVD` como
cabecera. Arma una `Evidencia` con el candidato seleccionado, el estado de
fuentes del bundle, la fecha del escaneo y el resultado de contexto; la pasa a
`voz.Interpretar` y renderiza: afirmaciones propias primero, referencias NVD y
menciones HN al final. El estado por CVE sigue cargándose en segundo plano y
puede indicar carga; mientras una fuente carga, esa afirmación queda pendiente y
no se dibuja como `no`. El popup `Noticias` reutiliza la misma composición.
En `enrich`, `Sources` es la única fuente de verdad e incluye las fuentes caídas
con `State=caida`.

### 4. Servidor: bloque aditivo `voz` en `/api/noticias`

- Se extraen identificadores CVE normalizados del título y la URL de cada
  noticia; cada CVE distinto produce una entrada en `voz`.
- Se consultan en lote, para la página ya recortada, los metadatos de `cves`
  (severidad y producto) y los hallazgos de `findings` unidos al escaneo que los
  originó (`scans.scanned_at`). No hay N+1. `cves` se consulta por `cve_id`
  normalizado en mayúsculas para usar su índice único; la migración aditiva
  `000013` agrega `findings(lower(cve_id), host, scan_id)`.
- Sola afirmaciones disponibles en el servidor: `expuesto`, `actualizacion`,
  `kev`, `epss` y `mencion_hn`. `Alerta CSIRT` y `Referencia del proveedor` se
  omiten porque el servidor no las ingiere.
- Agregación entre hosts: se usa el último hallazgo por host. Evidencia
  positiva (`exposed` o `kev` verdadero) de un escaneo vigente da `si`; si solo
  existe positiva en un escaneo antiguo, da `dato_antiguo`; `no` solo si hay
  evidencia vigente y ninguna positiva; `sin_datos` si no hay hallazgos. La
  antigüedad se mide con `HostStaleAfter`, el mismo umbral del panel.
- `mencion_hn` es `si`, tipo `comunidad`, fuente `hacker_news`, con la fecha de
  publicación de la noticia (o de creación si falta).
- El contrato JSON agrega `voz` como arreglo no nulo; sin CVE vinculado es `[]`.
  El resto de campos de `Noticia`, filtros, paginación y `POST` no cambian.

**Alternativas descartadas:** endpoint separado `/api/noticias/voz` (obliga a
un segundo recorrido y rompe la lectura simple); cambiar `hn_id` o normalizar
fuentes en Postgres (fuera de alcance y con migración); calcular la voz en SQL
(reglas de dominio escondidas en consultas).

### 5. Enriquecimiento CNA y backfill

- `CVEOrg` implementa solo `Source` (`ByID`); no expone `List()` porque
  CVE.org no tiene listado incremental. Conserva `Name() == "circl"` para la
  atribución histórica.
- El sync completa productos CNA desde `CNA_BASE_URL` con un presupuesto por
  lote de `(olas + 1) * CVE_SOURCE_TIMEOUT`, usando 8 workers y 20 s por
  defecto. Si se agota, persiste lo obtenido y las corridas siguientes continúan.
- `backfill-cves` consulta NVD, completa o cae al CNA configurado y por último
  a `Chain`, sin perder los CPE previos.
- `CVESyncHandler.SourceTimeout` se cablea desde `CVE_SOURCE_TIMEOUT` en
  `runServer` y `runBackfill`.

### 6. Pruebas

- Dominio: unitarias de `Interpretar` para cada clave, tipo, estado, orden y
  combinaciones de fuentes sanas, caídas, en respaldo y con datos ausentes.
- TUI: golden/render del panel en 100x30 y 80x24 con estados de carga, vacío y
  degradación; pruebas de que HN queda al final y de que "sin menciones" no
  afirma seguridad.
- Servidor: handler con store falso o `httptest`, contrato JSON aditivo, CVE en
  título y URL, varios CVE, noticia sin CVE, mezcla de escaneos vigentes y
  antiguos, EPSS ausente y compatibilidad de campos previos.

## Risks / Trade-offs

- [Panel saturado en 100x30 con siete afirmaciones] → Líneas compactas por
  afirmación, desplazamiento existente y pruebas golden que miden el alto.
- [Caché de `cvecontext` anterior sin estado ni bandera de proveedor] → Se
  versiona la entrada o se refresca al detectar ausencia del dato, para no
  convertir un desconocido en `no`.
- [Agregación ambigua entre varios hosts] → Regla explícita de precedencia:
  positiva vigente gana, positiva antigua impide `no`, sin hallazgos es
  `sin_datos`.
- [Consulta de hallazgos por varios CVE en el feed] → Consulta en lote por
  página; el índice aditivo `idx_findings_cve_lower_host_scan` (migración
  `000013`) acota `findings` por CVE normalizado y host.
- [D6 cuenta la alerta CSIRT como señal para actuar] → No se modifica la regla;
  la voz la nombra como alerta oficial y no como explotación confirmada.

## Migration Plan

Sin cambios de contrato rompedores ni de datos. Se despliega primero
el dominio y los cargadores, luego TUI y servidor. La migración aditiva
`000013` solo crea el índice de búsqueda de `findings` y su `down` lo elimina.
El campo `voz` es aditivo y los clientes previos lo ignoran. Rollback: revertir
el código y bajar `000013`; no hay datos nuevos persistidos.
