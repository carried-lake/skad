# Tasks

## 1. Dominio de voz

- [x] 1.1 Crear la prueba roja de `internal/voz` con un caso por afirmación, tipo, condición y los cuatro estados (`TestInterpretarExpuesto`, `TestInterpretarActualizacion`, `TestInterpretarOficiales`, `TestInterpretarEPSS`, `TestInterpretarHN`, `TestInterpretarEstados`). Comando: `go test ./internal/voz` (debe fallar por paquete inexistente).
- [x] 1.2 Implementar las entidades `Afirmacion`, `Tipo`, `Estado`, `Fuente`, `Interpretacion` y la tabla determinista de condiciones en `internal/voz` hasta poner en verde los tests anteriores. Comando: `go test ./internal/voz`.
- [x] 1.3 Agregar tests de invariantes: `FixedVersion` vacía = `sin_datos`, EPSS sin puntaje = `sin_datos`, CSIRT no afirma explotación, sin menciones no implica seguridad, estado estructurado no sale de un texto de advertencia; verificar `go test ./internal/voz` (rojo antes de implementar y verde después).
- [x] 1.4 Agregar tests de orden de la voz (locales y oficiales antes de señal y comunidad, HN al final) e implementar el orden estable. Comando: `go test ./internal/voz`.

## 2. Evidencia y frescura estructurada

- [x] 2.1 Escribir tests rojos en `internal/cvecontext` para `Vendor Advisory` presente más allá de las tres primeras referencias y para el estado de fuente `vigente`/`respaldo`/`caida`. Comando: `go test ./internal/cvecontext`.
- [x] 2.2 Implementar en `internal/cvecontext` la detección de `Vendor Advisory` antes del recorte y el estado estructurado por resultado, versionando o refrescando la caché NVD sin ese dato. Comando: `go test ./internal/cvecontext`.
- [x] 2.3 Escribir tests rojos en `internal/enrich` y `internal/news` para distinguir descarga vigente, caché vigente, respaldo y caída sin leer cadenas de advertencia. Comando: `go test ./internal/enrich ./internal/news`.
- [x] 2.4 Implementar el estado estructurado de KEV, EPSS y CSIRT en sus cargadores y exponerlo en el bundle sin cambiar `inventory --json`. Comando: `go test ./internal/enrich ./internal/news ./internal/inventory`.
- [x] 2.5 Escribir test rojo en `internal/tui` de que el modelo conserva `ScannedAt` y el estado de fuentes del bundle; luego implementarlo. Comando: `go test ./internal/tui -run EscaneoFuentes`.

## 3. Voz determinista en la TUI

- [x] 3.1 Escribir tests rojos del armado de evidencia de la TUI: candidato seleccionado + estado de fuentes + contexto HN/NVD + fecha de escaneo = `voz.Interpretacion`, incluyendo carga pendiente, fuente caída, respaldo y hallazgo sin CVE. Comando: `go test ./internal/tui -run Voz`.
- [x] 3.2 Implementar el armador en `internal/tui` y reemplazar el render de `contextLines` para mostrar afirmaciones propias, luego NVD y al final HN. Comando: `go test ./internal/tui -run Voz`.
- [x] 3.3 Actualizar golden y tests de render en 100x30 y 80x24: estados `sí`/`no`/`sin datos`/`dato antiguo`, ausencia de menciones sin mensaje de seguridad, fuente no disponible, CSIRT como alerta oficial y popup `Noticias` con la misma composición. Comando: `go test ./internal/tui`.
- [x] 3.4 Actualizar `docs/resumen.md` con la voz determinista del panel `Noticias` y el orden de evidencia; verificar con `go test ./internal/tui` y revisión del texto.

## 4. Voz determinista en `/api/noticias`

- [x] 4.1 Escribir tests rojos del contrato aditivo de `/api/noticias`: noticia con CVE en título o URL, sin CVE (`voz: []`), varios CVE, campos previos intactos y `POST` sin cambios. Comando: `go test ./internal/handlers -run NoticiasVoz`.
- [x] 4.2 Implementar la extracción de CVE normalizados y el campo aditivo `voz` en `internal/handlers/noticias.go`, manteniendo paginación y filtros. Comando: `go test ./internal/handlers -run NoticiasVoz`.
- [x] 4.3 Escribir tests rojos de la evidencia del servidor: `expuesto`, `actualizacion`, `kev`, `epss`, `mencion_hn`, ausencia de CSIRT y referencia del proveedor, y `sin_datos` sin hallazgos. Comando: `go test ./internal/handlers -run VozEvidencia`.
- [x] 4.4 Implementar la consulta en lote de `cves` y del último hallazgo por host en `findings`/`scans` y adaptarla a `internal/voz`; sin N+1. Comando: `go test ./internal/handlers -run VozEvidencia`.
- [x] 4.5 Agregar tests de frescura del API con escaneo vigente, antiguo y mezcla de hosts: positiva vigente gana, positiva antigua impide `no`, `dato antiguo` con fecha del escaneo y EPSS ausente como `sin datos`; implementar hasta verde. Comando: `go test ./internal/handlers`.
- [x] 4.6 Actualizar `docs/api.md` con el campo `voz`, sus estados y las afirmaciones excluidas del servidor; verificar con `go test ./internal/handlers` y revisión del contrato.
- [x] 4.7 Normalizar los IDs a mayúsculas en las consultas de `cves` y agregar la migración aditiva `000013` con el índice de expresión `findings(lower(cve_id), host, scan_id)`, con pruebas de los argumentos y del SQL esperado. Comando: `go test ./internal/handlers -run 'NoticiasVoz|VozEvidencia|VozFrescura'` y `go test ./...`.
- [x] 4.8 Corregir la frescura de `EPSSFuente`, compartir el presupuesto CNA según `CVE_SOURCE_TIMEOUT`, usar CNA en backfill, propagar estados caídos en `Sources`, separar `CVEOrg` de `List`, ordenar `VendorAdvisoryURL`, eliminar `normalizeReferences` y quitar `SourceUpdatedAt` sin uso. Comando: `go test ./internal/voz ./internal/handlers ./internal/cvecontext ./internal/cvesources ./internal/enrich ./internal/tui ./internal/inventory ./internal/news -count=1` y `go test ./...`.

## 5. Integración y verificación

- [x] 5.1 Ejecutar suite completa, vet y formato: `go test ./...`, `go vet ./...`, `gofmt -l .` sin pendientes.
- [x] 5.2 Validar el change con `openspec validate add-deterministic-news-voice --strict` y revisar que cada escenario de los dos specs tenga test en las tareas anteriores.

## Workflow follow-up

- Archivar el change cuando la implementación y la verificación estén completas.
