# Tasks

## 1. Normalización y tipos del contrato

- [x] 1.1 Crear `internal/watchlist` con `Normalizar`, `Item`, `Match`,
  `CVEMatch` y `MatchResult`; verificar con
  `TestNormalizar` (`go test ./internal/watchlist`) que minúsculas, `btrim` y
  espacios internos se colapsan, incluido el caso vacío.
- [x] 1.2 Implementar `PrepararAliases` (separar por coma, normalizar,
  deduplicar, descartar vacíos y rechazar más de 20) y verificar con
  `TestPrepararAliases` en `go test ./internal/watchlist`.
- [x] 1.3 Implementar `DerivarModo` con las combinaciones vendor/product/aliases
  y verificar con `TestDerivarModo` que exact, vendor, alias y el caso inválido
  se resuelven como dice el spec.

## 2. Matching puro y explicable

- [x] 2.1 Implementar `Coincide(item, vendor, product)` para los tres modos,
  normalizando ambos lados, y verificar con `TestCoincideExact`,
  `TestCoincideVendor`, `TestCoincideAlias` y
  `TestCoincideIgnoraMayusculasYEspacios` (`go test ./internal/watchlist`).
- [x] 2.2 Implementar la deduplicación y el orden por especificidad de
  `Match` (exact, vendor, alias; luego vendor/product) y verificar con
  `TestOrdenarMatches` que una CVE con varios productos conserva una sola
  etiqueta y las dos coincidencias.

## 3. Store Postgres de watchlist

- [x] 3.1 Implementar `List` y `Create` en `internal/watchlist/postgres` con la
  interfaz mínima de base y errores tipados; verificar con
  `TestCreateNormalizaYDevuelveAliases` y `TestListDevuelveAliases` usando
  `pgxmock` (`go test ./internal/watchlist/postgres`).
- [x] 3.2 Mapear la violación de unicidad de Postgres a `ErrEtiquetaDuplicada` y
  rechazar aliases que choquen con etiquetas de otros ítems; verificar con
  `TestCreateEtiquetaDuplicada` y `TestCreateAliasEnConflicto`.
- [x] 3.3 Implementar `Delete` con `ErrNoEncontrado` cuando no hay filas y
  `TestDeleteInexistente` en `go test ./internal/watchlist/postgres`.

## 4. Consulta de matches agrupada por CVE

- [x] 4.1 Implementar `Matches` con `GROUP BY c.id`, `jsonb_agg` de las
  coincidencias y `count(*) OVER ()`; verificar con
  `TestMatchesUnaFilaPorCVE` que dos productos o dos etiquetas producen una sola
  fila con todas las coincidencias (`go test ./internal/watchlist/postgres`).
- [x] 4.2 Ordenar por severidad, fecha con nulos al final y `cve_id`, y exponer
  el total de CVEs distintas; verificar con `TestMatchesOrdenYTotal` y
  `TestMatchesSinResultados`.

## 5. Seed mínimo e integración

- [x] 5.1 Crear `migrations/seed_watchlist.sql` idempotente con PHP, Apache HTTP
  Server y PostgreSQL más sus aliases; verificar con
  `TestSeedIdempotente` (integración con `TEST_DATABASE_URL`) que aplicarlo dos
  veces no duplica filas.
- [x] 5.2 Agregar `TestIntegracionMatchesConDatosReales` que inserta CVEs y
  productos de fixture, aplica el seed y comprueba que hay al menos un match por
  etiqueta y que una CVE con dos productos aparece una vez; ejecutar con
  `TEST_DATABASE_URL=... go test -tags integration ./internal/watchlist/postgres`.
- [x] 5.3 Documentar en `README.md` el seed, el comando `psql -f` y la consulta
  de verificación; comprobar que el comando copiado funciona sobre la base de
  integración.

## 6. Verificación global

- [x] 6.1 Ejecutar `go test ./... -race -count=1`, `go vet ./...`,
  `go build ./cmd/...` y `gofmt -l cmd internal` sin salida.
- [x] 6.2 Actualizar `TODO.md` marcando solo los ítems de F2 con evidencia
  ejecutada y anotar el comando usado en cada uno.

## Workflow follow-up

- Sincronizar las specs delta con `/opsx-sync` y archivar el cambio con
  `/opsx-archive` cuando la revisión esté aprobada.
