# Design

## Context

Ver `proposal.md` para la motivación. El esquema ya existe: `000005_watchlist_panel`
creó `watchlist_items`, `watchlist_aliases` y `cve_products`, y el sync de NVD
normaliza vendor/product con `lower(btrim())` y colapso de espacios. El API HTTP
no cambia en F2; el consumidor será el panel de F3. `internal/handlers` ya
concentra los handlers HTTP y sus dobles de `pgx`, mientras que la persistencia
de catálogo vive en `internal/catalog/postgres`.

## Goals / Non-Goals

**Goals:**

- Un paquete con el contrato de watchlist, la normalización y el matching puro,
  testeable sin base.
- Un store Postgres con alta, baja, listado y resolución de aliases.
- Una consulta que agrupe por CVE y explique cada match con etiqueta, modo y
  `vendor/product`.
- Un seed mínimo idempotente y una integración opcional contra Postgres.

**Non-Goals:**

- HTTP, templates, auth y filtros del panel (F3/F4).
- Escrituras desde `cmd/tui` o sincronización escaneo→watchlist.
- Cambiar el esquema de `000005` o escribir en `sync_runs`.

## Decisions

### Paquete `internal/watchlist`, no `internal/handlers`

El TODO nombra `internal/handlers/panel_store.go` y `panel_match.go`, pero la
persistencia del proyecto vive fuera de los handlers (`internal/catalog/postgres`,
`internal/store/sqlite`). Se crea `internal/watchlist` con la lógica pura y
`internal/watchlist/postgres` con el store; F3 importará el paquete desde
`internal/handlers/panel.go`. Alternativa descartada: meter SQL en `handlers`,
que mezcla capas y obliga a exportar tipos de persistencia desde el paquete HTTP.

### Interfaz mínima de base para el store

El store Postgres depende de una interfaz propia (`Exec`, `Query`, `QueryRow`)
que `*pgxpool.Pool` satisface. Los tests usan `pgxmock/v4`, ya en `go.mod`, sin
levantar Postgres. Las consultas se verifican por comportamiento en la
integración opcional con `TEST_DATABASE_URL`, no por el texto exacto del SQL.

### Normalización al escribir, igualdad al comparar

`Normalizar` aplica `lower`, `btrim` y colapsa espacios; se usa en etiquetas,
vendor, product y aliases antes de guardar. La query compara por igualdad porque
`cve_products` solo se escribe desde el sync, que ya normaliza. Los datos viejos
de `cves.producto` no participan: el match usa `cve_products`, que nació en
`000005`. Alternativa descartada: `lower(btrim(cp.vendor))` en la query, que
anularía el índice `idx_cve_products_vendor_product` y sería más lento en F3.

### Modo derivado, no elegido

`DerivarModo(vendor, product, aliases)` devuelve el modo primario `exact`,
`vendor` o `alias`; un ítem sin vendor ni aliases es inválido. La tabla conserva
sus `CHECK` como respaldo. Los aliases son aditivos: participan del match aunque
el modo primario sea `exact` o `vendor`, y el motivo devuelto por coincidencia es
el más específico que aplicó. Esto permite que el seed declare
`apache/php/...` junto con aliases sin duplicar ítems.

### Una fila por CVE con `jsonb_agg`

La query agrupa con `GROUP BY c.id` y arma cada match con
`jsonb_build_object('label', ..., 'mode', ..., 'vendor', ..., 'product', ...)`
dentro de `jsonb_agg(DISTINCT ...)`. `count(*) OVER ()` sobre el resultado
agrupado da el total de CVEs, no de coincidencias. El paquete ordena las
coincidencias en Go por especificidad (`exact`, `vendor`, `alias`) y por
`vendor/product`, y deduplica etiquetas. Alternativa descartada: devolver una
fila por coincidencia y agrupar en Go, porque `LIMIT` cortaría coincidencias y
no CVEs, y el total requeriría otra consulta.

### Seed separado de las migraciones

`migrations/seed_watchlist.sql` no es una migración de `sqlx`: se aplica a mano
con `psql -f` y se documenta en el README. Así el seed no se ejecuta en cada
entorno ni se revierte con `sqlx migrate revert`, y sigue siendo idempotente con
`ON CONFLICT DO NOTHING`. Alternativa descartada: una migración `000006` de
datos, que mezcla esquema con contenido de demo.

### Errores tipados

`ErrValidacion`, `ErrEtiquetaDuplicada` y `ErrNoEncontrado` permiten que F3
traduzca a 400/409/404. La violación de unicidad de Postgres (`23505`) se mapea
a `ErrEtiquetaDuplicada`; un alias que choca con otra etiqueta se detecta antes
de insertar y se informa con `ErrValidacion` y el texto en conflicto.

## Risks / Trade-offs

- **[Duplicación de la normalización]** → `internal/handlers.normalizarProducto`
  y `watchlist.Normalizar` pueden divergir. Mitigación: tabla de casos compartida
  en los tests y valores ya normalizados en `cve_products`.
- **[Aliases ambiguos entre ítems]** → dos ítems con el mismo alias producirían
  dos explicaciones para una CVE. Mitigación: rechazar un alias que coincida con
  la etiqueta de otro ítem; el diseño no exige unicidad global de aliases, así
  que dos ítems pueden compartir un alias si sus etiquetas son distintas.
- **[Postgres real solo en integración]** → los tests unitarios no prueban el
  SQL. Mitigación: integración opcional con `TEST_DATABASE_URL` que aplica el
  seed y verifica el match con datos reales; el CI no la exige.
- **[Seed con datos que envejecen]** → los aliases de PHP/Apache/PostgreSQL
  cambian poco; si NVD usa otro `product`, el seed se ajusta en una migración de
  datos posterior.

## Migration Plan

1. Aplicar `migrations/seed_watchlist.sql` con `psql` sobre la base que ya tiene
   `000005` y CVEs sincronizadas.
2. Verificar con la consulta de matches que PHP, Apache o PostgreSQL devuelven al
   menos una CVE.
3. Rollback: borrar los ítems por etiqueta (`DELETE FROM watchlist_items WHERE
   label IN (...)`); los aliases caen por `ON DELETE CASCADE`. No hay cambios de
   esquema.

## Open Questions

Ninguna que afecte el alcance de F2. Los filtros, la paginación "Ver más" y el
render HTML se resuelven en F3 con el contrato de este paquete.
