// Package postgres implementa el store de watchlist sobre Postgres.
package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/fabian/skad/internal/watchlist"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type DB interface {
	Begin(ctx context.Context) (pgx.Tx, error)
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

type Store struct {
	db DB
}

func New(db DB) *Store {
	return &Store{db: db}
}

const crearItemSQL = `
WITH nuevo AS (
    INSERT INTO watchlist_items (label, vendor, product, match_mode)
    VALUES ($1, NULLIF($2, ''), NULLIF($3, ''), $4)
    RETURNING id, label, COALESCE(vendor, '') AS vendor,
              COALESCE(product, '') AS product, match_mode
), aliases AS (
    INSERT INTO watchlist_aliases (watchlist_item_id, alias)
    SELECT nuevo.id, a.alias
    FROM nuevo CROSS JOIN unnest($5::text[]) AS a(alias)
    ON CONFLICT DO NOTHING
)
SELECT id::text, label, vendor, product, match_mode FROM nuevo`

const watchlistLockKey = "watchlist:write"

const ocupacionesActivasSQL = `
SELECT i.label,
       COALESCE(array_agg(a.alias ORDER BY a.alias)
                FILTER (WHERE a.alias IS NOT NULL), '{}')
FROM watchlist_items i
LEFT JOIN watchlist_aliases a ON a.watchlist_item_id = i.id
WHERE i.deleted_at IS NULL
GROUP BY i.id
ORDER BY i.label`

const listarSQL = `
SELECT i.id::text, i.label, COALESCE(i.vendor, ''), COALESCE(i.product, ''),
       i.match_mode, i.origin, COALESCE(i.host, ''),
       COALESCE(array_agg(a.alias ORDER BY a.alias)
                FILTER (WHERE a.alias IS NOT NULL), '{}')
FROM watchlist_items i
LEFT JOIN watchlist_aliases a ON a.watchlist_item_id = i.id
WHERE i.deleted_at IS NULL
GROUP BY i.id
ORDER BY i.created_at DESC, i.label`

const coincidenciasSQL = `
WITH coincidencias AS (
    SELECT c.id, c.cve_id, c.descripcion, c.severidad, c.fecha_publicacion,
           c.cvss_score, w.label,
           CASE
               WHEN w.match_mode = 'exact' AND cp.vendor = w.vendor
                    AND cp.product = w.product THEN 'exact'
               WHEN w.match_mode = 'vendor' AND cp.vendor = w.vendor THEN 'vendor'
               ELSE 'alias'
           END AS mode,
           cp.vendor, cp.product,
           CASE
               WHEN w.match_mode = 'exact' AND cp.vendor = w.vendor
                    AND cp.product = w.product THEN ''
               WHEN w.match_mode = 'vendor' AND cp.vendor = w.vendor THEN ''
               ELSE COALESCE((
                   SELECT a.alias FROM watchlist_aliases a
                   WHERE a.watchlist_item_id = w.id
                     AND a.alias IN (cp.vendor, cp.product)
                   ORDER BY a.alias LIMIT 1
               ), '')
           END AS alias
    FROM cves c
    JOIN cve_products cp ON cp.cve_id = c.cve_id
    JOIN watchlist_items w ON w.deleted_at IS NULL%s AND (
        (w.match_mode = 'exact' AND cp.vendor = w.vendor
            AND cp.product = w.product)
        OR (w.match_mode = 'vendor' AND cp.vendor = w.vendor)
        OR EXISTS (
            SELECT 1 FROM watchlist_aliases a
            WHERE a.watchlist_item_id = w.id
              AND a.alias IN (cp.vendor, cp.product)
        )
    )
),
agrupado AS (
    SELECT id, cve_id, descripcion, severidad, fecha_publicacion, cvss_score,
           jsonb_agg(jsonb_build_object(
               'label', label, 'mode', mode, 'vendor', vendor,
               'product', product, 'alias', alias
           )) AS matches
    FROM coincidencias
    GROUP BY id, cve_id, descripcion, severidad, fecha_publicacion, cvss_score
),
filtrados AS (
    SELECT * FROM agrupado
    %s
)
SELECT cve_id, descripcion, severidad, fecha_publicacion, cvss_score, matches,
       (SELECT count(*) FROM filtrados) AS total,
       (SELECT count(*) FROM filtrados
        WHERE UPPER(COALESCE(severidad, '')) = 'CRITICAL') AS criticas,
       (SELECT count(*) FROM filtrados
        WHERE UPPER(COALESCE(severidad, '')) = 'HIGH') AS altas,
       (SELECT count(*) FROM filtrados
        WHERE UPPER(COALESCE(severidad, '')) = 'MEDIUM') AS medias,
       (SELECT count(*) FROM filtrados
        WHERE UPPER(COALESCE(severidad, '')) = 'LOW') AS bajas,
       (SELECT count(*) FROM filtrados
        WHERE UPPER(COALESCE(severidad, '')) NOT IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')) AS sin_severidad
FROM filtrados
%s
ORDER BY %s DESC,
         fecha_publicacion DESC NULLS LAST,
         cve_id ASC
LIMIT $%d`

const rankingSeveridadSQL = `CASE UPPER(COALESCE(severidad, ''))
    WHEN 'CRITICAL' THEN 4
    WHEN 'HIGH' THEN 3
    WHEN 'MEDIUM' THEN 2
    WHEN 'LOW' THEN 1
    ELSE 0
END`

func (s *Store) Create(ctx context.Context, input watchlist.ItemInput) (watchlist.Item, error) {
	preparado, err := watchlist.PrepararItem(input)
	if err != nil {
		return watchlist.Item{}, err
	}

	tx, err := s.db.Begin(ctx)
	if err != nil {
		return watchlist.Item{}, fmt.Errorf("watchlist: abrir transacción: %w", err)
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`,
		watchlistLockKey); err != nil {
		return watchlist.Item{}, fmt.Errorf("watchlist: advisory lock: %w", err)
	}
	ocupaciones, err := ocupacionesActivas(ctx, tx)
	if err != nil {
		return watchlist.Item{}, err
	}
	if err := watchlist.ValidarConflictos(ocupaciones, preparado.Label, preparado.Aliases); err != nil {
		return watchlist.Item{}, err
	}

	var item watchlist.Item
	err = tx.QueryRow(ctx, crearItemSQL, preparado.Label, preparado.Vendor,
		preparado.Product, preparado.Mode, preparado.Aliases).
		Scan(&item.ID, &item.Label, &item.Vendor, &item.Product, &item.Mode)
	if err != nil {
		if esUnicidad(err) {
			return watchlist.Item{}, fmt.Errorf("%w: %q",
				watchlist.ErrEtiquetaDuplicada, preparado.Label)
		}
		return watchlist.Item{}, fmt.Errorf("watchlist: crear ítem: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return watchlist.Item{}, fmt.Errorf("watchlist: confirmar alta: %w", err)
	}
	item.Aliases = preparado.Aliases
	return item, nil
}

func ocupacionesActivas(ctx context.Context, tx pgx.Tx) ([]watchlist.OcupacionActiva, error) {
	rows, err := tx.Query(ctx, ocupacionesActivasSQL)
	if err != nil {
		return nil, fmt.Errorf("watchlist: leer ocupaciones activas: %w", err)
	}
	defer rows.Close()

	ocupaciones := make([]watchlist.OcupacionActiva, 0)
	for rows.Next() {
		var ocupacion watchlist.OcupacionActiva
		if err := rows.Scan(&ocupacion.Etiqueta, &ocupacion.Aliases); err != nil {
			return nil, fmt.Errorf("watchlist: leer ocupación activa: %w", err)
		}
		ocupaciones = append(ocupaciones, ocupacion)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("watchlist: recorrer ocupaciones activas: %w", err)
	}
	return ocupaciones, nil
}

func (s *Store) List(ctx context.Context) ([]watchlist.Item, error) {
	rows, err := s.db.Query(ctx, listarSQL)
	if err != nil {
		return nil, fmt.Errorf("watchlist: listar: %w", err)
	}
	defer rows.Close()

	items := make([]watchlist.Item, 0)
	for rows.Next() {
		var item watchlist.Item
		if err := rows.Scan(&item.ID, &item.Label, &item.Vendor, &item.Product,
			&item.Mode, &item.Origin, &item.Host, &item.Aliases); err != nil {
			return nil, fmt.Errorf("watchlist: leer ítem: %w", err)
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("watchlist: listar: %w", err)
	}
	return items, nil
}

// DetalleCVE devuelve el CVE y explica sus matches con las reglas puras de
// watchlist, para que el panel y el store no diverjan.
func (s *Store) DetalleCVE(ctx context.Context, cveID string) (watchlist.CVEDetalle, error) {
	cveID = strings.ToLower(strings.TrimSpace(cveID))
	var detalle watchlist.CVEDetalle
	var fecha sql.NullTime
	var cvss sql.NullFloat64
	err := s.db.QueryRow(ctx, `
		SELECT cve_id, COALESCE(descripcion, ''), COALESCE(severidad, ''),
		       fecha_publicacion, cvss_score, COALESCE(cvss_vector, '')
		FROM cves WHERE cve_id = $1`, cveID).
		Scan(&detalle.CVEID, &detalle.Descripcion, &detalle.Severidad,
			&fecha, &cvss, &detalle.CVSSVector)
	if errors.Is(err, pgx.ErrNoRows) {
		return watchlist.CVEDetalle{}, fmt.Errorf("%w: %s", watchlist.ErrNoEncontrado, cveID)
	}
	if err != nil {
		return watchlist.CVEDetalle{}, fmt.Errorf("watchlist: detalle cve: %w", err)
	}
	if fecha.Valid {
		detalle.Fecha = &fecha.Time
	}
	if cvss.Valid {
		valor := cvss.Float64
		detalle.CVSS = &valor
	}

	rows, err := s.db.Query(ctx, `
		SELECT vendor, product, COALESCE(cpe, '')
		FROM cve_products WHERE cve_id = $1
		ORDER BY vendor, product`, cveID)
	if err != nil {
		return watchlist.CVEDetalle{}, fmt.Errorf("watchlist: productos del cve: %w", err)
	}
	for rows.Next() {
		var producto watchlist.Producto
		if err := rows.Scan(&producto.Vendor, &producto.Product, &producto.CPE); err != nil {
			rows.Close()
			return watchlist.CVEDetalle{}, fmt.Errorf("watchlist: leer producto: %w", err)
		}
		detalle.Productos = append(detalle.Productos, producto)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return watchlist.CVEDetalle{}, fmt.Errorf("watchlist: productos del cve: %w", err)
	}
	rows.Close()

	items, err := s.List(ctx)
	if err != nil {
		return watchlist.CVEDetalle{}, err
	}
	matches := make([]watchlist.Match, 0)
	for _, producto := range detalle.Productos {
		for _, item := range items {
			if match, ok := watchlist.Coincide(item, producto.Vendor, producto.Product); ok {
				matches = append(matches, match)
			}
		}
	}
	detalle.Matches = watchlist.OrdenarMatches(matches)
	return detalle, nil
}

func (s *Store) ContarMatchesEtiqueta(ctx context.Context, id string) (int, error) {
	var total int
	err := s.db.QueryRow(ctx, `
		SELECT count(DISTINCT c.id)
		FROM cves c
		JOIN cve_products cp ON cp.cve_id = c.cve_id
		JOIN watchlist_items w ON w.id::text = $1 AND w.deleted_at IS NULL AND (
			(w.match_mode = 'exact' AND cp.vendor = w.vendor
			    AND cp.product = w.product)
			OR (w.match_mode = 'vendor' AND cp.vendor = w.vendor)
			OR EXISTS (
				SELECT 1 FROM watchlist_aliases a
				WHERE a.watchlist_item_id = w.id
				  AND a.alias IN (cp.vendor, cp.product)
			)
		)`, id).Scan(&total)
	if err != nil {
		return 0, fmt.Errorf("watchlist: contar matches: %w", err)
	}
	return total, nil
}

func (s *Store) CoberturaCVEs(ctx context.Context) (watchlist.Cobertura, error) {
	var cobertura watchlist.Cobertura
	err := s.db.QueryRow(ctx, `
		SELECT count(*),
		       count(*) FILTER (WHERE p.cve_id IS NULL),
		       count(*) FILTER (WHERE p.con_cpe IS NOT TRUE)
		FROM cves c
		LEFT JOIN (
			SELECT cve_id, bool_or(cpe IS NOT NULL AND btrim(cpe) <> '') AS con_cpe
			FROM cve_products GROUP BY cve_id
		) p ON p.cve_id = c.cve_id`).
		Scan(&cobertura.Total, &cobertura.SinProducto, &cobertura.SinCPE)
	if err != nil {
		return watchlist.Cobertura{}, fmt.Errorf("watchlist: cobertura de cves: %w", err)
	}
	return cobertura, nil
}

func (s *Store) UltimaSync(ctx context.Context) (*watchlist.SyncRun, error) {
	var run watchlist.SyncRun
	var fin sql.NullTime
	err := s.db.QueryRow(ctx, `
		SELECT started_at, finished_at, status, items, COALESCE(error, '')
		FROM sync_runs WHERE kind = 'cves'
		ORDER BY started_at DESC
		LIMIT 1`).Scan(&run.StartedAt, &fin, &run.Status, &run.Items, &run.Error)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("watchlist: última sync: %w", err)
	}
	if fin.Valid {
		run.FinishedAt = &fin.Time
	}
	return &run, nil
}

func (s *Store) Delete(ctx context.Context, id string) error {
	tag, err := s.db.Exec(ctx,
		`UPDATE watchlist_items SET deleted_at = now()
		 WHERE id = $1::uuid AND deleted_at IS NULL`, id)
	if err != nil {
		return fmt.Errorf("watchlist: borrar ítem: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("%w: %s", watchlist.ErrNoEncontrado, id)
	}
	return nil
}

func (s *Store) Matches(ctx context.Context) (watchlist.MatchResult, error) {
	return s.MatchesPanel(ctx, watchlist.PanelFilter{})
}

// MatchesPanel aplica filtros y un cursor propio del panel. El total se cuenta
// sobre las filas filtradas, no sobre la página, y el cursor conserva el orden
// completo para no omitir CVEs entre páginas.
func (s *Store) MatchesPanel(ctx context.Context, filter watchlist.PanelFilter) (watchlist.MatchResult, error) {
	filter = watchlist.PrepararPanelFilter(filter)

	args := make([]any, 0, 9)
	filtros := []string{"1 = 1"}
	filtroJoin := ""
	if filter.Host != "" {
		args = append(args, filter.Host)
		filtroJoin = fmt.Sprintf(" AND w.origin = 'scan' AND w.host = $%d", len(args))
	}
	if filter.Severidad != "" {
		if watchlist.EsSeveridadSinDato(filter.Severidad) {
			filtros = append(filtros,
				"UPPER(COALESCE(severidad, '')) NOT IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')")
		} else {
			args = append(args, filter.Severidad)
			filtros = append(filtros,
				fmt.Sprintf("UPPER(COALESCE(severidad, '')) = $%d", len(args)))
		}
	}
	if filter.Desde != nil {
		args = append(args, *filter.Desde)
		filtros = append(filtros,
			fmt.Sprintf("fecha_publicacion >= $%d", len(args)))
	}
	if filter.Hasta != nil {
		args = append(args, *filter.Hasta)
		filtros = append(filtros,
			fmt.Sprintf("fecha_publicacion <= $%d", len(args)))
	}

	pagina := ""
	if cursor := filter.Cursor; cursor != nil {
		if cursor.Fecha == nil {
			args = append(args, cursor.Rank, cursor.CVEID)
			pagina = fmt.Sprintf(`WHERE %s = $%d
				AND fecha_publicacion IS NULL
				AND cve_id > $%d`, rankingSeveridadSQL, len(args)-1, len(args))
		} else {
			args = append(args, cursor.Rank, *cursor.Fecha, *cursor.Fecha, cursor.CVEID)
			pagina = fmt.Sprintf(`WHERE %s < $%d
				OR (%s = $%d AND (
					fecha_publicacion < $%d
					OR fecha_publicacion IS NULL
					OR (fecha_publicacion = $%d AND cve_id > $%d)
				))`,
				rankingSeveridadSQL, len(args)-3,
				rankingSeveridadSQL, len(args)-3,
				len(args)-2, len(args)-1, len(args))
		}
	}

	args = append(args, filter.Limite)
	query := fmt.Sprintf(coincidenciasSQL,
		filtroJoin,
		"WHERE "+strings.Join(filtros, " AND "),
		pagina,
		rankingSeveridadSQL,
		len(args))

	rows, err := s.db.Query(ctx, query, args...)
	if err != nil {
		return watchlist.MatchResult{}, fmt.Errorf("watchlist: matches: %w", err)
	}
	defer rows.Close()

	resultado := watchlist.MatchResult{Items: make([]watchlist.CVEMatch, 0)}
	for rows.Next() {
		var item watchlist.CVEMatch
		var fecha sql.NullTime
		var cvss sql.NullFloat64
		var crudo []byte
		var total, criticas, altas, medias, bajas, sinSeveridad int64
		if err := rows.Scan(&item.CVEID, &item.Descripcion, &item.Severidad,
			&fecha, &cvss, &crudo, &total, &criticas, &altas, &medias, &bajas, &sinSeveridad); err != nil {
			return watchlist.MatchResult{}, fmt.Errorf("watchlist: leer match: %w", err)
		}
		if err := json.Unmarshal(crudo, &item.Matches); err != nil {
			return watchlist.MatchResult{}, fmt.Errorf("watchlist: leer coincidencias: %w", err)
		}
		item.Matches = watchlist.OrdenarMatches(item.Matches)
		item.Labels = watchlist.Etiquetas(item.Matches)
		if fecha.Valid {
			item.Fecha = &fecha.Time
		}
		if cvss.Valid {
			valor := cvss.Float64
			item.CVSS = &valor
		}
		resultado.Items = append(resultado.Items, item)
		resultado.Total = int(total)
		resultado.Criticas = int(criticas)
		resultado.Altas = int(altas)
		resultado.Medias = int(medias)
		resultado.Bajas = int(bajas)
		resultado.SinSeveridad = int(sinSeveridad)
	}
	if err := rows.Err(); err != nil {
		return watchlist.MatchResult{}, fmt.Errorf("watchlist: matches: %w", err)
	}
	return resultado, nil
}

func esUnicidad(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}
