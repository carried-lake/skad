// Package postgres implementa el store de watchlist sobre Postgres.
package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/fabian/api-noticias-y-cves/internal/watchlist"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type DB interface {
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

const listarSQL = `
SELECT i.id::text, i.label, COALESCE(i.vendor, ''), COALESCE(i.product, ''),
       i.match_mode,
       COALESCE(array_agg(a.alias ORDER BY a.alias)
                FILTER (WHERE a.alias IS NOT NULL), '{}')
FROM watchlist_items i
LEFT JOIN watchlist_aliases a ON a.watchlist_item_id = i.id
GROUP BY i.id
ORDER BY i.label`

const matchesSQL = `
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
    JOIN watchlist_items w ON (
        (w.match_mode = 'exact' AND cp.vendor = w.vendor
            AND cp.product = w.product)
        OR (w.match_mode = 'vendor' AND cp.vendor = w.vendor)
        OR EXISTS (
            SELECT 1 FROM watchlist_aliases a
            WHERE a.watchlist_item_id = w.id
              AND a.alias IN (cp.vendor, cp.product)
        )
    )
)
SELECT cve_id, descripcion, severidad, fecha_publicacion, cvss_score,
       jsonb_agg(jsonb_build_object(
           'label', label, 'mode', mode, 'vendor', vendor,
           'product', product, 'alias', alias
       )) AS matches,
       count(*) OVER () AS total
FROM coincidencias
GROUP BY id, cve_id, descripcion, severidad, fecha_publicacion, cvss_score
ORDER BY CASE UPPER(COALESCE(severidad, ''))
             WHEN 'CRITICAL' THEN 4
             WHEN 'HIGH' THEN 3
             WHEN 'MEDIUM' THEN 2
             WHEN 'LOW' THEN 1
             ELSE 0
         END DESC,
         fecha_publicacion DESC NULLS LAST,
         cve_id ASC
LIMIT 100`

func (s *Store) Create(ctx context.Context, input watchlist.ItemInput) (watchlist.Item, error) {
	preparado, err := watchlist.PrepararItem(input)
	if err != nil {
		return watchlist.Item{}, err
	}
	if len(preparado.Aliases) > 0 {
		conflicto, err := s.etiquetaEnUso(ctx, preparado.Aliases)
		if err != nil {
			return watchlist.Item{}, err
		}
		if conflicto != "" {
			return watchlist.Item{}, fmt.Errorf(
				"%w: %q ya es una etiqueta de tu stack", watchlist.ErrValidacion, conflicto)
		}
	}

	var item watchlist.Item
	err = s.db.QueryRow(ctx, crearItemSQL, preparado.Label, preparado.Vendor,
		preparado.Product, preparado.Mode, preparado.Aliases).
		Scan(&item.ID, &item.Label, &item.Vendor, &item.Product, &item.Mode)
	if err != nil {
		if esUnicidad(err) {
			return watchlist.Item{}, fmt.Errorf("%w: %q",
				watchlist.ErrEtiquetaDuplicada, preparado.Label)
		}
		return watchlist.Item{}, fmt.Errorf("watchlist: crear ítem: %w", err)
	}
	item.Aliases = preparado.Aliases
	return item, nil
}

func (s *Store) etiquetaEnUso(ctx context.Context, aliases []string) (string, error) {
	var label string
	err := s.db.QueryRow(ctx, `
		SELECT label FROM watchlist_items
		WHERE label = ANY($1::text[])
		ORDER BY label LIMIT 1`, aliases).Scan(&label)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("watchlist: comprobar aliases: %w", err)
	}
	return label, nil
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
			&item.Mode, &item.Aliases); err != nil {
			return nil, fmt.Errorf("watchlist: leer ítem: %w", err)
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("watchlist: listar: %w", err)
	}
	return items, nil
}

func (s *Store) Delete(ctx context.Context, id string) error {
	tag, err := s.db.Exec(ctx,
		`DELETE FROM watchlist_items WHERE id = $1::uuid`, id)
	if err != nil {
		return fmt.Errorf("watchlist: borrar ítem: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("%w: %s", watchlist.ErrNoEncontrado, id)
	}
	return nil
}

func (s *Store) Matches(ctx context.Context) (watchlist.MatchResult, error) {
	rows, err := s.db.Query(ctx, matchesSQL)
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
		var total int64
		if err := rows.Scan(&item.CVEID, &item.Descripcion, &item.Severidad,
			&fecha, &cvss, &crudo, &total); err != nil {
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
