// Package postgres implementa catalog.Store sobre la tabla demo_cves.
// cmd/tui no lo importa: la TUI usa el catálogo JSON y, desde C0.2, SQLite.
package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/fabian/api-noticias-y-cves/internal/catalog"
)

var _ catalog.Store = (*Store)(nil)

type pool interface {
	Ping(ctx context.Context) error
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Store consulta la tabla demo_cves.
type Store struct {
	pool     pool
	snapshot string
	loaded   bool
}

// New crea un store Postgres. Hay que llamar a Load antes de
// consultarlo.
func New(pool pool) *Store {
	return &Store{pool: pool}
}

// Load comprueba la conexión y lee la fecha del snapshot de demo_meta. Si la
// tabla de metadatos no existe, el catálogo sigue siendo utilizable.
func (s *Store) Load(ctx context.Context) error {
	if s.pool == nil {
		return errors.New("catalog: pool de Postgres nil")
	}
	if err := s.pool.Ping(ctx); err != nil {
		return fmt.Errorf("catalog: ping postgres: %w", err)
	}

	var snapshot string
	if err := s.pool.QueryRow(ctx, "SELECT snapshot FROM demo_meta WHERE id").Scan(&snapshot); err == nil {
		s.snapshot = snapshot
	}

	s.loaded = true
	return nil
}

// Snapshot devuelve la fecha del snapshot guardada en demo_meta.
func (s *Store) Snapshot() string {
	return s.snapshot
}

// ByProducts consulta los CVEs de los productos pedidos, ordenados por año del
// identificador descendente.
func (s *Store) ByProducts(ctx context.Context, products []string) ([]catalog.CVE, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !s.loaded {
		return nil, catalog.ErrNotLoaded
	}
	if len(products) == 0 {
		return []catalog.CVE{}, nil
	}

	rows, err := s.pool.Query(ctx, `
		SELECT cve_id, product, severity, summary, fixed_version, status, source
		FROM demo_cves
		WHERE product = ANY($1)`, products)
	if err != nil {
		return nil, fmt.Errorf("catalog: consultar demo_cves: %w", err)
	}
	defer rows.Close()

	out := make([]catalog.CVE, 0)
	for rows.Next() {
		var cve catalog.CVE
		if err := rows.Scan(&cve.CVEID, &cve.Product, &cve.Severity, &cve.Summary,
			&cve.FixedVersion, &cve.Status, &cve.Source); err != nil {
			return nil, fmt.Errorf("catalog: leer demo_cves: %w", err)
		}
		out = append(out, cve)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("catalog: leer demo_cves: %w", err)
	}

	catalog.SortCVEs(out)
	return out, nil
}

// Counts agrupa revisadas/afectan por producto en Postgres.
func (s *Store) Counts(ctx context.Context) (map[string]catalog.Count, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !s.loaded {
		return nil, catalog.ErrNotLoaded
	}

	rows, err := s.pool.Query(ctx, `
		SELECT product, count(*), count(*) FILTER (WHERE status = 'afecta')
		FROM demo_cves
		GROUP BY product`)
	if err != nil {
		return nil, fmt.Errorf("catalog: contar demo_cves: %w", err)
	}
	defer rows.Close()

	counts := make(map[string]catalog.Count)
	for rows.Next() {
		var product string
		var count catalog.Count
		if err := rows.Scan(&product, &count.Reviewed, &count.Affecting); err != nil {
			return nil, fmt.Errorf("catalog: leer conteos: %w", err)
		}
		counts[product] = count
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("catalog: leer conteos: %w", err)
	}
	return counts, nil
}
