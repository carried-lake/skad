// Package catalog carga el catálogo de CVEs de la demo y lo consulta por
// producto. Soporta dos backends: el JSON generado por
// scripts/gen-demo-catalog.sh y la tabla demo_cves de Postgres.
package catalog

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"

	"github.com/jackc/pgx/v5"
)

// ErrNotLoaded indica que se intentó consultar un catálogo sin llamar antes a
// Load.
var ErrNotLoaded = errors.New("catalog: catálogo no cargado")

// CVE es una entrada del catálogo, ya cruzada contra la versión instalada.
type CVE struct {
	CVEID        string `json:"cve_id"`
	Product      string `json:"product"`
	Severity     string `json:"severity"`
	Summary      string `json:"summary"`
	FixedVersion string `json:"fixed_version"`
	Status       string `json:"status"`
	Source       string `json:"source"`
}

// Product resume el catálogo de un producto.
type Product struct {
	Name             string `json:"name"`
	Source           string `json:"source"`
	InstalledVersion string `json:"installed_version"`
	Reviewed         int    `json:"reviewed"`
	Affecting        int    `json:"affecting"`
}

// Count es el par revisadas/afectan de un producto.
type Count struct {
	Reviewed  int `json:"reviewed"`
	Affecting int `json:"affecting"`
}

type snapshot struct {
	Snapshot    string    `json:"snapshot"`
	GeneratedAt string    `json:"generated_at"`
	Products    []Product `json:"products"`
	CVEs        []CVE     `json:"cves"`
}

// Store es la API común de los backends de catálogo.
type Store interface {
	Load(ctx context.Context) error
	Snapshot() string
	ByProducts(ctx context.Context, products []string) ([]CVE, error)
	Counts(ctx context.Context) (map[string]Count, error)
}

// JSONStore lee demo/catalog.json.
type JSONStore struct {
	path   string
	data   snapshot
	loaded bool
}

// NewJSON crea un store JSON. Hay que llamar a Load antes de consultarlo.
func NewJSON(path string) *JSONStore {
	return &JSONStore{path: path}
}

// Load lee y valida el catálogo JSON.
func (s *JSONStore) Load(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	raw, err := os.ReadFile(s.path)
	if err != nil {
		return fmt.Errorf("catalog: leer %s: %w", s.path, err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	var data snapshot
	if err := json.Unmarshal(raw, &data); err != nil {
		return fmt.Errorf("catalog: decodificar %s: %w", s.path, err)
	}
	if data.CVEs == nil {
		data.CVEs = []CVE{}
	}
	if data.Products == nil {
		data.Products = []Product{}
	}

	s.data = data
	s.loaded = true
	return nil
}

// Snapshot devuelve la fecha del snapshot del tracker (vacía si no se cargó).
func (s *JSONStore) Snapshot() string {
	return s.data.Snapshot
}

// ByProducts devuelve los CVEs de los productos pedidos, ordenados por año del
// identificador descendente. Un producto desconocido no es un error.
func (s *JSONStore) ByProducts(ctx context.Context, products []string) ([]CVE, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !s.loaded {
		return nil, ErrNotLoaded
	}
	if len(products) == 0 {
		return []CVE{}, nil
	}

	wanted := make(map[string]struct{}, len(products))
	for _, product := range products {
		wanted[product] = struct{}{}
	}

	out := make([]CVE, 0)
	for _, cve := range s.data.CVEs {
		if _, ok := wanted[cve.Product]; ok {
			out = append(out, cve)
		}
	}
	sortCVEs(out)
	return out, nil
}

// Counts calcula revisadas/afectan por producto a partir de los CVEs.
func (s *JSONStore) Counts(ctx context.Context) (map[string]Count, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !s.loaded {
		return nil, ErrNotLoaded
	}

	counts := make(map[string]Count)
	for _, cve := range s.data.CVEs {
		count := counts[cve.Product]
		count.Reviewed++
		if cve.Status == "afecta" {
			count.Affecting++
		}
		counts[cve.Product] = count
	}
	return counts, nil
}

type postgresPool interface {
	Ping(ctx context.Context) error
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// PostgresStore consulta la tabla demo_cves.
type PostgresStore struct {
	pool     postgresPool
	snapshot string
	loaded   bool
}

// NewPostgres crea un store Postgres. Hay que llamar a Load antes de
// consultarlo.
func NewPostgres(pool postgresPool) *PostgresStore {
	return &PostgresStore{pool: pool}
}

// Load comprueba la conexión y lee la fecha del snapshot de demo_meta. Si la
// tabla de metadatos no existe, el catálogo sigue siendo utilizable.
func (s *PostgresStore) Load(ctx context.Context) error {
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
func (s *PostgresStore) Snapshot() string {
	return s.snapshot
}

// ByProducts consulta los CVEs de los productos pedidos, ordenados por año del
// identificador descendente.
func (s *PostgresStore) ByProducts(ctx context.Context, products []string) ([]CVE, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !s.loaded {
		return nil, ErrNotLoaded
	}
	if len(products) == 0 {
		return []CVE{}, nil
	}

	rows, err := s.pool.Query(ctx, `
		SELECT cve_id, product, severity, summary, fixed_version, status, source
		FROM demo_cves
		WHERE product = ANY($1)`, products)
	if err != nil {
		return nil, fmt.Errorf("catalog: consultar demo_cves: %w", err)
	}
	defer rows.Close()

	out := make([]CVE, 0)
	for rows.Next() {
		var cve CVE
		if err := rows.Scan(&cve.CVEID, &cve.Product, &cve.Severity, &cve.Summary,
			&cve.FixedVersion, &cve.Status, &cve.Source); err != nil {
			return nil, fmt.Errorf("catalog: leer demo_cves: %w", err)
		}
		out = append(out, cve)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("catalog: leer demo_cves: %w", err)
	}

	sortCVEs(out)
	return out, nil
}

// Counts agrupa revisadas/afectan por producto en Postgres.
func (s *PostgresStore) Counts(ctx context.Context) (map[string]Count, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !s.loaded {
		return nil, ErrNotLoaded
	}

	rows, err := s.pool.Query(ctx, `
		SELECT product, count(*), count(*) FILTER (WHERE status = 'afecta')
		FROM demo_cves
		GROUP BY product`)
	if err != nil {
		return nil, fmt.Errorf("catalog: contar demo_cves: %w", err)
	}
	defer rows.Close()

	counts := make(map[string]Count)
	for rows.Next() {
		var product string
		var count Count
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

var cveYear = regexp.MustCompile(`^CVE-([0-9]{4})-`)

func yearOf(cveID string) int {
	matches := cveYear.FindStringSubmatch(cveID)
	if len(matches) != 2 {
		return 0
	}
	year := 0
	for _, r := range matches[1] {
		year = year*10 + int(r-'0')
	}
	return year
}

// sortCVEs ordena por año del identificador descendente; dentro del mismo año,
// por identificador descendente.
func sortCVEs(cves []CVE) {
	sort.SliceStable(cves, func(i, j int) bool {
		yi, yj := yearOf(cves[i].CVEID), yearOf(cves[j].CVEID)
		if yi != yj {
			return yi > yj
		}
		return cves[i].CVEID > cves[j].CVEID
	})
}
