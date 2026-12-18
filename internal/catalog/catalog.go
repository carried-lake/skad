// Package catalog carga el catálogo JSON de CVEs de la demo y lo consulta por
// producto. El backend Postgres vive en el subpaquete postgres.
package catalog

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
)

// ErrNotLoaded indica que se intentó consultar un catálogo sin llamar antes a
// Load.
var ErrNotLoaded = errors.New("catalog: catálogo no cargado")

// Alert es una alerta externa que menciona un CVE, con su país de origen.
type Alert struct {
	Country string `json:"country"`
	Code    string `json:"code"`
	Title   string `json:"title"`
	URL     string `json:"url,omitempty"`
	Date    string `json:"date,omitempty"`
}

// CVE es una entrada del catálogo, ya cruzada contra la versión instalada.
type CVE struct {
	CVEID            string            `json:"cve_id"`
	Product          string            `json:"product"`
	Severity         string            `json:"severity"`
	SeverityBySource map[string]string `json:"severity_by_source,omitempty"`
	Summary          string            `json:"summary"`
	FixedVersion     string            `json:"fixed_version"`
	Status           string            `json:"status"`
	Source           string            `json:"source"`
	KEV              bool              `json:"kev,omitempty"`
	KEVDateAdded     string            `json:"kev_added,omitempty"`
	EPSS             *float64          `json:"epss,omitempty"`
	EPSSPercentile   *float64          `json:"epss_percentile,omitempty"`
	Alerts           []Alert           `json:"alerts,omitempty"`
	CVSSScore        *float64          `json:"cvss_score,omitempty"`
	CVSSVector       string            `json:"cvss_vector,omitempty"`
	CPE              []string          `json:"cpe,omitempty"`
	ActionReason     string            `json:"-"`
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

// ProductLister expone los productos conocidos del snapshot; es opcional.
type ProductLister interface {
	Products(ctx context.Context) ([]string, error)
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
	SortCVEs(out)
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

// Products devuelve los nombres del snapshot, sin vacíos ni duplicados.
func (s *JSONStore) Products(ctx context.Context) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !s.loaded {
		return nil, ErrNotLoaded
	}

	seen := make(map[string]bool, len(s.data.Products))
	names := make([]string, 0, len(s.data.Products))
	for _, product := range s.data.Products {
		if product.Name == "" || seen[product.Name] {
			continue
		}
		seen[product.Name] = true
		names = append(names, product.Name)
	}
	return names, nil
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

// SortCVEs ordena por año del identificador descendente; dentro del mismo año,
// por identificador descendente.
func SortCVEs(cves []CVE) {
	sort.SliceStable(cves, func(i, j int) bool {
		yi, yj := yearOf(cves[i].CVEID), yearOf(cves[j].CVEID)
		if yi != yj {
			return yi > yj
		}
		return cves[i].CVEID > cves[j].CVEID
	})
}
