package msrc

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
)

// Fixture es el catálogo MSRC sintético de la demo.
type Fixture struct {
	FetchedAt        string            `json:"fetched_at"`
	Vulnerabilities  []Vulnerability   `json:"vulnerabilities"`
	AffectedProducts []AffectedProduct `json:"affected_products"`
}

// LoadFixture lee demo/msrc-fixtures.json.
func LoadFixture(path string) (*Fixture, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("msrc: leer fixtures %s: %w", path, err)
	}
	var fixture Fixture
	if err := json.Unmarshal(raw, &fixture); err != nil {
		return nil, fmt.Errorf("msrc: decodificar fixtures %s: %w", path, err)
	}
	return &fixture, nil
}

// Dataset filtra las filas afectadas de la línea y arquitectura pedidas.
func (f *Fixture) Dataset(line, arch string) (Dataset, error) {
	if f == nil {
		return Dataset{}, fmt.Errorf("msrc: fixture nil")
	}
	affected := make([]AffectedProduct, 0, len(f.AffectedProducts))
	for _, row := range f.AffectedProducts {
		if !strings.EqualFold(strings.TrimSpace(row.BaseProductName), line) {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(row.Architecture), arch) {
			continue
		}
		affected = append(affected, row)
	}

	fetched := time.Time{}
	if strings.TrimSpace(f.FetchedAt) != "" {
		parsed, err := time.Parse(time.RFC3339, f.FetchedAt)
		if err != nil {
			return Dataset{}, fmt.Errorf("msrc: fetched_at inválido %q: %w", f.FetchedAt, err)
		}
		fetched = parsed.UTC()
	}
	return Dataset{
		Vulnerabilities: append([]Vulnerability{}, f.Vulnerabilities...),
		Affected:        affected,
		FetchedAt:       fetched,
	}, nil
}
