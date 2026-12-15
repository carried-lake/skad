package cvesources

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// FixtureSource sirve registros desde un archivo JSON por CVE, sin red.
type FixtureSource struct {
	name    string
	records map[string]Record
}

// NewFixtureSource arma una fuente de fixtures.
func NewFixtureSource(name string, records map[string]Record) *FixtureSource {
	return &FixtureSource{name: name, records: records}
}

// Name identifica la fuente.
func (f *FixtureSource) Name() string { return f.name }

// ByID devuelve una copia del registro o ErrNotFound.
func (f *FixtureSource) ByID(_ context.Context, cveID string) (Record, error) {
	if f == nil {
		return Record{}, ErrNotFound
	}
	record, ok := f.records[normalizeID(cveID)]
	if !ok {
		return Record{}, ErrNotFound
	}
	return record, nil
}

// FixtureSet agrupa los fixtures por fuente.
type FixtureSet struct {
	CIRCL map[string]Record
	EUVD  map[string]Record
}

// LoadFixtureSet lee los archivos de fixtures; una ruta vacía deja la fuente
// sin registros, nunca falla por ausencia.
func LoadFixtureSet(circlPath, euvdPath string) (*FixtureSet, error) {
	circl, err := loadFixtureFile(circlPath)
	if err != nil {
		return nil, err
	}
	euvd, err := loadFixtureFile(euvdPath)
	if err != nil {
		return nil, err
	}
	return &FixtureSet{CIRCL: circl, EUVD: euvd}, nil
}

// Sources devuelve las fuentes de fixtures en el orden pedido.
func (f *FixtureSet) Sources() []Source {
	if f == nil {
		return nil
	}
	return []Source{
		NewFixtureSource(SourceCIRCL, f.CIRCL),
		NewFixtureSource(SourceEUVD, f.EUVD),
	}
}

func loadFixtureFile(path string) (map[string]Record, error) {
	if strings.TrimSpace(path) == "" {
		return map[string]Record{}, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("fixtures de metadatos: %w", err)
	}
	records := make(map[string]Record)
	if err := json.Unmarshal(raw, &records); err != nil {
		return nil, fmt.Errorf("fixtures de metadatos %s: %w", path, err)
	}
	normalized := make(map[string]Record, len(records))
	for id, record := range records {
		if record.CVEID == "" {
			record.CVEID = normalizeID(id)
		}
		normalized[normalizeID(id)] = record
	}
	return normalized, nil
}
