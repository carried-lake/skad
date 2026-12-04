package enrich

import (
	"encoding/json"
	"fmt"
	"time"
)

// KEVEntry es una vulnerabilidad del catálogo de CISA.
type KEVEntry struct {
	CVEID         string
	VendorProject string
	Product       string
	Name          string
	DateAdded     time.Time
}

// KEVCatalog es el catálogo KEV parseado.
type KEVCatalog struct {
	ReleasedAt time.Time
	Entries    map[string]KEVEntry
}

type kevDocument struct {
	DateReleased    string `json:"dateReleased"`
	Vulnerabilities []struct {
		CVEID         string `json:"cveID"`
		VendorProject string `json:"vendorProject"`
		Product       string `json:"product"`
		Name          string `json:"vulnerabilityName"`
		DateAdded     string `json:"dateAdded"`
	} `json:"vulnerabilities"`
}

// ParseKEV traduce el JSON de CISA; un documento vacío o incompleto es error.
func ParseKEV(data []byte) (*KEVCatalog, error) {
	var doc kevDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("formato inesperado: %w", err)
	}
	if len(doc.Vulnerabilities) == 0 {
		return nil, fmt.Errorf("formato inesperado: sin vulnerabilidades")
	}

	catalog := &KEVCatalog{
		Entries: make(map[string]KEVEntry, len(doc.Vulnerabilities)),
	}
	if doc.DateReleased != "" {
		released, err := time.Parse(time.RFC3339Nano, doc.DateReleased)
		if err != nil {
			return nil, fmt.Errorf("formato inesperado: dateReleased %q", doc.DateReleased)
		}
		catalog.ReleasedAt = released
	}

	for index, item := range doc.Vulnerabilities {
		id := normalizeCVE(item.CVEID)
		if id == "" {
			return nil, fmt.Errorf("formato inesperado: entrada %d sin cveID", index)
		}
		added, err := time.Parse("2006-01-02", item.DateAdded)
		if err != nil {
			return nil, fmt.Errorf("formato inesperado: dateAdded de %s: %q", id, item.DateAdded)
		}
		catalog.Entries[id] = KEVEntry{
			CVEID:         id,
			VendorProject: item.VendorProject,
			Product:       item.Product,
			Name:          item.Name,
			DateAdded:     added,
		}
	}
	return catalog, nil
}

func parseKEVMarks(data []byte, wanted map[string]bool) (map[string]Mark, time.Time, error) {
	catalog, err := ParseKEV(data)
	if err != nil {
		return nil, time.Time{}, err
	}
	marks := make(map[string]Mark, len(catalog.Entries))
	for id, entry := range catalog.Entries {
		if !wantedCVE(wanted, id) {
			continue
		}
		marks[id] = Mark{
			KEV:          true,
			KEVDateAdded: entry.DateAdded.Format("2006-01-02"),
		}
	}
	return marks, catalog.ReleasedAt, nil
}

func wantedCVE(wanted map[string]bool, id string) bool {
	return wanted == nil || wanted[id]
}
