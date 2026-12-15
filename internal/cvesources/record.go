// Package cvesources resuelve metadatos de CVE con varias fuentes y una
// cadena de respaldo que registra la procedencia de cada campo.
package cvesources

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Estados de una fuente en una resolución.
const (
	StatusOK          = "ok"
	StatusNotFound    = "no encontrada"
	StatusUnavailable = "no disponible"
	StatusSkipped     = "omitida"
)

// Nombres canónicos de las fuentes de metadatos.
const (
	SourceCIRCL = "circl"
	SourceEUVD  = "euvd"
	SourceNVD   = "nvd"
)

var (
	// ErrNotFound indica que la fuente respondió pero no conoce la CVE.
	ErrNotFound = errors.New("cvesources: CVE no encontrada")
	// ErrUnavailable indica que la fuente no respondió o devolvió un error.
	ErrUnavailable = errors.New("cvesources: fuente no disponible")
	// ErrSkipped indica que la fuente no se consultó por configuración.
	ErrSkipped = errors.New("cvesources: fuente omitida")
	// ErrInvalidPayload indica un documento que no cumple el formato esperado.
	ErrInvalidPayload = errors.New("cvesources: payload inválido")
)

// Product es un producto afectado, con CPE cuando la fuente lo aporta.
type Product struct {
	Vendor  string `json:"vendor"`
	Product string `json:"product"`
	CPE     string `json:"cpe,omitempty"`
}

// SourceStatus describe el intento contra una fuente.
type SourceStatus struct {
	Name      string    `json:"name"`
	Status    string    `json:"status"`
	FetchedAt time.Time `json:"fetched_at,omitempty"`
	Error     string    `json:"error,omitempty"`
}

// Record es la CVE fusionada. Provenance guarda, por campo, la fuente que lo
// aportó; Sources conserva el resultado de cada intento.
type Record struct {
	CVEID            string            `json:"cve_id"`
	Description      string            `json:"description,omitempty"`
	Severity         string            `json:"severity,omitempty"`
	SeverityBySource map[string]string `json:"severity_by_source,omitempty"`
	CVSSScore        *float64          `json:"cvss_score,omitempty"`
	CVSSVector       string            `json:"cvss_vector,omitempty"`
	Products         []Product         `json:"products,omitempty"`
	References       []string          `json:"references,omitempty"`
	Published        time.Time         `json:"published,omitempty"`
	Updated          time.Time         `json:"updated,omitempty"`
	Provenance       map[string]string `json:"provenance,omitempty"`
	Sources          []SourceStatus    `json:"sources,omitempty"`
	Warnings         []string          `json:"warnings,omitempty"`
	FetchedAt        time.Time         `json:"fetched_at,omitempty"`
	FromCache        bool              `json:"from_cache,omitempty"`
	Stale            bool              `json:"stale,omitempty"`
}

// Complete indica si el registro ya tiene los campos que la cadena busca.
func (r Record) Complete() bool {
	return r.Description != "" && r.Severity != "" && r.CVSSScore != nil
}

// HasCPE indica si algún producto trae un CPE de NVD.
func (r Record) HasCPE() bool {
	for _, product := range r.Products {
		if product.CPE != "" {
			return true
		}
	}
	return false
}

// Merge copia a dst los campos que falten, con precedencia de la fuente ya
// aplicada. Devuelve true si agregó al menos un campo.
func Merge(dst *Record, src Record, source string) bool {
	added := false
	if dst.Provenance == nil {
		dst.Provenance = make(map[string]string)
	}
	if dst.CVEID == "" {
		dst.CVEID = src.CVEID
	}
	if dst.Description == "" && src.Description != "" {
		dst.Description = src.Description
		dst.Provenance["description"] = source
		added = true
	}
	if src.Severity != "" {
		if dst.SeverityBySource == nil {
			dst.SeverityBySource = make(map[string]string)
		}
		dst.SeverityBySource[source] = src.Severity
		if dst.Severity == "" {
			dst.Severity = src.Severity
			dst.Provenance["severity"] = source
			added = true
		}
	}
	if dst.CVSSScore == nil && src.CVSSScore != nil {
		score := *src.CVSSScore
		dst.CVSSScore = &score
		dst.CVSSVector = src.CVSSVector
		dst.Provenance["cvss"] = source
		added = true
	}
	if dst.Published.IsZero() && !src.Published.IsZero() {
		dst.Published = src.Published
	}
	if src.Updated.After(dst.Updated) {
		dst.Updated = src.Updated
	}
	if dst.addProducts(src.Products) {
		dst.Provenance["products"] = source
		added = true
	}
	if dst.addReferences(src.References) {
		added = true
	}
	if len(src.SeverityBySource) > 0 {
		if dst.SeverityBySource == nil {
			dst.SeverityBySource = make(map[string]string)
		}
		for name, severity := range src.SeverityBySource {
			if _, ok := dst.SeverityBySource[name]; !ok {
				dst.SeverityBySource[name] = severity
			}
		}
	}
	return added
}

func (r *Record) addProducts(products []Product) bool {
	if len(products) == 0 {
		return false
	}
	seen := make(map[string]struct{}, len(r.Products)+len(products))
	for _, product := range r.Products {
		if product.CPE != "" {
			seen[product.CPE] = struct{}{}
		}
		seen[productKey(product)] = struct{}{}
	}
	added := false
	for _, product := range products {
		key := productKey(product)
		if key == "" {
			continue
		}
		if product.CPE != "" {
			if _, ok := seen[product.CPE]; ok {
				continue
			}
			seen[product.CPE] = struct{}{}
		} else if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		r.Products = append(r.Products, product)
		added = true
	}
	return added
}

func (r *Record) addReferences(refs []string) bool {
	if len(refs) == 0 {
		return false
	}
	seen := make(map[string]struct{}, len(r.References))
	for _, ref := range r.References {
		seen[ref] = struct{}{}
	}
	added := false
	for _, ref := range refs {
		ref = strings.TrimSpace(ref)
		if ref == "" {
			continue
		}
		if _, ok := seen[ref]; ok {
			continue
		}
		seen[ref] = struct{}{}
		r.References = append(r.References, ref)
		added = true
	}
	return added
}

func productKey(product Product) string {
	vendor := strings.ToLower(strings.TrimSpace(product.Vendor))
	name := strings.ToLower(strings.TrimSpace(product.Product))
	if vendor == "" || name == "" {
		return ""
	}
	return vendor + "\x00" + name
}

// ApplyStatus agrega el intento de una fuente al registro.
func (r *Record) ApplyStatus(status SourceStatus) {
	r.Sources = append(r.Sources, status)
	if status.Status == StatusUnavailable && status.Name != "" {
		r.Warnings = appendUnique(r.Warnings,
			fmt.Sprintf("fuente %s no disponible", status.Name))
	}
}

func appendUnique(values []string, value string) []string {
	for _, current := range values {
		if current == value {
			return values
		}
	}
	return append(values, value)
}

// sortStatuses ordena por nombre para una salida estable.
func sortStatuses(statuses []SourceStatus) {
	sort.SliceStable(statuses, func(i, j int) bool { return statuses[i].Name < statuses[j].Name })
}

func normalizeID(cveID string) string {
	return strings.ToUpper(strings.TrimSpace(cveID))
}

func severityFromScore(score float64) string {
	switch {
	case score >= 9:
		return "CRITICAL"
	case score >= 7:
		return "HIGH"
	case score >= 4:
		return "MEDIUM"
	case score > 0:
		return "LOW"
	default:
		return ""
	}
}
