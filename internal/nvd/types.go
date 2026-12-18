package nvd

import (
	"strings"
	"time"
)

// Product es una entrada de producto/CVE extraída de un CPE de NVD. El CPE
// puede venir vacío cuando el dato proviene del bloque legado `affected`.
type Product struct {
	Vendor  string
	Product string
	CPE     string
}

// Reference es una referencia publicada por NVD para un CVE.
type Reference struct {
	URL    string
	Source string
	Tags   []string
}

type CVE struct {
	ID           string
	Description  string
	Severity     string
	Vendor       string
	Product      string
	Products     []Product
	References   []Reference
	CVSSScore    *float64
	CVSSVector   string
	Published    time.Time
	LastModified time.Time
	// Source y Provenance los completa la cadena de fuentes; NVD directo los
	// deja vacíos y el sync los normaliza a "nvd".
	Source     string
	Provenance map[string]string
}

type vulnerability struct {
	CVE cve `json:"cve"`
}

type cve struct {
	ID             string          `json:"id"`
	Published      string          `json:"published"`
	LastModified   string          `json:"lastModified"`
	VulnStatus     string          `json:"vulnStatus"`
	Descriptions   []description   `json:"descriptions"`
	Metrics        metrics         `json:"metrics"`
	Configurations []configuration `json:"configurations"`
	Affected       []affected      `json:"affected"`
	References     []referenceJSON `json:"references"`
}

type referenceJSON struct {
	URL    string   `json:"url"`
	Source string   `json:"source"`
	Tags   []string `json:"tags"`
}

type description struct {
	Lang  string `json:"lang"`
	Value string `json:"value"`
}

type metrics struct {
	CVSSMetricV31 []cvssMetric `json:"cvssMetricV31"`
	CVSSMetricV40 []cvssMetric `json:"cvssMetricV40"`
	CVSSMetricV30 []cvssMetric `json:"cvssMetricV30"`
	CVSSMetricV2  []cvssMetric `json:"cvssMetricV2"`
}

type cvssMetric struct {
	CVSSData cvssData `json:"cvssData"`
	// En CVSS v2 la severidad vive al nivel de la métrica, no de cvssData.
	BaseSeverity string `json:"baseSeverity"`
}

type cvssData struct {
	BaseScore    float64 `json:"baseScore"`
	BaseSeverity string  `json:"baseSeverity"`
	VectorString string  `json:"vectorString"`
}

type configuration struct {
	Nodes []node `json:"nodes"`
}

type node struct {
	CPEMatch []cpeMatch `json:"cpeMatch"`
}

type cpeMatch struct {
	Criteria string `json:"criteria"`
}

type affected struct {
	AffectedData []affectedData `json:"affectedData"`
}

type affectedData struct {
	Vendor  string `json:"vendor"`
	Product string `json:"product"`
}

func mapCVE(c cve) CVE {
	products := parseProducts(c.Configurations, c.Affected)
	vendor, product := "", ""
	if len(products) > 0 {
		vendor = products[0].Vendor
		product = products[0].Product
	}

	score, vector := cvssScoreVector(c.Metrics)

	return CVE{
		ID:           c.ID,
		Description:  englishDescription(c.Descriptions),
		Severity:     baseSeverity(c.Metrics),
		Vendor:       vendor,
		Product:      product,
		Products:     products,
		References:   mapReferences(c.References),
		CVSSScore:    score,
		CVSSVector:   vector,
		Published:    parseTime(c.Published),
		LastModified: parseTime(c.LastModified),
	}
}

// mapReferences conserva las referencias con URL y copia sus etiquetas.
func mapReferences(refs []referenceJSON) []Reference {
	out := make([]Reference, 0, len(refs))
	for _, ref := range refs {
		refURL := strings.TrimSpace(ref.URL)
		if refURL == "" {
			continue
		}
		out = append(out, Reference{
			URL:    refURL,
			Source: strings.TrimSpace(ref.Source),
			Tags:   append([]string(nil), ref.Tags...),
		})
	}
	return out
}

func englishDescription(descs []description) string {
	for _, d := range descs {
		if d.Lang == "en" && d.Value != "" {
			return d.Value
		}
	}
	if len(descs) > 0 {
		return descs[0].Value
	}
	return ""
}

func metricGroups(m metrics) [][]cvssMetric {
	return [][]cvssMetric{m.CVSSMetricV31, m.CVSSMetricV40, m.CVSSMetricV30, m.CVSSMetricV2}
}

func baseSeverity(m metrics) string {
	for _, group := range metricGroups(m) {
		for _, cm := range group {
			if severity := strings.TrimSpace(cm.CVSSData.BaseSeverity); severity != "" {
				return severity
			}
			if severity := strings.TrimSpace(cm.BaseSeverity); severity != "" {
				return severity
			}
		}
	}
	return ""
}

// cvssScoreVector devuelve el primer score/vector disponible con prioridad
// v3.1, v4.0, v3.0, v2. Un score 0.0 es válido, por eso el puntero distingue
// "sin métrica" de "métrica con score cero".
func cvssScoreVector(m metrics) (*float64, string) {
	for _, group := range metricGroups(m) {
		for _, cm := range group {
			if cm.CVSSData.BaseScore == 0 && cm.CVSSData.VectorString == "" {
				continue
			}
			score := cm.CVSSData.BaseScore
			return &score, cm.CVSSData.VectorString
		}
	}
	return nil, ""
}

// parseProducts extrae todos los CPE de configurations. Si no hay ninguno,
// cae al bloque legado affected, que no trae CPE. Deduplica por vendor/product
// conservando el primer CPE encontrado.
func parseProducts(configs []configuration, affectedRows []affected) []Product {
	products := make([]Product, 0)
	seen := make(map[string]struct{})

	add := func(product Product) {
		product.Vendor = normalizarComponente(product.Vendor)
		product.Product = normalizarComponente(product.Product)
		if product.Vendor == "" || product.Product == "" {
			return
		}
		key := product.Vendor + "\x00" + product.Product
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		products = append(products, product)
	}

	for _, cfg := range configs {
		for _, n := range cfg.Nodes {
			for _, cm := range n.CPEMatch {
				vendor, product, ok := parseCPE(cm.Criteria)
				if !ok {
					continue
				}
				add(Product{Vendor: vendor, Product: product, CPE: cm.Criteria})
			}
		}
	}

	if len(products) == 0 {
		for _, a := range affectedRows {
			for _, d := range a.AffectedData {
				vendor, product := CanonicalizarProducto(d.Vendor, d.Product)
				add(Product{Vendor: vendor, Product: product})
			}
		}
	}

	return products
}

// CanonicalizarProducto lleva vendor/product de un CNA (affected sin CPE) a
// los nombres canónicos de CPE que usa la watchlist del panel.
func CanonicalizarProducto(vendor, product string) (string, string) {
	vendor = normalizarComponente(vendor)
	product = normalizarComponente(product)
	switch vendor {
	case "php group":
		vendor = "php"
	case "apache software foundation":
		vendor = "apache"
	}
	switch {
	case vendor == "apache" && product == "apache http server":
		product = "http_server"
	case vendor == "linux" && product == "linux":
		product = "linux_kernel"
	case vendor == "postgresql" && product == "postgresql server":
		product = "postgresql"
	}
	return vendor, product
}

// parseCPE separa un CPE 2.3 y devuelve vendor y product. Los separadores
// escapados (\:) no cuentan y se desescapan, para no desplazar los índices.
func parseCPE(criteria string) (vendor, product string, ok bool) {
	parts := splitCPE(criteria)
	if len(parts) < 5 || parts[0] != "cpe" || parts[1] != "2.3" {
		return "", "", false
	}

	vendor = normalizarComponente(parts[3])
	product = normalizarComponente(parts[4])
	if vendor == "" || product == "" {
		return "", "", false
	}
	return vendor, product, true
}

func splitCPE(criteria string) []string {
	parts := make([]string, 0, 13)
	var current strings.Builder
	escaped := false

	for _, r := range criteria {
		if escaped {
			if r != ':' && r != '\\' {
				current.WriteRune('\\')
			}
			current.WriteRune(r)
			escaped = false
			continue
		}
		if r == '\\' {
			escaped = true
			continue
		}
		if r == ':' {
			parts = append(parts, current.String())
			current.Reset()
			continue
		}
		current.WriteRune(r)
	}
	if escaped {
		current.WriteRune('\\')
	}
	parts = append(parts, current.String())
	return parts
}

// normalizarComponente unifica mayúsculas y espacios y descarta los comodines
// de CPE (* y -), que no identifican un producto concreto.
func normalizarComponente(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "*" || s == "-" {
		return ""
	}
	return strings.Join(strings.Fields(s), " ")
}

func parseProduct(criteria string) string {
	_, product, ok := parseCPE(criteria)
	if !ok {
		return ""
	}
	return product
}

func parseTime(s string) time.Time {
	layouts := []string{
		"2006-01-02T15:04:05.000",
		"2006-01-02T15:04:05",
		time.RFC3339Nano,
		time.RFC3339,
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}
