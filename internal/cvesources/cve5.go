package cvesources

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/fabian/skad/internal/nvd"
)

type cve5Document struct {
	Metadata   cve5Metadata   `json:"cveMetadata"`
	Containers cve5Containers `json:"containers"`
}

type cve5Metadata struct {
	CVEID         string `json:"cveId"`
	State         string `json:"state"`
	DatePublished string `json:"datePublished"`
	DateUpdated   string `json:"dateUpdated"`
}

type cve5Containers struct {
	CNA cve5Container   `json:"cna"`
	ADP []cve5Container `json:"adp"`
}

type cve5Container struct {
	Descriptions []cve5Description `json:"descriptions"`
	Metrics      []map[string]any  `json:"metrics"`
	Affected     []cve5Affected    `json:"affected"`
	References   []cve5Reference   `json:"references"`
}

type cve5Description struct {
	Lang  string `json:"lang"`
	Value string `json:"value"`
}

type cve5Affected struct {
	Vendor        string   `json:"vendor"`
	Product       string   `json:"product"`
	PackageName   string   `json:"packageName"`
	PackageURL    string   `json:"packageURL"`
	CollectionURL string   `json:"collectionURL"`
	Modules       []string `json:"modules"`
}

type cve5Reference struct {
	URL string `json:"url"`
}

type cve5CVSS struct {
	BaseScore    float64 `json:"baseScore"`
	BaseSeverity string  `json:"baseSeverity"`
	VectorString string  `json:"vectorString"`
}

// DecodeCVE5 traduce un registro CVE 5.x (CIRCL o cvelistV5) a Record.
func DecodeCVE5(data []byte) (Record, error) {
	var doc cve5Document
	if err := json.Unmarshal(data, &doc); err != nil {
		return Record{}, fmt.Errorf("%w: %v", ErrInvalidPayload, err)
	}
	id := normalizeID(doc.Metadata.CVEID)
	if id == "" {
		return Record{}, fmt.Errorf("%w: sin cveMetadata.cveId", ErrInvalidPayload)
	}

	containers := append([]cve5Container{doc.Containers.CNA}, doc.Containers.ADP...)
	record := Record{
		CVEID:      id,
		Published:  parseCVE5Time(doc.Metadata.DatePublished),
		Updated:    parseCVE5Time(doc.Metadata.DateUpdated),
		FromCache:  false,
		Provenance: make(map[string]string),
	}

	for _, container := range containers {
		if record.Description == "" {
			record.Description = cve5DescriptionText(container.Descriptions)
		}
		record.addProducts(cve5Products(container.Affected))
		record.addReferences(cve5References(container.References))
		applyCVE5Metrics(&record, container.Metrics)
	}

	if record.Description == "" {
		return Record{}, fmt.Errorf("%w: sin descripción", ErrInvalidPayload)
	}
	return record, nil
}

func cve5DescriptionText(descriptions []cve5Description) string {
	for _, description := range descriptions {
		if description.Lang == "en" && strings.TrimSpace(description.Value) != "" {
			return strings.TrimSpace(description.Value)
		}
	}
	for _, description := range descriptions {
		if strings.TrimSpace(description.Value) != "" {
			return strings.TrimSpace(description.Value)
		}
	}
	return ""
}

func cve5Products(affected []cve5Affected) []Product {
	out := make([]Product, 0, len(affected))
	for _, item := range affected {
		vendor, product := vendorProductCVE5(item)
		if vendor == "" || product == "" {
			continue
		}
		vendor, product = nvd.CanonicalizarProducto(vendor, product)
		if vendor == "" || product == "" {
			continue
		}
		out = append(out, Product{Vendor: vendor, Product: product})
	}
	return out
}

// vendorProductCVE5 usa vendor/product si existen y, si no, el paquete del
// ecosistema declarado en packageURL o collectionURL.
func vendorProductCVE5(item cve5Affected) (string, string) {
	vendor := normalizarCVE5(item.Vendor)
	product := normalizarCVE5(item.Product)
	if vendor != "" && product != "" && vendor != "*" && product != "*" {
		return vendor, product
	}
	product = normalizarCVE5(item.PackageName)
	if product == "" || product == "*" {
		for _, module := range item.Modules {
			if candidate := normalizarCVE5(module); candidate != "" && candidate != "*" {
				product = candidate
				break
			}
		}
	}
	if product == "" || product == "*" {
		return "", ""
	}
	if vendor == "" || vendor == "*" {
		vendor = vendorDePackageURL(item.PackageURL)
	}
	if vendor == "" {
		vendor = vendorDeCollectionURL(item.CollectionURL)
	}
	if vendor == "" || vendor == "*" {
		return "", ""
	}
	return vendor, product
}

func vendorDePackageURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(raw, "pkg:") {
		return ""
	}
	resto := strings.TrimPrefix(raw, "pkg:")
	if i := strings.IndexAny(resto, "/@?#"); i >= 0 {
		resto = resto[:i]
	}
	return normalizarCVE5(resto)
}

func vendorDeCollectionURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	host := strings.TrimPrefix(strings.ToLower(u.Hostname()), "www.")
	if i := strings.Index(host, "."); i > 0 {
		host = host[:i]
	}
	return normalizarCVE5(host)
}

func normalizarCVE5(s string) string {
	return strings.Join(strings.Fields(strings.ToLower(strings.TrimSpace(s))), " ")
}

func cve5References(references []cve5Reference) []string {
	out := make([]string, 0, len(references))
	for _, reference := range references {
		if url := strings.TrimSpace(reference.URL); url != "" {
			out = append(out, url)
		}
	}
	return out
}

// applyCVE5Metrics busca las métricas con prioridad v3.1, v4.0, v3.0, v2 y
// completa score, vector y severidad sin sobrescribir lo ya resuelto.
func applyCVE5Metrics(record *Record, metrics []map[string]any) {
	for _, key := range []string{"cvssV3_1", "cvssV4_0", "cvssV3_0"} {
		for _, metric := range metrics {
			raw, ok := metric[key]
			if !ok {
				continue
			}
			var cvss cve5CVSS
			if !decodeRaw(raw, &cvss) {
				continue
			}
			if cvss.BaseScore == 0 && cvss.VectorString == "" {
				continue
			}
			if record.CVSSScore == nil {
				score := cvss.BaseScore
				record.CVSSScore = &score
				record.CVSSVector = cvss.VectorString
			}
			if record.Severity == "" {
				record.Severity = strings.TrimSpace(cvss.BaseSeverity)
				if record.Severity == "" {
					record.Severity = severityFromScore(cvss.BaseScore)
				}
			}
			return
		}
	}
}

func decodeRaw(raw any, target any) bool {
	switch value := raw.(type) {
	case nil:
		return false
	case json.RawMessage:
		return json.Unmarshal(value, target) == nil
	default:
		encoded, err := json.Marshal(value)
		if err != nil {
			return false
		}
		return json.Unmarshal(encoded, target) == nil
	}
}

func parseCVE5Time(value string) time.Time {
	value = strings.TrimSpace(value)
	if value == "" {
		return time.Time{}
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05"} {
		if parsed, err := time.Parse(layout, value); err == nil {
			return parsed.UTC()
		}
	}
	return time.Time{}
}
