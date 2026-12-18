package detect

import (
	"fmt"
	"sort"
	"strings"

	"github.com/fabian/skad/internal/catalog"
	"github.com/fabian/skad/internal/cvesources"
)

// DefaultMetadataLimit acota cuántas CVEs reciben metadatos por corrida.
const DefaultMetadataLimit = 200

// MetadataLimitWarning explica cuántas CVEs quedaron sin metadatos.
func MetadataLimitWarning(resolved, total int) string {
	return fmt.Sprintf("metadatos limitados a %d de %d CVEs por corrida", resolved, total)
}

// SelectMetadataIDs devuelve las CVEs a resolver, priorizando severidad y
// deduplicando. El segundo valor es el total de CVEs únicas disponibles.
func SelectMetadataIDs(cves []catalog.CVE, limit int) ([]string, int) {
	seen := make(map[string]bool)
	unique := make([]catalog.CVE, 0, len(cves))
	for _, cve := range cves {
		id := strings.ToUpper(strings.TrimSpace(cve.CVEID))
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		unique = append(unique, cve)
	}

	sort.SliceStable(unique, func(i, j int) bool {
		left, right := missingPriority(unique[i]), missingPriority(unique[j])
		if left != right {
			return left
		}
		leftRank, rightRank := severityRank(unique[i].Severity), severityRank(unique[j].Severity)
		if leftRank != rightRank {
			return leftRank > rightRank
		}
		return unique[i].CVEID < unique[j].CVEID
	})

	total := len(unique)
	if limit > 0 && len(unique) > limit {
		unique = unique[:limit]
	}
	ids := make([]string, 0, len(unique))
	for _, cve := range unique {
		ids = append(ids, strings.ToUpper(strings.TrimSpace(cve.CVEID)))
	}
	return ids, total
}

func missingPriority(cve catalog.CVE) bool {
	if !missingSeverity(cve.Severity) {
		return false
	}
	return cve.KEV || cve.EPSS != nil
}

func missingSeverity(value string) bool {
	switch strings.ToUpper(strings.TrimSpace(value)) {
	case "", "SIN DATO", "SIN DATOS", "UNKNOWN":
		return true
	default:
		return false
	}
}

// ApplyMetadata fusiona los registros resueltos en el catálogo del store sin
// alterar la fuente de detección de cada hallazgo.
func (s *Store) ApplyMetadata(records map[string]cvesources.Record) {
	if s == nil || len(records) == 0 {
		return
	}
	for product, cves := range s.byProduct {
		for i := range cves {
			record, ok := records[strings.ToUpper(cves[i].CVEID)]
			if !ok {
				continue
			}
			ApplyRecord(&cves[i], record)
		}
		catalog.SortCVEs(cves)
		s.byProduct[product] = cves
	}
}

// ApplyRecord completa una CVE con un registro de metadatos y registra la
// procedencia de la severidad aportada.
func ApplyRecord(cve *catalog.CVE, record cvesources.Record) {
	if record.Severity != "" {
		source := record.Provenance["severity"]
		if source == "" {
			source = "cvesources"
		}
		if cve.SeverityBySource == nil {
			cve.SeverityBySource = make(map[string]string)
		}
		cve.SeverityBySource[source] = normalizeSeverityName(record.Severity)
		if severity := catalogSeverity(record.Severity); severityRank(severity) > severityRank(cve.Severity) {
			cve.Severity = severity
		}
	}
	if cve.CVSSScore == nil && record.CVSSScore != nil {
		score := *record.CVSSScore
		cve.CVSSScore = &score
		cve.CVSSVector = record.CVSSVector
	}
	if cve.Summary == "" && record.Description != "" {
		cve.Summary = firstLine(record.Description, 0)
	}
	for _, product := range record.Products {
		if product.CPE != "" && !containsValue(cve.CPE, product.CPE) {
			cve.CPE = append(cve.CPE, product.CPE)
		}
	}
}

func containsValue(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
