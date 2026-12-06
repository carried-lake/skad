package msrc

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/fabian/api-noticias-y-cves/internal/catalog"
)

// Catalog expone la detección MSRC con la interfaz catalog.Store.
type Catalog struct {
	snapshot  time.Time
	cves      []catalog.CVE
	affecting []catalog.CVE
	counts    map[string]catalog.Count
}

// BuildCatalog compara el build instalado y construye el catálogo del host.
func BuildCatalog(dataset Dataset, installedBuild string) (*Catalog, error) {
	if _, err := parseBuild(installedBuild); err != nil {
		return nil, fmt.Errorf("msrc: build instalado inválido: %w", err)
	}

	metadata := make(map[string]Vulnerability, len(dataset.Vulnerabilities))
	for _, vulnerability := range dataset.Vulnerabilities {
		metadata[vulnerability.CVEID] = vulnerability
	}

	cves := make([]catalog.CVE, 0, len(dataset.Affected))
	affecting := make([]catalog.CVE, 0, len(dataset.Affected))
	for _, group := range groupAffected(dataset.Affected) {
		fixed, article, ok := lowestFixedBuild(dataset.Affected, group)
		if !ok {
			continue
		}
		status := "no_afecta"
		if compared, err := CompareBuild(installedBuild, fixed); err == nil && compared < 0 {
			status = "afecta"
		}
		entry := catalogEntry(metadata[group], fixed, article, status)
		cves = append(cves, entry)
		if status == "afecta" {
			affecting = append(affecting, entry)
		}
	}

	catalog.SortCVEs(cves)
	catalog.SortCVEs(affecting)
	counts := map[string]catalog.Count{
		Product: {Reviewed: len(cves), Affecting: len(affecting)},
	}
	return &Catalog{
		snapshot:  dataset.FetchedAt,
		cves:      cves,
		affecting: affecting,
		counts:    counts,
	}, nil
}

func groupAffected(rows []AffectedProduct) []string {
	seen := make(map[string]bool)
	groups := make([]string, 0)
	for _, row := range rows {
		if row.CVEID == "" || seen[row.CVEID] {
			continue
		}
		seen[row.CVEID] = true
		groups = append(groups, row.CVEID)
	}
	return groups
}

func lowestFixedBuild(rows []AffectedProduct, cveID string) (string, string, bool) {
	best := ""
	article := ""
	for _, row := range rows {
		if row.CVEID != cveID || strings.TrimSpace(row.FixedBuildNumber) == "" {
			continue
		}
		if _, err := parseBuild(row.FixedBuildNumber); err != nil {
			continue
		}
		if best == "" {
			best = row.FixedBuildNumber
			article = row.ArticleID()
			continue
		}
		if compared, err := CompareBuild(row.FixedBuildNumber, best); err == nil && compared < 0 {
			best = row.FixedBuildNumber
			article = row.ArticleID()
		}
	}
	return best, article, best != ""
}

func catalogEntry(vulnerability Vulnerability, fixed, article, status string) catalog.CVE {
	return catalog.CVE{
		CVEID:            vulnerability.CVEID,
		Product:          Product,
		Severity:         vulnerability.Severity,
		SeverityBySource: map[string]string{Source: vulnerability.Severity},
		Summary:          vulnerability.Title,
		FixedVersion:     fixedVersion(fixed, article),
		Status:           status,
		Source:           Source,
	}
}

func fixedVersion(fixed, article string) string {
	if article != "" {
		return fmt.Sprintf("KB%s (%s)", article, fixed)
	}
	return fixed
}

// Load valida que el catálogo esté construido.
func (c *Catalog) Load(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if c == nil {
		return fmt.Errorf("msrc: catálogo nil")
	}
	return nil
}

// Snapshot devuelve la fecha de la última descarga o caché usada.
func (c *Catalog) Snapshot() string {
	if c == nil || c.snapshot.IsZero() {
		return ""
	}
	return c.snapshot.Format("2006-01-02")
}

// ByProducts devuelve solo las CVEs que afectan al producto pedido.
func (c *Catalog) ByProducts(ctx context.Context, products []string) ([]catalog.CVE, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c == nil {
		return nil, fmt.Errorf("msrc: catálogo nil")
	}
	for _, product := range products {
		if product == Product {
			return append([]catalog.CVE{}, c.affecting...), nil
		}
	}
	return []catalog.CVE{}, nil
}

// Counts devuelve revisadas/afectan del producto windows.
func (c *Catalog) Counts(ctx context.Context) (map[string]catalog.Count, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c == nil {
		return nil, fmt.Errorf("msrc: catálogo nil")
	}
	out := make(map[string]catalog.Count, len(c.counts))
	for product, count := range c.counts {
		out[product] = count
	}
	return out, nil
}
