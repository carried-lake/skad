// Package detect consulta fuentes nativas de CVEs y las traduce al catálogo
// que consume la TUI.
package detect

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/fabian/skad/internal/catalog"
)

// Tipos de reporte y nombres de las fuentes nativas.
const (
	KindHost   = "host"
	KindImage  = "image"
	SourceOSV  = "osv"
	SourceArch = "arch-asa"
)

// SeverityBySource guarda la severidad que declara cada fuente.
type SeverityBySource map[string]string

// Vulnerability es un hallazgo de una fuente nativa ya traducido.
type Vulnerability struct {
	CVEID            string
	Package          string
	SourcePackage    string
	InstalledVersion string
	FixedVersion     string
	Status           string
	Severity         string
	SeveritySource   string
	SeverityBySource SeverityBySource
	Summary          string
	Target           string
}

// Report es el resultado de una fuente de detección.
type Report struct {
	Target          string
	Kind            string
	Artifact        string
	Product         string
	DatabaseDate    time.Time
	Vulnerabilities []Vulnerability
	Warnings        []string
}

// SourceFindings agrupa los hallazgos de una fuente para un producto.
type SourceFindings struct {
	Product         string
	Target          string
	Kind            string
	UpdatedAt       time.Time
	Vulnerabilities []Vulnerability
}

// StoreFromFindings construye un catálogo a partir de hallazgos nativos.
func StoreFromFindings(findings []SourceFindings) *Store {
	reports := make([]Report, 0, len(findings))
	for _, finding := range findings {
		reports = append(reports, Report{
			Target:          finding.Target,
			Kind:            finding.Kind,
			Product:         finding.Product,
			DatabaseDate:    finding.UpdatedAt,
			Vulnerabilities: finding.Vulnerabilities,
		})
	}
	return NewStore(reports, nil)
}

// DisplaySeverity devuelve la severidad que usa el catálogo de la TUI.
func DisplaySeverity(v Vulnerability) string {
	severity := v.Severity
	if severity == "" {
		severity = highestSeverity(v.SeverityBySource)
	}
	return catalogSeverity(severity)
}

func catalogSeverity(value string) string {
	switch strings.ToUpper(strings.TrimSpace(value)) {
	case "CRITICAL", "CRÍTICA", "CRITICA":
		return "CRÍTICA"
	case "HIGH", "ALTA":
		return "ALTA"
	case "MEDIUM", "MODERATE", "MEDIA":
		return "MEDIA"
	case "LOW", "BAJA":
		return "BAJA"
	default:
		return "SIN DATO"
	}
}

func normalizeSeverityName(value string) string {
	value = strings.ToUpper(strings.TrimSpace(value))
	switch value {
	case "", "UNKNOWN", "NONE":
		return ""
	default:
		return value
	}
}

func highestSeverity(bySource SeverityBySource) string {
	rank := map[string]int{"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
	best := ""
	for _, severity := range bySource {
		if rank[severity] > rank[best] {
			best = severity
		}
	}
	return best
}

func firstLine(value string, limit int) string {
	value = strings.TrimSpace(value)
	if i := strings.IndexByte(value, '\n'); i >= 0 {
		value = value[:i]
	}
	value = strings.Join(strings.Fields(value), " ")
	if limit <= 0 {
		return value
	}
	runes := []rune(value)
	if len(runes) > limit {
		return string(runes[:limit]) + "…"
	}
	return value
}

// Resolver decide a qué producto del inventario pertenece un hallazgo.
type Resolver func(Report, Vulnerability) string

// Store implementa catalog.Store sobre los hallazgos ya parseados.
type Store struct {
	loaded       bool
	snapshot     string
	databaseDate time.Time
	byProduct    map[string][]catalog.CVE
	counts       map[string]catalog.Count
	reports      []Report
}

// NewStore indexa los reportes por producto. Si resolve es nil, usa el
// producto del reporte y, si no hay, el paquete.
func NewStore(reports []Report, resolve Resolver) *Store {
	if resolve == nil {
		resolve = func(report Report, v Vulnerability) string {
			if report.Product != "" {
				return report.Product
			}
			return v.Package
		}
	}

	store := &Store{
		loaded:    true,
		byProduct: make(map[string][]catalog.CVE),
		counts:    make(map[string]catalog.Count),
		reports:   append([]Report{}, reports...),
	}

	positions := make(map[string]int)
	for _, report := range reports {
		if report.DatabaseDate.After(store.databaseDate) {
			store.databaseDate = report.DatabaseDate
		}
		for _, vulnerability := range report.Vulnerabilities {
			product := normalizeProduct(resolve(report, vulnerability))
			if product == "" {
				product = normalizeProduct(vulnerability.Package)
			}
			if product == "" || vulnerability.CVEID == "" {
				continue
			}

			key := product + "\x00" + vulnerability.CVEID
			if index, ok := positions[key]; ok {
				mergeCVE(&store.byProduct[product][index], vulnerability)
				continue
			}
			positions[key] = len(store.byProduct[product])
			store.byProduct[product] = append(store.byProduct[product], catalog.CVE{
				CVEID:            vulnerability.CVEID,
				Product:          product,
				Severity:         DisplaySeverity(vulnerability),
				SeverityBySource: copySeverityBySource(vulnerability.SeverityBySource),
				Summary:          vulnerability.Summary,
				FixedVersion:     vulnerability.FixedVersion,
				Status:           "afecta",
				Source:           sourceLabel(vulnerability),
			})
		}
	}

	for product, cves := range store.byProduct {
		catalog.SortCVEs(cves)
		store.counts[product] = catalog.Count{Reviewed: len(cves), Affecting: len(cves)}
	}
	if !store.databaseDate.IsZero() {
		store.snapshot = store.databaseDate.Format("2006-01-02")
	}
	return store
}

func sourceLabel(v Vulnerability) string {
	if v.SeveritySource != "" {
		return v.SeveritySource
	}
	return SourceOSV
}

// mergeCVE conserva una fila por CVE y producto, con la mejor versión que
// corrige y la severidad más alta que hayan reportado los paquetes.
func mergeCVE(existing *catalog.CVE, v Vulnerability) {
	if existing.FixedVersion == "" {
		existing.FixedVersion = v.FixedVersion
	}
	existing.SeverityBySource = mergeSeverityBySource(existing.SeverityBySource, v.SeverityBySource)
	severity := DisplaySeverity(v)
	if severityRank(severity) > severityRank(existing.Severity) {
		existing.Severity = severity
		existing.Source = sourceLabel(v)
	}
}

func copySeverityBySource(source SeverityBySource) map[string]string {
	if len(source) == 0 {
		return nil
	}
	out := make(map[string]string, len(source))
	for name, severity := range source {
		out[name] = severity
	}
	return out
}

func mergeSeverityBySource(existing map[string]string, source SeverityBySource) map[string]string {
	if len(source) == 0 {
		return existing
	}
	out := copySeverityBySource(source)
	for name, severity := range existing {
		if _, ok := out[name]; !ok {
			out[name] = severity
		}
	}
	return out
}

func severityRank(severity string) int {
	switch severity {
	case "CRÍTICA":
		return 4
	case "ALTA":
		return 3
	case "MEDIA":
		return 2
	case "BAJA":
		return 1
	default:
		return 0
	}
}

func normalizeProduct(value string) string {
	return strings.ToLower(strings.TrimSpace(value))
}

// Cover marca productos escaneados aunque no tengan hallazgos, para que la TUI
// muestre 0 en vez de "sin catálogo".
func (s *Store) Cover(products ...string) {
	if s == nil {
		return
	}
	for _, product := range products {
		product = normalizeProduct(product)
		if product == "" {
			continue
		}
		if _, ok := s.counts[product]; !ok {
			s.counts[product] = catalog.Count{}
		}
	}
}

// Load cumple catalog.Store; el store ya está cargado por NewStore.
func (s *Store) Load(ctx context.Context) error {
	if s == nil || !s.loaded {
		return catalog.ErrNotLoaded
	}
	return ctx.Err()
}

// Snapshot devuelve la fecha de la fuente usada en formato YYYY-MM-DD.
func (s *Store) Snapshot() string {
	if s == nil {
		return ""
	}
	return s.snapshot
}

// ByProducts devuelve los hallazgos de los productos pedidos.
func (s *Store) ByProducts(ctx context.Context, products []string) ([]catalog.CVE, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s == nil || !s.loaded {
		return nil, catalog.ErrNotLoaded
	}

	out := make([]catalog.CVE, 0)
	seen := make(map[string]bool)
	for _, product := range products {
		product = normalizeProduct(product)
		if seen[product] {
			continue
		}
		seen[product] = true
		out = append(out, s.byProduct[product]...)
	}
	catalog.SortCVEs(out)
	return out, nil
}

// Counts devuelve afectadas/revisadas por producto.
func (s *Store) Counts(ctx context.Context) (map[string]catalog.Count, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s == nil || !s.loaded {
		return nil, catalog.ErrNotLoaded
	}

	out := make(map[string]catalog.Count, len(s.counts))
	for product, count := range s.counts {
		out[product] = count
	}
	return out, nil
}

// Products cumple catalog.ProductLister con los productos escaneados.
func (s *Store) Products(ctx context.Context) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s == nil || !s.loaded {
		return nil, catalog.ErrNotLoaded
	}
	products := make([]string, 0, len(s.counts))
	for product := range s.counts {
		if product != "" {
			products = append(products, product)
		}
	}
	sort.Strings(products)
	return products, nil
}

// Reports devuelve los reportes originales para el enriquecimiento de C3.
func (s *Store) Reports() []Report {
	if s == nil {
		return nil
	}
	return append([]Report{}, s.reports...)
}
