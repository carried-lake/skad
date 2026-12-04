// Package detect traduce la salida JSON de Trivy al catálogo que consume la TUI.
package detect

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/fabian/api-noticias-y-cves/internal/catalog"
)

// Tipos de reporte y nombre de la fuente.
const (
	KindHost  = "host"
	KindImage = "image"
	Source    = "trivy"
)

// SeverityBySource guarda la severidad que declara cada fuente (distro, NVD, GHSA).
type SeverityBySource map[string]string

// Vulnerability es un hallazgo de Trivy ya traducido al modelo propio.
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

// Report es el resultado de un escaneo de Trivy.
type Report struct {
	Target          string
	Kind            string
	Artifact        string
	TrivyVersion    string
	DatabaseDate    time.Time
	Vulnerabilities []Vulnerability
	Warnings        []string
}

type trivyReport struct {
	SchemaVersion int `json:"SchemaVersion"`
	Trivy         struct {
		Version string `json:"Version"`
	} `json:"Trivy"`
	ArtifactName string `json:"ArtifactName"`
	ArtifactType string `json:"ArtifactType"`
	Results      []struct {
		Target          string               `json:"Target"`
		Class           string               `json:"Class"`
		Type            string               `json:"Type"`
		Vulnerabilities []trivyVulnerability `json:"Vulnerabilities"`
	} `json:"Results"`
}

type trivyVulnerability struct {
	VulnerabilityID string `json:"VulnerabilityID"`
	PkgName         string `json:"PkgName"`
	PkgIdentifier   struct {
		PURL string `json:"PURL"`
	} `json:"PkgIdentifier"`
	InstalledVersion string               `json:"InstalledVersion"`
	FixedVersion     string               `json:"FixedVersion"`
	Status           string               `json:"Status"`
	Severity         string               `json:"Severity"`
	SeveritySource   string               `json:"SeveritySource"`
	Title            string               `json:"Title"`
	Description      string               `json:"Description"`
	CVSS             map[string]trivyCVSS `json:"CVSS"`
	VendorSeverity   map[string]int       `json:"VendorSeverity"`
}

type trivyCVSS struct {
	V2Score  float64 `json:"V2Score"`
	V3Score  float64 `json:"V3Score"`
	V40Score float64 `json:"V40Score"`
}

// Parse decodifica un JSON de Trivy y lo traduce al modelo propio.
func Parse(data []byte, target, kind string) (*Report, error) {
	var raw trivyReport
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("detect: JSON de Trivy inválido: %w", err)
	}
	if raw.SchemaVersion == 0 && raw.Results == nil && raw.Trivy.Version == "" && raw.ArtifactName == "" {
		return nil, fmt.Errorf("detect: JSON de Trivy inesperado: falta SchemaVersion y Results")
	}
	if kind == "" {
		kind = KindHost
	}
	if target == "" {
		target = raw.ArtifactName
	}

	report := &Report{
		Target:          target,
		Kind:            kind,
		Artifact:        raw.ArtifactName,
		TrivyVersion:    raw.Trivy.Version,
		Vulnerabilities: make([]Vulnerability, 0),
	}
	for _, result := range raw.Results {
		for _, item := range result.Vulnerabilities {
			report.Vulnerabilities = append(report.Vulnerabilities, translate(item, target))
		}
	}
	return report, nil
}

func translate(item trivyVulnerability, target string) Vulnerability {
	bySource := severityBySource(item)
	severity := normalizeSeverityName(item.Severity)
	if severity == "" {
		severity = highestSeverity(bySource)
	}

	summaries := strings.TrimSpace(item.Title)
	if summaries == "" {
		summaries = firstLine(item.Description, 240)
	}

	return Vulnerability{
		CVEID:            strings.ToUpper(strings.TrimSpace(item.VulnerabilityID)),
		Package:          strings.ToLower(strings.TrimSpace(item.PkgName)),
		SourcePackage:    sourcePackage(item.PkgIdentifier.PURL),
		InstalledVersion: strings.TrimSpace(item.InstalledVersion),
		FixedVersion:     strings.TrimSpace(item.FixedVersion),
		Status:           strings.TrimSpace(item.Status),
		Severity:         severity,
		SeveritySource:   strings.ToLower(strings.TrimSpace(item.SeveritySource)),
		SeverityBySource: bySource,
		Summary:          summaries,
		Target:           target,
	}
}

func severityBySource(item trivyVulnerability) SeverityBySource {
	out := make(SeverityBySource)
	if source := strings.ToLower(strings.TrimSpace(item.SeveritySource)); source != "" {
		if severity := normalizeSeverityName(item.Severity); severity != "" {
			out[source] = severity
		}
	}
	for source, level := range item.VendorSeverity {
		if severity := severityFromLevel(level); severity != "" {
			out[strings.ToLower(strings.TrimSpace(source))] = severity
		}
	}
	for source, cvss := range item.CVSS {
		key := strings.ToLower(strings.TrimSpace(source))
		if _, ok := out[key]; ok {
			continue
		}
		if severity := severityFromScore(cvss.maxScore()); severity != "" {
			out[key] = severity
		}
	}
	if len(out) == 0 && item.Severity != "" {
		out[Source] = normalizeSeverityName(item.Severity)
	}
	return out
}

func (c trivyCVSS) maxScore() float64 {
	score := c.V2Score
	if c.V3Score > score {
		score = c.V3Score
	}
	if c.V40Score > score {
		score = c.V40Score
	}
	return score
}

func severityFromLevel(level int) string {
	switch level {
	case 1:
		return "LOW"
	case 2:
		return "MEDIUM"
	case 3:
		return "HIGH"
	case 4:
		return "CRITICAL"
	default:
		return ""
	}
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

// sourcePackage obtiene el paquete fuente del PURL de Trivy. Para Debian,
// pkg:deb/debian/apache2@... devuelve apache2.
func sourcePackage(purl string) string {
	raw := strings.TrimPrefix(strings.TrimSpace(purl), "pkg:")
	parts := strings.SplitN(raw, "/", 3)
	if len(parts) != 3 {
		return ""
	}
	switch parts[0] {
	case "deb", "rpm", "apk":
	default:
		return ""
	}

	name := parts[2]
	if i := strings.IndexAny(name, "@?#"); i >= 0 {
		name = name[:i]
	}
	if i := strings.IndexByte(name, '/'); i >= 0 {
		name = name[:i]
	}
	if decoded, err := url.PathUnescape(name); err == nil {
		name = decoded
	}
	return strings.ToLower(strings.TrimSpace(name))
}

func firstLine(value string, limit int) string {
	value = strings.TrimSpace(value)
	if i := strings.IndexByte(value, '\n'); i >= 0 {
		value = value[:i]
	}
	value = strings.Join(strings.Fields(value), " ")
	runes := []rune(value)
	if len(runes) > limit {
		return string(runes[:limit]) + "…"
	}
	return value
}

// Resolver decide a qué producto del inventario pertenece un hallazgo.
type Resolver func(Report, Vulnerability) string

// Store implementa catalog.Store sobre los reportes de Trivy ya parseados.
type Store struct {
	loaded       bool
	snapshot     string
	databaseDate time.Time
	byProduct    map[string][]catalog.CVE
	counts       map[string]catalog.Count
	reports      []Report
}

// NewStore indexa los reportes por producto. Si resolve es nil, usa el paquete.
func NewStore(reports []Report, resolve Resolver) *Store {
	if resolve == nil {
		resolve = func(_ Report, v Vulnerability) string { return v.Package }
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
	return Source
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

// Snapshot devuelve la fecha de la base de Trivy en formato YYYY-MM-DD.
func (s *Store) Snapshot() string {
	if s == nil {
		return ""
	}
	return s.snapshot
}

// DatabaseDate devuelve la fecha de la base de Trivy.
func (s *Store) DatabaseDate() time.Time {
	if s == nil {
		return time.Time{}
	}
	return s.databaseDate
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

// Reports devuelve los reportes originales para el enriquecimiento de C3.
func (s *Store) Reports() []Report {
	if s == nil {
		return nil
	}
	return append([]Report{}, s.reports...)
}
