package detect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/fabian/skad/internal/store"
)

const (
	osvDefaultBaseURL = "https://api.osv.dev"
	osvDefaultTimeout = 30 * time.Second
	osvMaxBodyBytes   = 8 << 20
	osvDefaultTTL     = 24 * time.Hour
)

// CacheStore guarda la última respuesta de una fuente externa.
type CacheStore interface {
	Cache(ctx context.Context, name string) (*store.Cache, error)
	SaveCache(ctx context.Context, entry store.Cache) error
}

type osvQueryPackage struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

type osvQueryRequest struct {
	Package osvQueryPackage `json:"package"`
	Version string          `json:"version"`
}

type osvResponse struct {
	Vulns []osvVulnerability `json:"vulns"`
}

type osvVulnerability struct {
	ID       string            `json:"id"`
	Summary  string            `json:"summary"`
	Details  string            `json:"details"`
	Aliases  []string          `json:"aliases"`
	Upstream []string          `json:"upstream"`
	Affected []osvAffected     `json:"affected"`
	Severity []json.RawMessage `json:"severity"`
}

type osvAffected struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Ranges []struct {
		Type   string `json:"type"`
		Events []struct {
			Introduced string `json:"introduced"`
			Fixed      string `json:"fixed"`
		} `json:"events"`
	} `json:"ranges"`
	EcosystemSpecific struct {
		Urgency string `json:"urgency"`
	} `json:"ecosystem_specific"`
}

// ParseOSV traduce una respuesta de OSV a los hallazgos internos.
func ParseOSV(data []byte, ecosystem, pkg, version string) ([]Vulnerability, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("detect: JSON de OSV inválido: %w", err)
	}
	if _, ok := raw["vulns"]; !ok {
		return nil, fmt.Errorf("detect: JSON de OSV inesperado: falta vulns")
	}

	var response osvResponse
	if err := json.Unmarshal(data, &response); err != nil {
		return nil, fmt.Errorf("detect: JSON de OSV inválido: %w", err)
	}

	out := make([]Vulnerability, 0, len(response.Vulns))
	for _, vuln := range response.Vulns {
		cve := osvCVE(vuln)
		if cve == "" {
			continue
		}
		severity := osvSeverity(osvUrgency(vuln, pkg, ecosystem))
		bySource := SeverityBySource{}
		if severity != "" {
			bySource[SourceOSV] = severity
		}
		out = append(out, Vulnerability{
			CVEID:            cve,
			Package:          pkg,
			SourcePackage:    pkg,
			InstalledVersion: version,
			FixedVersion:     osvFixed(vuln, ecosystem),
			Status:           "afecta",
			Severity:         severity,
			SeveritySource:   SourceOSV,
			SeverityBySource: bySource,
			Summary:          osvSummary(vuln),
		})
	}
	return out, nil
}

func osvCVE(vuln osvVulnerability) string {
	for _, upstream := range vuln.Upstream {
		if value := strings.ToUpper(strings.TrimSpace(upstream)); value != "" {
			return value
		}
	}
	for _, alias := range vuln.Aliases {
		value := strings.ToUpper(strings.TrimSpace(alias))
		if strings.HasPrefix(value, "CVE-") {
			return value
		}
	}
	return strings.ToUpper(strings.TrimSpace(vuln.ID))
}

func osvUrgency(vuln osvVulnerability, pkg, ecosystem string) string {
	for _, affected := range vuln.Affected {
		if !strings.EqualFold(affected.Package.Name, pkg) {
			continue
		}
		if ecosystem != "" && !strings.EqualFold(affected.Package.Ecosystem, ecosystem) {
			continue
		}
		return affected.EcosystemSpecific.Urgency
	}
	if len(vuln.Affected) > 0 {
		return vuln.Affected[0].EcosystemSpecific.Urgency
	}
	return ""
}

func osvFixed(vuln osvVulnerability, ecosystem string) string {
	for _, affected := range vuln.Affected {
		if ecosystem != "" && !strings.EqualFold(affected.Package.Ecosystem, ecosystem) {
			continue
		}
		for _, rng := range affected.Ranges {
			if rng.Type != "" && !strings.EqualFold(rng.Type, "ECOSYSTEM") {
				continue
			}
			for _, event := range rng.Events {
				if fixed := strings.TrimSpace(event.Fixed); fixed != "" {
					return fixed
				}
			}
		}
	}
	return ""
}

func osvSummary(vuln osvVulnerability) string {
	if details := firstLine(vuln.Details, 0); details != "" {
		return details
	}
	return firstLine(vuln.Summary, 0)
}

func osvSeverity(urgency string) string {
	switch strings.ToLower(strings.TrimSpace(urgency)) {
	case "high", "important":
		return "HIGH"
	case "medium", "moderate":
		return "MEDIUM"
	case "low", "unimportant":
		return "LOW"
	default:
		return ""
	}
}

// HTTPDoer abstrae el cliente HTTP para poder testear sin red.
type HTTPDoer interface {
	Do(req *http.Request) (*http.Response, error)
}

// OSVQuerier consulta OSV por paquete fuente y versión.
type OSVQuerier interface {
	Query(ctx context.Context, ecosystem, pkg, version string) ([]Vulnerability, error)
}

// OSVClient consulta la API pública de OSV.
type OSVClient struct {
	BaseURL string
	Client  HTTPDoer
	Timeout time.Duration
}

func (c OSVClient) baseURL() string {
	if strings.TrimSpace(c.BaseURL) == "" {
		return osvDefaultBaseURL
	}
	return strings.TrimRight(c.BaseURL, "/")
}

func (c OSVClient) timeout() time.Duration {
	if c.Timeout <= 0 {
		return osvDefaultTimeout
	}
	return c.Timeout
}

// Query envía una consulta POST a /v1/query.
func (c OSVClient) Query(ctx context.Context, ecosystem, pkg, version string) ([]Vulnerability, error) {
	payload, err := json.Marshal(osvQueryRequest{
		Package: osvQueryPackage{Name: pkg, Ecosystem: ecosystem},
		Version: version,
	})
	if err != nil {
		return nil, fmt.Errorf("detect: armar consulta OSV: %w", err)
	}

	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL()+"/v1/query", bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("detect: armar request OSV: %w", err)
	}
	request.Header.Set("Content-Type", "application/json")

	client := c.Client
	if client == nil {
		client = &http.Client{Timeout: c.timeout()}
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("detect: POST OSV: %w", err)
	}
	defer response.Body.Close()

	body, err := io.ReadAll(io.LimitReader(response.Body, osvMaxBodyBytes))
	if err != nil {
		return nil, fmt.Errorf("detect: leer OSV: %w", err)
	}
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("detect: OSV HTTP %d: %s", response.StatusCode, strings.TrimSpace(string(body)))
	}
	return ParseOSV(body, ecosystem, pkg, version)
}

// OSVResult es la respuesta de OSV con su fecha y avisos de caché.
type OSVResult struct {
	Vulnerabilities []Vulnerability
	UpdatedAt       time.Time
	Warning         string
	Cached          bool
}

// OSVSource combina consulta remota y caché diario.
type OSVSource struct {
	Querier OSVQuerier
	Cache   CacheStore
	Now     func() time.Time
	TTL     time.Duration
}

// NewOSVSource crea una fuente con TTL diario.
func NewOSVSource(querier OSVQuerier, cache CacheStore) *OSVSource {
	return &OSVSource{Querier: querier, Cache: cache, TTL: osvDefaultTTL}
}

// Fetch devuelve los hallazgos de OSV usando el caché cuando corresponde.
func (s *OSVSource) Fetch(ctx context.Context, ecosystem, pkg, version string) (OSVResult, error) {
	name := fmt.Sprintf("osv:%s:%s:%s", ecosystem, pkg, version)
	cached, at, hasCache, err := s.readCache(ctx, name)
	if err != nil {
		return OSVResult{}, err
	}
	if hasCache && s.fresh(at) && !hasTruncatedSummaries(cached) {
		return OSVResult{Vulnerabilities: cached, UpdatedAt: at, Cached: true}, nil
	}

	vulns, err := s.Querier.Query(ctx, ecosystem, pkg, version)
	if err == nil {
		now := s.clock()()
		s.writeCache(ctx, name, now, vulns)
		return OSVResult{Vulnerabilities: vulns, UpdatedAt: now}, nil
	}

	if hasCache {
		return OSVResult{
			Vulnerabilities: cached,
			UpdatedAt:       at,
			Cached:          true,
			Warning:         fmt.Sprintf("sin red: se usa el caché de OSV del %s", at.Format("2006-01-02")),
		}, nil
	}
	return OSVResult{}, fmt.Errorf("osv: consultar %s: %w", pkg, err)
}

func (s *OSVSource) readCache(ctx context.Context, name string) ([]Vulnerability, time.Time, bool, error) {
	if s.Cache == nil {
		return nil, time.Time{}, false, nil
	}
	entry, err := s.Cache.Cache(ctx, name)
	if errors.Is(err, store.ErrNotFound) {
		return nil, time.Time{}, false, nil
	}
	if err != nil {
		return nil, time.Time{}, false, fmt.Errorf("detect: leer caché %s: %w", name, err)
	}
	var vulns []Vulnerability
	if err := json.Unmarshal(entry.Payload, &vulns); err != nil {
		return nil, time.Time{}, true, fmt.Errorf("detect: caché %s inválido: %w", name, err)
	}
	return vulns, entry.UpdatedAt, true, nil
}

func hasTruncatedSummaries(vulns []Vulnerability) bool {
	for _, vuln := range vulns {
		if strings.HasSuffix(strings.TrimSpace(vuln.Summary), "…") {
			return true
		}
	}
	return false
}

func (s *OSVSource) writeCache(ctx context.Context, name string, at time.Time, vulns []Vulnerability) {
	if s.Cache == nil {
		return
	}
	payload, err := json.Marshal(vulns)
	if err != nil {
		return
	}
	_ = s.Cache.SaveCache(ctx, store.Cache{Name: name, UpdatedAt: at, Payload: payload})
}

func (s *OSVSource) fresh(at time.Time) bool {
	if at.IsZero() {
		return false
	}
	return s.clock()().Sub(at) < s.ttl()
}

func (s *OSVSource) clock() func() time.Time {
	if s.Now != nil {
		return s.Now
	}
	return time.Now
}

func (s *OSVSource) ttl() time.Duration {
	if s.TTL <= 0 {
		return osvDefaultTTL
	}
	return s.TTL
}
