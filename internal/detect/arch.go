package detect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/fabian/api-noticias-y-cves/internal/store"
)

const (
	archDefaultBaseURL = "https://security.archlinux.org"
	archDefaultTimeout = 60 * time.Second
	archMaxBodyBytes   = 8 << 20
	archCacheName      = "arch-asa:all"
	archDefaultTTL     = 24 * time.Hour
)

// ArchGroup es un grupo AVG-* del tracker de Arch.
type ArchGroup struct {
	Name     string   `json:"name"`
	Severity string   `json:"severity"`
	Status   string   `json:"status"`
	Affected string   `json:"affected"`
	Fixed    string   `json:"fixed"`
	Packages []string `json:"packages"`
	Issues   []string `json:"issues"`
}

// ParseArch decodifica issues/all.json del tracker.
func ParseArch(data []byte) ([]ArchGroup, error) {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return nil, errors.New("detect: JSON del tracker de Arch vacío")
	}
	if trimmed[0] != '[' {
		return nil, errors.New("detect: JSON del tracker de Arch inesperado")
	}
	var groups []ArchGroup
	if err := json.Unmarshal(data, &groups); err != nil {
		return nil, fmt.Errorf("detect: JSON del tracker de Arch inválido: %w", err)
	}
	return groups, nil
}

// ArchVulnerabilities cruza los grupos con las versiones instaladas.
func ArchVulnerabilities(groups []ArchGroup, packages map[string]string) []Vulnerability {
	out := make([]Vulnerability, 0)
	for _, group := range groups {
		severity := archSeverity(group.Severity)
		for _, pkg := range group.Packages {
			installed, ok := packages[pkg]
			if !ok || !archPackageAffected(installed, group) {
				continue
			}
			for _, issue := range group.Issues {
				cve := strings.ToUpper(strings.TrimSpace(issue))
				if cve == "" {
					continue
				}
				bySource := SeverityBySource{}
				if severity != "" {
					bySource[SourceArch] = severity
				}
				out = append(out, Vulnerability{
					CVEID:            cve,
					Package:          pkg,
					SourcePackage:    pkg,
					InstalledVersion: installed,
					FixedVersion:     group.Fixed,
					Status:           "afecta",
					Severity:         severity,
					SeveritySource:   SourceArch,
					SeverityBySource: bySource,
					Summary:          group.Name,
				})
			}
		}
	}
	return out
}

func archPackageAffected(installed string, group ArchGroup) bool {
	if installed == "" {
		return false
	}
	if group.Fixed != "" {
		return Vercmp(installed, group.Fixed) < 0
	}
	if group.Affected != "" {
		return Vercmp(installed, group.Affected) <= 0
	}
	return false
}

func archSeverity(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "critical":
		return "CRITICAL"
	case "high":
		return "HIGH"
	case "medium":
		return "MEDIUM"
	case "low":
		return "LOW"
	default:
		return ""
	}
}

// ArchFetcher descarga issues/all.json.
type ArchFetcher interface {
	Fetch(ctx context.Context) ([]byte, error)
}

// ArchHTTPClient descarga el tracker por HTTP.
type ArchHTTPClient struct {
	BaseURL string
	Client  HTTPDoer
	Timeout time.Duration
}

func (c ArchHTTPClient) baseURL() string {
	if strings.TrimSpace(c.BaseURL) == "" {
		return archDefaultBaseURL
	}
	return strings.TrimRight(c.BaseURL, "/")
}

func (c ArchHTTPClient) timeout() time.Duration {
	if c.Timeout <= 0 {
		return archDefaultTimeout
	}
	return c.Timeout
}

// Fetch implementa ArchFetcher.
func (c ArchHTTPClient) Fetch(ctx context.Context) ([]byte, error) {
	endpoint := c.baseURL() + "/issues/all.json"
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("detect: armar request de Arch: %w", err)
	}
	client := c.Client
	if client == nil {
		client = &http.Client{Timeout: c.timeout()}
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("detect: GET tracker de Arch: %w", err)
	}
	defer response.Body.Close()

	body, err := io.ReadAll(io.LimitReader(response.Body, archMaxBodyBytes))
	if err != nil {
		return nil, fmt.Errorf("detect: leer tracker de Arch: %w", err)
	}
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("detect: tracker de Arch HTTP %d: %s", response.StatusCode, strings.TrimSpace(string(body)))
	}
	return body, nil
}

// ArchResult es el tracker con su fecha y avisos de caché.
type ArchResult struct {
	Groups    []ArchGroup
	UpdatedAt time.Time
	Warning   string
	Cached    bool
}

// ArchSource combina descarga y caché diario del tracker.
type ArchSource struct {
	Fetcher ArchFetcher
	Cache   CacheStore
	Now     func() time.Time
	TTL     time.Duration
}

// NewArchSource crea una fuente con TTL diario.
func NewArchSource(fetcher ArchFetcher, cache CacheStore) *ArchSource {
	return &ArchSource{Fetcher: fetcher, Cache: cache, TTL: archDefaultTTL}
}

// Groups devuelve los grupos del tracker usando el caché cuando corresponde.
func (s *ArchSource) Groups(ctx context.Context) (ArchResult, error) {
	payload, at, hasCache, err := s.readCache(ctx)
	if err != nil {
		return ArchResult{}, err
	}
	if hasCache && s.fresh(at) {
		groups, err := ParseArch(payload)
		if err != nil {
			return ArchResult{}, err
		}
		return ArchResult{Groups: groups, UpdatedAt: at, Cached: true}, nil
	}
	if s.Fetcher == nil {
		return ArchResult{}, errors.New("detect: tracker de Arch no configurado")
	}

	downloaded, err := s.Fetcher.Fetch(ctx)
	if err == nil {
		groups, parseErr := ParseArch(downloaded)
		if parseErr != nil {
			return ArchResult{}, parseErr
		}
		now := s.clock()()
		s.writeCache(ctx, now, downloaded)
		return ArchResult{Groups: groups, UpdatedAt: now}, nil
	}

	if hasCache {
		groups, parseErr := ParseArch(payload)
		if parseErr != nil {
			return ArchResult{}, parseErr
		}
		return ArchResult{
			Groups:    groups,
			UpdatedAt: at,
			Cached:    true,
			Warning:   fmt.Sprintf("sin red: se usa el caché del tracker de Arch del %s", at.Format("2006-01-02")),
		}, nil
	}
	return ArchResult{}, fmt.Errorf("arch-asa: descargar tracker: %w", err)
}

func (s *ArchSource) readCache(ctx context.Context) ([]byte, time.Time, bool, error) {
	if s.Cache == nil {
		return nil, time.Time{}, false, nil
	}
	entry, err := s.Cache.Cache(ctx, archCacheName)
	if errors.Is(err, store.ErrNotFound) {
		return nil, time.Time{}, false, nil
	}
	if err != nil {
		return nil, time.Time{}, false, fmt.Errorf("detect: leer caché %s: %w", archCacheName, err)
	}
	if len(entry.Payload) == 0 {
		return nil, time.Time{}, true, fmt.Errorf("detect: caché %s vacío", archCacheName)
	}
	return entry.Payload, entry.UpdatedAt, true, nil
}

func (s *ArchSource) writeCache(ctx context.Context, at time.Time, payload []byte) {
	if s.Cache == nil {
		return
	}
	_ = s.Cache.SaveCache(ctx, store.Cache{Name: archCacheName, UpdatedAt: at, Payload: payload})
}

func (s *ArchSource) fresh(at time.Time) bool {
	if at.IsZero() {
		return false
	}
	return s.clock()().Sub(at) < s.ttl()
}

func (s *ArchSource) clock() func() time.Time {
	if s.Now != nil {
		return s.Now
	}
	return time.Now
}

func (s *ArchSource) ttl() time.Duration {
	if s.TTL <= 0 {
		return archDefaultTTL
	}
	return s.TTL
}
