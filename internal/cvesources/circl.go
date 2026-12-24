package cvesources

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// DefaultCIRCLURL es la API pública de CIRCL, que sirve registros CVE 5.x.
const DefaultCIRCLURL = "https://cve.circl.lu"

// DefaultCVEOrgURL es la API oficial de CVE.org, con el mismo formato CVE 5.x.
const DefaultCVEOrgURL = "https://cveawg.mitre.org"

var cveIDPattern = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

// CIRCL consulta CIRCL por CVE y su listado de novedades.
type CIRCL struct {
	baseURL string
	client  *http.Client
}

// NewCIRCL crea el cliente; una URL vacía usa la pública.
func NewCIRCL(baseURL string, timeout time.Duration) *CIRCL {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = DefaultCIRCLURL
	}
	return &CIRCL{baseURL: baseURL, client: httpClient(timeout)}
}

// CVEOrg consulta solo la API oficial CVE.org; no expone listado incremental.
type CVEOrg struct {
	baseURL string
	client  *http.Client
}

var _ Source = (*CVEOrg)(nil)

// NewCVEOrg crea un cliente contra la API oficial CVE.org. Conserva el nombre
// circl para reportar los productos CNA con la misma clave histórica.
func NewCVEOrg(baseURL string, timeout time.Duration) *CVEOrg {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = DefaultCVEOrgURL
	}
	return &CVEOrg{baseURL: baseURL, client: httpClient(timeout)}
}

// Name identifica la fuente.
func (c *CIRCL) Name() string { return SourceCIRCL }

// Name conserva el nombre histórico circl para atribución y reportes.
func (c *CVEOrg) Name() string { return SourceCIRCL }

// ByID consulta /api/cve/<ID> y decodifica el registro CVE 5.x.
func (c *CIRCL) ByID(ctx context.Context, cveID string) (Record, error) {
	return fetchCVE5ByID(ctx, c.client, c.baseURL, cveID)
}

// ByID consulta /api/cve/<ID> en CVE.org y decodifica el registro CVE 5.x.
func (c *CVEOrg) ByID(ctx context.Context, cveID string) (Record, error) {
	return fetchCVE5ByID(ctx, c.client, c.baseURL, cveID)
}

func fetchCVE5ByID(ctx context.Context, client *http.Client, baseURL, cveID string) (Record, error) {
	id := normalizeID(cveID)
	endpoint := joinURL(baseURL, "/api/cve/"+url.PathEscape(id))
	body, err := retryHTTP(ctx, client, endpoint)
	if err != nil {
		return Record{}, err
	}
	record, err := DecodeCVE5(body)
	if err != nil {
		return Record{}, fmt.Errorf("%w: circl: %v", ErrUnavailable, err)
	}
	return record, nil
}

type circlListItem struct {
	ID       string   `json:"id"`
	Aliases  []string `json:"aliases"`
	Modified string   `json:"modified"`
}

// List devuelve los CVE modificados desde `since` a partir de /api/last.
func (c *CIRCL) List(ctx context.Context, since time.Time) ([]string, error) {
	body, err := retryHTTP(ctx, c.client, joinURL(c.baseURL, "/api/last"))
	if err != nil {
		return nil, err
	}
	var items []circlListItem
	if err := json.Unmarshal(body, &items); err != nil {
		return nil, fmt.Errorf("%w: circl listado: %v", ErrUnavailable, err)
	}

	seen := make(map[string]bool)
	out := make([]string, 0, len(items))
	for _, item := range items {
		if !since.IsZero() {
			modified, err := time.Parse(time.RFC3339, item.Modified)
			if err == nil && modified.Before(since) {
				continue
			}
		}
		for _, id := range itemCVEIDs(item) {
			if seen[id] {
				continue
			}
			seen[id] = true
			out = append(out, id)
		}
	}
	return out, nil
}

func itemCVEIDs(item circlListItem) []string {
	candidates := append([]string{item.ID}, item.Aliases...)
	out := make([]string, 0, len(candidates))
	for _, candidate := range candidates {
		id := normalizeID(candidate)
		if cveIDPattern.MatchString(id) {
			out = append(out, id)
		}
	}
	return out
}
