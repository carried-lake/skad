package cvesources

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// DefaultEUVDURL es la API pública de ENISA EUVD.
const DefaultEUVDURL = "https://euvdservices.enisa.europa.eu"

// EUVD consulta la base europea como respaldo.
type EUVD struct {
	baseURL string
	client  *http.Client
}

// NewEUVD crea el cliente; una URL vacía usa la pública.
func NewEUVD(baseURL string, timeout time.Duration) *EUVD {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = DefaultEUVDURL
	}
	return &EUVD{baseURL: baseURL, client: httpClient(timeout)}
}

// Name identifica la fuente.
func (e *EUVD) Name() string { return SourceEUVD }

type euvdResponse struct {
	Items []euvdItem `json:"items"`
}

type euvdItem struct {
	ID               string  `json:"id"`
	Description      string  `json:"description"`
	DatePublished    string  `json:"datePublished"`
	DateUpdated      string  `json:"dateUpdated"`
	BaseScore        float64 `json:"baseScore"`
	BaseScoreVersion string  `json:"baseScoreVersion"`
	BaseScoreVector  string  `json:"baseScoreVector"`
	Aliases          string  `json:"aliases"`
	References       string  `json:"references"`
}

// ByID busca por texto y acepta solo el ítem cuyo `aliases` contiene el CVE.
func (e *EUVD) ByID(ctx context.Context, cveID string) (Record, error) {
	id := normalizeID(cveID)
	query := url.Values{}
	query.Set("text", id)
	query.Set("size", "20")
	endpoint := joinURL(e.baseURL, "/api/search") + "?" + query.Encode()

	body, err := retryHTTP(ctx, e.client, endpoint)
	if err != nil {
		return Record{}, err
	}
	var response euvdResponse
	if err := json.Unmarshal(body, &response); err != nil {
		return Record{}, fmt.Errorf("%w: euvd: %v", ErrUnavailable, err)
	}

	for _, item := range response.Items {
		if !containsAlias(item.Aliases, id) {
			continue
		}
		return euvdRecord(item, id), nil
	}
	return Record{}, ErrNotFound
}

func containsAlias(aliases, cveID string) bool {
	for _, alias := range strings.Fields(aliases) {
		if normalizeID(alias) == cveID {
			return true
		}
	}
	return false
}

func euvdRecord(item euvdItem, cveID string) Record {
	record := Record{
		CVEID:       cveID,
		Description: strings.TrimSpace(item.Description),
		Published:   parseEUVDTime(item.DatePublished),
		Updated:     parseEUVDTime(item.DateUpdated),
		Provenance:  make(map[string]string),
	}
	if item.BaseScore > 0 {
		score := item.BaseScore
		record.CVSSScore = &score
		record.CVSSVector = strings.TrimSpace(item.BaseScoreVector)
		record.Severity = severityFromScore(item.BaseScore)
	}
	record.References = splitLines(item.References)
	return record
}

func splitLines(value string) []string {
	fields := strings.FieldsFunc(value, func(r rune) bool { return r == '\n' || r == '\r' })
	out := make([]string, 0, len(fields))
	for _, field := range fields {
		if trimmed := strings.TrimSpace(field); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func parseEUVDTime(value string) time.Time {
	value = strings.TrimSpace(value)
	if value == "" {
		return time.Time{}
	}
	layouts := []string{
		"Jan 2, 2006, 3:04:05 PM",
		"Jan 2, 2006, 03:04:05 PM",
		"Jan 2, 2006",
		time.RFC3339Nano,
	}
	for _, layout := range layouts {
		if parsed, err := time.Parse(layout, value); err == nil {
			return parsed.UTC()
		}
	}
	return time.Time{}
}
