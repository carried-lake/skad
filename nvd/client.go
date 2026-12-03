package nvd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const defaultBaseURL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

type Client struct {
	apiKey     string
	httpClient *http.Client
	delay      time.Duration
	baseURL    string
}

func NewClient(apiKey string) *Client {
	delay := 6 * time.Second
	if apiKey != "" {
		delay = time.Second
	}
	return &Client{
		apiKey:     apiKey,
		httpClient: &http.Client{Timeout: 60 * time.Second},
		delay:      delay,
		baseURL:    defaultBaseURL,
	}
}

// Delay expone el espaciado que el cliente usa entre requests. El backfill lo
// reutiliza para no golpear NVD con una ráfaga de consultas por id.
func (c *Client) Delay() time.Duration {
	return c.delay
}

type response struct {
	ResultsPerPage  int             `json:"resultsPerPage"`
	StartIndex      int             `json:"startIndex"`
	TotalResults    int             `json:"totalResults"`
	Vulnerabilities []vulnerability `json:"vulnerabilities"`
}

type httpStatusError struct {
	Status  int
	Message string
}

func (e *httpStatusError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("nvd: estado %d (%s)", e.Status, e.Message)
	}
	return fmt.Sprintf("nvd: estado %d", e.Status)
}

// GetRecent devuelve los CVEs publicados desde `since` (UTC), en orden
// descendente por fecha de publicación, hasta `maxResults` (0 = todos).
func (c *Client) GetRecent(ctx context.Context, since time.Time, maxResults int) ([]CVE, error) {
	const resultsPerPage = 2000

	until := time.Now().UTC()
	var out []CVE
	startIndex := 0

	for {
		page, err := c.fetchWithRetry(ctx, func() (*response, error) {
			params := url.Values{}
			params.Set("pubStartDate", since.UTC().Format("2006-01-02T15:04:05.000"))
			params.Set("pubEndDate", until.Format("2006-01-02T15:04:05.000"))
			params.Set("resultsPerPage", strconv.Itoa(resultsPerPage))
			params.Set("startIndex", strconv.Itoa(startIndex))
			return c.fetch(ctx, params)
		})
		if err != nil {
			return nil, err
		}

		for _, v := range page.Vulnerabilities {
			if v.CVE.VulnStatus == "Rejected" {
				continue
			}
			out = append(out, mapCVE(v.CVE))
			if maxResults > 0 && len(out) >= maxResults {
				return out, nil
			}
		}

		if startIndex+resultsPerPage >= page.TotalResults {
			break
		}
		startIndex += resultsPerPage

		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(c.delay):
		}
	}

	return out, nil
}

// GetByID pide un CVE puntual con el parámetro cveId. Devuelve nil sin error si
// NVD no lo tiene o si está marcado como Rejected.
func (c *Client) GetByID(ctx context.Context, cveID string) (*CVE, error) {
	// La base guarda cve_id en minúsculas, pero la API de NVD espera el id en
	// mayúsculas y responde 404 si recibe minúsculas.
	param := strings.ToUpper(strings.TrimSpace(cveID))
	page, err := c.fetchWithRetry(ctx, func() (*response, error) {
		params := url.Values{}
		params.Set("cveId", param)
		return c.fetch(ctx, params)
	})
	if err != nil {
		return nil, err
	}

	for _, v := range page.Vulnerabilities {
		if v.CVE.VulnStatus == "Rejected" {
			continue
		}
		if strings.EqualFold(v.CVE.ID, cveID) {
			cve := mapCVE(v.CVE)
			return &cve, nil
		}
	}
	return nil, nil
}

func (c *Client) fetchWithRetry(ctx context.Context, fetch func() (*response, error)) (*response, error) {
	const maxAttempts = 3

	backoff := c.delay
	var err error

	for attempt := 0; attempt < maxAttempts; attempt++ {
		var page *response
		page, err = fetch()
		if err == nil {
			return page, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}

		var statusErr *httpStatusError
		if errors.As(err, &statusErr) {
			if statusErr.Status >= 400 && statusErr.Status < 500 &&
				statusErr.Status != http.StatusForbidden &&
				statusErr.Status != http.StatusTooManyRequests {
				return nil, err
			}
		}
		if attempt == maxAttempts-1 {
			break
		}

		wait := backoff
		if statusErr != nil && statusErr.Status == http.StatusForbidden {
			wait = 30 * time.Second
		}

		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait):
		}
		backoff *= 2
	}

	return nil, err
}

func (c *Client) fetch(ctx context.Context, params url.Values) (*response, error) {
	u, err := url.Parse(c.baseURL)
	if err != nil {
		return nil, err
	}
	u.RawQuery = params.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if c.apiKey != "" {
		req.Header.Set("apiKey", c.apiKey)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, &httpStatusError{Status: resp.StatusCode, Message: strings.TrimSpace(resp.Header.Get("message"))}
	}

	var out response
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return &out, nil
}
