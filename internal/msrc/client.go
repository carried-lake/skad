package msrc

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/fabian/api-noticias-y-cves/internal/store"
)

const (
	defaultBaseURL  = "https://api.msrc.microsoft.com/sug/v2.0/en-US"
	defaultTTL      = 24 * time.Hour
	maxBodyBytes    = 64 << 20
	maxPages        = 200
	metaCacheName   = "msrc:meta:v1"
	cacheVersionTag = "v1"
)

// Downloader obtiene la metadata y los productos afectados de MSRC.
type Downloader interface {
	Vulnerabilities(ctx context.Context) ([]Vulnerability, error)
	AffectedProducts(ctx context.Context, line, arch string) ([]AffectedProduct, error)
}

// CacheStore guarda el último resultado de una fuente externa.
type CacheStore interface {
	Cache(ctx context.Context, name string) (*store.Cache, error)
	SaveCache(ctx context.Context, entry store.Cache) error
}

// HTTPDownloader consulta la API pública de MSRC con paginación.
type HTTPDownloader struct {
	BaseURL string
	Client  *http.Client
}

// Vulnerabilities descarga el índice de CVEs.
func (d HTTPDownloader) Vulnerabilities(ctx context.Context) ([]Vulnerability, error) {
	base := strings.TrimRight(d.baseURL(), "/")
	query := url.Values{}
	query.Set("$select", "cveNumber,cveTitle,severity,baseScore,vectorString,releaseDate,exploited")
	next := base + "/vulnerability?" + query.Encode()

	out := make([]Vulnerability, 0)
	for page := 0; next != "" && page < maxPages; page++ {
		var payload vulnerabilityPage
		if err := d.getJSON(ctx, next, &payload); err != nil {
			return nil, err
		}
		out = append(out, payload.Value...)
		next = payload.NextLink
	}
	if next != "" {
		return nil, fmt.Errorf("msrc: paginación de vulnerabilidades excedió %d páginas", maxPages)
	}
	return out, nil
}

// AffectedProducts descarga las filas de la línea y arquitectura pedidas.
func (d HTTPDownloader) AffectedProducts(ctx context.Context, line, arch string) ([]AffectedProduct, error) {
	base := strings.TrimRight(d.baseURL(), "/")
	query := url.Values{}
	query.Set("$filter", fmt.Sprintf("baseProductName eq '%s' and architecture eq '%s'", line, arch))
	next := base + "/affectedProduct?" + query.Encode()

	out := make([]AffectedProduct, 0)
	for page := 0; next != "" && page < maxPages; page++ {
		var payload affectedPage
		if err := d.getJSON(ctx, next, &payload); err != nil {
			return nil, err
		}
		out = append(out, payload.Value...)
		next = payload.NextLink
	}
	if next != "" {
		return nil, fmt.Errorf("msrc: paginación de afectados excedió %d páginas", maxPages)
	}
	return out, nil
}

func (d HTTPDownloader) baseURL() string {
	if strings.TrimSpace(d.BaseURL) == "" {
		return defaultBaseURL
	}
	return d.BaseURL
}

func (d HTTPDownloader) getJSON(ctx context.Context, endpoint string, dest any) error {
	client := d.Client
	if client == nil {
		client = &http.Client{Timeout: 60 * time.Second}
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return fmt.Errorf("msrc: armar request: %w", err)
	}
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("msrc: GET %s: %w", endpoint, err)
	}
	defer response.Body.Close()

	if response.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(response.Body, 512))
		return fmt.Errorf("msrc: GET %s: HTTP %d: %s", endpoint, response.StatusCode, strings.TrimSpace(string(body)))
	}
	decoder := json.NewDecoder(io.LimitReader(response.Body, maxBodyBytes))
	if err := decoder.Decode(dest); err != nil {
		return fmt.Errorf("msrc: JSON inválido de %s: %w", endpoint, err)
	}
	return nil
}

// Client combina descarga, caché diaria y degradación a caché vencido.
type Client struct {
	Downloader Downloader
	Cache      CacheStore
	Now        func() time.Time
	TTL        time.Duration
}

// NewClient crea un cliente con TTL diario.
func NewClient(downloader Downloader, cache CacheStore) *Client {
	return &Client{Downloader: downloader, Cache: cache, TTL: defaultTTL}
}

// Fetch devuelve vulnerabilidades y afectados de la línea y arquitectura.
func (c *Client) Fetch(ctx context.Context, line, arch string) (Dataset, error) {
	vulnerabilities, vulnAt, err := c.fetchVulnerabilities(ctx)
	if err != nil {
		return Dataset{}, err
	}
	affected, affectedAt, err := c.fetchAffected(ctx, line, arch)
	if err != nil {
		return Dataset{}, err
	}
	fetched := vulnAt
	if affectedAt.After(fetched) {
		fetched = affectedAt
	}
	return Dataset{Vulnerabilities: vulnerabilities, Affected: affected, FetchedAt: fetched}, nil
}

func (c *Client) fetchVulnerabilities(ctx context.Context) ([]Vulnerability, time.Time, error) {
	var cached []Vulnerability
	at, hasCache, err := c.readCache(ctx, metaCacheName, &cached)
	if err != nil {
		return nil, time.Time{}, err
	}
	if hasCache && c.fresh(at) {
		return cached, at, nil
	}

	downloaded, err := c.Downloader.Vulnerabilities(ctx)
	if err == nil {
		now := c.clock()()
		c.writeCache(ctx, metaCacheName, now, downloaded)
		return downloaded, now, nil
	}
	if hasCache {
		return cached, at, nil
	}
	return nil, time.Time{}, fmt.Errorf("msrc: metadata no disponible: %w", err)
}

func (c *Client) fetchAffected(ctx context.Context, line, arch string) ([]AffectedProduct, time.Time, error) {
	name := affectedCacheName(line, arch)
	var cached []AffectedProduct
	at, hasCache, err := c.readCache(ctx, name, &cached)
	if err != nil {
		return nil, time.Time{}, err
	}
	if hasCache && c.fresh(at) {
		return cached, at, nil
	}

	downloaded, err := c.Downloader.AffectedProducts(ctx, line, arch)
	if err == nil {
		now := c.clock()()
		c.writeCache(ctx, name, now, downloaded)
		return downloaded, now, nil
	}
	if hasCache {
		return cached, at, nil
	}
	return nil, time.Time{}, fmt.Errorf("msrc: productos afectados no disponibles: %w", err)
}

func (c *Client) readCache(ctx context.Context, name string, dest any) (time.Time, bool, error) {
	if c.Cache == nil {
		return time.Time{}, false, nil
	}
	entry, err := c.Cache.Cache(ctx, name)
	if errors.Is(err, store.ErrNotFound) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, fmt.Errorf("msrc: leer caché %s: %w", name, err)
	}
	if err := decodePayload(entry.Payload, dest); err != nil {
		return time.Time{}, true, fmt.Errorf("msrc: caché %s inválido: %w", name, err)
	}
	return entry.UpdatedAt, true, nil
}

func (c *Client) writeCache(ctx context.Context, name string, at time.Time, value any) {
	if c.Cache == nil {
		return
	}
	payload, err := encodePayload(value)
	if err != nil {
		return
	}
	_ = c.Cache.SaveCache(ctx, store.Cache{Name: name, UpdatedAt: at, Payload: payload})
}

func (c *Client) fresh(at time.Time) bool {
	if at.IsZero() {
		return false
	}
	return c.clock()().Sub(at) < c.ttl()
}

func (c *Client) clock() func() time.Time {
	if c.Now != nil {
		return c.Now
	}
	return time.Now
}

func (c *Client) ttl() time.Duration {
	if c.TTL <= 0 {
		return defaultTTL
	}
	return c.TTL
}

func affectedCacheName(line, arch string) string {
	slug := strings.ToLower(strings.Join(strings.Fields(line), "-"))
	return fmt.Sprintf("msrc:affected:%s:%s:%s", slug, strings.ToLower(arch), cacheVersionTag)
}

func encodePayload(value any) ([]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	writer := gzip.NewWriter(&buf)
	if _, err := writer.Write(raw); err != nil {
		return nil, err
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func decodePayload(payload []byte, dest any) error {
	reader, err := gzip.NewReader(bytes.NewReader(payload))
	if err != nil {
		return err
	}
	defer reader.Close()
	return json.NewDecoder(reader).Decode(dest)
}
