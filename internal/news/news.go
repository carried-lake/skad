// Package news cruza las alertas del CSIRT Nacional de Chile con los CVE del
// inventario, usando una caché local que se refresca como máximo una vez al día.
package news

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"golang.org/x/time/rate"

	"github.com/fabian/skad/internal/catalog"
	"github.com/fabian/skad/internal/progress"
	"github.com/fabian/skad/internal/store"
	"github.com/fabian/skad/internal/voz"
)

const (
	DefaultBaseURL     = "https://csirt.gob.cl/api/v1/alerts/"
	DefaultFixturePath = "demo/csirt-alerts.json"
	DefaultMaxAge      = 24 * time.Hour
	DefaultLookback    = 90 * 24 * time.Hour
	DefaultPageSize    = 100

	maxPages = 20
	maxBody  = 16 << 20
)

// ErrUnexpectedFormat separa un formato roto (fatal) de una caída de red.
var ErrUnexpectedFormat = errors.New("news: formato inesperado")

// CacheStore es la parte de store.Store que usa el cargador de alertas.
type CacheStore interface {
	SaveCache(ctx context.Context, entry store.Cache) error
	Cache(ctx context.Context, name string) (*store.Cache, error)
}

// Downloader abstrae la descarga para poder testear sin red.
type Downloader interface {
	Get(ctx context.Context, url string) ([]byte, error)
}

// Options configura un Loader.
type Options struct {
	Cache       CacheStore
	Downloader  Downloader
	BaseURL     string
	FixturePath string
	Fixtures    bool
	Now         func() time.Time
	MaxAge      time.Duration
	Lookback    time.Duration
	PageSize    int
}

// Loader descarga, cachea y cruza las alertas del CSIRT.
type Loader struct {
	opts Options
	http Downloader
}

// Result agrupa las marcas por CVE y la fecha de la fuente usada.
type Result struct {
	Marks    map[string][]catalog.Alert `json:"marks"`
	Source   store.Source               `json:"source"`
	Warnings []string                   `json:"warnings,omitempty"`
	Estado   voz.EstadoFuente           `json:"-"`
}

// New crea un Loader con los valores de la demo.
func New(opts Options) *Loader {
	if strings.TrimSpace(opts.BaseURL) == "" {
		opts.BaseURL = DefaultBaseURL
	}
	if strings.TrimSpace(opts.FixturePath) == "" {
		opts.FixturePath = DefaultFixturePath
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.MaxAge <= 0 {
		opts.MaxAge = DefaultMaxAge
	}
	if opts.Lookback <= 0 {
		opts.Lookback = DefaultLookback
	}
	if opts.PageSize <= 0 {
		opts.PageSize = DefaultPageSize
	}

	downloader := opts.Downloader
	if downloader == nil {
		downloader = newHTTPDownloader()
	}
	return &Loader{opts: opts, http: downloader}
}

// Load devuelve la alerta más reciente por cada CVE pedido.
func (l *Loader) Load(ctx context.Context, cveIDs []string) (*Result, error) {
	alerts, sourceDate, status, warnings, err := l.alerts(ctx)
	if err != nil {
		return nil, err
	}

	result := &Result{Marks: matchAlerts(alerts, wantedIDs(cveIDs)), Warnings: warnings, Estado: status}
	if status != voz.Caida && !sourceDate.IsZero() {
		result.Source = store.Source{Name: store.CacheCSIRT, UpdatedAt: sourceDate, State: string(status)}
	}
	return result, nil
}

func emitCSIRT(ctx context.Context, state, detail string) {
	progress.Emit(ctx, progress.Event{
		Phase: progress.PhaseNews, Source: progress.SourceCSIRT,
		State: state, Detail: detail,
	})
}

func (l *Loader) alerts(ctx context.Context) ([]Alert, time.Time, voz.EstadoFuente, []string, error) {
	if l.opts.Fixtures {
		raw, err := os.ReadFile(l.opts.FixturePath)
		if err != nil {
			emitCSIRT(ctx, progress.StateError, "fixtures")
			return nil, time.Time{}, voz.Caida, nil, fmt.Errorf("news: csirt fixture %s: %w", l.opts.FixturePath, err)
		}
		alerts, err := ParseAlerts(raw)
		if err != nil {
			emitCSIRT(ctx, progress.StateError, "fixtures")
			return nil, time.Time{}, voz.Caida, nil, fmt.Errorf("news: csirt: %w", err)
		}
		emitCSIRT(ctx, progress.StateOK, "fixtures")
		return alerts, latestDate(alerts), voz.Vigente, nil, nil
	}

	now := l.opts.Now()
	cached := l.cached(ctx)
	if cached != nil && now.Sub(cached.UpdatedAt) < l.opts.MaxAge {
		alerts, err := ParseAlerts(cached.Payload)
		if err != nil {
			emitCSIRT(ctx, progress.StateError, "caché inválida")
			return nil, time.Time{}, voz.Caida, nil, fmt.Errorf("news: csirt en caché: %w", err)
		}
		emitCSIRT(ctx, progress.StateCache, "vigente")
		return alerts, resolveDate(alerts, cached.UpdatedAt), voz.Vigente, nil, nil
	}

	emitCSIRT(ctx, progress.StateConsulting, "descargando")
	raw, err := l.fetchAll(ctx)
	if err != nil {
		if errors.Is(err, ErrUnexpectedFormat) {
			emitCSIRT(ctx, progress.StateError, "respuesta inválida")
			return nil, time.Time{}, voz.Caida, nil, err
		}
		if cached == nil {
			emitCSIRT(ctx, progress.StateError, "sin red y sin caché")
			return nil, time.Time{}, voz.Caida, []string{"CSIRT no disponible: " + err.Error()}, nil
		}
		alerts, parseErr := ParseAlerts(cached.Payload)
		if parseErr != nil {
			emitCSIRT(ctx, progress.StateError, "caché inválida")
			return nil, time.Time{}, voz.Caida, nil, fmt.Errorf("news: csirt en caché: %w", parseErr)
		}
		emitCSIRT(ctx, progress.StateCache, "respaldo")
		warning := fmt.Sprintf("sin red para CSIRT: se usó el caché del %s",
			cached.UpdatedAt.Format("2006-01-02"))
		return alerts, resolveDate(alerts, cached.UpdatedAt), voz.Respaldo, []string{warning}, nil
	}

	alerts, err := ParseAlerts(raw)
	if err != nil {
		emitCSIRT(ctx, progress.StateError, "respuesta inválida")
		return nil, time.Time{}, voz.Caida, nil, fmt.Errorf("news: csirt: %w", err)
	}

	warnings := []string{}
	if l.opts.Cache != nil {
		entry := store.Cache{Name: store.CacheCSIRT, UpdatedAt: now, Payload: raw}
		if err := l.opts.Cache.SaveCache(ctx, entry); err != nil {
			warnings = append(warnings, "no se pudo guardar la caché csirt: "+err.Error())
		}
	}
	emitCSIRT(ctx, progress.StateOK, "descargado")
	return alerts, resolveDate(alerts, now), voz.Vigente, warnings, nil
}

func (l *Loader) cached(ctx context.Context) *store.Cache {
	if l.opts.Cache == nil {
		return nil
	}
	cached, err := l.opts.Cache.Cache(ctx, store.CacheCSIRT)
	if err != nil {
		return nil
	}
	return cached
}

func (l *Loader) fetchAll(ctx context.Context) ([]byte, error) {
	from := l.opts.Now().Add(-l.opts.Lookback).Format("2006-01-02")
	items := make([]json.RawMessage, 0)
	seen := make(map[string]bool)

	for page := 1; page <= maxPages; page++ {
		raw, err := l.http.Get(ctx, l.pageURL(from, page))
		if err != nil {
			return nil, err
		}

		var doc struct {
			Count int               `json:"count"`
			Items []json.RawMessage `json:"items"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrUnexpectedFormat, err)
		}
		if doc.Items == nil {
			return nil, fmt.Errorf("%w: sin items", ErrUnexpectedFormat)
		}

		for _, item := range doc.Items {
			code := itemCode(item)
			if code != "" && seen[code] {
				continue
			}
			if code != "" {
				seen[code] = true
			}
			items = append(items, item)
		}

		if len(doc.Items) < l.opts.PageSize {
			break
		}
		if doc.Count > 0 && len(items) >= doc.Count {
			break
		}
	}

	out, err := json.Marshal(struct {
		Count int               `json:"count"`
		Items []json.RawMessage `json:"items"`
	}{Count: len(items), Items: items})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (l *Loader) pageURL(from string, page int) string {
	parsed, err := url.Parse(l.opts.BaseURL)
	if err != nil {
		return l.opts.BaseURL
	}
	query := parsed.Query()
	query.Set("from_date", from)
	query.Set("page", fmt.Sprintf("%d", page))
	query.Set("page_size", fmt.Sprintf("%d", l.opts.PageSize))
	parsed.RawQuery = query.Encode()
	return parsed.String()
}

func itemCode(raw json.RawMessage) string {
	var item struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(raw, &item); err != nil {
		return ""
	}
	return strings.TrimSpace(item.Code)
}

func matchAlerts(alerts []Alert, wanted map[string]bool) map[string][]catalog.Alert {
	marks := make(map[string][]catalog.Alert)
	for _, alert := range alerts {
		ref := catalog.Alert{
			Country: "CL",
			Code:    alert.Code,
			Title:   alert.Title,
			URL:     alert.URL,
			Date:    alert.Date.Format("2006-01-02"),
		}
		for _, id := range alert.CVEs {
			if !wanted[id] {
				continue
			}
			marks[id] = append(marks[id], ref)
		}
	}

	for id := range marks {
		sort.SliceStable(marks[id], func(i, j int) bool {
			if marks[id][i].Date != marks[id][j].Date {
				return marks[id][i].Date > marks[id][j].Date
			}
			return marks[id][i].Code > marks[id][j].Code
		})
	}
	return marks
}

func wantedIDs(ids []string) map[string]bool {
	wanted := make(map[string]bool, len(ids))
	for _, id := range ids {
		if normalized := strings.ToUpper(strings.TrimSpace(id)); normalized != "" {
			wanted[normalized] = true
		}
	}
	return wanted
}

func latestDate(alerts []Alert) time.Time {
	var latest time.Time
	for _, alert := range alerts {
		if alert.Date.After(latest) {
			latest = alert.Date
		}
	}
	return latest
}

func resolveDate(alerts []Alert, fallback time.Time) time.Time {
	if date := latestDate(alerts); !date.IsZero() {
		return date
	}
	return fallback
}

type httpDownloader struct {
	client  *http.Client
	limiter *rate.Limiter
}

func newHTTPDownloader() *httpDownloader {
	return &httpDownloader{
		client:  &http.Client{Timeout: 30 * time.Second},
		limiter: rate.NewLimiter(rate.Every(6*time.Second), 3),
	}
}

func (d *httpDownloader) Get(ctx context.Context, rawURL string) ([]byte, error) {
	if err := d.limiter.Wait(ctx); err != nil {
		return nil, err
	}

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "skad (demo)")

	response, err := d.client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()

	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("news: estado %d", response.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxBody))
	if err != nil {
		return nil, err
	}
	return data, nil
}
