// Package enrich marca CVEs con el catálogo KEV de CISA y los scores EPSS de
// FIRST, usando un caché local que se refresca como máximo una vez al día.
package enrich

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/fabian/skad/internal/catalog"
	"github.com/fabian/skad/internal/progress"
	"github.com/fabian/skad/internal/store"
	"github.com/fabian/skad/internal/voz"
)

const (
	SourceKEV  = "kev"
	SourceEPSS = "epss"

	DefaultKEVURL   = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	DefaultEPSSURL  = "https://epss.cyentia.com/epss_scores-current.csv.gz"
	DefaultKEVPath  = "demo/kev.json"
	DefaultEPSSPath = "demo/epss.csv"

	DefaultMaxAge = 24 * time.Hour
)

// Mark es la opinión de las fuentes de explotación sobre una CVE.
type Mark struct {
	KEV            bool     `json:"kev"`
	KEVDateAdded   string   `json:"kev_added,omitempty"`
	EPSS           *float64 `json:"epss,omitempty"`
	EPSSPercentile *float64 `json:"epss_percentile,omitempty"`
}

// Result agrupa las marcas y las fechas de las fuentes que sí se cargaron.
type Result struct {
	Marks    map[string]Mark `json:"marks"`
	Sources  []store.Source  `json:"sources"`
	Warnings []string        `json:"warnings,omitempty"`
}

// CacheStore es la parte de store.Store que usa el enriquecedor.
type CacheStore interface {
	SaveCache(ctx context.Context, entry store.Cache) error
	Cache(ctx context.Context, name string) (*store.Cache, error)
}

// Downloader abstrae la descarga para poder testear sin red.
type Downloader interface {
	Get(ctx context.Context, url string) ([]byte, error)
}

// Options configura un Enricher.
type Options struct {
	Cache      CacheStore
	Downloader Downloader
	KEVURL     string
	EPSSURL    string
	KEVPath    string
	EPSSPath   string
	Fixtures   bool
	Now        func() time.Time
	MaxAge     time.Duration
}

// Enricher descarga, cachea y aplica KEV y EPSS.
type Enricher struct {
	opts Options
	http Downloader
}

// New crea un Enricher con los valores por defecto de la demo.
func New(opts Options) *Enricher {
	if strings.TrimSpace(opts.KEVURL) == "" {
		opts.KEVURL = DefaultKEVURL
	}
	if strings.TrimSpace(opts.EPSSURL) == "" {
		opts.EPSSURL = DefaultEPSSURL
	}
	if strings.TrimSpace(opts.KEVPath) == "" {
		opts.KEVPath = DefaultKEVPath
	}
	if strings.TrimSpace(opts.EPSSPath) == "" {
		opts.EPSSPath = DefaultEPSSPath
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.MaxAge <= 0 {
		opts.MaxAge = DefaultMaxAge
	}

	downloader := opts.Downloader
	if downloader == nil {
		downloader = httpDownloader{client: &http.Client{Timeout: 60 * time.Second}}
	}
	return &Enricher{opts: opts, http: downloader}
}

// Load devuelve las marcas de los CVE pedidos. Un fallo de una fuente no
// descarta las marcas de la otra: se devuelven juntas al error.
func (e *Enricher) Load(ctx context.Context, cveIDs []string) (*Result, error) {
	result := &Result{
		Marks:   make(map[string]Mark),
		Sources: []store.Source{},
	}
	wanted := normalizeIDs(cveIDs)

	var errs []error
	for _, spec := range e.sources() {
		marks, source, warnings, err := e.loadSource(ctx, spec, wanted)
		if err != nil {
			result.Sources = append(result.Sources, store.Source{Name: spec.name, State: string(voz.Caida)})
			errs = append(errs, err)
			continue
		}
		for id, mark := range marks {
			mergeMark(result.Marks, id, mark)
		}
		result.Sources = append(result.Sources, source)
		result.Warnings = append(result.Warnings, warnings...)
	}
	return result, errors.Join(errs...)
}

type sourceSpec struct {
	name  string
	url   string
	path  string
	parse func([]byte, map[string]bool) (map[string]Mark, time.Time, error)
}

func (e *Enricher) sources() []sourceSpec {
	return []sourceSpec{
		{name: SourceKEV, url: e.opts.KEVURL, path: e.opts.KEVPath, parse: parseKEVMarks},
		{name: SourceEPSS, url: e.opts.EPSSURL, path: e.opts.EPSSPath, parse: parseEPSSMarks},
	}
}

func emitProgreso(ctx context.Context, source, state, detail string) {
	progress.Emit(ctx, progress.Event{
		Phase: progress.PhaseEnrichment, Source: source, State: state, Detail: detail,
	})
}

func (e *Enricher) loadSource(ctx context.Context, spec sourceSpec, wanted map[string]bool) (map[string]Mark, store.Source, []string, error) {
	if e.opts.Fixtures {
		marks, source, warnings, err := loadFixture(spec, wanted)
		if err != nil {
			emitProgreso(ctx, spec.name, progress.StateError, "fixtures")
		} else {
			emitProgreso(ctx, spec.name, progress.StateOK, "fixtures")
		}
		return marks, source, warnings, err
	}

	cached, _ := e.cache(ctx, spec.name)
	now := e.opts.Now()
	if cached != nil && now.Sub(cached.UpdatedAt) < e.opts.MaxAge {
		marks, source, warnings, err := loadCached(spec, cached, wanted)
		if err != nil {
			emitProgreso(ctx, spec.name, progress.StateError, "caché inválida")
		} else {
			emitProgreso(ctx, spec.name, progress.StateCache, "vigente")
		}
		return marks, source, warnings, err
	}

	emitProgreso(ctx, spec.name, progress.StateConsulting, "descargando")
	raw, err := e.download(ctx, spec.url)
	if err == nil {
		marks, source, warnings, parseErr := e.parseAndSave(ctx, spec, raw, wanted, now)
		if parseErr != nil {
			emitProgreso(ctx, spec.name, progress.StateError, "respuesta inválida")
		} else {
			emitProgreso(ctx, spec.name, progress.StateOK, "descargado")
		}
		return marks, source, warnings, parseErr
	}
	if cached != nil {
		marks, source, warnings, parseErr := fallbackCached(spec, cached, wanted)
		if parseErr != nil {
			emitProgreso(ctx, spec.name, progress.StateError, "caché inválida")
		} else {
			emitProgreso(ctx, spec.name, progress.StateCache, "respaldo")
		}
		return marks, source, warnings, parseErr
	}
	emitProgreso(ctx, spec.name, progress.StateError, "sin red y sin caché")
	return nil, store.Source{}, nil, fmt.Errorf("enrich: %s sin red y sin caché: %w", spec.name, err)
}

func (e *Enricher) cache(ctx context.Context, name string) (*store.Cache, error) {
	if e.opts.Cache == nil {
		return nil, store.ErrNotFound
	}
	return e.opts.Cache.Cache(ctx, name)
}

func (e *Enricher) download(ctx context.Context, url string) ([]byte, error) {
	return e.http.Get(ctx, url)
}

func (e *Enricher) parseAndSave(ctx context.Context, spec sourceSpec, raw []byte, wanted map[string]bool, now time.Time) (map[string]Mark, store.Source, []string, error) {
	marks, date, err := spec.parse(raw, wanted)
	if err != nil {
		return nil, store.Source{}, nil, fmt.Errorf("enrich: %s: %w", spec.name, err)
	}

	warnings := []string{}
	if e.opts.Cache != nil {
		entry := store.Cache{Name: spec.name, UpdatedAt: now, Payload: raw}
		if err := e.opts.Cache.SaveCache(ctx, entry); err != nil {
			warnings = append(warnings, "no se pudo guardar la caché "+spec.name+": "+err.Error())
		}
	}
	source := store.Source{Name: spec.name, UpdatedAt: resolveSourceDate(date, now), State: string(voz.Vigente)}
	return marks, source, warnings, nil
}

func loadFixture(spec sourceSpec, wanted map[string]bool) (map[string]Mark, store.Source, []string, error) {
	raw, err := os.ReadFile(spec.path)
	if err != nil {
		return nil, store.Source{}, nil, fmt.Errorf("enrich: %s fixture %s: %w", spec.name, spec.path, err)
	}
	marks, date, err := spec.parse(raw, wanted)
	if err != nil {
		return nil, store.Source{}, nil, fmt.Errorf("enrich: %s: %w", spec.name, err)
	}
	return marks, store.Source{Name: spec.name, UpdatedAt: date, State: string(voz.Vigente)}, nil, nil
}

func loadCached(spec sourceSpec, cached *store.Cache, wanted map[string]bool) (map[string]Mark, store.Source, []string, error) {
	marks, date, err := spec.parse(cached.Payload, wanted)
	if err != nil {
		return nil, store.Source{}, nil, fmt.Errorf("enrich: %s en caché: %w", spec.name, err)
	}
	source := store.Source{Name: spec.name, UpdatedAt: resolveSourceDate(date, cached.UpdatedAt), State: string(voz.Vigente)}
	return marks, source, nil, nil
}

func fallbackCached(spec sourceSpec, cached *store.Cache, wanted map[string]bool) (map[string]Mark, store.Source, []string, error) {
	marks, date, err := spec.parse(cached.Payload, wanted)
	if err != nil {
		return nil, store.Source{}, nil, fmt.Errorf("enrich: %s en caché: %w", spec.name, err)
	}
	warning := fmt.Sprintf("sin red para %s: se usó el caché del %s",
		strings.ToUpper(spec.name), cached.UpdatedAt.Format("2006-01-02"))
	source := store.Source{Name: spec.name, UpdatedAt: resolveSourceDate(date, cached.UpdatedAt), State: string(voz.Respaldo)}
	return marks, source, []string{warning}, nil
}

func resolveSourceDate(date, fallback time.Time) time.Time {
	if date.IsZero() {
		return fallback
	}
	return date
}

func normalizeIDs(ids []string) map[string]bool {
	if ids == nil {
		return nil
	}
	wanted := make(map[string]bool, len(ids))
	for _, id := range ids {
		if normalized := normalizeCVE(id); normalized != "" {
			wanted[normalized] = true
		}
	}
	return wanted
}

func normalizeCVE(id string) string {
	return strings.ToUpper(strings.TrimSpace(id))
}

func mergeMark(marks map[string]Mark, id string, add Mark) {
	current := marks[id]
	if add.KEV {
		current.KEV = true
		current.KEVDateAdded = add.KEVDateAdded
	}
	if add.EPSS != nil {
		current.EPSS = add.EPSS
		current.EPSSPercentile = add.EPSSPercentile
	}
	marks[id] = current
}

// ApplyMarks copia las marcas al catálogo de la TUI.
func ApplyMarks(cves []catalog.CVE, marks map[string]Mark) {
	for i := range cves {
		mark, ok := marks[normalizeCVE(cves[i].CVEID)]
		if !ok {
			continue
		}
		cves[i].KEV = mark.KEV
		cves[i].KEVDateAdded = mark.KEVDateAdded
		cves[i].EPSS = mark.EPSS
		cves[i].EPSSPercentile = mark.EPSSPercentile
	}
}

// Wrap devuelve un catálogo que aplica las marcas a cada consulta.
func Wrap(inner catalog.Store, marks map[string]Mark) catalog.Store {
	if inner == nil || len(marks) == 0 {
		return inner
	}
	return &markedStore{Store: inner, marks: marks}
}

type markedStore struct {
	catalog.Store
	marks map[string]Mark
}

func (s *markedStore) ByProducts(ctx context.Context, products []string) ([]catalog.CVE, error) {
	cves, err := s.Store.ByProducts(ctx, products)
	if err != nil {
		return nil, err
	}
	ApplyMarks(cves, s.marks)
	return cves, nil
}

type httpDownloader struct {
	client *http.Client
}

func (d httpDownloader) Get(ctx context.Context, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("estado HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(resp.Body)
}
