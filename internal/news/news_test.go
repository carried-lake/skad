package news

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"golang.org/x/time/rate"

	"github.com/fabian/skad/internal/store"
)

type fakeDownloader struct {
	calls []string
	get   func(page int) ([]byte, error)
	err   error
}

func (f *fakeDownloader) Get(ctx context.Context, rawURL string) ([]byte, error) {
	f.calls = append(f.calls, rawURL)
	if f.err != nil {
		return nil, f.err
	}
	if f.get == nil {
		return nil, fmt.Errorf("descarga inesperada: %s", rawURL)
	}
	return f.get(pageOf(rawURL))
}

type fakeCache struct {
	entries map[string]store.Cache
	saved   []store.Cache
}

func (c *fakeCache) SaveCache(ctx context.Context, entry store.Cache) error {
	if c.entries == nil {
		c.entries = make(map[string]store.Cache)
	}
	c.entries[entry.Name] = entry
	c.saved = append(c.saved, entry)
	return nil
}

func (c *fakeCache) Cache(ctx context.Context, name string) (*store.Cache, error) {
	entry, ok := c.entries[name]
	if !ok {
		return nil, store.ErrNotFound
	}
	return &entry, nil
}

func pageOf(rawURL string) int {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return 0
	}
	page := 0
	fmt.Sscanf(parsed.Query().Get("page"), "%d", &page)
	return page
}

func alertDoc(codes ...string) []byte {
	items := make([]map[string]any, 0, len(codes))
	for _, code := range codes {
		items = append(items, map[string]any{
			"code":            code,
			"title":           "Alerta " + code,
			"date":            "2026-10-13T19:30:00Z",
			"incident_type":   "Vulnerabilidad Crítica",
			"vulnerabilities": []map[string]string{{"code": "CVE-2026-" + strings.TrimPrefix(code, "AVC26-"), "source": "CVE"}},
		})
	}
	data, _ := json.Marshal(map[string]any{"count": 0, "items": items})
	return data
}

func TestLoaderPaginacionYParametros(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	downloader := &fakeDownloader{get: func(page int) ([]byte, error) {
		if page == 1 {
			return alertDoc("AVC26-00001", "AVC26-00002"), nil
		}
		return alertDoc("AVC26-00003"), nil
	}}
	loader := New(Options{
		Downloader: downloader,
		Now:        func() time.Time { return now },
		PageSize:   2,
	})

	result, err := loader.Load(context.Background(), []string{"CVE-2026-00001", "CVE-2026-00003"})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(downloader.calls) != 2 {
		t.Fatalf("peticiones = %d, quiero 2: %v", len(downloader.calls), downloader.calls)
	}
	first, _ := url.Parse(downloader.calls[0])
	if first.Query().Get("page") != "1" || first.Query().Get("page_size") != "2" {
		t.Fatalf("query página 1 = %s", first.RawQuery)
	}
	if first.Query().Get("from_date") != "2026-09-05" {
		t.Fatalf("from_date = %q", first.Query().Get("from_date"))
	}
	if len(result.Marks["CVE-2026-00001"]) != 1 || len(result.Marks["CVE-2026-00003"]) != 1 {
		t.Fatalf("marcas = %#v", result.Marks)
	}
	if result.Source.Name != store.CacheCSIRT || result.Source.UpdatedAt.IsZero() {
		t.Fatalf("fuente = %+v", result.Source)
	}
}

func TestLoaderTopeDePaginas(t *testing.T) {
	downloader := &fakeDownloader{get: func(page int) ([]byte, error) {
		return alertDoc(fmt.Sprintf("AVC26-%05d", page)), nil
	}}
	loader := New(Options{Downloader: downloader, PageSize: 1})

	if _, err := loader.Load(context.Background(), nil); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(downloader.calls) != maxPages {
		t.Fatalf("peticiones = %d, quiero %d", len(downloader.calls), maxPages)
	}
}

func TestLoaderDedupeAlertas(t *testing.T) {
	downloader := &fakeDownloader{get: func(page int) ([]byte, error) {
		if page == 1 {
			return alertDoc("AVC26-00001", "AVC26-00002"), nil
		}
		return alertDoc("AVC26-00001", "AVC26-00003"), nil
	}}
	loader := New(Options{Downloader: downloader, PageSize: 2})

	result, err := loader.Load(context.Background(), []string{"CVE-2026-00001"})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(result.Marks["CVE-2026-00001"]) != 1 {
		t.Fatalf("marcas duplicadas = %#v", result.Marks)
	}
}

func TestLoadCacheVigenteNoDescarga(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	cache := &fakeCache{entries: map[string]store.Cache{
		store.CacheCSIRT: {Name: store.CacheCSIRT, UpdatedAt: now.Add(-time.Hour), Payload: alertDoc("AVC26-00001")},
	}}
	downloader := &fakeDownloader{get: func(page int) ([]byte, error) {
		t.Fatal("no debe descargar con caché vigente")
		return nil, nil
	}}

	result, err := New(Options{Cache: cache, Downloader: downloader, Now: func() time.Time { return now }}).
		Load(context.Background(), []string{"CVE-2026-00001"})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(downloader.calls) != 0 {
		t.Fatalf("peticiones = %d", len(downloader.calls))
	}
	if len(result.Marks["CVE-2026-00001"]) != 1 {
		t.Fatalf("marcas = %#v", result.Marks)
	}
}

func TestLoadCacheVencidoRefresca(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	cache := &fakeCache{entries: map[string]store.Cache{
		store.CacheCSIRT: {Name: store.CacheCSIRT, UpdatedAt: now.Add(-25 * time.Hour), Payload: alertDoc("AVC26-00001")},
	}}
	downloader := &fakeDownloader{get: func(page int) ([]byte, error) {
		return alertDoc("AVC26-00002"), nil
	}}

	result, err := New(Options{Cache: cache, Downloader: downloader, Now: func() time.Time { return now }}).
		Load(context.Background(), []string{"CVE-2026-00001", "CVE-2026-00002"})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(downloader.calls) == 0 {
		t.Fatal("quiero una descarga con caché vencido")
	}
	if len(result.Marks["CVE-2026-00002"]) != 1 || len(result.Marks["CVE-2026-00001"]) != 0 {
		t.Fatalf("marcas = %#v", result.Marks)
	}
	if len(cache.saved) != 1 || cache.saved[0].Name != store.CacheCSIRT {
		t.Fatalf("caché guardado = %#v", cache.saved)
	}
}

func TestLoadSinRedUsaCache(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	cache := &fakeCache{entries: map[string]store.Cache{
		store.CacheCSIRT: {Name: store.CacheCSIRT, UpdatedAt: now.Add(-48 * time.Hour), Payload: alertDoc("AVC26-00001")},
	}}
	downloader := &fakeDownloader{err: fmt.Errorf("sin red")}

	result, err := New(Options{Cache: cache, Downloader: downloader, Now: func() time.Time { return now }}).
		Load(context.Background(), []string{"CVE-2026-00001"})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(result.Marks["CVE-2026-00001"]) != 1 {
		t.Fatalf("marcas = %#v", result.Marks)
	}
	if len(result.Warnings) == 0 || !strings.Contains(result.Warnings[0], "caché") {
		t.Fatalf("avisos = %#v", result.Warnings)
	}
	if result.Source.UpdatedAt.IsZero() {
		t.Fatal("quiero fecha de fuente")
	}
}

func TestLoadSinRedSinCache(t *testing.T) {
	downloader := &fakeDownloader{err: fmt.Errorf("sin red")}

	result, err := New(Options{Downloader: downloader, Cache: &fakeCache{}}).
		Load(context.Background(), []string{"CVE-2026-00001"})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(result.Marks) != 0 {
		t.Fatalf("marcas = %#v", result.Marks)
	}
	if len(result.Warnings) == 0 || !strings.Contains(result.Warnings[0], "no disponible") {
		t.Fatalf("avisos = %#v", result.Warnings)
	}
	if !result.Source.UpdatedAt.IsZero() {
		t.Fatalf("fuente no debe estar cargada: %+v", result.Source)
	}
}

func TestLoadFormatoInesperadoDevuelveError(t *testing.T) {
	downloader := &fakeDownloader{get: func(page int) ([]byte, error) { return []byte("{"), nil }}

	if _, err := New(Options{Downloader: downloader, Cache: &fakeCache{}}).
		Load(context.Background(), nil); err == nil {
		t.Fatal("quiero error de formato")
	}
}

func TestLoadCacheCorruptoDevuelveError(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	cache := &fakeCache{entries: map[string]store.Cache{
		store.CacheCSIRT: {Name: store.CacheCSIRT, UpdatedAt: now, Payload: []byte("{")},
	}}

	if _, err := New(Options{Cache: cache, Downloader: &fakeDownloader{}, Now: func() time.Time { return now }}).
		Load(context.Background(), nil); err == nil {
		t.Fatal("quiero error de caché corrupto")
	}
}

func TestLoadFixturesMarcaCVE(t *testing.T) {
	downloader := &fakeDownloader{get: func(page int) ([]byte, error) {
		t.Fatal("--fixtures no debe descargar")
		return nil, nil
	}}

	result, err := New(Options{
		Fixtures:    true,
		FixturePath: "../../demo/csirt-alerts.json",
		Downloader:  downloader,
	}).Load(context.Background(), []string{"CVE-2026-93546", "CVE-2026-109618"})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(downloader.calls) != 0 {
		t.Fatalf("peticiones = %d", len(downloader.calls))
	}
	ms := result.Marks["CVE-2026-93546"]
	if len(ms) != 1 {
		t.Fatalf("marcas CVE-2026-93546 = %#v", ms)
	}
	if ms[0].Code != "AVC26-00739" || ms[0].Country != "CL" || ms[0].Date != "2026-10-13" {
		t.Fatalf("marca = %+v", ms[0])
	}
	if len(result.Marks["CVE-2026-109618"]) != 1 {
		t.Fatalf("falta la marca de PHP: %#v", result.Marks)
	}
	if result.Source.Name != store.CacheCSIRT || !result.Source.UpdatedAt.Equal(time.Date(2026, 12, 1, 17, 42, 0, 0, time.UTC)) {
		t.Fatalf("fuente = %+v", result.Source)
	}
}

func TestLoadFixtureInexistenteDevuelveError(t *testing.T) {
	_, err := New(Options{Fixtures: true, FixturePath: "../../demo/no-existe.json"}).
		Load(context.Background(), nil)
	if err == nil {
		t.Fatal("quiero error si falta el fixture")
	}
}

func TestHTTPDownloaderLimiteDiezPorMinuto(t *testing.T) {
	downloader := newHTTPDownloader()
	perMinute := float64(downloader.limiter.Limit()) * 60
	if perMinute > 10.0001 {
		t.Fatalf("límite = %.4f por minuto, quiero <= 10", perMinute)
	}
	if downloader.limiter.Burst() > 10 {
		t.Fatalf("burst = %d", downloader.limiter.Burst())
	}
}

func TestHTTPDownloaderEnviaUserAgentSkad(t *testing.T) {
	var gotUA, gotAccept string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
		gotAccept = r.Header.Get("Accept")
		w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	downloader := &httpDownloader{client: srv.Client(), limiter: rate.NewLimiter(rate.Inf, 1)}
	if _, err := downloader.Get(context.Background(), srv.URL); err != nil {
		t.Fatalf("Get: %v", err)
	}
	if gotUA != "skad (demo)" {
		t.Fatalf("User-Agent = %q, quiero %q", gotUA, "skad (demo)")
	}
	if gotAccept != "application/json" {
		t.Fatalf("Accept = %q, quiero application/json", gotAccept)
	}
}

func TestEstadoFuenteEstructurado(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	fixture := alertDoc("AVC26-00001")
	t.Run("descarga vigente", func(t *testing.T) {
		result, err := New(Options{
			Downloader: &fakeDownloader{get: func(int) ([]byte, error) { return fixture, nil }},
			Cache:      &fakeCache{}, Now: func() time.Time { return now },
		}).Load(context.Background(), []string{"CVE-2026-00001"})
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if result.Estado != "vigente" || result.Source.State != "vigente" {
			t.Fatalf("estado = %q fuente = %+v", result.Estado, result.Source)
		}
	})
	t.Run("caché vigente", func(t *testing.T) {
		cache := &fakeCache{entries: map[string]store.Cache{
			store.CacheCSIRT: {Name: store.CacheCSIRT, UpdatedAt: now.Add(-time.Hour), Payload: fixture},
		}}
		result, err := New(Options{
			Downloader: &fakeDownloader{get: func(int) ([]byte, error) {
				t.Fatal("no debe descargar")
				return nil, nil
			}},
			Cache: cache, Now: func() time.Time { return now },
		}).Load(context.Background(), []string{"CVE-2026-00001"})
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if result.Estado != "vigente" || result.Source.State != "vigente" {
			t.Fatalf("estado = %q fuente = %+v", result.Estado, result.Source)
		}
	})
	t.Run("respaldo", func(t *testing.T) {
		cache := &fakeCache{entries: map[string]store.Cache{
			store.CacheCSIRT: {Name: store.CacheCSIRT, UpdatedAt: now.Add(-48 * time.Hour), Payload: fixture},
		}}
		result, err := New(Options{
			Downloader: &fakeDownloader{err: fmt.Errorf("sin red")},
			Cache:      cache, Now: func() time.Time { return now },
		}).Load(context.Background(), []string{"CVE-2026-00001"})
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if result.Estado != "respaldo" || result.Source.State != "respaldo" {
			t.Fatalf("estado = %q fuente = %+v", result.Estado, result.Source)
		}
	})
	t.Run("caida", func(t *testing.T) {
		result, err := New(Options{
			Downloader: &fakeDownloader{err: fmt.Errorf("sin red")},
			Cache:      &fakeCache{}, Now: func() time.Time { return now },
		}).Load(context.Background(), []string{"CVE-2026-00001"})
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if result.Estado != "caida" {
			t.Fatalf("estado = %q", result.Estado)
		}
	})
}
