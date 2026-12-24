package enrich

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/fabian/skad/internal/catalog"
	"github.com/fabian/skad/internal/store"
	sqlitestore "github.com/fabian/skad/internal/store/sqlite"
)

type fakeCache struct {
	entries map[string]store.Cache
	saveErr error
}

func newFakeCache() *fakeCache {
	return &fakeCache{entries: make(map[string]store.Cache)}
}

func (f *fakeCache) SaveCache(_ context.Context, entry store.Cache) error {
	if f.saveErr != nil {
		return f.saveErr
	}
	f.entries[entry.Name] = entry
	return nil
}

func (f *fakeCache) Cache(_ context.Context, name string) (*store.Cache, error) {
	entry, ok := f.entries[name]
	if !ok {
		return nil, store.ErrNotFound
	}
	return &entry, nil
}

type fakeDownloader struct {
	payloads map[string][]byte
	fail     bool
	calls    map[string]int
}

func (f *fakeDownloader) Get(_ context.Context, url string) ([]byte, error) {
	if f.calls == nil {
		f.calls = make(map[string]int)
	}
	f.calls[url]++
	if f.fail {
		return nil, errors.New("sin red")
	}
	payload, ok := f.payloads[url]
	if !ok {
		return nil, errors.New("url desconocida: " + url)
	}
	return payload, nil
}

func fixtureEnricher(t *testing.T) *Enricher {
	t.Helper()
	return New(Options{
		Fixtures: true,
		KEVPath:  demoPath(t, "kev.json"),
		EPSSPath: demoPath(t, "epss.csv"),
	})
}

func TestLoadMarcaKEVYEPSSConFixtures(t *testing.T) {
	enricher := fixtureEnricher(t)

	result, err := enricher.Load(context.Background(), []string{
		"CVE-2024-38475", "cve-2021-42013", "CVE-1999-0001",
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	kev := result.Marks["CVE-2024-38475"]
	if !kev.KEV || kev.KEVDateAdded != "2025-05-01" {
		t.Fatalf("CVE-2024-38475 sin marca KEV: %+v", kev)
	}
	if kev.EPSS == nil || *kev.EPSS != 0.99957 {
		t.Fatalf("CVE-2024-38475 sin EPSS: %+v", kev)
	}

	outside := result.Marks["CVE-2021-42013"]
	if outside.KEV {
		t.Fatalf("CVE-2021-42013 no está en el fixture KEV: %+v", outside)
	}
	if outside.EPSS == nil || *outside.EPSS != 0.99964 {
		t.Fatalf("CVE-2021-42013 sin EPSS: %+v", outside)
	}

	if len(result.Sources) != 2 {
		t.Fatalf("fuentes = %+v", result.Sources)
	}
	if got := sourceDate(result, SourceKEV); got != "2026-12-03" {
		t.Fatalf("fecha KEV = %q", got)
	}
	if got := sourceDate(result, SourceEPSS); got != "2026-12-04" {
		t.Fatalf("fecha EPSS = %q", got)
	}
	if len(result.Warnings) != 0 {
		t.Fatalf("warnings = %v", result.Warnings)
	}
}

func sourceDate(result *Result, name string) string {
	for _, source := range result.Sources {
		if source.Name == name {
			return source.UpdatedAt.Format("2006-01-02")
		}
	}
	return ""
}

func newNetworkEnricher(cache CacheStore, downloader Downloader, now time.Time) *Enricher {
	return New(Options{
		Cache:      cache,
		Downloader: downloader,
		KEVURL:     "kev",
		EPSSURL:    "epss",
		Now:        func() time.Time { return now },
		MaxAge:     24 * time.Hour,
	})
}

func TestLoadListaVaciaNoMarcaNada(t *testing.T) {
	result, err := fixtureEnricher(t).Load(context.Background(), []string{})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(result.Marks) != 0 {
		t.Fatalf("una lista vacía no debe marcar CVEs: %+v", result.Marks)
	}
	if len(result.Sources) != 2 {
		t.Fatalf("las fuentes sí deben cargarse: %+v", result.Sources)
	}
}

func TestLoadUsaCacheYNoDescargaDosVecesAlDia(t *testing.T) {
	t0 := time.Date(2026, 12, 4, 8, 0, 0, 0, time.UTC)
	cache := newFakeCache()
	downloader := &fakeDownloader{payloads: map[string][]byte{
		"kev":  mustRead(t, demoPath(t, "kev.json")),
		"epss": mustRead(t, demoPath(t, "epss.csv")),
	}}

	first, err := newNetworkEnricher(cache, downloader, t0).Load(context.Background(), []string{"CVE-2024-38475"})
	if err != nil {
		t.Fatalf("primera carga: %v", err)
	}
	if got := sourceDate(first, SourceKEV); got != "2026-12-03" {
		t.Fatalf("fecha KEV = %q", got)
	}
	if downloader.calls["kev"] != 1 || downloader.calls["epss"] != 1 {
		t.Fatalf("descargas = %+v", downloader.calls)
	}

	second, err := newNetworkEnricher(cache, downloader, t0.Add(time.Hour)).Load(context.Background(), []string{"CVE-2024-38475"})
	if err != nil {
		t.Fatalf("segunda carga: %v", err)
	}
	if downloader.calls["kev"] != 1 || downloader.calls["epss"] != 1 {
		t.Fatalf("la caché fresca no debe descargar: %+v", downloader.calls)
	}
	if !second.Marks["CVE-2024-38475"].KEV {
		t.Fatalf("marca desde caché = %+v", second.Marks)
	}
}

func TestLoadCacheVencidaSeRefresca(t *testing.T) {
	t0 := time.Date(2026, 12, 4, 8, 0, 0, 0, time.UTC)
	cache := newFakeCache()
	downloader := &fakeDownloader{payloads: map[string][]byte{
		"kev":  mustRead(t, demoPath(t, "kev.json")),
		"epss": mustRead(t, demoPath(t, "epss.csv")),
	}}

	if _, err := newNetworkEnricher(cache, downloader, t0).Load(context.Background(), nil); err != nil {
		t.Fatalf("primera carga: %v", err)
	}
	if _, err := newNetworkEnricher(cache, downloader, t0.Add(25*time.Hour)).Load(context.Background(), nil); err != nil {
		t.Fatalf("carga vencida: %v", err)
	}
	if downloader.calls["kev"] != 2 || downloader.calls["epss"] != 2 {
		t.Fatalf("descargas = %+v", downloader.calls)
	}
	if got := cache.entries[SourceKEV].UpdatedAt; !got.Equal(t0.Add(25 * time.Hour)) {
		t.Fatalf("caché KEV actualizada en %v", got)
	}
}

func TestLoadSinRedUsaCacheYExponeFecha(t *testing.T) {
	t0 := time.Date(2026, 12, 4, 8, 0, 0, 0, time.UTC)
	cache := newFakeCache()
	downloader := &fakeDownloader{payloads: map[string][]byte{
		"kev":  mustRead(t, demoPath(t, "kev.json")),
		"epss": mustRead(t, demoPath(t, "epss.csv")),
	}}
	if _, err := newNetworkEnricher(cache, downloader, t0).Load(context.Background(), nil); err != nil {
		t.Fatalf("carga inicial: %v", err)
	}

	downloader.fail = true
	result, err := newNetworkEnricher(cache, downloader, t0.Add(25*time.Hour)).Load(context.Background(), []string{"CVE-2024-38475"})
	if err != nil {
		t.Fatalf("sin red debía usar la caché: %v", err)
	}
	if !result.Marks["CVE-2024-38475"].KEV {
		t.Fatalf("marca desde caché = %+v", result.Marks)
	}
	if got := sourceDate(result, SourceKEV); got != "2026-12-03" {
		t.Fatalf("fecha KEV = %q", got)
	}
	if len(result.Warnings) == 0 || !strings.Contains(strings.Join(result.Warnings, " "), "caché") {
		t.Fatalf("falta el aviso de caché: %v", result.Warnings)
	}
}

func TestLoadSinCacheSinRedDevuelveError(t *testing.T) {
	downloader := &fakeDownloader{fail: true}
	result, err := newNetworkEnricher(newFakeCache(), downloader, time.Now()).Load(context.Background(), []string{"CVE-2024-38475"})
	if err == nil {
		t.Fatal("esperaba error sin red y sin caché")
	}
	if !strings.Contains(err.Error(), SourceKEV) || !strings.Contains(err.Error(), SourceEPSS) {
		t.Fatalf("error = %v", err)
	}
	if len(result.Sources) != 2 {
		t.Fatalf("debe declarar las dos fuentes caídas: %+v", result.Sources)
	}
	if estadoFuente(result, SourceKEV) != "caida" || estadoFuente(result, SourceEPSS) != "caida" {
		t.Fatalf("fuentes = %+v", result.Sources)
	}
}

func TestLoadFormatoInesperadoDevuelveError(t *testing.T) {
	downloader := &fakeDownloader{payloads: map[string][]byte{
		"kev":  []byte(`{"vulnerabilities": "no es una lista"}`),
		"epss": mustRead(t, demoPath(t, "epss.csv")),
	}}
	result, err := newNetworkEnricher(newFakeCache(), downloader, time.Now()).Load(context.Background(), nil)
	if err == nil {
		t.Fatal("esperaba error de formato")
	}
	if !strings.Contains(err.Error(), "formato inesperado") {
		t.Fatalf("error = %v", err)
	}
	if len(result.Sources) != 2 || estadoFuente(result, SourceKEV) != "caida" || result.Sources[1].Name != SourceEPSS || estadoFuente(result, SourceEPSS) != "vigente" {
		t.Fatalf("fuentes = %+v", result.Sources)
	}
}

func TestLoadCacheSQLitePersiste(t *testing.T) {
	path := t.TempDir() + "/enrich.db"
	local, err := sqlitestore.Open(path)
	if err != nil {
		t.Fatalf("abrir sqlite: %v", err)
	}
	t.Cleanup(func() { local.Close() })

	t0 := time.Date(2026, 12, 4, 8, 0, 0, 0, time.UTC)
	downloader := &fakeDownloader{payloads: map[string][]byte{
		"kev":  mustRead(t, demoPath(t, "kev.json")),
		"epss": mustRead(t, demoPath(t, "epss.csv")),
	}}
	if _, err := newNetworkEnricher(local, downloader, t0).Load(context.Background(), nil); err != nil {
		t.Fatalf("primera carga: %v", err)
	}
	if _, err := local.Cache(context.Background(), store.CacheKEV); err != nil {
		t.Fatalf("caché KEV no persistida: %v", err)
	}

	downloader.fail = true
	result, err := newNetworkEnricher(local, downloader, t0.Add(25*time.Hour)).Load(context.Background(), nil)
	if err != nil {
		t.Fatalf("caché persistida no usada: %v", err)
	}
	if got := sourceDate(result, SourceEPSS); got != "2026-12-04" {
		t.Fatalf("fecha EPSS = %q", got)
	}
}

func TestApplyMarksCopiaAlCatalogo(t *testing.T) {
	epss := 0.5
	cves := []catalog.CVE{{CVEID: "CVE-2024-38475"}, {CVEID: "CVE-2021-42013"}}
	ApplyMarks(cves, map[string]Mark{
		"CVE-2024-38475": {KEV: true, KEVDateAdded: "2025-05-01", EPSS: &epss},
	})

	if !cves[0].KEV || cves[0].KEVDateAdded != "2025-05-01" {
		t.Fatalf("primera CVE = %+v", cves[0])
	}
	if cves[0].EPSS == nil || *cves[0].EPSS != 0.5 {
		t.Fatalf("primera CVE sin EPSS: %+v", cves[0])
	}
	if cves[1].KEV || cves[1].EPSS != nil {
		t.Fatalf("segunda CVE no debía marcarse: %+v", cves[1])
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("leer %s: %v", path, err)
	}
	return raw
}

func estadoFuente(result *Result, name string) string {
	for _, source := range result.Sources {
		if source.Name == name {
			return source.State
		}
	}
	return ""
}

func TestEstadoFuenteEstructurado(t *testing.T) {
	t0 := time.Date(2026, 12, 4, 8, 0, 0, 0, time.UTC)
	payloads := map[string][]byte{
		"kev":  mustRead(t, demoPath(t, "kev.json")),
		"epss": mustRead(t, demoPath(t, "epss.csv")),
	}
	t.Run("descarga vigente", func(t *testing.T) {
		result, err := newNetworkEnricher(newFakeCache(), &fakeDownloader{payloads: payloads}, t0).
			Load(context.Background(), []string{"CVE-2024-38475"})
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if estadoFuente(result, SourceKEV) != "vigente" || estadoFuente(result, SourceEPSS) != "vigente" {
			t.Fatalf("fuentes = %+v", result.Sources)
		}
	})
	t.Run("caché vigente", func(t *testing.T) {
		cache := newFakeCache()
		downloader := &fakeDownloader{payloads: payloads}
		if _, err := newNetworkEnricher(cache, downloader, t0).Load(context.Background(), nil); err != nil {
			t.Fatalf("primera: %v", err)
		}
		result, err := newNetworkEnricher(cache, downloader, t0.Add(time.Hour)).Load(context.Background(), nil)
		if err != nil {
			t.Fatalf("segunda: %v", err)
		}
		if estadoFuente(result, SourceKEV) != "vigente" || estadoFuente(result, SourceEPSS) != "vigente" {
			t.Fatalf("fuentes = %+v", result.Sources)
		}
	})
	t.Run("respaldo", func(t *testing.T) {
		cache := newFakeCache()
		downloader := &fakeDownloader{payloads: payloads}
		if _, err := newNetworkEnricher(cache, downloader, t0).Load(context.Background(), nil); err != nil {
			t.Fatalf("primera: %v", err)
		}
		downloader.fail = true
		result, err := newNetworkEnricher(cache, downloader, t0.Add(25*time.Hour)).Load(context.Background(), nil)
		if err != nil {
			t.Fatalf("respaldo: %v", err)
		}
		if estadoFuente(result, SourceKEV) != "respaldo" || estadoFuente(result, SourceEPSS) != "respaldo" {
			t.Fatalf("fuentes = %+v", result.Sources)
		}
	})
	t.Run("caida", func(t *testing.T) {
		result, err := newNetworkEnricher(newFakeCache(), &fakeDownloader{fail: true}, t0).
			Load(context.Background(), []string{"CVE-2024-38475"})
		if err == nil {
			t.Fatal("esperaba error sin red y sin caché")
		}
		if len(result.Sources) != 2 {
			t.Fatalf("fuentes = %+v", result.Sources)
		}
		if estadoFuente(result, SourceKEV) != "caida" || estadoFuente(result, SourceEPSS) != "caida" {
			t.Fatalf("fuentes = %+v", result.Sources)
		}
	})
}
