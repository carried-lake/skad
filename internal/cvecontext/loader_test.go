package cvecontext

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fabian/skad/internal/hackernews"
	"github.com/fabian/skad/internal/nvd"
	"github.com/fabian/skad/internal/store"
)

var fixedNow = time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

type fakeHN struct {
	mu       sync.Mutex
	calls    int
	stories  []hackernews.SearchStory
	err      error
	failFast bool
}

func (f *fakeHN) SearchStories(_ context.Context, _ string) ([]hackernews.SearchStory, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	return f.stories, nil
}

func (f *fakeHN) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

type fakeNVD struct {
	mu    sync.Mutex
	calls int
	cve   *nvd.CVE
	err   error
	delay time.Duration
}

func (f *fakeNVD) GetByID(_ context.Context, _ string) (*nvd.CVE, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	return f.cve, nil
}

func (f *fakeNVD) Delay() time.Duration { return f.delay }

func (f *fakeNVD) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

type fakeCache struct {
	mu      sync.Mutex
	entries map[string]store.Cache
}

func newFakeCache() *fakeCache {
	return &fakeCache{entries: map[string]store.Cache{}}
}

func (f *fakeCache) Cache(_ context.Context, name string) (*store.Cache, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	entry, ok := f.entries[name]
	if !ok {
		return nil, store.ErrNotFound
	}
	entry.Payload = append([]byte(nil), entry.Payload...)
	return &entry, nil
}

func (f *fakeCache) SaveCache(_ context.Context, entry store.Cache) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.entries[entry.Name] = entry
	return nil
}

func (f *fakeCache) get(name string) (store.Cache, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	entry, ok := f.entries[name]
	return entry, ok
}

func writeFixture(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "cve-context.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("escribir fixture: %v", err)
	}
	return path
}

const fixtureBody = `{
  "CVE-2026-93546": {
    "updated_at": "2026-12-02T10:00:00Z",
    "hn": [
      {"title": "Apache mod_dav_fs en CVE-2026-93546", "url": "https://example.com/hn", "domain": "example.com", "points": 128, "comments": 42, "date": "2026-12-02"}
    ],
    "nvd": [
      {"url": "https://httpd.apache.org/security/vulnerabilities_24.html", "source": "security@apache.org", "tags": ["Vendor Advisory"]}
    ]
  },
  "CVE-2026-94057": {"updated_at": "2026-12-02T10:00:00Z", "hn": [], "nvd": []}
}`

func TestFixturesCVEConocido(t *testing.T) {
	loader := New(Options{
		Fixtures:    true,
		FixturePath: writeFixture(t, fixtureBody),
		Now:         func() time.Time { return fixedNow },
	})

	hn, err := loader.LoadHN(context.Background(), "cve-2026-93546")
	if err != nil {
		t.Fatalf("LoadHN: %v", err)
	}
	if len(hn.Mentions) != 1 || hn.Mentions[0].Points != 128 {
		t.Fatalf("menciones = %+v", hn.Mentions)
	}
	if !hn.UpdatedAt.Equal(time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)) {
		t.Fatalf("fecha = %v", hn.UpdatedAt)
	}

	refs, err := loader.LoadNVD(context.Background(), "CVE-2026-93546")
	if err != nil {
		t.Fatalf("LoadNVD: %v", err)
	}
	if len(refs.References) != 1 || refs.References[0].Source != "security@apache.org" {
		t.Fatalf("referencias = %+v", refs.References)
	}
}

func TestFixturesCVESinEntrada(t *testing.T) {
	loader := New(Options{
		Fixtures:    true,
		FixturePath: writeFixture(t, fixtureBody),
		Now:         func() time.Time { return fixedNow },
	})

	hn, err := loader.LoadHN(context.Background(), "CVE-0000-0000")
	if err != nil {
		t.Fatalf("LoadHN sin entrada: %v", err)
	}
	if len(hn.Mentions) != 0 {
		t.Fatalf("menciones = %+v, quiero vacío", hn.Mentions)
	}

	refs, err := loader.LoadNVD(context.Background(), "CVE-0000-0000")
	if err != nil {
		t.Fatalf("LoadNVD sin entrada: %v", err)
	}
	if len(refs.References) != 0 {
		t.Fatalf("referencias = %+v, quiero vacío", refs.References)
	}
}

func TestLoadHNCacheVigenteNoConsultaRed(t *testing.T) {
	cache := newFakeCache()
	payload, _ := json.Marshal(HNResult{
		Mentions:  []Mention{{Title: "guardada", Points: 10}},
		UpdatedAt: fixedNow.Add(-time.Hour),
	})
	cache.entries["hn:CVE-2026-1234"] = store.Cache{
		Name: "hn:CVE-2026-1234", UpdatedAt: fixedNow.Add(-time.Hour), Payload: payload,
	}
	client := &fakeHN{err: errors.New("no debe consultar")}
	loader := New(Options{
		HN: client, Cache: cache, Now: func() time.Time { return fixedNow },
	})

	got, err := loader.LoadHN(context.Background(), "CVE-2026-1234")
	if err != nil {
		t.Fatalf("LoadHN: %v", err)
	}
	if client.callCount() != 0 {
		t.Fatalf("consultas = %d, quiero 0", client.callCount())
	}
	if len(got.Mentions) != 1 || got.Mentions[0].Title != "guardada" {
		t.Fatalf("menciones = %+v", got.Mentions)
	}
}

func TestLoadNVDCacheIndependiente(t *testing.T) {
	cache := newFakeCache()
	payload, _ := json.Marshal(NVDResult{
		References:          []Reference{{URL: "https://example.com/ref", Source: "vendor", Tags: []string{"Patch"}}},
		UpdatedAt:           fixedNow.Add(-time.Hour),
		Status:              Vigente,
		VendorAdvisoryKnown: true,
	})
	cache.entries["nvd:CVE-2026-1234"] = store.Cache{
		Name: "nvd:CVE-2026-1234", UpdatedAt: fixedNow.Add(-time.Hour), Payload: payload,
	}
	hnClient := &fakeHN{err: errors.New("HN caído")}
	nvdClient := &fakeNVD{err: errors.New("no debe consultar")}
	loader := New(Options{
		HN: hnClient, NVD: nvdClient, Cache: cache, Now: func() time.Time { return fixedNow },
	})

	if _, err := loader.LoadHN(context.Background(), "CVE-2026-1234"); err == nil {
		t.Fatal("LoadHN debía fallar sin caché")
	}

	got, err := loader.LoadNVD(context.Background(), "CVE-2026-1234")
	if err != nil {
		t.Fatalf("LoadNVD: %v", err)
	}
	if nvdClient.callCount() != 0 {
		t.Fatalf("consultas NVD = %d, quiero 0 (caché vigente)", nvdClient.callCount())
	}
	if len(got.References) != 1 {
		t.Fatalf("referencias = %+v", got.References)
	}
}

func TestLoadHNUsaCacheVencidaSiFalla(t *testing.T) {
	cache := newFakeCache()
	expired := fixedNow.Add(-48 * time.Hour)
	payload, _ := json.Marshal(HNResult{
		Mentions:  []Mention{{Title: "antigua"}},
		UpdatedAt: expired,
	})
	cache.entries["hn:CVE-2026-1234"] = store.Cache{
		Name: "hn:CVE-2026-1234", UpdatedAt: expired, Payload: payload,
	}
	loader := New(Options{
		HN: &fakeHN{err: errors.New("sin red")}, Cache: cache,
		Now: func() time.Time { return fixedNow },
	})

	got, err := loader.LoadHN(context.Background(), "CVE-2026-1234")
	if err != nil {
		t.Fatalf("LoadHN debía degradar: %v", err)
	}
	if len(got.Mentions) != 1 || got.Mentions[0].Title != "antigua" {
		t.Fatalf("menciones = %+v", got.Mentions)
	}
	if !strings.Contains(got.Warning, "caché") || !strings.Contains(got.Warning, "2026-12-05") {
		t.Fatalf("aviso = %q, quiero caché y fecha", got.Warning)
	}
}

func TestLoadHNSinCacheFalla(t *testing.T) {
	loader := New(Options{
		HN: &fakeHN{err: errors.New("sin red")}, Cache: newFakeCache(),
		Now: func() time.Time { return fixedNow },
	})

	if _, err := loader.LoadHN(context.Background(), "CVE-2026-1234"); err == nil {
		t.Fatal("LoadHN debía devolver error sin caché")
	}
}

func TestNormalizaMenciones(t *testing.T) {
	client := &fakeHN{stories: []hackernews.SearchStory{
		{Title: "diez", Points: 10, Date: "2026-03-01", URL: "https://a"},
		{Title: "", Points: 999, Date: "2026-03-01", URL: "https://b"},
		{Title: "cincuenta nuevo", Points: 50, Date: "2026-02-01", URL: "https://c"},
		{Title: "cincuenta viejo", Points: 50, Date: "2026-01-01", URL: "https://d"},
		{Title: "cinco", Points: 5, Date: "2026-04-01", URL: "https://e"},
	}}
	loader := New(Options{HN: client, Cache: newFakeCache(), Now: func() time.Time { return fixedNow }})

	got, err := loader.LoadHN(context.Background(), "CVE-2026-1234")
	if err != nil {
		t.Fatalf("LoadHN: %v", err)
	}
	if len(got.Mentions) != 3 {
		t.Fatalf("menciones = %d, quiero 3", len(got.Mentions))
	}
	want := []string{"cincuenta nuevo", "cincuenta viejo", "diez"}
	for i, title := range want {
		if got.Mentions[i].Title != title {
			t.Fatalf("orden = %+v, quiero %v", got.Mentions, want)
		}
	}
}

func TestOrdenaReferencias(t *testing.T) {
	client := &fakeNVD{cve: &nvd.CVE{ID: "CVE-2026-1234", References: []nvd.Reference{
		{URL: "https://example.com/vendor", Source: "vendor@example.com", Tags: []string{"Vendor Advisory"}},
		{URL: "https://example.com/prensa", Source: "zmedia@example.com", Tags: []string{"Press/Media"}},
		{URL: "ftp://example.com/invalida", Source: "invalida@example.com"},
		{URL: "https://example.com/terceros", Source: "apress@example.com", Tags: []string{"Third Party Advisory"}},
		{URL: "https://example.com/lista", Source: "lista@example.com", Tags: []string{"Mailing List"}},
	}}}
	loader := New(Options{NVD: client, Cache: newFakeCache(), Now: func() time.Time { return fixedNow }})

	got, err := loader.LoadNVD(context.Background(), "CVE-2026-1234")
	if err != nil {
		t.Fatalf("LoadNVD: %v", err)
	}
	if len(got.References) != 3 {
		t.Fatalf("referencias = %d, quiero 3", len(got.References))
	}
	want := []string{
		"https://example.com/terceros",
		"https://example.com/prensa",
		"https://example.com/vendor",
	}
	for i, url := range want {
		if got.References[i].URL != url {
			t.Fatalf("orden = %+v, quiero %v", got.References, want)
		}
	}
}

func TestReferenceSourceResuelveUUID(t *testing.T) {
	cases := []struct {
		source, url, want string
	}{
		{"af854a3a-2127-422b-91ae-364da2661108", "https://github.com/foo/bar", "CVE Program"},
		{"134c704f-9b21-4f2e-91b3-4a467353bcc0", "https://sshhole.com", "CISA-ADP"},
		{"11111111-2222-3333-4444-555555555555", "https://www.example.com/a", "example.com"},
		{"security@apache.org", "https://httpd.apache.org/x", "security@apache.org"},
	}
	for _, tc := range cases {
		if got := ReferenceSource(tc.source, tc.url); got != tc.want {
			t.Fatalf("ReferenceSource(%q) = %q, quiero %q", tc.source, got, tc.want)
		}
	}
}

func TestCacheCorruptaSeIgnora(t *testing.T) {
	cache := newFakeCache()
	cache.entries["hn:CVE-2026-1234"] = store.Cache{
		Name: "hn:CVE-2026-1234", UpdatedAt: fixedNow.Add(-time.Hour), Payload: []byte("no-json"),
	}
	client := &fakeHN{stories: []hackernews.SearchStory{
		{Title: "nueva", Points: 1, Date: "2026-12-06", URL: "https://example.com/nueva"},
	}}
	loader := New(Options{HN: client, Cache: cache, Now: func() time.Time { return fixedNow }})

	got, err := loader.LoadHN(context.Background(), "CVE-2026-1234")
	if err != nil {
		t.Fatalf("LoadHN: %v", err)
	}
	if client.callCount() != 1 {
		t.Fatalf("consultas = %d, quiero 1", client.callCount())
	}
	if len(got.Mentions) != 1 || got.Mentions[0].Title != "nueva" {
		t.Fatalf("menciones = %+v", got.Mentions)
	}
	entry, ok := cache.get("hn:CVE-2026-1234")
	if !ok {
		t.Fatal("no se guardó la caché nueva")
	}
	var stored HNResult
	if err := json.Unmarshal(entry.Payload, &stored); err != nil {
		t.Fatalf("caché guardada corrupta: %v", err)
	}
}

func TestVendorAdvisoryFueraDePrimerasTres(t *testing.T) {
	client := &fakeNVD{cve: &nvd.CVE{ID: "CVE-2026-1234", References: []nvd.Reference{
		{URL: "https://example.com/prensa", Source: "zmedia@example.com", Tags: []string{"Press/Media"}},
		{URL: "https://example.com/terceros", Source: "apress@example.com", Tags: []string{"Third Party Advisory"}},
		{URL: "https://example.com/exploit", Source: "b@example.com", Tags: []string{"Exploit"}},
		{URL: "https://vendor.example/advisory", Source: "vendor@example.com", Tags: []string{"Vendor Advisory"}},
	}}}
	loader := New(Options{NVD: client, Cache: newFakeCache(), Now: func() time.Time { return fixedNow }})

	got, err := loader.LoadNVD(context.Background(), "CVE-2026-1234")
	if err != nil {
		t.Fatalf("LoadNVD: %v", err)
	}
	if len(got.References) != 3 {
		t.Fatalf("referencias = %d, quiero 3", len(got.References))
	}
	if !got.VendorAdvisoryKnown || !got.VendorAdvisory {
		t.Fatalf("Vendor Advisory fuera del tope no detectado: %+v", got)
	}
	if got.VendorAdvisoryURL != "https://vendor.example/advisory" {
		t.Fatalf("URL proveedor = %q", got.VendorAdvisoryURL)
	}
}

func TestVendorAdvisoryURLDeterministaAnteOrden(t *testing.T) {
	refA := nvd.Reference{URL: "https://vendor.example/a", Source: "vendor@example.com", Tags: []string{"Vendor Advisory"}}
	refB := nvd.Reference{URL: "https://vendor.example/b", Source: "vendor@example.com", Tags: []string{"Vendor Advisory"}}
	for _, refs := range [][]nvd.Reference{{refA, refB}, {refB, refA}} {
		client := &fakeNVD{cve: &nvd.CVE{ID: "CVE-2026-1234", References: refs}}
		loader := New(Options{NVD: client, Cache: newFakeCache(), Now: func() time.Time { return fixedNow }})

		got, err := loader.LoadNVD(context.Background(), "CVE-2026-1234")
		if err != nil {
			t.Fatalf("LoadNVD: %v", err)
		}
		if !got.VendorAdvisory || got.VendorAdvisoryURL != "https://vendor.example/a" {
			t.Fatalf("URL proveedor = %q, quiero determinista y primera ordenada", got.VendorAdvisoryURL)
		}
	}
}

func TestEstadoFuenteEstructurado(t *testing.T) {
	t.Run("hn descarga vigente", func(t *testing.T) {
		client := &fakeHN{stories: []hackernews.SearchStory{{Title: "nueva", Points: 1}}}
		loader := New(Options{HN: client, Cache: newFakeCache(), Now: func() time.Time { return fixedNow }})
		got, err := loader.LoadHN(context.Background(), "CVE-2026-1234")
		if err != nil {
			t.Fatalf("LoadHN: %v", err)
		}
		if got.Status != Vigente {
			t.Fatalf("estado = %q, quiero vigente", got.Status)
		}
	})
	t.Run("hn caché vigente", func(t *testing.T) {
		cache := newFakeCache()
		payload, _ := json.Marshal(HNResult{
			Mentions:  []Mention{{Title: "guardada"}},
			UpdatedAt: fixedNow.Add(-time.Hour),
		})
		cache.entries["hn:CVE-2026-1234"] = store.Cache{
			Name: "hn:CVE-2026-1234", UpdatedAt: fixedNow.Add(-time.Hour), Payload: payload,
		}
		loader := New(Options{HN: &fakeHN{}, Cache: cache, Now: func() time.Time { return fixedNow }})
		got, err := loader.LoadHN(context.Background(), "CVE-2026-1234")
		if err != nil {
			t.Fatalf("LoadHN: %v", err)
		}
		if got.Status != Vigente {
			t.Fatalf("estado = %q, quiero vigente", got.Status)
		}
	})
	t.Run("hn respaldo", func(t *testing.T) {
		cache := newFakeCache()
		expired := fixedNow.Add(-48 * time.Hour)
		payload, _ := json.Marshal(HNResult{
			Mentions:  []Mention{{Title: "antigua"}},
			UpdatedAt: expired,
		})
		cache.entries["hn:CVE-2026-1234"] = store.Cache{
			Name: "hn:CVE-2026-1234", UpdatedAt: expired, Payload: payload,
		}
		loader := New(Options{
			HN: &fakeHN{err: errors.New("sin red")}, Cache: cache,
			Now: func() time.Time { return fixedNow },
		})
		got, err := loader.LoadHN(context.Background(), "CVE-2026-1234")
		if err != nil {
			t.Fatalf("LoadHN: %v", err)
		}
		if got.Status != Respaldo {
			t.Fatalf("estado = %q, quiero respaldo", got.Status)
		}
	})
	t.Run("nvd descarga vigente", func(t *testing.T) {
		client := &fakeNVD{cve: &nvd.CVE{ID: "CVE-2026-1234"}}
		loader := New(Options{NVD: client, Cache: newFakeCache(), Now: func() time.Time { return fixedNow }})
		got, err := loader.LoadNVD(context.Background(), "CVE-2026-1234")
		if err != nil {
			t.Fatalf("LoadNVD: %v", err)
		}
		if got.Status != Vigente || !got.VendorAdvisoryKnown {
			t.Fatalf("resultado = %+v", got)
		}
	})
	t.Run("nvd caché vieja sin vendor se refresca", func(t *testing.T) {
		cache := newFakeCache()
		payload, _ := json.Marshal(NVDResult{
			References: []Reference{{URL: "https://example.com/a", Source: "vendor", Tags: []string{"Patch"}}},
			UpdatedAt:  fixedNow.Add(-time.Hour),
		})
		cache.entries["nvd:CVE-2026-1234"] = store.Cache{
			Name: "nvd:CVE-2026-1234", UpdatedAt: fixedNow.Add(-time.Hour), Payload: payload,
		}
		client := &fakeNVD{cve: &nvd.CVE{ID: "CVE-2026-1234", References: []nvd.Reference{
			{URL: "https://vendor.example/advisory", Source: "vendor@example.com", Tags: []string{"Vendor Advisory"}},
		}}}
		loader := New(Options{NVD: client, Cache: cache, Now: func() time.Time { return fixedNow }})
		got, err := loader.LoadNVD(context.Background(), "CVE-2026-1234")
		if err != nil {
			t.Fatalf("LoadNVD: %v", err)
		}
		if client.callCount() != 1 || !got.VendorAdvisoryKnown || !got.VendorAdvisory {
			t.Fatalf("caché vieja usada sin refrescar: calls=%d result=%+v", client.callCount(), got)
		}
	})
}
