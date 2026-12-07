package detect

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/fabian/api-noticias-y-cves/internal/store"
)

func readArchFixture(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile("testdata/arch-issues.json")
	if err != nil {
		t.Fatalf("leer fixture de Arch: %v", err)
	}
	return data
}

func TestParseArch(t *testing.T) {
	groups, err := ParseArch(readArchFixture(t))
	if err != nil {
		t.Fatalf("ParseArch: %v", err)
	}
	if len(groups) != 3 {
		t.Fatalf("grupos = %d, quiero 3", len(groups))
	}
	first := groups[0]
	if first.Name != "AVG-2026-1" || first.Severity != "High" {
		t.Errorf("grupo = %+v", first)
	}
	if first.Affected != "2.4.62-1" || first.Fixed != "2.4.63-1" {
		t.Errorf("versiones = %q/%q", first.Affected, first.Fixed)
	}
	if len(first.Packages) != 1 || first.Packages[0] != "apache" {
		t.Errorf("paquetes = %+v", first.Packages)
	}
	if len(first.Issues) != 1 || first.Issues[0] != "CVE-2026-1111" {
		t.Errorf("issues = %+v", first.Issues)
	}
	if groups[1].Fixed != "" {
		t.Errorf("fixed nulo = %q", groups[1].Fixed)
	}
	if _, err := ParseArch([]byte(`{"no":"es un arreglo"}`)); err == nil {
		t.Fatal("ParseArch aceptó un objeto")
	}
}

func TestVercmp(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.0", "1.0", 0},
		{"1.0", "1.1", -1},
		{"1.1", "1.0", 1},
		{"1.0.1", "1.0", 1},
		{"1.0", "1.0.1", -1},
		{"1:1.0", "2.0", 1},
		{"2.0", "1:1.0", -1},
		{"1.0-2", "1.0-1", 1},
		{"1.0-1", "1.0-2", -1},
		{"1.0", "1.0-1", 0},
		{"1.0a", "1.0b", -1},
		{"1.0rc1", "1.0rc2", -1},
		{"1.0~rc1", "1.0", -1},
		{"1.0", "1.0~rc1", 1},
		{"1.0~rc1", "1.0~rc2", -1},
		{"1.0.0", "1.0", 1},
		{"1.0-alpha", "1.0-beta", -1},
		{"1.0_1", "1.0.1", 0},
		{"1.0", "1.0", 0},
	}
	for _, tc := range cases {
		if got := Vercmp(tc.a, tc.b); got != tc.want {
			t.Errorf("Vercmp(%q, %q) = %d, quiero %d", tc.a, tc.b, got, tc.want)
		}
	}
}

type fakeArchFetcher struct {
	calls int
	data  []byte
	err   error
}

func (f *fakeArchFetcher) Fetch(context.Context) ([]byte, error) {
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	return f.data, nil
}

func TestArchCache(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	fixture := readArchFixture(t)

	cache := newMemCache()
	cache.entries["arch-asa:all"] = store.Cache{Name: "arch-asa:all", UpdatedAt: now.Add(-time.Hour), Payload: fixture}
	fetcher := &fakeArchFetcher{data: fixture}
	source := &ArchSource{Fetcher: fetcher, Cache: cache, Now: func() time.Time { return now }, TTL: 24 * time.Hour}

	result, err := source.Groups(context.Background())
	if err != nil {
		t.Fatalf("Groups con caché: %v", err)
	}
	if fetcher.calls != 0 {
		t.Fatalf("descargas = %d, quiero 0 con caché vigente", fetcher.calls)
	}
	if len(result.Groups) != 3 || !result.Cached {
		t.Fatalf("resultado = %+v", result)
	}

	stale := newMemCache()
	stale.entries["arch-asa:all"] = store.Cache{Name: "arch-asa:all", UpdatedAt: now.Add(-48 * time.Hour), Payload: fixture}
	source = &ArchSource{Fetcher: &fakeArchFetcher{err: errors.New("sin red")}, Cache: stale,
		Now: func() time.Time { return now }, TTL: 24 * time.Hour}
	result, err = source.Groups(context.Background())
	if err != nil {
		t.Fatalf("Groups con caché vencido: %v", err)
	}
	if len(result.Groups) != 3 || !result.Cached || !strings.Contains(result.Warning, "2026-12-04") {
		t.Fatalf("resultado = %+v", result)
	}

	source = &ArchSource{Fetcher: &fakeArchFetcher{err: errors.New("sin red")}, Cache: newMemCache(),
		Now: func() time.Time { return now }, TTL: 24 * time.Hour}
	if _, err := source.Groups(context.Background()); err == nil {
		t.Fatal("Groups sin red ni caché debía fallar")
	}
}

func TestArchHTTPClient(t *testing.T) {
	fixture := readArchFixture(t)
	var path string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		_, _ = w.Write(fixture)
	}))
	defer server.Close()

	data, err := (ArchHTTPClient{BaseURL: server.URL, Client: server.Client()}).Fetch(context.Background())
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if len(data) == 0 || path != "/issues/all.json" {
		t.Fatalf("data/path = %d/%q", len(data), path)
	}

	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusBadGateway)
	}))
	defer bad.Close()
	if _, err := (ArchHTTPClient{BaseURL: bad.URL, Client: bad.Client()}).Fetch(context.Background()); err == nil {
		t.Fatal("Fetch aceptó HTTP 502")
	}
}

func TestArchStore(t *testing.T) {
	groups, err := ParseArch(readArchFixture(t))
	if err != nil {
		t.Fatalf("ParseArch: %v", err)
	}
	vulns := ArchVulnerabilities(groups, map[string]string{"apache": "2.4.62-1"})
	if len(vulns) != 2 {
		t.Fatalf("vulnerabilidades = %d, quiero 2: %+v", len(vulns), vulns)
	}
	for _, vuln := range vulns {
		if vuln.SeveritySource != SourceArch {
			t.Errorf("fuente = %q", vuln.SeveritySource)
		}
	}

	store := StoreFromFindings([]SourceFindings{{
		Product:         "apache2",
		Target:          "host",
		Kind:            KindHost,
		UpdatedAt:       time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC),
		Vulnerabilities: vulns,
	}})
	cves, err := store.ByProducts(context.Background(), []string{"apache2"})
	if err != nil {
		t.Fatalf("ByProducts: %v", err)
	}
	if len(cves) != 2 {
		t.Fatalf("CVEs = %d", len(cves))
	}
	byID := make(map[string]string)
	for _, cve := range cves {
		byID[cve.CVEID] = cve.Severity
	}
	if byID["CVE-2026-1111"] != "ALTA" || byID["CVE-2026-2222"] != "MEDIA" {
		t.Fatalf("severidades = %+v", byID)
	}
	for _, cve := range cves {
		if cve.CVEID == "CVE-2026-1111" && cve.FixedVersion != "2.4.63-1" {
			t.Errorf("fixed = %q", cve.FixedVersion)
		}
		if cve.Source != SourceArch {
			t.Errorf("fuente = %q", cve.Source)
		}
	}
}
