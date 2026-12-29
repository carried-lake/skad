package msrc

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fabian/skad/internal/store"
)

func TestMSRCFixtureParse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "msrc-fixtures.json")
	body := `{
	  "fetched_at": "2026-12-06T10:00:00Z",
	  "vulnerabilities": [
	    {"cveNumber": "CVE-2026-0001", "cveTitle": "Uno", "severity": "Critical", "baseScore": 9.8},
	    {"cveNumber": "CVE-2026-0002", "cveTitle": "Dos", "severity": "Important", "baseScore": 7.5}
	  ],
	  "affected_products": [
	    {"cveNumber": "CVE-2026-0001", "baseProductName": "Windows 11 Version 24H2", "architecture": "x64", "fixedBuildNumber": "26100.1742", "article": "5000001"},
	    {"cveNumber": "CVE-2026-0002", "baseProductName": "Windows 11 Version 24H2", "architecture": "ARM64", "fixedBuildNumber": "26100.1800", "article": "5000002"},
	    {"cveNumber": "CVE-2026-0002", "baseProductName": "Windows 10 Version 22H2", "architecture": "x64", "fixedBuildNumber": "19045.1000", "article": "5000003"}
	  ]
	}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("escribir fixture: %v", err)
	}

	fixture, err := LoadFixture(path)
	if err != nil {
		t.Fatalf("LoadFixture: %v", err)
	}
	dataset, err := fixture.Dataset("Windows 11 Version 24H2", "x64")
	if err != nil {
		t.Fatalf("Dataset: %v", err)
	}
	if len(dataset.Vulnerabilities) != 2 {
		t.Fatalf("vulnerabilidades = %+v", dataset.Vulnerabilities)
	}
	if len(dataset.Affected) != 1 || dataset.Affected[0].CVEID != "CVE-2026-0001" {
		t.Fatalf("afectados x64 = %+v", dataset.Affected)
	}
	if !dataset.FetchedAt.Equal(time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)) {
		t.Fatalf("fetched_at = %v", dataset.FetchedAt)
	}
}

func TestMSRCPaginacion(t *testing.T) {
	var server *httptest.Server
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "vulnerability") && r.URL.Query().Get("$skiptoken") == "":
			fmt.Fprintf(w, `{"value":[{"cveNumber":"CVE-2026-1","cveTitle":"uno"}],"@odata.nextLink":%q}`, server.URL+"/page2v")
		case r.URL.Path == "/page2v":
			fmt.Fprint(w, `{"value":[{"cveNumber":"CVE-2026-2","cveTitle":"dos"}]}`)
		case strings.Contains(r.URL.Path, "affectedProduct"):
			fmt.Fprint(w, `{"value":[{"cveNumber":"CVE-2026-1","baseProductName":"Windows 11 Version 24H2","architecture":"x64","fixedBuildNumber":"26100.1"}]}`)
		default:
			http.NotFound(w, r)
		}
	})
	server = httptest.NewServer(handler)
	defer server.Close()

	downloader := HTTPDownloader{BaseURL: server.URL}
	vulns, err := downloader.Vulnerabilities(context.Background())
	if err != nil {
		t.Fatalf("Vulnerabilities: %v", err)
	}
	if len(vulns) != 2 || vulns[1].CVEID != "CVE-2026-2" {
		t.Fatalf("vulnerabilidades = %+v", vulns)
	}
	affected, err := downloader.AffectedProducts(context.Background(), "Windows 11 Version 24H2", "x64")
	if err != nil {
		t.Fatalf("AffectedProducts: %v", err)
	}
	if len(affected) != 1 {
		t.Fatalf("afectados = %+v", affected)
	}
}

func TestMSRCSinSelect(t *testing.T) {
	recibioSelect := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Has("$select") {
			recibioSelect = true
			http.Error(w, "Service unavailable", http.StatusForbidden)
			return
		}
		fmt.Fprint(w, `{"value":[{"cveNumber":"CVE-2026-1","cveTitle":"uno","severity":"Critical","baseScore":9.8}]}`)
	}))
	defer server.Close()

	downloader := HTTPDownloader{BaseURL: server.URL}
	vulns, err := downloader.Vulnerabilities(context.Background())
	if err != nil {
		t.Fatalf("Vulnerabilities: %v", err)
	}
	if recibioSelect {
		t.Fatal("la consulta no debe enviar $select")
	}
	if len(vulns) != 1 || vulns[0].CVEID != "CVE-2026-1" {
		t.Fatalf("vulnerabilidades = %+v", vulns)
	}
}

func TestMSRCCamposFlexibles(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"value":[
			{"cveNumber":"CVE-2026-1","cveTitle":"uno","severity":"Important","baseScore":"7.5","exploited":"No"},
			{"cveNumber":"CVE-2026-2","cveTitle":"dos","baseScore":null,"exploited":"Yes"},
			{"cveNumber":"CVE-2026-3","cveTitle":"tres","baseScore":9.8,"exploited":true}
		]}`)
	}))
	defer server.Close()

	downloader := HTTPDownloader{BaseURL: server.URL}
	vulns, err := downloader.Vulnerabilities(context.Background())
	if err != nil {
		t.Fatalf("Vulnerabilities: %v", err)
	}
	if len(vulns) != 3 {
		t.Fatalf("vulnerabilidades = %+v", vulns)
	}
	if vulns[0].BaseScore != 7.5 || vulns[0].Exploited {
		t.Fatalf("vuln[0] = %+v", vulns[0])
	}
	if vulns[1].BaseScore != 0 || !vulns[1].Exploited {
		t.Fatalf("vuln[1] = %+v", vulns[1])
	}
	if vulns[2].BaseScore != 9.8 || !vulns[2].Exploited {
		t.Fatalf("vuln[2] = %+v", vulns[2])
	}
}

func TestMSRCJSONInvalido(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"value":`)
	}))
	defer server.Close()

	downloader := HTTPDownloader{BaseURL: server.URL}
	if _, err := downloader.Vulnerabilities(context.Background()); err == nil {
		t.Fatal("un JSON inválido debe devolver error")
	}
}

func TestMSRCHTTPNo200EsError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer server.Close()

	downloader := HTTPDownloader{BaseURL: server.URL}
	if _, err := downloader.AffectedProducts(context.Background(), "Windows 11 Version 24H2", "x64"); err == nil {
		t.Fatal("un HTTP 500 debe devolver error")
	}
}

func TestMSRCHTTP403HTML(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, "<html><title>Service unavailable</title></html>")
	}))
	defer server.Close()

	downloader := HTTPDownloader{BaseURL: server.URL}
	if _, err := downloader.Vulnerabilities(context.Background()); err == nil {
		t.Fatal("un HTTP 403 HTML debe devolver error")
	}
}

func TestWindowsBuildCompare(t *testing.T) {
	cases := []struct {
		installed string
		fixed     string
		want      int
	}{
		{"26100.100", "26100.200", -1},
		{"26100.200", "26100.200", 0},
		{"26100.300", "26100.200", 1},
		{"19045.3803", "19045.3803", 0},
		{"26200.8037", "10.0.26200.10248", -1},
		{"26200.10300", "10.0.26200.10248", 1},
	}
	for _, tc := range cases {
		got, err := CompareBuild(tc.installed, tc.fixed)
		if err != nil {
			t.Fatalf("CompareBuild(%q,%q): %v", tc.installed, tc.fixed, err)
		}
		if got != tc.want {
			t.Errorf("CompareBuild(%q,%q) = %d, quiero %d", tc.installed, tc.fixed, got, tc.want)
		}
	}
	if _, err := CompareBuild("26100", "no-numérico"); err == nil {
		t.Fatal("un build no numérico debe fallar")
	}
}

func TestWindowsBuildMultiplesFilasUsaMenor(t *testing.T) {
	dataset := Dataset{
		FetchedAt:       time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC),
		Vulnerabilities: []Vulnerability{{CVEID: "CVE-2026-1", Title: "uno", Severity: "Critical"}},
		Affected: []AffectedProduct{
			{CVEID: "CVE-2026-1", FixedBuildNumber: "26100.2000", Article: "5000002"},
			{CVEID: "CVE-2026-1", FixedBuildNumber: "26100.1800", Article: "5000001"},
		},
	}
	catalog, err := BuildCatalog(dataset, "26100.1700")
	if err != nil {
		t.Fatalf("BuildCatalog: %v", err)
	}
	cves, err := catalog.ByProducts(context.Background(), []string{"windows"})
	if err != nil {
		t.Fatalf("ByProducts: %v", err)
	}
	if len(cves) != 1 || !strings.Contains(cves[0].FixedVersion, "26100.1800") {
		t.Fatalf("fixed version = %+v", cves)
	}
}

func TestMSRCAffectedKBArticlesAnidados(t *testing.T) {
	dataset := Dataset{
		FetchedAt: time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC),
		Vulnerabilities: []Vulnerability{
			{CVEID: "CVE-2026-1", Title: "uno", Severity: "Important"},
		},
		Affected: []AffectedProduct{{
			CVEID:           "CVE-2026-1",
			BaseProductName: "Windows 11 Version 25H2",
			Architecture:    "x64",
			KBArticles: []KBArticle{{
				ArticleName:      "5135566",
				FixedBuildNumber: "10.0.26200.10248",
			}},
		}},
	}
	cat, err := BuildCatalog(dataset, "26200.8037")
	if err != nil {
		t.Fatalf("BuildCatalog: %v", err)
	}
	counts, err := cat.Counts(context.Background())
	if err != nil {
		t.Fatalf("Counts: %v", err)
	}
	count := counts[Product]
	if count.Reviewed != 1 || count.Affecting != 1 {
		t.Fatalf("counts = %+v, quiero 1 revisada y 1 afectada", count)
	}
	cves, err := cat.ByProducts(context.Background(), []string{Product})
	if err != nil {
		t.Fatalf("ByProducts: %v", err)
	}
	if len(cves) != 1 || !strings.Contains(cves[0].FixedVersion, "KB5135566") {
		t.Fatalf("cves = %+v", cves)
	}
}

func TestWindowsProductLine(t *testing.T) {
	cases := []struct {
		name      string
		version   string
		want      string
		wantError bool
	}{
		{"Windows 10 Pro", "22H2", "Windows 10 Version 22H2", false},
		{"Windows 11 Pro", "24H2", "Windows 11 Version 24H2", false},
		{"Windows Server 2022 Standard", "21H2", "Windows Server 2022", false},
		{"Windows Server 2025 Datacenter", "", "Windows Server 2025", false},
		{"Windows 11 Pro", "", "", true},
		{"Linux", "", "", true},
	}
	for _, tc := range cases {
		got, err := ProductLine(tc.name, tc.version)
		if tc.wantError {
			if err == nil {
				t.Errorf("ProductLine(%q,%q) debía fallar", tc.name, tc.version)
			}
			continue
		}
		if err != nil {
			t.Errorf("ProductLine(%q,%q): %v", tc.name, tc.version, err)
			continue
		}
		if got != tc.want {
			t.Errorf("ProductLine(%q,%q) = %q, quiero %q", tc.name, tc.version, got, tc.want)
		}
	}
}

type fakeCache struct {
	entries map[string]*store.Cache
	saved   map[string]time.Time
}

func (f *fakeCache) Cache(ctx context.Context, name string) (*store.Cache, error) {
	if entry, ok := f.entries[name]; ok {
		return entry, nil
	}
	return nil, store.ErrNotFound
}

func (f *fakeCache) SaveCache(ctx context.Context, entry store.Cache) error {
	if f.entries == nil {
		f.entries = make(map[string]*store.Cache)
	}
	copy := entry
	f.entries[entry.Name] = &copy
	return nil
}

type fakeDownloader struct {
	vulns    []Vulnerability
	affected []AffectedProduct
	err      error
	calls    int
}

func (f *fakeDownloader) Vulnerabilities(ctx context.Context) ([]Vulnerability, error) {
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	return f.vulns, nil
}

func (f *fakeDownloader) AffectedProducts(ctx context.Context, line, arch string) ([]AffectedProduct, error) {
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	return f.affected, nil
}

func gzipJSON(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var buf bytes.Buffer
	writer := gzip.NewWriter(&buf)
	if _, err := writer.Write(raw); err != nil {
		t.Fatalf("gzip: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func TestMSRCCacheTTL(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	cache := &fakeCache{entries: map[string]*store.Cache{
		metaCacheName: {Name: metaCacheName, UpdatedAt: now.Add(-time.Hour), Payload: gzipJSON(t, []Vulnerability{{CVEID: "CVE-2026-1"}})},
		affectedCacheName("Windows 11 Version 24H2", "x64"): {Name: affectedCacheName("Windows 11 Version 24H2", "x64"), UpdatedAt: now.Add(-time.Hour), Payload: gzipJSON(t, []AffectedProduct{{CVEID: "CVE-2026-1"}})},
	}}
	downloader := &fakeDownloader{err: errors.New("no debía descargar")}
	client := &Client{Downloader: downloader, Cache: cache, Now: func() time.Time { return now }}

	dataset, err := client.Fetch(context.Background(), "Windows 11 Version 24H2", "x64")
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if downloader.calls != 0 {
		t.Fatalf("descargas = %d, quiero 0 con caché vigente", downloader.calls)
	}
	if len(dataset.Vulnerabilities) != 1 || len(dataset.Affected) != 1 {
		t.Fatalf("dataset = %+v", dataset)
	}
}

func TestMSRCOfflineUsaCache(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	old := now.Add(-48 * time.Hour)
	cache := &fakeCache{entries: map[string]*store.Cache{
		metaCacheName: {Name: metaCacheName, UpdatedAt: old, Payload: gzipJSON(t, []Vulnerability{{CVEID: "CVE-2026-1"}})},
		affectedCacheName("Windows 11 Version 24H2", "x64"): {Name: affectedCacheName("Windows 11 Version 24H2", "x64"), UpdatedAt: old, Payload: gzipJSON(t, []AffectedProduct{{CVEID: "CVE-2026-1"}})},
	}}
	downloader := &fakeDownloader{err: errors.New("sin red")}
	client := &Client{Downloader: downloader, Cache: cache, Now: func() time.Time { return now }}

	dataset, err := client.Fetch(context.Background(), "Windows 11 Version 24H2", "x64")
	if err != nil {
		t.Fatalf("Fetch con caché vencido: %v", err)
	}
	if !dataset.FetchedAt.Equal(old) {
		t.Fatalf("fecha = %v, quiero %v", dataset.FetchedAt, old)
	}
}

func TestMSRCSinCacheFalla(t *testing.T) {
	downloader := &fakeDownloader{err: errors.New("sin red")}
	client := &Client{Downloader: downloader, Cache: &fakeCache{}}

	if _, err := client.Fetch(context.Background(), "Windows 11 Version 24H2", "x64"); err == nil {
		t.Fatal("sin caché ni red debe fallar")
	}
}

func TestMSRCCatalogCounts(t *testing.T) {
	dataset := Dataset{
		FetchedAt: time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC),
		Vulnerabilities: []Vulnerability{
			{CVEID: "CVE-2026-1", Title: "uno", Severity: "Critical"},
			{CVEID: "CVE-2026-2", Title: "dos", Severity: "Important"},
			{CVEID: "CVE-2026-3", Title: "tres", Severity: "Moderate"},
		},
		Affected: []AffectedProduct{
			{CVEID: "CVE-2026-1", FixedBuildNumber: "26100.2000", Article: "5000001"},
			{CVEID: "CVE-2026-2", FixedBuildNumber: "26100.1000", Article: "5000002"},
			{CVEID: "CVE-2026-3", FixedBuildNumber: "", Article: "office"},
		},
	}
	catalog, err := BuildCatalog(dataset, "26100.1500")
	if err != nil {
		t.Fatalf("BuildCatalog: %v", err)
	}
	counts, err := catalog.Counts(context.Background())
	if err != nil {
		t.Fatalf("Counts: %v", err)
	}
	if got := counts["windows"]; got.Reviewed != 2 || got.Affecting != 1 {
		t.Fatalf("counts = %+v", got)
	}
}

func TestMSRCCatalogByProducts(t *testing.T) {
	dataset := Dataset{
		FetchedAt:       time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC),
		Vulnerabilities: []Vulnerability{{CVEID: "CVE-2026-1", Title: "uno", Severity: "Critical"}},
		Affected:        []AffectedProduct{{CVEID: "CVE-2026-1", FixedBuildNumber: "26100.2000", Article: "5000001"}},
	}
	catalog, err := BuildCatalog(dataset, "26100.1500")
	if err != nil {
		t.Fatalf("BuildCatalog: %v", err)
	}
	cves, err := catalog.ByProducts(context.Background(), []string{"windows"})
	if err != nil {
		t.Fatalf("ByProducts: %v", err)
	}
	if len(cves) != 1 {
		t.Fatalf("cves = %+v", cves)
	}
	cve := cves[0]
	if cve.CVEID != "CVE-2026-1" || cve.Status != "afecta" || cve.Source != Source {
		t.Fatalf("cve = %+v", cve)
	}
	if cve.SeverityBySource["msrc"] != "Critical" {
		t.Fatalf("severidad por fuente = %+v", cve.SeverityBySource)
	}
	if !strings.Contains(cve.FixedVersion, "KB5000001") || !strings.Contains(cve.FixedVersion, "26100.2000") {
		t.Fatalf("fixed = %q", cve.FixedVersion)
	}
	other, err := catalog.ByProducts(context.Background(), []string{"apache2"})
	if err != nil {
		t.Fatalf("ByProducts otro: %v", err)
	}
	if len(other) != 0 {
		t.Fatalf("otro producto = %+v", other)
	}
}

func TestMSRCCatalogFuente(t *testing.T) {
	dataset := Dataset{
		FetchedAt:       time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC),
		Vulnerabilities: []Vulnerability{{CVEID: "CVE-2026-1", Title: "uno", Severity: "Critical"}},
		Affected:        []AffectedProduct{{CVEID: "CVE-2026-1", FixedBuildNumber: "26100.2000", Article: "5000001"}},
	}
	catalog, err := BuildCatalog(dataset, "26100.1500")
	if err != nil {
		t.Fatalf("BuildCatalog: %v", err)
	}
	if catalog.Snapshot() != "2026-12-06" {
		t.Fatalf("snapshot = %q", catalog.Snapshot())
	}
	cves, err := catalog.ByProducts(context.Background(), []string{"windows"})
	if err != nil {
		t.Fatalf("ByProducts: %v", err)
	}
	if len(cves) != 1 || cves[0].Source != Source {
		t.Fatalf("fuente = %+v", cves)
	}
}
