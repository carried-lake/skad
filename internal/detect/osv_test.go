package detect

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/fabian/skad/internal/store"
)

func readOSVFixture(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile("testdata/osv-debian.json")
	if err != nil {
		t.Fatalf("leer fixture OSV: %v", err)
	}
	return data
}

func TestParseOSV(t *testing.T) {
	vulns, err := ParseOSV(readOSVFixture(t), "Debian:13", "apache2", "2.4.71-1~deb13u1")
	if err != nil {
		t.Fatalf("ParseOSV: %v", err)
	}
	if len(vulns) != 2 {
		t.Fatalf("vulnerabilidades = %d, quiero 2", len(vulns))
	}

	first := vulns[0]
	if first.CVEID != "CVE-2026-1111" {
		t.Errorf("CVEID = %q", first.CVEID)
	}
	if first.SourcePackage != "apache2" || first.InstalledVersion != "2.4.71-1~deb13u1" {
		t.Errorf("paquete/versión = %q/%q", first.SourcePackage, first.InstalledVersion)
	}
	if first.FixedVersion != "2.4.72-1~deb13u1" {
		t.Errorf("corrige = %q", first.FixedVersion)
	}
	if first.Severity != "HIGH" || first.SeverityBySource[SourceOSV] != "HIGH" {
		t.Errorf("severidad = %q por fuente = %+v", first.Severity, first.SeverityBySource)
	}
	if first.Summary != "Apache HTTP Server: request smuggling" {
		t.Errorf("details = %q", first.Summary)
	}
	if first.SeveritySource != SourceOSV || first.Status != "afecta" {
		t.Errorf("fuente/estado = %q/%q", first.SeveritySource, first.Status)
	}

	if got := vulns[1].FixedVersion; got != "" {
		t.Errorf("corrige sin fix = %q", got)
	}
	if vulns[1].Severity != "MEDIUM" {
		t.Errorf("severidad = %q", vulns[1].Severity)
	}
}

func TestParseOSVNoTruncaResumen(t *testing.T) {
	long := strings.Repeat("detalle completo ", 30) + "final-del-resumen"
	payload, err := json.Marshal(map[string]any{
		"vulns": []map[string]any{{
			"id":      "CVE-2026-9999",
			"details": long,
		}},
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	vulns, err := ParseOSV(payload, "Debian:13", "apache2", "2.4.71")
	if err != nil {
		t.Fatalf("ParseOSV: %v", err)
	}
	if len(vulns) != 1 {
		t.Fatalf("vulnerabilidades = %+v", vulns)
	}
	if strings.HasSuffix(vulns[0].Summary, "…") || !strings.Contains(vulns[0].Summary, "final-del-resumen") {
		t.Fatalf("resumen truncado: %q", vulns[0].Summary)
	}
}

func TestOSVClient(t *testing.T) {
	fixture := readOSVFixture(t)
	var method, path, packageName, ecosystem, version string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method, path = r.Method, r.URL.Path
		body, _ := io.ReadAll(r.Body)
		var payload struct {
			Package struct {
				Name      string `json:"name"`
				Ecosystem string `json:"ecosystem"`
			} `json:"package"`
			Version string `json:"version"`
		}
		_ = json.Unmarshal(body, &payload)
		packageName, ecosystem, version = payload.Package.Name, payload.Package.Ecosystem, payload.Version
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(fixture)
	}))
	defer server.Close()

	client := OSVClient{BaseURL: server.URL, Client: server.Client()}
	vulns, err := client.Query(context.Background(), "Debian:13", "apache2", "2.4.71-1~deb13u1")
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(vulns) != 2 {
		t.Fatalf("vulnerabilidades = %d", len(vulns))
	}
	if method != http.MethodPost || path != "/v1/query" {
		t.Errorf("request = %s %s", method, path)
	}
	if packageName != "apache2" || ecosystem != "Debian:13" || version != "2.4.71-1~deb13u1" {
		t.Errorf("body = %q %q %q", packageName, ecosystem, version)
	}

	errorServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer errorServer.Close()
	if _, err := (OSVClient{BaseURL: errorServer.URL, Client: errorServer.Client()}).
		Query(context.Background(), "Debian:13", "apache2", "1"); err == nil {
		t.Fatal("Query aceptó un HTTP 500")
	}

	badJSON := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("{roto"))
	}))
	defer badJSON.Close()
	if _, err := (OSVClient{BaseURL: badJSON.URL, Client: badJSON.Client()}).
		Query(context.Background(), "Debian:13", "apache2", "1"); err == nil {
		t.Fatal("Query aceptó JSON inválido")
	}
}

type fakeOSVQuerier struct {
	calls int
	vulns []Vulnerability
	err   error
}

func (f *fakeOSVQuerier) Query(context.Context, string, string, string) ([]Vulnerability, error) {
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	return f.vulns, nil
}

type memCache struct {
	entries map[string]store.Cache
}

func newMemCache() *memCache {
	return &memCache{entries: make(map[string]store.Cache)}
}

func (m *memCache) Cache(_ context.Context, name string) (*store.Cache, error) {
	entry, ok := m.entries[name]
	if !ok {
		return nil, store.ErrNotFound
	}
	copy := entry
	return &copy, nil
}

func (m *memCache) SaveCache(_ context.Context, entry store.Cache) error {
	m.entries[entry.Name] = entry
	return nil
}

func TestOSVCache(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	vulns := []Vulnerability{{CVEID: "CVE-2026-1111", SourcePackage: "apache2", Severity: "HIGH"}}
	payload, err := json.Marshal(vulns)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	cache := newMemCache()
	cache.entries["osv:Debian:13:apache2:2.4.71"] = store.Cache{
		Name: "osv:Debian:13:apache2:2.4.71", UpdatedAt: now.Add(-time.Hour), Payload: payload,
	}
	querier := &fakeOSVQuerier{vulns: vulns}
	source := &OSVSource{Querier: querier, Cache: cache, Now: func() time.Time { return now }, TTL: 24 * time.Hour}

	result, err := source.Fetch(context.Background(), "Debian:13", "apache2", "2.4.71")
	if err != nil {
		t.Fatalf("Fetch con caché vigente: %v", err)
	}
	if querier.calls != 0 {
		t.Fatalf("consultas = %d, quiero 0 con caché vigente", querier.calls)
	}
	if len(result.Vulnerabilities) != 1 || !result.Cached {
		t.Fatalf("resultado = %+v", result)
	}

	stale := newMemCache()
	stale.entries["osv:Debian:13:apache2:2.4.71"] = store.Cache{
		Name: "osv:Debian:13:apache2:2.4.71", UpdatedAt: now.Add(-48 * time.Hour), Payload: payload,
	}
	offline := &fakeOSVQuerier{err: errors.New("sin red")}
	source = &OSVSource{Querier: offline, Cache: stale, Now: func() time.Time { return now }, TTL: 24 * time.Hour}
	result, err = source.Fetch(context.Background(), "Debian:13", "apache2", "2.4.71")
	if err != nil {
		t.Fatalf("Fetch con caché vencido: %v", err)
	}
	if len(result.Vulnerabilities) != 1 || !result.Cached {
		t.Fatalf("resultado con caché vencido = %+v", result)
	}
	if !strings.Contains(result.Warning, "2026-12-04") {
		t.Fatalf("warning sin fecha: %q", result.Warning)
	}

	empty := newMemCache()
	source = &OSVSource{Querier: offline, Cache: empty, Now: func() time.Time { return now }, TTL: 24 * time.Hour}
	result, err = source.Fetch(context.Background(), "Debian:13", "apache2", "2.4.71")
	if err == nil {
		t.Fatal("Fetch sin red ni caché debía fallar")
	}
	if len(result.Vulnerabilities) != 0 {
		t.Fatalf("sin caché no debe inventar vulnerabilidades: %+v", result)
	}
}

func TestOSVRefrescaCacheConResumenTruncado(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	old := []Vulnerability{{CVEID: "CVE-2026-1111", SourcePackage: "apache2", Summary: "resumen cortado…"}}
	payload, _ := json.Marshal(old)
	cache := newMemCache()
	cache.entries["osv:Debian:13:apache2:2.4.71"] = store.Cache{
		Name: "osv:Debian:13:apache2:2.4.71", UpdatedAt: now.Add(-time.Hour), Payload: payload,
	}
	full := []Vulnerability{{CVEID: "CVE-2026-1111", SourcePackage: "apache2", Summary: "resumen completo"}}
	querier := &fakeOSVQuerier{vulns: full}
	source := &OSVSource{Querier: querier, Cache: cache, Now: func() time.Time { return now }, TTL: 24 * time.Hour}

	result, err := source.Fetch(context.Background(), "Debian:13", "apache2", "2.4.71")
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if querier.calls != 1 {
		t.Fatalf("consultas = %d, quiero 1 para regenerar el resumen truncado", querier.calls)
	}
	if len(result.Vulnerabilities) != 1 || result.Vulnerabilities[0].Summary != "resumen completo" {
		t.Fatalf("resultado = %+v", result)
	}
}

func TestOSVStore(t *testing.T) {
	vulns, err := ParseOSV(readOSVFixture(t), "Debian:13", "apache2", "2.4.71-1~deb13u1")
	if err != nil {
		t.Fatalf("ParseOSV: %v", err)
	}

	store := StoreFromFindings([]SourceFindings{{
		Product:         "apache2",
		Target:          "apache2",
		Kind:            KindHost,
		UpdatedAt:       time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC),
		Vulnerabilities: vulns,
	}})

	counts, err := store.Counts(context.Background())
	if err != nil {
		t.Fatalf("Counts: %v", err)
	}
	if counts["apache2"].Reviewed != 2 || counts["apache2"].Affecting != 2 {
		t.Fatalf("counts = %+v", counts["apache2"])
	}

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
		if cve.Source != "osv" {
			t.Errorf("fuente = %q", cve.Source)
		}
		if cve.CVEID == "CVE-2026-1111" && cve.FixedVersion != "2.4.72-1~deb13u1" {
			t.Errorf("fixed = %q", cve.FixedVersion)
		}
	}
	if store.Snapshot() != "2026-12-06" {
		t.Fatalf("snapshot = %q", store.Snapshot())
	}
}
