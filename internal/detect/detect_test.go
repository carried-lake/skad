package detect

import (
	"context"
	"testing"
	"time"
)

type call struct {
	name string
	args []string
}

type fakeRunner struct {
	calls []call
	run   func(name string, args []string) ([]byte, error)
}

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, call{name: name, args: append([]string{}, args...)})
	return f.run(name, args)
}

func sourceReport() Report {
	return Report{
		Kind:         KindHost,
		DatabaseDate: time.Date(2026, 12, 4, 7, 8, 9, 0, time.UTC),
		Vulnerabilities: []Vulnerability{
			{
				CVEID: "CVE-2026-1111", Package: "apache2-bin", SourcePackage: "apache2",
				InstalledVersion: "2.4.71-1~deb13u1", FixedVersion: "2.4.72-1~deb13u1",
				Status: "afecta", Severity: "HIGH", SeveritySource: SourceOSV,
				SeverityBySource: SeverityBySource{SourceOSV: "HIGH"},
				Summary:          "Apache HTTP Server: request smuggling",
			},
			{
				CVEID: "CVE-2026-2222", Package: "cups", SourcePackage: "cups",
				Status: "afecta", Severity: "MEDIUM", SeveritySource: SourceOSV,
				SeverityBySource: SeverityBySource{SourceOSV: "MEDIUM"},
				Summary:          "CUPS issue",
			},
			{
				CVEID: "CVE-2026-3333", Package: "gosu", SourcePackage: "gosu",
				Status: "afecta", Severity: "LOW", SeveritySource: SourceOSV,
				SeverityBySource: SeverityBySource{SourceOSV: "LOW"},
				Summary:          "gosu issue",
			},
		},
	}
}

func TestStoreResuelveYCuenta(t *testing.T) {
	store := NewStore([]Report{sourceReport()}, func(_ Report, v Vulnerability) string {
		return v.SourcePackage
	})

	counts, err := store.Counts(context.Background())
	if err != nil {
		t.Fatalf("Counts: %v", err)
	}
	for product, want := range map[string]int{"apache2": 1, "cups": 1, "gosu": 1} {
		if counts[product].Reviewed != want || counts[product].Affecting != want {
			t.Errorf("counts[%s] = %+v", product, counts[product])
		}
	}

	cves, err := store.ByProducts(context.Background(), []string{"apache2"})
	if err != nil {
		t.Fatalf("ByProducts: %v", err)
	}
	if len(cves) != 1 {
		t.Fatalf("CVEs = %d, quiero 1", len(cves))
	}
	if cves[0].Severity != "ALTA" || cves[0].Status != "afecta" || cves[0].Source != "osv" {
		t.Errorf("CVE = %+v", cves[0])
	}
	if cves[0].FixedVersion != "2.4.72-1~deb13u1" {
		t.Errorf("versión que corrige = %q", cves[0].FixedVersion)
	}
	if cves[0].SeverityBySource[SourceOSV] == "" {
		t.Errorf("severidad por fuente = %+v", cves[0].SeverityBySource)
	}
}

func TestStoreResolverDeContenedor(t *testing.T) {
	store := NewStore([]Report{sourceReport()}, func(Report, Vulnerability) string { return "mysql" })

	cves, err := store.ByProducts(context.Background(), []string{"mysql"})
	if err != nil {
		t.Fatalf("ByProducts: %v", err)
	}
	if len(cves) != 3 {
		t.Fatalf("CVEs = %d, quiero 3", len(cves))
	}
	counts, err := store.Counts(context.Background())
	if err != nil {
		t.Fatalf("Counts: %v", err)
	}
	if counts["mysql"].Affecting != 3 {
		t.Fatalf("counts mysql = %+v", counts["mysql"])
	}
}

func TestStoreCoverYMuestraCero(t *testing.T) {
	store := NewStore(nil, nil)
	store.Cover("mysql", "apache2")
	counts, err := store.Counts(context.Background())
	if err != nil {
		t.Fatalf("Counts: %v", err)
	}
	if got := counts["mysql"]; got.Reviewed != 0 || got.Affecting != 0 {
		t.Fatalf("counts mysql = %+v", got)
	}
}

func TestStoreProductsIncluyeEscaneadosYCubiertos(t *testing.T) {
	store := NewStore([]Report{sourceReport()}, func(_ Report, v Vulnerability) string {
		return v.SourcePackage
	})
	store.Cover("php")

	products, err := store.Products(context.Background())
	if err != nil {
		t.Fatalf("Products: %v", err)
	}
	want := map[string]bool{"apache2": true, "cups": true, "gosu": true, "php": true}
	if len(products) != len(want) {
		t.Fatalf("Products = %v", products)
	}
	for _, product := range products {
		if !want[product] {
			t.Fatalf("producto inesperado %q en %v", product, products)
		}
	}
}

func TestStoreSnapshotUsaFechaDeBase(t *testing.T) {
	date := time.Date(2026, 12, 4, 7, 8, 9, 0, time.UTC)
	store := NewStore([]Report{{Kind: KindHost, DatabaseDate: date}}, nil)
	if got := store.Snapshot(); got != "2026-12-04" {
		t.Fatalf("Snapshot = %q", got)
	}
}

func TestStoreDeduplicaCVEYConservaLaMejorVersion(t *testing.T) {
	report := Report{Kind: KindHost, Vulnerabilities: []Vulnerability{
		{CVEID: "CVE-2026-1111", Package: "liba", SourcePackage: "apache2", Severity: "HIGH"},
		{CVEID: "CVE-2026-1111", Package: "libb", SourcePackage: "apache2", Severity: "CRITICAL", FixedVersion: "1.2.3"},
	}}
	store := NewStore([]Report{report}, func(_ Report, v Vulnerability) string {
		return v.SourcePackage
	})

	cves, err := store.ByProducts(context.Background(), []string{"apache2"})
	if err != nil {
		t.Fatalf("ByProducts: %v", err)
	}
	if len(cves) != 1 {
		t.Fatalf("CVEs = %d, quiero 1", len(cves))
	}
	if cves[0].Severity != "CRÍTICA" || cves[0].FixedVersion != "1.2.3" {
		t.Fatalf("CVE = %+v", cves[0])
	}
}
