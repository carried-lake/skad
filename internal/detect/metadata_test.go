package detect

import (
	"context"
	"testing"

	"github.com/fabian/api-noticias-y-cves/internal/cvesources"
)

func fixtureChain(t *testing.T) *cvesources.Chain {
	t.Helper()
	set, err := cvesources.LoadFixtureSet("../../demo/circl-fixtures.json", "../../demo/euvd-fixtures.json")
	if err != nil {
		t.Fatalf("LoadFixtureSet: %v", err)
	}
	chain, err := cvesources.Build(cvesources.Config{
		Fixtures: set,
		Order:    []string{cvesources.SourceCIRCL, cvesources.SourceEUVD},
	})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	return chain
}

func osvStore() *Store {
	return StoreFromFindings([]SourceFindings{
		{
			Product: "exim4",
			Target:  "exim4.service",
			Kind:    KindHost,
			Vulnerabilities: []Vulnerability{
				{
					CVEID: "CVE-2026-94057", Severity: "HIGH",
					SeverityBySource: SeverityBySource{"osv": "HIGH"},
					Summary:          "detectada por OSV",
				},
			},
		},
	})
}

func TestInventoryFixturesSinRed(t *testing.T) {
	chain := fixtureChain(t)
	for _, source := range chain.Sources() {
		if _, ok := source.(*cvesources.FixtureSource); !ok {
			t.Fatalf("fuente de red en modo fixtures: %T", source)
		}
	}

	store := osvStore()
	records, statuses, warnings := chain.ResolveMany(context.Background(), []string{"CVE-2026-94057"}, 1)
	if len(records) != 1 || len(warnings) != 0 {
		t.Fatalf("records=%d warnings=%v", len(records), warnings)
	}
	if len(statuses) == 0 || statuses[0].Name != cvesources.SourceCIRCL {
		t.Fatalf("statuses = %+v", statuses)
	}

	store.ApplyMetadata(records)
	cves, err := store.ByProducts(context.Background(), []string{"exim4"})
	if err != nil || len(cves) != 1 {
		t.Fatalf("ByProducts = %d, %v", len(cves), err)
	}
	if cves[0].CVSSScore == nil {
		t.Fatal("sin CVSS de fixtures")
	}
}

func TestInventarioMetadatosConProcedencia(t *testing.T) {
	store := osvStore()
	records, _, _ := fixtureChain(t).ResolveMany(context.Background(), []string{"CVE-2026-94057"}, 1)
	store.ApplyMetadata(records)

	cves, err := store.ByProducts(context.Background(), []string{"exim4"})
	if err != nil || len(cves) != 1 {
		t.Fatalf("ByProducts = %d, %v", len(cves), err)
	}
	cve := cves[0]
	if cve.Severity != "CRÍTICA" {
		t.Errorf("Severity = %q, quería CRÍTICA", cve.Severity)
	}
	if cve.SeverityBySource["osv"] != "HIGH" {
		t.Errorf("severity_by_source = %+v", cve.SeverityBySource)
	}
	if _, ok := cve.SeverityBySource["circl"]; !ok {
		t.Errorf("falta la fuente circl: %+v", cve.SeverityBySource)
	}
	if cve.Source != SourceOSV {
		t.Errorf("la fuente de detección cambió a %q", cve.Source)
	}
}
