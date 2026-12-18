package detect

import (
	"context"
	"testing"

	"github.com/fabian/skad/internal/catalog"
	"github.com/fabian/skad/internal/cvesources"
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

func TestSeveridadFaltanteDesdeMetadatos(t *testing.T) {
	epss := 0.99389
	cves := []catalog.CVE{
		{CVEID: "CVE-2026-00001", Severity: "CRÍTICA"},
		{CVEID: "CVE-2026-99999", Severity: "sin dato", KEV: true},
		{CVEID: "CVE-2026-99998", Severity: "", EPSS: &epss},
		{CVEID: "CVE-2026-00002", Severity: "ALTA"},
	}
	ids, total := SelectMetadataIDs(cves, 2)
	if total != 4 || len(ids) != 2 {
		t.Fatalf("ids=%v total=%d, quiero 2 de 4", ids, total)
	}
	selected := map[string]bool{}
	for _, id := range ids {
		selected[id] = true
	}
	if !selected["CVE-2026-99999"] || !selected["CVE-2026-99998"] {
		t.Fatalf("el límite no priorizó las faltantes en KEV/EPSS: %v", ids)
	}

	chain := fixtureChain(t)
	store := StoreFromFindings([]SourceFindings{{
		Product: "samba", Target: "smbd", Kind: KindHost,
		Vulnerabilities: []Vulnerability{{
			CVEID: "CVE-2020-1472", Severity: "", Summary: "Zerologon",
		}},
	}})
	before, err := store.ByProducts(context.Background(), []string{"samba"})
	if err != nil || len(before) != 1 {
		t.Fatalf("ByProducts antes = %d, %v", len(before), err)
	}
	if before[0].Severity != "SIN DATO" {
		t.Fatalf("severidad inicial = %q, quiero SIN DATO", before[0].Severity)
	}

	records, _, warnings := chain.ResolveMany(context.Background(), []string{"CVE-2020-1472"}, 1)
	if len(records) != 1 {
		t.Fatalf("records=%v warnings=%v", records, warnings)
	}
	store.ApplyMetadata(records)
	after, err := store.ByProducts(context.Background(), []string{"samba"})
	if err != nil || len(after) != 1 {
		t.Fatalf("ByProducts después = %d, %v", len(after), err)
	}
	if after[0].Severity != "CRÍTICA" {
		t.Fatalf("severidad resuelta = %q, quiero CRÍTICA", after[0].Severity)
	}
	if after[0].SeverityBySource["circl"] == "" {
		t.Fatalf("no registró la procedencia de la severidad: %+v", after[0].SeverityBySource)
	}

	sinFuente := StoreFromFindings([]SourceFindings{{
		Product: "samba", Target: "smbd", Kind: KindHost,
		Vulnerabilities: []Vulnerability{{
			CVEID: "CVE-2020-1472", Severity: "", Summary: "Zerologon",
		}},
	}})
	sinFuente.ApplyMetadata(map[string]cvesources.Record{})
	kept, err := sinFuente.ByProducts(context.Background(), []string{"samba"})
	if err != nil || len(kept) != 1 {
		t.Fatalf("ByProducts sin fuente = %d, %v", len(kept), err)
	}
	if kept[0].Severity != "SIN DATO" {
		t.Fatalf("sin fuente la severidad cambió a %q", kept[0].Severity)
	}
	if kept[0].SeverityBySource["circl"] != "" {
		t.Fatalf("sin fuente no debe registrar procedencia: %+v", kept[0].SeverityBySource)
	}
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
