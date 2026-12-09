package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/fabian/api-noticias-y-cves/internal/catalog"
	"github.com/fabian/api-noticias-y-cves/internal/cvesources"
	"github.com/fabian/api-noticias-y-cves/internal/detect"
	"github.com/fabian/api-noticias-y-cves/internal/discovery"
	"github.com/fabian/api-noticias-y-cves/internal/inventory"
	"github.com/fabian/api-noticias-y-cves/internal/priority"
)

func TestInventarioTopeDeMetadatos(t *testing.T) {
	cves := make([]catalog.CVE, 0, 250)
	for i := 0; i < 250; i++ {
		severity := "BAJA"
		if i < 10 {
			severity = "CRÍTICA"
		}
		cves = append(cves, catalog.CVE{
			CVEID:    fmt.Sprintf("CVE-2026-%05d", i),
			Severity: severity,
		})
	}

	ids, total := detect.SelectMetadataIDs(cves, detect.DefaultMetadataLimit)
	if len(ids) != detect.DefaultMetadataLimit || total != 250 {
		t.Fatalf("ids=%d total=%d", len(ids), total)
	}
	for i, id := range ids[:10] {
		want := fmt.Sprintf("CVE-2026-%05d", i)
		if id != want {
			t.Fatalf("ids[%d] = %s, quería %s", i, id, want)
		}
	}
	if strings.HasSuffix(ids[len(ids)-1], "00249") {
		t.Fatal("el tope no recortó")
	}

	warning := detect.MetadataLimitWarning(len(ids), total)
	output := inventory.Output{Inventory: &discovery.Inventory{}, Warnings: []string{warning}}
	raw, err := json.Marshal(output)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	list, ok := decoded["warnings"].([]any)
	if !ok || len(list) != 1 {
		t.Fatalf("warnings = %v", decoded["warnings"])
	}
	if !strings.Contains(list[0].(string), "200") {
		t.Errorf("warning = %v", list[0])
	}
}

type failingSource struct{ name string }

func (f failingSource) Name() string { return f.name }

func (f failingSource) ByID(context.Context, string) (cvesources.Record, error) {
	return cvesources.Record{}, fmt.Errorf("sin red: %w", cvesources.ErrUnavailable)
}

func TestInventarioDeclaraFuentesDegradadas(t *testing.T) {
	chain := cvesources.NewChain(cvesources.Options{Sources: []cvesources.Source{
		failingSource{name: cvesources.SourceCIRCL},
		failingSource{name: cvesources.SourceNVD},
		failingSource{name: cvesources.SourceEUVD},
	}})

	bundle, err := inventory.Load(context.Background(), inventory.Options{
		Fixtures:    true,
		MappingPath: "../../demo/mapping.json",
		CatalogPath: "../../demo/catalog.json",
		FixturePath: "../../demo/host-fixtures.json",
		Metadata:    chain,
		MinSeverity: priority.LevelAlta,
		ScannedAt:   time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if bundle.Inventory == nil || bundle.Inventory.Totals.Services == 0 {
		t.Fatal("se perdieron los servicios")
	}
	if bundle.Inventory.Totals.Reviewed == 0 {
		t.Fatal("se perdieron las CVEs detectadas")
	}

	statuses := make(map[string]string)
	for _, source := range bundle.Sources {
		statuses[source.Name] = source.Status
	}
	for _, name := range []string{cvesources.SourceCIRCL, cvesources.SourceNVD, cvesources.SourceEUVD} {
		if statuses[name] != cvesources.StatusUnavailable {
			t.Errorf("%s status = %q, fuentes=%v", name, statuses[name], statuses)
		}
	}

	output := bundle.Output()
	if len(output.Sources) < 3 {
		t.Fatalf("sources en JSON = %+v", output.Sources)
	}
}
