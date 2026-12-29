package inventory

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/fabian/skad/internal/cvesources"
	"github.com/fabian/skad/internal/discovery"
	"github.com/fabian/skad/internal/enrich"
	"github.com/fabian/skad/internal/exposure"
	"github.com/fabian/skad/internal/news"
	"github.com/fabian/skad/internal/priority"
)

func TestResolveInputsMappingExplicito(t *testing.T) {
	t.Run("valido", func(t *testing.T) {
		inputs, err := resolveInputs(context.Background(), Options{
			MappingPath:     writeFile(t, "mapping.json", testMapping),
			MappingExplicit: true,
			Fixtures:        true,
			Runner:          fixtureApachRunner(),
		})
		if err != nil {
			t.Fatalf("resolveInputs: %v", err)
		}
		if inputs.Mapping == nil || inputs.Runner == nil {
			t.Fatalf("inputs = %+v", inputs)
		}
		if inputs.Selection.Family != discovery.FamilyDebian || inputs.Selection.Source != discovery.SourceFixtures {
			t.Fatalf("selection = %+v", inputs.Selection)
		}
	})

	t.Run("invalido devuelve error", func(t *testing.T) {
		_, err := resolveInputs(context.Background(), Options{
			MappingPath:     writeFile(t, "mapping.json", "{"),
			MappingExplicit: true,
			Fixtures:        true,
			Runner:          fixtureApachRunner(),
		})
		if err == nil {
			t.Fatal("esperaba error de mapping explícito inválido")
		}
	})

	t.Run("detecta distro real con override", func(t *testing.T) {
		inputs, err := resolveInputs(context.Background(), Options{
			MappingPath:     writeFile(t, "mapping.json", testMapping),
			MappingExplicit: true,
			Distro:          discovery.DistroDebian,
			Runner:          fixtureApachRunner(),
		})
		if err != nil {
			t.Fatalf("resolveInputs: %v", err)
		}
		if inputs.Selection.Family != discovery.FamilyDebian || inputs.Selection.Source != discovery.SourceOverride {
			t.Fatalf("selection = %+v", inputs.Selection)
		}
	})
}

func TestDiscoverInventoryDesdeInputs(t *testing.T) {
	opts := Options{
		MappingPath: writeFile(t, "mapping.json", testMapping),
		Fixtures:    true,
		Runner:      fixtureApachRunner(),
	}
	inputs, err := resolveInputs(context.Background(), opts)
	if err != nil {
		t.Fatalf("resolveInputs: %v", err)
	}

	inv, _, err := discoverInventory(context.Background(), opts, inputs)
	if err != nil {
		t.Fatalf("discoverInventory: %v", err)
	}
	if len(inv.Services) != 1 || inv.Services[0].Product != "apache2" {
		t.Fatalf("servicios = %+v", inv.Services)
	}
}

func TestDetectCatalogFixtures(t *testing.T) {
	opts := Options{
		MappingPath: writeFile(t, "mapping.json", testMapping),
		CatalogPath: writeFile(t, "catalog.json", testCatalog),
		Fixtures:    true,
		Runner:      fixtureApachRunner(),
	}
	inputs, err := resolveInputs(context.Background(), opts)
	if err != nil {
		t.Fatalf("resolveInputs: %v", err)
	}
	inv, _, err := discoverInventory(context.Background(), opts, inputs)
	if err != nil {
		t.Fatalf("discoverInventory: %v", err)
	}
	bundle := &Bundle{Inventory: inv, Source: SourceNone, Warnings: append([]string{}, inv.Warnings...)}

	if err := detectCatalog(context.Background(), bundle, opts, inputs, discovery.WindowsData{}); err != nil {
		t.Fatalf("detectCatalog: %v", err)
	}
	if bundle.Source != SourceFixtures || bundle.Catalog == nil || bundle.Snapshot != "2026-12-03" {
		t.Fatalf("bundle = source %q snapshot %q catalog %v", bundle.Source, bundle.Snapshot, bundle.Catalog)
	}
}

func TestDetectCatalogFixtureRotoDevuelveError(t *testing.T) {
	opts := Options{
		MappingPath: writeFile(t, "mapping.json", testMapping),
		CatalogPath: writeFile(t, "catalogo-roto.json", "{"),
		Fixtures:    true,
		Runner:      fixtureApachRunner(),
	}
	inputs, err := resolveInputs(context.Background(), opts)
	if err != nil {
		t.Fatalf("resolveInputs: %v", err)
	}
	inv, _, err := discoverInventory(context.Background(), opts, inputs)
	if err != nil {
		t.Fatalf("discoverInventory: %v", err)
	}
	bundle := &Bundle{Inventory: inv, Source: SourceNone}

	if err := detectCatalog(context.Background(), bundle, opts, inputs, discovery.WindowsData{}); err == nil {
		t.Fatal("esperaba error de catálogo de fixtures")
	}
}

func TestDetectCatalogFallbackNativo(t *testing.T) {
	opts := Options{
		MappingPath: writeFile(t, "mapping.json", testMapping),
		CatalogPath: writeFile(t, "catalog.json", testCatalog),
		Distro:      discovery.DistroDebian,
		Ecosystem:   "Debian:13",
		Runner:      debianNativeRunner(),
		Native:      failingNative(),
	}
	inputs, err := resolveInputs(context.Background(), opts)
	if err != nil {
		t.Fatalf("resolveInputs: %v", err)
	}
	inv, _, err := discoverInventory(context.Background(), opts, inputs)
	if err != nil {
		t.Fatalf("discoverInventory: %v", err)
	}
	bundle := &Bundle{Inventory: inv, Source: SourceNone, Warnings: append([]string{}, inv.Warnings...)}

	if err := detectCatalog(context.Background(), bundle, opts, inputs, discovery.WindowsData{}); err != nil {
		t.Fatalf("detectCatalog: %v", err)
	}
	if bundle.Source != SourceFixtures || bundle.Catalog == nil {
		t.Fatalf("bundle = source %q catalog %v", bundle.Source, bundle.Catalog)
	}
	requireWarning(t, bundle.Warnings, "detección nativa no disponible")
	requireWarning(t, bundle.Warnings, "usando catálogo JSON de respaldo")
}

func TestEnrichBundleDegradaWarnings(t *testing.T) {
	inv := &discovery.Inventory{
		All:      []discovery.Service{{Name: "apache2", Product: "apache2", Catalog: true, Mapped: true}},
		Services: []discovery.Service{{Name: "apache2", Product: "apache2", Catalog: true, Mapped: true}},
	}
	bundle := &Bundle{Inventory: inv}
	opts := Options{
		CatalogPath: writeFile(t, "catalog.json", testCatalog),
		Fixtures:    true,
	}
	if err := bundle.loadCatalog(context.Background(), opts, SourceFixtures); err != nil {
		t.Fatalf("loadCatalog: %v", err)
	}
	opts.Enricher = enrich.New(enrich.Options{
		Fixtures: true,
		KEVPath:  writeFile(t, "kev-roto.json", `{"vulnerabilities":`),
		EPSSPath: filepath.Join("..", "..", "demo", "epss.csv"),
	})
	opts.News = news.New(news.Options{
		Fixtures:    true,
		FixturePath: filepath.Join(t.TempDir(), "alertas-ausentes.json"),
	})
	opts.Metadata = cvesources.NewChain(cvesources.Options{Sources: []cvesources.Source{
		stubMetadataSource{name: cvesources.SourceCIRCL, record: cvesources.Record{Severity: "MEDIA"}},
		stubMetadataSource{name: cvesources.SourceEUVD, err: errors.New("sin red")},
	}})

	enrichBundle(context.Background(), bundle, opts)

	requireWarning(t, bundle.Warnings, "enriquecimiento KEV/EPSS")
	requireWarning(t, bundle.Warnings, "noticias CSIRT")
	requireWarning(t, bundle.Warnings, "metadatos parciales")
}

func TestReviewBundleExposure(t *testing.T) {
	inv := &discovery.Inventory{
		All: []discovery.Service{{
			Name: "apache2", Product: "apache2", Mapped: true,
			Listening: []discovery.ListeningPort{{Port: 23, Scope: discovery.ScopeTodas}},
		}},
	}
	bundle := &Bundle{Inventory: inv}
	opts := Options{
		Fixtures: true,
		Exposure: &exposure.Options{},
	}

	reviewBundle(context.Background(), bundle, opts, discovery.FamilyDebian, fixtureApachRunner())

	found := false
	for _, finding := range bundle.Findings {
		if finding.Kind == exposure.KindTelnet && finding.Severity == exposure.SeverityAlta {
			found = true
		}
	}
	if !found {
		t.Fatalf("hallazgos = %+v", bundle.Findings)
	}
}

func TestReviewBundleSinExposureNoHaceNada(t *testing.T) {
	bundle := &Bundle{Inventory: &discovery.Inventory{}}

	reviewBundle(context.Background(), bundle, Options{}, discovery.FamilyDebian, fixtureApachRunner())

	if len(bundle.Findings) != 0 || len(bundle.Warnings) != 0 {
		t.Fatalf("bundle = %+v", bundle)
	}
}

func TestPrioritizeBundle(t *testing.T) {
	bundle := &Bundle{
		Inventory: &discovery.Inventory{},
		Findings: []exposure.Finding{{
			ID: "exposure:telnet:tcp/23", Kind: exposure.KindTelnet,
			Severity: exposure.SeverityAlta, Service: "host",
		}},
	}

	prioritizeBundle(context.Background(), bundle, Options{MinSeverity: priority.LevelMedia})

	if bundle.MinSeverity != priority.LevelMedia {
		t.Fatalf("MinSeverity = %v", bundle.MinSeverity)
	}
	if bundle.EPSSThreshold != priority.DefaultEPSSThreshold {
		t.Fatalf("EPSSThreshold = %v", bundle.EPSSThreshold)
	}
	if len(bundle.Priority.Actuar) != 1 {
		t.Fatalf("actuar = %+v", bundle.Priority.Actuar)
	}
	if bundle.Findings[0].Priority != string(priority.ActionActuar) {
		t.Fatalf("prioridad del hallazgo = %q", bundle.Findings[0].Priority)
	}
}

func TestReviewBundlePropagaWarningsDeExposicion(t *testing.T) {
	const warning = "SSH: no se pudo leer /root/.ssh/authorized_keys: permiso denegado"
	inv := &discovery.Inventory{
		All: []discovery.Service{{Name: "apache2", Product: "apache2", Mapped: true}},
	}
	bundle := &Bundle{Inventory: inv}
	opts := Options{Exposure: &exposure.Options{
		Keys:   &spyKeys{warnings: []string{warning}},
		Access: &spyAccess{},
	}}

	reviewBundle(context.Background(), bundle, opts, discovery.FamilyDebian, fixtureApachRunner())

	requireWarning(t, bundle.Warnings, warning)
}
