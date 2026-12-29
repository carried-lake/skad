package inventory

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fabian/skad/internal/cvesources"
	"github.com/fabian/skad/internal/discovery"
	"github.com/fabian/skad/internal/enrich"
	"github.com/fabian/skad/internal/news"
)

type stubMetadataSource struct {
	name   string
	record cvesources.Record
	err    error
}

func (s stubMetadataSource) Name() string { return s.name }

func (s stubMetadataSource) ByID(_ context.Context, cveID string) (cvesources.Record, error) {
	if s.err != nil {
		return cvesources.Record{}, s.err
	}
	record := s.record
	record.CVEID = cveID
	return record, nil
}

func fixtureApachRunner() *fakeRunner {
	return &fakeRunner{outputs: map[string][]byte{
		"systemctl list-units": []byte(`[{"unit":"apache2.service","description":"Apache"}]`),
		"systemctl show": []byte(`Id=apache2.service
ExecStart={ path=/usr/sbin/apache2 ; argv[]=/usr/sbin/apache2 -k start ; }

`),
		"dpkg-query -W": []byte("apache2\tapache2\t2.4.66-1\n"),
		"dpkg-query -S": []byte("apache2: /usr/sbin/apache2\n"),
		"ss -ltnH":      []byte("LISTEN 0 511 0.0.0.0:80 0.0.0.0:*\n"),
		"podman ps":     []byte(`[]`),
	}}
}

func requireWarning(t *testing.T, warnings []string, needle string) {
	t.Helper()
	for _, warning := range warnings {
		if strings.Contains(warning, needle) {
			return
		}
	}
	t.Fatalf("falta warning %q en %v", needle, warnings)
}

func TestCaracterizacionLoadRutaFeliz(t *testing.T) {
	scannedAt := time.Date(2026, 12, 4, 10, 30, 0, 0, time.UTC)
	saver := &recordingSaver{}

	bundle, err := Load(context.Background(), Options{
		MappingPath: writeFile(t, "mapping.json", testMapping),
		CatalogPath: writeFile(t, "catalog.json", testCatalog),
		Fixtures:    true,
		Runner:      fixtureApachRunner(),
		Saver:       saver,
		Host:        "host-demo",
		AgentID:     "  agent-1  ",
		ScannedAt:   scannedAt,
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defer bundle.Close()

	if len(bundle.Warnings) != 0 {
		t.Fatalf("warnings inesperados: %v", bundle.Warnings)
	}
	if bundle.Source != SourceFixtures || bundle.Snapshot != "2026-12-03" {
		t.Fatalf("origen/snapshot = %q/%q", bundle.Source, bundle.Snapshot)
	}
	if bundle.Catalog == nil {
		t.Fatal("catálogo nil en ruta feliz")
	}
	if len(bundle.Inventory.Services) != 1 || bundle.Inventory.Services[0].Product != "apache2" {
		t.Fatalf("servicios = %+v", bundle.Inventory.Services)
	}
	if bundle.ContractVersion != ContractVersion || bundle.Host != "host-demo" ||
		bundle.AgentID != "agent-1" || !bundle.ScannedAt.Equal(scannedAt) {
		t.Fatalf("contrato = v%d host=%q agent=%q at=%s",
			bundle.ContractVersion, bundle.Host, bundle.AgentID, bundle.ScannedAt)
	}
	if !bundle.Saved || bundle.ScanID != 1 {
		t.Fatalf("guardado = %v/%d", bundle.Saved, bundle.ScanID)
	}
	if bundle.Diff == nil || bundle.Diff.HasPrevious || bundle.Diff.Message != "sin escaneo anterior" {
		t.Fatalf("diff = %+v", bundle.Diff)
	}
	if len(saver.scans) != 1 {
		t.Fatalf("escaneos = %d", len(saver.scans))
	}
}

func TestCaracterizacionLoadFallbackDeteccionNativa(t *testing.T) {
	bundle, err := Load(context.Background(), Options{
		MappingPath: writeFile(t, "mapping.json", testMapping),
		CatalogPath: writeFile(t, "catalog.json", testCatalog),
		Distro:      discovery.DistroDebian,
		Ecosystem:   "Debian:13",
		Runner:      debianNativeRunner(),
		Native:      failingNative(),
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defer bundle.Close()

	if bundle.Source != SourceFixtures || bundle.Catalog == nil {
		t.Fatalf("origen = %q, catálogo = %v", bundle.Source, bundle.Catalog)
	}
	requireWarning(t, bundle.Warnings, "detección nativa no disponible")
	requireWarning(t, bundle.Warnings, "usando catálogo JSON de respaldo")
}

func TestCaracterizacionLoadWarningsEnriquecimientoNoticiasMetadata(t *testing.T) {
	chain := cvesources.NewChain(cvesources.Options{Sources: []cvesources.Source{
		stubMetadataSource{name: cvesources.SourceCIRCL, record: cvesources.Record{Severity: "MEDIA"}},
		stubMetadataSource{name: cvesources.SourceEUVD, err: errors.New("sin red")},
	}})

	bundle, err := Load(context.Background(), Options{
		MappingPath: writeFile(t, "mapping.json", testMapping),
		CatalogPath: writeFile(t, "catalog.json", testCatalog),
		Fixtures:    true,
		Runner:      fixtureApachRunner(),
		Enricher: enrich.New(enrich.Options{
			Fixtures: true,
			KEVPath:  writeFile(t, "kev-roto.json", `{"vulnerabilities":`),
			EPSSPath: filepath.Join("..", "..", "demo", "epss.csv"),
		}),
		News: news.New(news.Options{
			Fixtures:    true,
			FixturePath: filepath.Join(t.TempDir(), "alertas-ausentes.json"),
		}),
		Metadata: chain,
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defer bundle.Close()

	requireWarning(t, bundle.Warnings, "enriquecimiento KEV/EPSS")
	requireWarning(t, bundle.Warnings, "noticias CSIRT")
	requireWarning(t, bundle.Warnings, "metadatos parciales")
}

func TestCaracterizacionLoadSaverRoto(t *testing.T) {
	bundle, err := Load(context.Background(), Options{
		MappingPath: writeFile(t, "mapping.json", testMapping),
		CatalogPath: writeFile(t, "catalog.json", testCatalog),
		Fixtures:    true,
		Runner:      fixtureApachRunner(),
		Saver:       failingSaver{err: errors.New("disco lleno")},
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defer bundle.Close()

	requireWarning(t, bundle.Warnings, "no se pudo guardar el escaneo: inventory: guardar escaneo: disco lleno")
	if bundle.Saved || bundle.ScanID != 0 {
		t.Fatalf("guardado = %v/%d", bundle.Saved, bundle.ScanID)
	}
	if bundle.Diff == nil || bundle.Diff.HasPrevious {
		t.Fatalf("diff = %+v", bundle.Diff)
	}
}

func TestCaracterizacionLoadMappingExplicito(t *testing.T) {
	t.Run("valido", func(t *testing.T) {
		const custom = `{"custom":{"label":"Custom","units":["apache2"],"catalog":false}}`
		bundle, err := Load(context.Background(), Options{
			MappingPath:     writeFile(t, "mapping.json", custom),
			MappingExplicit: true,
			CatalogPath:     writeFile(t, "catalog.json", testCatalog),
			Fixtures:        true,
			Runner:          fixtureApachRunner(),
		})
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		defer bundle.Close()

		if len(bundle.Inventory.Services) != 1 || bundle.Inventory.Services[0].Product != "custom" {
			t.Fatalf("servicios = %+v", bundle.Inventory.Services)
		}
	})

	t.Run("invalido devuelve error", func(t *testing.T) {
		bundle, err := Load(context.Background(), Options{
			MappingPath:     filepath.Join(t.TempDir(), "inexistente.json"),
			MappingExplicit: true,
			CatalogPath:     writeFile(t, "catalog.json", testCatalog),
			Fixtures:        true,
			Runner:          fixtureApachRunner(),
		})
		if err == nil || bundle != nil {
			t.Fatalf("Load = %v, %v; quiero error sin bundle", bundle, err)
		}
	})
}
