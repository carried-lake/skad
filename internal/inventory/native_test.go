package inventory

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/fabian/api-noticias-y-cves/internal/detect"
	"github.com/fabian/api-noticias-y-cves/internal/discovery"
)

type fakeNativeOSV struct {
	vulns []detect.Vulnerability
	err   error
}

func (f fakeNativeOSV) Query(context.Context, string, string, string) ([]detect.Vulnerability, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.vulns, nil
}

type fakeNativeArch struct {
	data []byte
	err  error
}

func (f fakeNativeArch) Fetch(context.Context) ([]byte, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.data, nil
}

func debianNativeRunner() *fakeRunner {
	return &fakeRunner{outputs: map[string][]byte{
		"systemctl list-units": []byte(`[{"unit":"apache2.service","description":"Apache"}]`),
		"systemctl show": []byte(`Id=apache2.service
ExecStart={ path=/usr/sbin/apache2 ; argv[]=/usr/sbin/apache2 -k start ; }

`),
		"dpkg-query -W": []byte("apache2\tapache2\t2.4.71-1~deb13u1\n"),
		"dpkg-query -S": []byte("apache2: /usr/sbin/apache2\n"),
		"ss -ltnH":      []byte(""),
		"podman ps":     []byte(`[]`),
	}}
}

func sourceNamed(sources []string, want string) bool {
	for _, source := range sources {
		if source == want {
			return true
		}
	}
	return false
}

func failingNative() *detect.Native {
	return detect.NewNative(
		&detect.OSVSource{Querier: fakeNativeOSV{err: errors.New("sin red")}},
		&detect.ArchSource{Fetcher: fakeNativeArch{err: errors.New("sin red")}},
	)
}

func TestLoadNative(t *testing.T) {
	t.Run("debian osv", func(t *testing.T) {
		native := detect.NewNative(&detect.OSVSource{Querier: fakeNativeOSV{vulns: []detect.Vulnerability{{
			CVEID: "CVE-2026-1111", SourcePackage: "apache2", Package: "apache2",
			InstalledVersion: "2.4.71-1~deb13u1", FixedVersion: "2.4.72-1~deb13u1",
			Severity: "HIGH", SeveritySource: detect.SourceOSV,
			SeverityBySource: detect.SeverityBySource{detect.SourceOSV: "HIGH"},
			Status:           "afecta",
		}}}}, nil)

		bundle, err := Load(context.Background(), Options{
			MappingPath: writeFile(t, "mapping.json", testMapping),
			CatalogPath: writeFile(t, "catalog.json", testCatalog),
			Distro:      discovery.DistroDebian,
			Ecosystem:   "Debian:13",
			Runner:      debianNativeRunner(),
			Native:      native,
		})
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		defer bundle.Close()

		if bundle.Source != SourceOSV {
			t.Fatalf("origen = %q, quiero %q", bundle.Source, SourceOSV)
		}
		if len(bundle.Inventory.Services) != 1 {
			t.Fatalf("servicios = %+v", bundle.Inventory.Services)
		}
		apache := bundle.Inventory.Services[0]
		if !apache.Catalog || apache.CVEs != 1 || apache.Reviewed != 1 {
			t.Fatalf("apache = %+v", apache)
		}
		if len(bundle.Sources) != 1 || bundle.Sources[0].Name != SourceOSV {
			t.Fatalf("fuentes = %+v", bundle.Sources)
		}
	})

	t.Run("arch tracker", func(t *testing.T) {
		raw, err := os.ReadFile("../detect/testdata/arch-issues.json")
		if err != nil {
			t.Fatalf("leer fixture: %v", err)
		}
		native := detect.NewNative(nil, &detect.ArchSource{Fetcher: fakeNativeArch{data: raw}})

		bundle, err := Load(context.Background(), Options{
			MappingPath: archDiscoveryMapping,
			CatalogPath: writeFile(t, "catalog.json", testCatalog),
			Distro:      discovery.DistroArch,
			Runner:      archRunner(),
			Native:      native,
		})
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		defer bundle.Close()

		if bundle.Source != SourceArch {
			t.Fatalf("origen = %q, quiero %q", bundle.Source, SourceArch)
		}
		if len(bundle.Inventory.Services) != 1 {
			t.Fatalf("servicios = %+v", bundle.Inventory.Services)
		}
		apache := bundle.Inventory.Services[0]
		if !apache.Catalog || apache.CVEs != 2 || apache.Reviewed != 2 {
			t.Fatalf("apache = %+v", apache)
		}
		if len(bundle.Sources) != 1 || bundle.Sources[0].Name != SourceArch {
			t.Fatalf("fuentes = %+v", bundle.Sources)
		}
	})
}

func TestFallbackCatalog(t *testing.T) {
	t.Run("debian cae al catálogo", func(t *testing.T) {
		native := detect.NewNative(&detect.OSVSource{Querier: fakeNativeOSV{err: errors.New("sin red")}}, nil)
		bundle, err := Load(context.Background(), Options{
			MappingPath: writeFile(t, "mapping.json", testMapping),
			CatalogPath: writeFile(t, "catalog.json", testCatalog),
			Distro:      discovery.DistroDebian,
			Ecosystem:   "Debian:13",
			Runner:      debianNativeRunner(),
			Native:      native,
		})
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		defer bundle.Close()

		if bundle.Source != SourceFixtures || bundle.Catalog == nil {
			t.Fatalf("origen = %q", bundle.Source)
		}
		if !warningsContain(bundle.Warnings, "catálogo") {
			t.Fatalf("warnings = %v", bundle.Warnings)
		}
	})

	t.Run("arch no carga el catálogo implícito", func(t *testing.T) {
		native := detect.NewNative(nil, &detect.ArchSource{Fetcher: fakeNativeArch{err: errors.New("sin red")}})
		bundle, err := Load(context.Background(), Options{
			MappingPath: archDiscoveryMapping,
			CatalogPath: writeFile(t, "catalog.json", testCatalog),
			Distro:      discovery.DistroArch,
			Runner:      archRunner(),
			Native:      native,
		})
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		defer bundle.Close()

		if bundle.Source != SourceNone || bundle.Catalog != nil {
			t.Fatalf("origen = %q, catálogo = %v", bundle.Source, bundle.Catalog)
		}
		if !warningsContain(bundle.Warnings, "catálogo") {
			t.Fatalf("warnings = %v", bundle.Warnings)
		}
		for _, service := range bundle.Inventory.Services {
			if service.Catalog {
				t.Fatalf("servicio cubierto por catálogo Debian: %+v", service)
			}
		}
	})

	t.Run("catalog explícito en arch", func(t *testing.T) {
		native := detect.NewNative(nil, &detect.ArchSource{Fetcher: fakeNativeArch{err: errors.New("sin red")}})
		bundle, err := Load(context.Background(), Options{
			MappingPath:     archDiscoveryMapping,
			CatalogPath:     writeFile(t, "catalog.json", testCatalog),
			Distro:          discovery.DistroArch,
			CatalogExplicit: true,
			Runner:          archRunner(),
			Native:          native,
		})
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		defer bundle.Close()

		if bundle.Source != SourceCatalog || bundle.Catalog == nil {
			t.Fatalf("origen = %q", bundle.Source)
		}
		if !warningsContain(bundle.Warnings, "distro") {
			t.Fatalf("warnings = %v", bundle.Warnings)
		}
	})
}
