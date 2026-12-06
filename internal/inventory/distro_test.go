package inventory

import (
	"context"
	"strings"
	"testing"

	"github.com/fabian/api-noticias-y-cves/internal/detect"
	"github.com/fabian/api-noticias-y-cves/internal/discovery"
)

const archDiscoveryMapping = "../../demo/mapping.json"

func archRunner() *fakeRunner {
	return &fakeRunner{outputs: map[string][]byte{
		"systemctl list-units": []byte(`[{"unit":"httpd.service","description":"Apache"}]`),
		"systemctl show": []byte(`ExecStart={ path=/usr/bin/httpd ; argv[]=/usr/bin/httpd -DFOREGROUND ; ignore_errors=no }
Id=httpd.service
`),
		"pacman -Q":  []byte("apache 2.4.62-1\n"),
		"pacman -Qo": []byte("/usr/bin/httpd is owned by apache 2.4.62-1\n"),
		"ss -ltnH":   []byte("LISTEN 0 511 *:80 *:*\n"),
		"podman ps":  []byte(`[]`),
	}}
}

func failingScanner(runner *fakeRunner, cacheDir string) *detect.Scanner {
	return detect.NewScanner(detect.Options{Runner: runner, CacheDir: cacheDir})
}

func warningsContain(warnings []string, needle string) bool {
	for _, warning := range warnings {
		if strings.Contains(warning, needle) {
			return true
		}
	}
	return false
}

func TestArchSinTrivyNoCargaCatalogoDebian(t *testing.T) {
	runner := archRunner()
	bundle, err := Load(context.Background(), Options{
		MappingPath: archDiscoveryMapping,
		CatalogPath: writeFile(t, "catalog.json", testCatalog),
		Distro:      discovery.DistroArch,
		Runner:      runner,
		Scanner:     failingScanner(runner, t.TempDir()),
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defer bundle.Close()

	if bundle.Source != SourceNone || bundle.Catalog != nil {
		t.Fatalf("catálogo = %v (%q), en Arch sin Trivy no debe cargarse", bundle.Catalog, bundle.Source)
	}
	if bundle.Inventory.Distro != discovery.FamilyArch || bundle.Inventory.PackageBackend != "pacman" {
		t.Fatalf("distro/backend = %q/%q", bundle.Inventory.Distro, bundle.Inventory.PackageBackend)
	}
	if len(bundle.Inventory.Services) != 1 {
		t.Fatalf("servicios = %+v", bundle.Inventory.Services)
	}
	apache := bundle.Inventory.Services[0]
	if apache.Product != "apache2" || apache.Version != "2.4.62-1" || apache.Catalog {
		t.Fatalf("apache = %+v", apache)
	}
	if !warningsContain(bundle.Warnings, "catálogo") {
		t.Fatalf("falta el warning accionable: %v", bundle.Warnings)
	}
}

func TestDebianSinTrivyMantieneFallback(t *testing.T) {
	runner := &fakeRunner{outputs: map[string][]byte{
		"systemctl list-units": []byte(`[{"unit":"apache2.service","description":"Apache"}]`),
		"systemctl show": []byte(`ExecStart={ path=/usr/sbin/apache2 ; argv[]=/usr/sbin/apache2 -k start ; }
Id=apache2.service
`),
		"dpkg-query -W": []byte("apache2\tapache2\t2.4.66-1\n"),
		"dpkg-query -S": []byte("apache2: /usr/sbin/apache2\n"),
		"ss -ltnH":      []byte("LISTEN 0 511 *:80 *:*\n"),
		"podman ps":     []byte(`[]`),
	}}
	bundle, err := Load(context.Background(), Options{
		MappingPath: writeFile(t, "mapping.json", testMapping),
		CatalogPath: writeFile(t, "catalog.json", testCatalog),
		Distro:      discovery.DistroDebian,
		Runner:      runner,
		Scanner:     failingScanner(runner, t.TempDir()),
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defer bundle.Close()

	if bundle.Source != SourceFixtures || bundle.Catalog == nil {
		t.Fatalf("origen = %q, Debian debe conservar el fallback", bundle.Source)
	}
	if len(bundle.Inventory.Services) != 1 || !bundle.Inventory.Services[0].Catalog {
		t.Fatalf("servicios = %+v", bundle.Inventory.Services)
	}
}

func TestCatalogoExplicitoSeRespetaEnArch(t *testing.T) {
	runner := archRunner()
	bundle, err := Load(context.Background(), Options{
		MappingPath:     archDiscoveryMapping,
		CatalogPath:     writeFile(t, "catalog.json", testCatalog),
		Distro:          discovery.DistroArch,
		CatalogExplicit: true,
		Runner:          runner,
		Scanner:         failingScanner(runner, t.TempDir()),
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defer bundle.Close()

	if bundle.Source != SourceCatalog || bundle.Catalog == nil {
		t.Fatalf("origen = %q, quiero %q", bundle.Source, SourceCatalog)
	}
	if len(bundle.Inventory.Services) != 1 || !bundle.Inventory.Services[0].Catalog {
		t.Fatalf("servicios = %+v", bundle.Inventory.Services)
	}
	if !warningsContain(bundle.Warnings, "distro") {
		t.Fatalf("falta el warning del catálogo externo: %v", bundle.Warnings)
	}
}

func TestFixturesNoEjecutaComandosDelHost(t *testing.T) {
	bundle, err := Load(context.Background(), Options{
		MappingPath: "../../demo/mapping.json",
		CatalogPath: "../../demo/catalog.json",
		FixturePath: "../../demo/host-fixtures.json",
		Fixtures:    true,
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defer bundle.Close()

	if bundle.Inventory.Distro != discovery.FamilyDebian ||
		bundle.Inventory.PackageBackend != "dpkg" ||
		bundle.Inventory.PackageSource != discovery.SourceFixtures {
		t.Fatalf("distro/backend/origen = %q/%q/%q",
			bundle.Inventory.Distro, bundle.Inventory.PackageBackend, bundle.Inventory.PackageSource)
	}
	if len(bundle.Inventory.All) != 5 {
		t.Fatalf("todas = %d, quiero las 5 del host de fixtures", len(bundle.Inventory.All))
	}

	names := make(map[string]bool)
	for _, service := range bundle.Inventory.Services {
		names[service.Name] = true
	}
	for _, want := range []string{"apache2", "cups", "ssh", "smbd"} {
		if !names[want] {
			t.Fatalf("falta %q en %v", want, names)
		}
	}
	if len(bundle.Warnings) != 0 {
		t.Fatalf("warnings = %v, la demo no debe ejecutar el host", bundle.Warnings)
	}
}
