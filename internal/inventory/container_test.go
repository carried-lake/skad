package inventory

import (
	"context"
	"strings"
	"testing"

	"github.com/fabian/api-noticias-y-cves/internal/detect"
	"github.com/fabian/api-noticias-y-cves/internal/discovery"
)

type containerNativeRunner struct {
	osRelease string
	packages  string
	image     string
}

func (r containerNativeRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	switch {
	case name == "systemctl" && len(args) > 0 && args[0] == "list-units":
		return []byte(`[]`), nil
	case name == "systemctl" && len(args) > 0 && args[0] == "show":
		return []byte(""), nil
	case name == "dpkg-query" && len(args) > 0 && args[0] == "-W":
		return []byte(""), nil
	case name == "dpkg-query" && len(args) > 0 && args[0] == "-S":
		return []byte(""), nil
	case name == "ss":
		return []byte(""), nil
	case name == "podman" && len(args) > 0 && args[0] == "ps":
		return []byte(`[{"Names":["web"],"Image":"` + r.image + `","State":"running","Ports":null}]`), nil
	case name == "podman" && len(args) > 0 && args[0] == "exec":
		for _, arg := range args {
			switch arg {
			case "cat":
				return []byte(r.osRelease), nil
			case "dpkg-query":
				return []byte(r.packages), nil
			}
		}
	}
	return nil, nil
}

const containerMapping = `{
  "apache2": {
    "label": "Apache HTTP Server",
    "sources": ["apache2"],
    "units": [],
    "images": ["apache2"],
    "ports": [80],
    "catalog": true
  }
}`

func TestContainersNative(t *testing.T) {
	native := detect.NewNative(&detect.OSVSource{Querier: fakeNativeOSV{vulns: []detect.Vulnerability{{
		CVEID: "CVE-2026-1111", SourcePackage: "apache2", Package: "apache2",
		InstalledVersion: "2.4.62-1", FixedVersion: "2.4.63-1",
		Severity: "HIGH", SeveritySource: detect.SourceOSV,
		SeverityBySource: detect.SeverityBySource{detect.SourceOSV: "HIGH"},
		Status:           "afecta",
	}}}}, nil)

	runner := containerNativeRunner{
		osRelease: "ID=debian\nVERSION_ID=13\n",
		packages:  "apache2-bin\tapache2\t2.4.62-1\n",
		image:     "docker.io/library/apache2:2.4.62",
	}
	bundle, err := Load(context.Background(), Options{
		MappingPath: writeFile(t, "mapping.json", containerMapping),
		CatalogPath: writeFile(t, "catalog.json", testCatalog),
		Distro:      discovery.DistroDebian,
		Ecosystem:   "Debian:13",
		Runner:      runner,
		Native:      native,
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defer bundle.Close()

	if bundle.Source != SourceOSV {
		t.Fatalf("origen = %q", bundle.Source)
	}
	var container *discovery.Service
	for i := range bundle.Inventory.Services {
		if bundle.Inventory.Services[i].Kind == discovery.KindContainer {
			container = &bundle.Inventory.Services[i]
		}
	}
	if container == nil {
		t.Fatalf("no se encontró el contenedor: %+v", bundle.Inventory.Services)
	}
	if container.Product != "apache2" || !container.Catalog {
		t.Fatalf("contenedor = %+v", container)
	}
	if container.CVEs != 1 || container.Reviewed != 1 {
		t.Fatalf("conteos = %d/%d", container.CVEs, container.Reviewed)
	}
}

func TestContainersUnsupportedNoInventaCero(t *testing.T) {
	native := detect.NewNative(&detect.OSVSource{Querier: fakeNativeOSV{}}, nil)
	runner := containerNativeRunner{
		osRelease: "ID=oracle\nID_LIKE=\"fedora\"\n",
		packages:  "",
		image:     "docker.io/library/apache2:2.4.62",
	}
	bundle, err := Load(context.Background(), Options{
		MappingPath: writeFile(t, "mapping.json", containerMapping),
		CatalogPath: writeFile(t, "catalog.json", testCatalog),
		Distro:      discovery.DistroDebian,
		Ecosystem:   "Debian:13",
		Runner:      runner,
		Native:      native,
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defer bundle.Close()

	for _, service := range bundle.Inventory.Services {
		if service.Kind == discovery.KindContainer && service.Catalog {
			t.Fatalf("contenedor no soportado no debe tener catálogo: %+v", service)
		}
	}
	if !warningsContain(bundle.Warnings, "oracle") {
		t.Fatalf("falta el warning de familia no soportada: %v", bundle.Warnings)
	}
}

func TestContainersInvalidOutputDegrada(t *testing.T) {
	native := detect.NewNative(&detect.OSVSource{Querier: fakeNativeOSV{}}, nil)
	runner := containerNativeRunner{
		osRelease: "ID=debian\nVERSION_ID=13\n",
		packages:  "linea sin tabuladores\n",
		image:     "docker.io/library/apache2:2.4.62",
	}
	bundle, err := Load(context.Background(), Options{
		MappingPath: writeFile(t, "mapping.json", containerMapping),
		CatalogPath: writeFile(t, "catalog.json", testCatalog),
		Distro:      discovery.DistroDebian,
		Ecosystem:   "Debian:13",
		Runner:      runner,
		Native:      native,
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defer bundle.Close()

	for _, service := range bundle.Inventory.Services {
		if service.Kind == discovery.KindContainer && service.Catalog {
			t.Fatalf("contenedor con salida inválida no debe tener catálogo: %+v", service)
		}
	}
	if !warningsContain(bundle.Warnings, "inválida") && !warningsContain(bundle.Warnings, "inválido") {
		t.Fatalf("falta el warning de salida inválida: %v", bundle.Warnings)
	}
	if strings.Contains(bundle.Source, "osv") {
		t.Fatalf("origen = %q con salida inválida", bundle.Source)
	}
}
