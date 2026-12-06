package inventory

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/fabian/api-noticias-y-cves/internal/discovery"
)

func TestOutputIncluyeDistroYBackend(t *testing.T) {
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

	raw, err := json.Marshal(bundle.Output())
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	want := map[string]string{
		"distro":          `"arch"`,
		"package_backend": `"pacman"`,
		"package_source":  `"override"`,
	}
	for key, value := range want {
		if got := string(top[key]); got != value {
			t.Fatalf("%s = %s, quiero %s: %s", key, got, value, raw)
		}
	}
}

func TestOutputFixturesMarcaFixturesDebian(t *testing.T) {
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

	raw, err := json.Marshal(bundle.Output())
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	want := map[string]string{
		"distro":          `"debian"`,
		"package_backend": `"dpkg"`,
		"package_source":  `"fixtures"`,
	}
	for key, value := range want {
		if got := string(top[key]); got != value {
			t.Fatalf("%s = %s, quiero %s: %s", key, got, value, raw)
		}
	}
}
