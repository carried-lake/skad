package inventory

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/fabian/skad/internal/discovery"
)

func TestOutputIncluyeDistroYBackend(t *testing.T) {
	runner := archRunner()
	bundle, err := Load(context.Background(), Options{
		MappingPath: archDiscoveryMapping,
		CatalogPath: writeFile(t, "catalog.json", testCatalog),
		Distro:      discovery.DistroArch,
		Runner:      runner,
		Native:      failingNative(),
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

func TestOutputIncluyeMetadatosSO(t *testing.T) {
	bundle := loadWindowsBundle(t, nil)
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
		"os_name":         `"Windows 11 Pro"`,
		"os_version":      `"24H2"`,
		"os_build":        `"26100.1500"`,
		"os_architecture": `"x64"`,
	}
	for key, value := range want {
		if got := string(top[key]); got != value {
			t.Fatalf("%s = %s, quiero %s: %s", key, got, value, raw)
		}
	}
}

func TestFixturesSODeterminista(t *testing.T) {
	loadFixtures := func() map[string]json.RawMessage {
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
		return top
	}

	first := loadFixtures()
	second := loadFixtures()
	for key, value := range map[string]string{
		"os_name":    `"Debian"`,
		"os_version": `"13"`,
	} {
		if got := string(first[key]); got != value {
			t.Fatalf("%s = %s, quiero %s", key, got, value)
		}
		if got := string(second[key]); got != value {
			t.Fatalf("%s no es determinista: %s", key, got)
		}
	}
	for _, key := range []string{"os_build", "os_architecture"} {
		if _, ok := first[key]; ok {
			t.Fatalf("el fixture Debian no debe inventar %s", key)
		}
	}

	windows := loadWindowsBundle(t, nil)
	defer windows.Close()
	raw, err := json.Marshal(windows.Output())
	if err != nil {
		t.Fatalf("marshal windows: %v", err)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		t.Fatalf("unmarshal windows: %v", err)
	}
	for key, value := range map[string]string{
		"os_name":         `"Windows 11 Pro"`,
		"os_version":      `"24H2"`,
		"os_build":        `"26100.1500"`,
		"os_architecture": `"x64"`,
	} {
		if got := string(top[key]); got != value {
			t.Fatalf("windows %s = %s, quiero %s", key, got, value)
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
