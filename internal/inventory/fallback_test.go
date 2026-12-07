package inventory

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func demoPath(t *testing.T, name string) string {
	t.Helper()
	path, err := filepath.Abs(filepath.Join("..", "..", "demo", name))
	if err != nil {
		t.Fatalf("resolver demo/%s: %v", name, err)
	}
	return path
}

func fixtureOptions(t *testing.T) Options {
	t.Helper()
	return Options{
		Fixtures:    true,
		FixturePath: demoPath(t, "host-fixtures.json"),
		CatalogPath: demoPath(t, "catalog.json"),
	}
}

// chdirConDemo crea un demo/ mínimo en un directorio temporal y entra en él.
func chdirConDemo(t *testing.T, mapping string) {
	t.Helper()
	dir := t.TempDir()
	if mapping != "" {
		if err := os.MkdirAll(filepath.Join(dir, "demo"), 0o755); err != nil {
			t.Fatalf("crear demo/: %v", err)
		}
		if err := os.WriteFile(filepath.Join(dir, "demo", "mapping.json"), []byte(mapping), 0o600); err != nil {
			t.Fatalf("escribir mapping: %v", err)
		}
	}
	t.Chdir(dir)
}

func TestLoadSinMappingEnDisco(t *testing.T) {
	opts := fixtureOptions(t)
	chdirConDemo(t, "")

	bundle, err := Load(context.Background(), opts)
	if err != nil {
		t.Fatalf("Load sin demo/mapping.json: %v", err)
	}
	defer bundle.Close()

	if bundle.Inventory.Totals.Mapped == 0 {
		t.Fatalf("sin productos mapeados: %+v", bundle.Inventory.Totals)
	}
	if bundle.Inventory.Totals.Services != 4 || bundle.Inventory.Totals.All != 5 {
		t.Fatalf("totales = %+v", bundle.Inventory.Totals)
	}
	if bundle.Inventory.Totals.Reviewed != 576 {
		t.Fatalf("revisadas = %d, quiero 576", bundle.Inventory.Totals.Reviewed)
	}
}

func TestLoadMappingExplicitoInvalidoNoUsaEmbebido(t *testing.T) {
	opts := fixtureOptions(t)
	opts.MappingPath = filepath.Join(t.TempDir(), "inexistente.json")
	opts.MappingExplicit = true
	chdirConDemo(t, "")

	if _, err := Load(context.Background(), opts); err == nil {
		t.Fatal("esperaba error para --mapping inexistente")
	}
}

func TestLoadMappingExplicitoPorDefectoAusenteNoUsaEmbebido(t *testing.T) {
	opts := fixtureOptions(t)
	opts.MappingPath = DefaultMappingPath
	opts.MappingExplicit = true
	chdirConDemo(t, "")

	if _, err := Load(context.Background(), opts); err == nil {
		t.Fatal("esperaba error para --mapping demo/mapping.json ausente")
	}
}

func TestLoadMappingPorDefectoCorruptoNoUsaEmbebido(t *testing.T) {
	opts := fixtureOptions(t)
	chdirConDemo(t, "{")

	if _, err := Load(context.Background(), opts); err == nil {
		t.Fatal("esperaba error para demo/mapping.json inválido")
	}
}

func TestLoadPrefiereMappingPorDefectoSobreEmbebido(t *testing.T) {
	const custom = `{"custom":{"label":"Custom","units":["apache2"],"catalog":false}}`
	opts := fixtureOptions(t)
	chdirConDemo(t, custom)

	bundle, err := Load(context.Background(), opts)
	if err != nil {
		t.Fatalf("Load con demo/mapping.json propio: %v", err)
	}
	defer bundle.Close()

	for _, service := range bundle.Inventory.Services {
		if service.Unit != "apache2.service" {
			continue
		}
		if service.Product != "custom" {
			t.Fatalf("producto de apache2 = %q, quiero custom", service.Product)
		}
		return
	}
	t.Fatal("no se encontró apache2.service en el inventario")
}
