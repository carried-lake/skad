package catalog

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

const fixture = `{
  "snapshot": "2026-12-03",
  "generated_at": "2026-12-03T00:00:00Z",
  "products": [
    {"name": "apache2", "source": "apache2", "installed_version": "2.4.71-1~deb13u1", "reviewed": 4, "affecting": 1},
    {"name": "samba", "source": "samba", "installed_version": "2:4.22.11+dfsg-0+deb13u1", "reviewed": 1, "affecting": 0}
  ],
  "cves": [
    {"cve_id": "CVE-2024-0002", "product": "apache2", "severity": "BAJA", "summary": "antigua", "fixed_version": "2.4.60-1", "status": "no_afecta", "source": "apache2"},
    {"cve_id": "CVE-2026-0001", "product": "apache2", "severity": "ALTA", "summary": "reciente", "fixed_version": "2.4.72-1", "status": "afecta", "source": "apache2"},
    {"cve_id": "CVE-2025-0003", "product": "apache2", "severity": "MEDIA", "summary": "media", "fixed_version": "2.4.61-1", "status": "no_afecta", "source": "apache2"},
    {"cve_id": "TEMP-0000000-AAAA", "product": "samba", "severity": "sin dato", "summary": "", "fixed_version": "4.20.0", "status": "no_afecta", "source": "samba"}
  ]
}`

func loadFixture(t *testing.T) *JSONStore {
	t.Helper()

	path := filepath.Join(t.TempDir(), "catalog.json")
	if err := os.WriteFile(path, []byte(fixture), 0o600); err != nil {
		t.Fatalf("escribir fixture: %v", err)
	}

	store := NewJSON(path)
	if err := store.Load(context.Background()); err != nil {
		t.Fatalf("cargar fixture: %v", err)
	}
	return store
}

func TestJSONLoadSnapshot(t *testing.T) {
	store := loadFixture(t)
	if got := store.Snapshot(); got != "2026-12-03" {
		t.Fatalf("snapshot = %q, quiero %q", got, "2026-12-03")
	}
}

func TestJSONLoadMissingFile(t *testing.T) {
	store := NewJSON(filepath.Join(t.TempDir(), "no-existe.json"))
	if err := store.Load(context.Background()); err == nil {
		t.Fatal("Load de un archivo inexistente devolvió nil")
	}
}

func TestJSONSinCargar(t *testing.T) {
	store := NewJSON("catalog.json")
	if _, err := store.ByProducts(context.Background(), []string{"apache2"}); !errors.Is(err, ErrNotLoaded) {
		t.Fatalf("ByProducts sin Load = %v, quiero ErrNotLoaded", err)
	}
	if _, err := store.Counts(context.Background()); !errors.Is(err, ErrNotLoaded) {
		t.Fatalf("Counts sin Load = %v, quiero ErrNotLoaded", err)
	}
}

func TestJSONByProductsFiltraYOrdena(t *testing.T) {
	store := loadFixture(t)

	cves, err := store.ByProducts(context.Background(), []string{"apache2"})
	if err != nil {
		t.Fatalf("ByProducts: %v", err)
	}
	if len(cves) != 3 {
		t.Fatalf("len(cves) = %d, quiero 3", len(cves))
	}

	want := []string{"CVE-2026-0001", "CVE-2025-0003", "CVE-2024-0002"}
	for i, id := range want {
		if cves[i].CVEID != id {
			t.Errorf("cves[%d].CVEID = %q, quiero %q", i, cves[i].CVEID, id)
		}
	}
}

func TestJSONByProductsInexistenteDevuelveVacio(t *testing.T) {
	store := loadFixture(t)

	cves, err := store.ByProducts(context.Background(), []string{"no-existe"})
	if err != nil {
		t.Fatalf("ByProducts de producto inexistente: %v", err)
	}
	if cves == nil {
		t.Fatal("ByProducts devolvió nil, quiero slice vacío")
	}
	if len(cves) != 0 {
		t.Fatalf("len(cves) = %d, quiero 0", len(cves))
	}
}

func TestJSONCounts(t *testing.T) {
	store := loadFixture(t)

	counts, err := store.Counts(context.Background())
	if err != nil {
		t.Fatalf("Counts: %v", err)
	}

	if got := counts["apache2"]; got.Reviewed != 3 || got.Affecting != 1 {
		t.Errorf("apache2 = %+v, quiero {Reviewed:3 Affecting:1}", got)
	}
	if got := counts["samba"]; got.Reviewed != 1 || got.Affecting != 0 {
		t.Errorf("samba = %+v, quiero {Reviewed:1 Affecting:0}", got)
	}
}

func TestYearOf(t *testing.T) {
	cases := map[string]int{
		"CVE-2026-1234":    2026,
		"CVE-1999-0001":    1999,
		"TEMP-0000000-XYZ": 0,
		"":                 0,
	}
	for id, want := range cases {
		if got := yearOf(id); got != want {
			t.Errorf("yearOf(%q) = %d, quiero %d", id, got, want)
		}
	}
}

func TestJSONProductsDelSnapshot(t *testing.T) {
	store := loadFixture(t)

	products, err := store.Products(context.Background())
	if err != nil {
		t.Fatalf("Products: %v", err)
	}
	want := []string{"apache2", "samba"}
	if len(products) != len(want) {
		t.Fatalf("products = %#v, quiero %#v", products, want)
	}
	for i := range want {
		if products[i] != want[i] {
			t.Fatalf("products = %#v, quiero %#v", products, want)
		}
	}
}
