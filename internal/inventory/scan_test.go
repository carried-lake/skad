package inventory

import (
	"context"
	"errors"
	"testing"
)

func TestLoadExponeScanGuardado(t *testing.T) {
	runner := &fakeRunner{outputs: map[string][]byte{
		"systemctl list-units": []byte(`[]`),
		"systemctl show":       []byte(""),
		"dpkg-query -W":        []byte(""),
		"ss -ltnH":             []byte(""),
		"podman ps":            []byte(`[]`),
	}}
	saver := &recordingSaver{}

	bundle, err := Load(context.Background(), Options{
		MappingPath: writeFile(t, "mapping.json", testMapping),
		CatalogPath: writeFile(t, "catalog.json", testCatalog),
		Fixtures:    true,
		Runner:      runner,
		Saver:       saver,
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defer bundle.Close()

	if !bundle.Saved {
		t.Fatal("Saved = false con un saver que responde")
	}
	if bundle.ScanID != 1 {
		t.Fatalf("ScanID = %d, quiero 1", bundle.ScanID)
	}
}

func TestLoadSaveFallidoNoMarcaSaved(t *testing.T) {
	runner := &fakeRunner{outputs: map[string][]byte{
		"systemctl list-units": []byte(`[]`),
		"systemctl show":       []byte(""),
		"dpkg-query -W":        []byte(""),
		"ss -ltnH":             []byte(""),
		"podman ps":            []byte(`[]`),
	}}

	bundle, err := Load(context.Background(), Options{
		MappingPath: writeFile(t, "mapping.json", testMapping),
		CatalogPath: writeFile(t, "catalog.json", testCatalog),
		Fixtures:    true,
		Runner:      runner,
		Saver:       failingSaver{err: errors.New("disco lleno")},
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defer bundle.Close()

	if bundle.Saved {
		t.Fatal("Saved = true con un saver que falla")
	}
	if bundle.ScanID != 0 {
		t.Fatalf("ScanID = %d, quiero 0", bundle.ScanID)
	}
	if bundle.Diff == nil {
		t.Fatal("el diff debe seguir disponible para la TUI")
	}
}
