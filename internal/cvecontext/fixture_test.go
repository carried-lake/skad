package cvecontext

import (
	"context"
	"path/filepath"
	"testing"
)

func TestDemoCVEContextoTieneEntradas(t *testing.T) {
	loader := New(Options{
		Fixtures:    true,
		FixturePath: filepath.Join("..", "..", "demo", "cve-context.json"),
	})

	hn, err := loader.LoadHN(context.Background(), "CVE-2026-93546")
	if err != nil {
		t.Fatalf("LoadHN: %v", err)
	}
	if len(hn.Mentions) == 0 {
		t.Fatal("CVE-2026-93546 no tiene menciones de HN en el fixture")
	}

	refs, err := loader.LoadNVD(context.Background(), "CVE-2026-93546")
	if err != nil {
		t.Fatalf("LoadNVD: %v", err)
	}
	if len(refs.References) == 0 {
		t.Fatal("CVE-2026-93546 no tiene referencias de NVD en el fixture")
	}

	vacío, err := loader.LoadHN(context.Background(), "CVE-2026-94057")
	if err != nil {
		t.Fatalf("LoadHN sin contexto: %v", err)
	}
	if len(vacío.Mentions) != 0 {
		t.Fatalf("CVE-2026-94057 debía quedar sin menciones: %+v", vacío.Mentions)
	}
}
