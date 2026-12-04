package news

import (
	"context"
	"testing"

	"github.com/fabian/api-noticias-y-cves/internal/catalog"
)

type fakeCatalog struct {
	cves []catalog.CVE
}

func (f fakeCatalog) Load(ctx context.Context) error { return nil }
func (f fakeCatalog) Snapshot() string               { return "test" }
func (f fakeCatalog) ByProducts(ctx context.Context, products []string) ([]catalog.CVE, error) {
	out := make([]catalog.CVE, len(f.cves))
	copy(out, f.cves)
	return out, nil
}
func (f fakeCatalog) Counts(ctx context.Context) (map[string]catalog.Count, error) {
	return map[string]catalog.Count{}, nil
}

func TestWrapMarcaAlerta(t *testing.T) {
	store := fakeCatalog{cves: []catalog.CVE{
		{CVEID: "CVE-2026-0001", Product: "apache2"},
		{CVEID: "CVE-2026-0002", Product: "php"},
	}}
	marks := map[string][]catalog.Alert{
		"CVE-2026-0001": {
			{Country: "CL", Code: "AVC26-00001", Date: "2026-10-01"},
			{Country: "CL", Code: "AVC26-00002", Date: "2026-11-01", URL: "https://csirt.gob.cl/alertas/avc26-00002/"},
		},
	}

	wrapped := Wrap(store, marks)
	cves, err := wrapped.ByProducts(context.Background(), []string{"apache2", "php"})
	if err != nil {
		t.Fatalf("ByProducts: %v", err)
	}
	if len(cves[0].Alerts) != 2 {
		t.Fatalf("alertas = %#v", cves[0].Alerts)
	}
	if cves[0].Alerts[0].Code != "AVC26-00002" {
		t.Fatalf("orden = %#v", cves[0].Alerts)
	}
	if len(cves[1].Alerts) != 0 {
		t.Fatalf("CVE no alertada = %#v", cves[1].Alerts)
	}
	if wrapped.Snapshot() != "test" {
		t.Fatalf("snapshot = %q", wrapped.Snapshot())
	}
}

func TestWrapSinMarcasNoCambia(t *testing.T) {
	store := fakeCatalog{cves: []catalog.CVE{{CVEID: "CVE-2026-0001"}}}
	cves, err := Wrap(store, nil).ByProducts(context.Background(), nil)
	if err != nil {
		t.Fatalf("ByProducts: %v", err)
	}
	if len(cves) != 1 || len(cves[0].Alerts) != 0 {
		t.Fatalf("cves = %#v", cves)
	}
}
