package tui

import (
	"context"
	"strings"
	"testing"

	"github.com/fabian/api-noticias-y-cves/internal/catalog"
)

type fakeCatalog struct {
	products []string
	cves     []catalog.CVE
}

func (f *fakeCatalog) Load(context.Context) error { return nil }
func (f *fakeCatalog) Snapshot() string           { return "2026-12-03" }

func (f *fakeCatalog) ByProducts(_ context.Context, products []string) ([]catalog.CVE, error) {
	wanted := make(map[string]bool, len(products))
	for _, product := range products {
		wanted[product] = true
	}
	out := make([]catalog.CVE, 0)
	for _, cve := range f.cves {
		if wanted[cve.Product] {
			out = append(out, cve)
		}
	}
	catalog.SortCVEs(out)
	return out, nil
}

func (f *fakeCatalog) Counts(context.Context) (map[string]catalog.Count, error) {
	return map[string]catalog.Count{}, nil
}

func (f *fakeCatalog) Products(context.Context) ([]string, error) {
	return f.products, nil
}

func TestIntegrationArranqueEncuestaAltaYTecnologias(t *testing.T) {
	watch := &fakeWatchlist{}
	cat := &fakeCatalog{
		products: []string{"apache2", "php"},
		cves: []catalog.CVE{{
			CVEID: "CVE-2026-0939", Product: "php", Severity: "ALTA",
			Summary: "Fallo de ejemplo en PHP", FixedVersion: "8.4.2", Status: "afecta",
		}},
	}
	bundle := testBundle()
	bundle.Catalog = cat
	bundle.CatalogProducts = cat.products

	model := NewModel(context.Background(), Options{Hostname: "demo-host", Watchlist: watch})
	model.width, model.height = 100, 30
	next, _ := model.Update(watchlistListMsg{})
	model = next.(Model)
	next, _ = model.Update(inventoryMsg{bundle: bundle})
	model = next.(Model)
	if !model.survey.open {
		t.Fatal("la encuesta no apareció en el arranque")
	}

	model, _ = updateKey(t, model, "i")
	for _, r := range "php" {
		model, _ = updateKey(t, model, string(r))
	}
	model, _ = updateKey(t, model, "enter")
	if len(watch.items) != 0 {
		t.Fatalf("el borrador no debe escribir antes de enviar: %#v", watch.items)
	}

	model, sendCmd := updateKey(t, model, "alt+e")
	if sendCmd == nil {
		t.Fatal("alt+e no devolvió el envío de php")
	}
	next, matchCmd := model.Update(sendCmd())
	model = next.(Model)
	if len(watch.items) != 1 || watch.items[0].Label != "php" {
		t.Fatalf("watchlist persistida = %#v", watch.items)
	}
	if !model.surveyResult.open || !model.surveyResult.sent {
		t.Fatalf("resultado del envío = %+v", model.surveyResult)
	}
	if matchCmd != nil {
		next, _ = model.Update(matchCmd())
		model = next.(Model)
	}

	model, _ = updateKey(t, model, "enter")
	if model.view != viewTechnologies {
		t.Fatalf("enter no abrió Tecnologías tras enviar; view=%v", model.view)
	}
	view := renderASCII(model.render())
	for _, needle := range []string{"php", "CVE-2026-0939", "ALTA"} {
		if !strings.Contains(view, needle) {
			t.Fatalf("integración sin %q:\n%s", needle, view)
		}
	}
}
