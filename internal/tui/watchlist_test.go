package tui

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/fabian/api-noticias-y-cves/internal/catalog"
	"github.com/fabian/api-noticias-y-cves/internal/watchlist"
)

type fakeWatchlist struct {
	items     []watchlist.LocalItem
	nextID    int64
	listErr   error
	addErr    error
	deleteErr error
}

func (f *fakeWatchlist) WatchlistAll(_ context.Context) ([]watchlist.LocalItem, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	return append([]watchlist.LocalItem{}, f.items...), nil
}

func (f *fakeWatchlist) WatchlistAdd(_ context.Context, label string, aliases []string) (watchlist.LocalItem, error) {
	if f.addErr != nil {
		return watchlist.LocalItem{}, f.addErr
	}
	f.nextID++
	item := watchlist.LocalItem{ID: f.nextID, Label: watchlist.Normalizar(label), Aliases: aliases}
	f.items = append(f.items, item)
	return item, nil
}

func (f *fakeWatchlist) WatchlistDelete(_ context.Context, id int64) error {
	if f.deleteErr != nil {
		return f.deleteErr
	}
	for i, item := range f.items {
		if item.ID == id {
			f.items = append(f.items[:i], f.items[i+1:]...)
			return nil
		}
	}
	return watchlist.ErrNoEncontrado
}

func TestWatchlistMatchPorEtiquetaYAlias(t *testing.T) {
	items := []watchlist.LocalItem{
		{ID: 1, Label: "apache http server", Aliases: []string{"apache2"}},
		{ID: 2, Label: "php", Aliases: []string{"php8"}},
	}
	cves := []catalog.CVE{
		{CVEID: "CVE-2024-0001", Product: "apache2", Severity: "MEDIA"},
		{CVEID: "CVE-2025-0002", Product: "php8", Severity: "ALTA"},
		{CVEID: "CVE-2023-0003", Product: "openssl", Severity: "CRITICA"},
	}

	matches := matchWatchlist(items, cves)
	if len(matches) != 2 {
		t.Fatalf("matches = %#v, quiero 2", matches)
	}
	porID := map[string][]string{}
	for _, match := range matches {
		porID[match.cve.CVEID] = match.labels
	}
	if want := []string{"apache http server"}; !reflect.DeepEqual(porID["CVE-2024-0001"], want) {
		t.Fatalf("etiquetas = %#v, quiero %#v", porID["CVE-2024-0001"], want)
	}
	if want := []string{"php"}; !reflect.DeepEqual(porID["CVE-2025-0002"], want) {
		t.Fatalf("etiquetas = %#v, quiero %#v", porID["CVE-2025-0002"], want)
	}
}

func TestWatchlistMatchDedupYOrden(t *testing.T) {
	items := []watchlist.LocalItem{
		{ID: 1, Label: "apache http server", Aliases: []string{"apache2"}},
		{ID: 2, Label: "apache"},
	}
	cves := []catalog.CVE{
		{CVEID: "CVE-2024-0001", Product: "apache2", Severity: "MEDIA"},
		{CVEID: "CVE-2024-0001", Product: "apache", Severity: "MEDIA"},
		{CVEID: "CVE-2026-0002", Product: "apache2", Severity: "CRITICA"},
		{CVEID: "CVE-2025-0003", Product: "apache2", Severity: "ALTA"},
		{CVEID: "CVE-2026-0004", Product: "apache2", Severity: "sin dato"},
	}

	matches := matchWatchlist(items, cves)
	if len(matches) != 4 {
		t.Fatalf("matches = %#v, quiero 4 filas", matches)
	}
	want := []string{"CVE-2026-0002", "CVE-2025-0003", "CVE-2024-0001", "CVE-2026-0004"}
	for i, id := range want {
		if matches[i].cve.CVEID != id {
			t.Fatalf("matches[%d] = %s, quiero %s", i, matches[i].cve.CVEID, id)
		}
	}
	if wantLabels := []string{"apache", "apache http server"}; !reflect.DeepEqual(matches[2].labels, wantLabels) {
		t.Fatalf("etiquetas de la CVE deduplicada = %#v, quiero %#v", matches[2].labels, wantLabels)
	}
}

func TestWatchlistKnownSinDatosYConProducto(t *testing.T) {
	model := testModel()
	model.watchlistItems = []watchlist.LocalItem{
		{ID: 1, Label: "postgresql"},
		{ID: 2, Label: "apache http server", Aliases: []string{"apache2"}},
	}
	model.catalogProducts = []string{"apache2", "samba"}

	if model.watchlistKnown(model.watchlistItems[0]) {
		t.Fatal("postgresql no está en CatalogProducts y debe quedar fuera de catálogo")
	}
	if !model.watchlistKnown(model.watchlistItems[1]) {
		t.Fatal("apache2 es alias de un ítem y debe considerarse conocido")
	}
}

func TestWatchlistSeqIgnoraRespuestaVieja(t *testing.T) {
	model := testModel()
	model.watchlistItems = []watchlist.LocalItem{{ID: 1, Label: "php"}}
	model.watchlistCVEs = matchWatchlist(model.watchlistItems, []catalog.CVE{
		{CVEID: "CVE-2025-0001", Product: "php", Severity: "ALTA"},
	})
	model.watchlistSeq = 2
	before := append([]watchlistCVEMatch{}, model.watchlistCVEs...)

	next, _ := model.Update(watchlistMsg{seq: 1, cves: []catalog.CVE{
		{CVEID: "CVE-2024-9999", Product: "php", Severity: "CRITICA"},
	}})
	got := next.(Model)
	if !reflect.DeepEqual(got.watchlistCVEs, before) {
		t.Fatalf("una respuesta vieja pisó las coincidencias: %#v", got.watchlistCVEs)
	}

	next, _ = got.Update(watchlistMsg{seq: 2, cves: []catalog.CVE{
		{CVEID: "CVE-2026-9999", Product: "php", Severity: "CRITICA"},
	}})
	got = next.(Model)
	if len(got.watchlistCVEs) != 1 || got.watchlistCVEs[0].cve.CVEID != "CVE-2026-9999" {
		t.Fatalf("la respuesta vigente no se aplicó: %#v", got.watchlistCVEs)
	}
}

func TestTechnologiesVacia(t *testing.T) {
	model := testModel()
	model.view = viewTechnologies
	view := renderASCII(model.render())

	if !strings.Contains(view, "Sin tecnologías") {
		t.Fatalf("la pestaña vacía no invita a añadir:\n%s", view)
	}
	if !strings.Contains(view, "TECNOLOGÍAS") {
		t.Fatalf("falta el título de la pestaña:\n%s", view)
	}
}

func TestTechnologiesConCoincidenciasYPopup(t *testing.T) {
	model := testModel()
	model.view = viewTechnologies
	model.snapshot = "2026-12-03"
	model.catalogProducts = []string{"apache2", "php"}
	model.watchlistItems = []watchlist.LocalItem{
		{ID: 1, Label: "apache http server", Aliases: []string{"apache2"}},
		{ID: 2, Label: "postgresql"},
	}
	model.watchlistCVEs = matchWatchlist(model.watchlistItems, []catalog.CVE{
		{CVEID: "CVE-2026-0002", Product: "apache2", Severity: "ALTA",
			Summary: "Fallo de ejemplo en Apache", FixedVersion: "2.4.67-1"},
	})
	model = model.clampWatchlist()

	view := renderASCII(model.render())
	for _, needle := range []string{
		"TECNOLOGÍAS", "apache http server", "postgresql", "fuera de catálogo",
		"CVE-2026-0002", "ALTA", "Snapshot", "Etiquetas",
	} {
		if !strings.Contains(view, needle) {
			t.Fatalf("Tecnologías sin %q:\n%s", needle, view)
		}
	}

	model.watchlistCursor = 1
	model = model.clampWatchlist()
	detalle := renderASCII(model.render())
	if !strings.Contains(detalle, "Producto fuera de catálogo") {
		t.Fatalf("el detalle no explica que el producto está fuera de catálogo:\n%s", detalle)
	}
	model.watchlistCursor = 0
	model = model.clampWatchlist()

	model, _ = updateKey(t, model, "enter")
	if model.popup == nil || model.popup.CVEID != "CVE-2026-0002" {
		t.Fatalf("enter no abrió el popup de la CVE: %+v", model.popup)
	}
	model, _ = updateKey(t, model, "esc")
	if model.popup != nil {
		t.Fatal("esc no cerró el popup")
	}
}

func TestTechnologiesBannerDeErrorConservaCoincidencias(t *testing.T) {
	model := testModel()
	model.view = viewTechnologies
	model.watchlistItems = []watchlist.LocalItem{{ID: 1, Label: "php"}}
	model.watchlistCVEs = matchWatchlist(model.watchlistItems, []catalog.CVE{
		{CVEID: "CVE-2025-0001", Product: "php", Severity: "ALTA"},
	})
	model.watchlistSeq = 1

	next, _ := model.Update(watchlistMsg{seq: 1, err: errors.New("catálogo caído")})
	got := next.(Model)
	if got.watchlistErr == nil {
		t.Fatal("el error del catálogo no quedó registrado")
	}
	if len(got.watchlistCVEs) != 1 {
		t.Fatalf("se perdieron las coincidencias previas: %#v", got.watchlistCVEs)
	}
	view := renderASCII(got.render())
	if !strings.Contains(view, "catálogo caído") {
		t.Fatalf("falta el banner de error:\n%s", view)
	}
}
