package tui

import (
	"strings"
	"testing"

	"github.com/fabian/skad/internal/catalog"
	"github.com/fabian/skad/internal/cvecontext"
	"github.com/fabian/skad/internal/watchapp"
	"github.com/fabian/skad/internal/watchlist"
)

func TestEnterEnCambiosYAgenteNoAbreCVE(t *testing.T) {
	for _, view := range []viewMode{viewChanges, viewAgents} {
		model := priorityTestModel()
		model.view = view
		model.cves = testModel().cves
		model, _ = updateKey(t, model, "enter")
		if model.hasPopup() {
			t.Fatalf("%v: enter no debe abrir la ficha de Inventario", view)
		}
	}
}

func TestTecnologiasConDatosConocidosNoDiceFueraDeCatalogo(t *testing.T) {
	model := testModel()
	model.view = viewTechnologies
	model.catalogProducts = nil
	model.watchlistItems = []watchlist.LocalItem{
		{ID: 1, Label: "apache2"},
		{ID: 2, Label: "openssh"},
	}
	model.watchlistCVEs = watchapp.Match(model.watchlistItems, []catalog.CVE{
		{CVEID: "CVE-2026-0002", Product: "apache2", Severity: "ALTA",
			Summary: "Fallo apache2", FixedVersion: "2.4.67-1"},
		{CVEID: "CVE-2026-123158", Product: "openssh", Severity: "ALTA",
			Summary: "Fallo openssh", FixedVersion: "9.9p2-1"},
	})
	model = model.clampWatchlist()

	view := renderASCII(model.render())
	if strings.Contains(view, "fuera de catálogo") {
		t.Fatalf("un producto con CVEs no debe aparecer fuera de catálogo:\n%s", view)
	}
	if !strings.Contains(view, "CVE-2026-0002") || !strings.Contains(view, "1 CVEs") {
		t.Fatalf("faltan las CVEs del producto conocido:\n%s", view)
	}

	model, _ = updateKey(t, model, "enter")
	if model.popup == nil || model.popup.CVEID != "CVE-2026-0002" {
		t.Fatalf("enter no abrió la CVE de apache2: %+v", model.popup)
	}
	model, _ = updateKey(t, model, "esc")
	model.watchlistCursor = 1
	model, _ = updateKey(t, model, "enter")
	if model.popup == nil || model.popup.CVEID != "CVE-2026-123158" {
		t.Fatalf("enter no abrió la CVE de openssh: %+v", model.popup)
	}
}

func TestEnterEnSolucionAbrePasosCompletos(t *testing.T) {
	model := priorityTestModel()
	model.width, model.height = 80, 24
	model.solutionOffset = 1
	model, _ = updateKey(t, model, "tab")
	model, _ = updateKey(t, model, "tab")
	if model.focus != focusSolution {
		t.Fatalf("foco = %v, quiero Solución", model.focus)
	}
	beforeCursor := model.priorityCursor
	model, _ = updateKey(t, model, "enter")
	if !model.hasPopup() {
		t.Fatal("enter en Solución no abrió el popup")
	}
	view := renderASCII(model.render())
	for _, needle := range []string{
		"Solución",
		"sudo apt update",
		"sudo apt install --only-upgrade apache2",
		"sudo systemctl restart apache2",
	} {
		if !strings.Contains(view, needle) {
			t.Fatalf("popup de Solución sin %q:\n%s", needle, view)
		}
	}
	model, _ = updateKey(t, model, "esc")
	if model.hasPopup() {
		t.Fatal("esc no cerró el popup de Solución")
	}
	if model.focus != focusSolution || model.priorityCursor != beforeCursor || model.solutionOffset != 1 {
		t.Fatalf("cerrar popup cambió estado: focus=%v cursor=%d/%d offset=%d",
			model.focus, model.priorityCursor, beforeCursor, model.solutionOffset)
	}
}

func TestEnterEnNoticiasAbreContextoConEnlaces(t *testing.T) {
	model := contextTestModel(&fakeContextLoader{})
	model.width, model.height = 140, 40
	model.contexts = map[string]contextState{
		"CVE-2026-0002": {
			hn: cvecontext.HNResult{Mentions: []cvecontext.Mention{{
				Title: "Titular enlazado", URL: "https://example.com/hn-item",
				Domain: "example.com", Points: 10, Comments: 2, Date: "2026-12-02",
			}}},
			nvd: cvecontext.NVDResult{References: []cvecontext.Reference{{
				URL: "https://example.com/aviso-nvd", Source: "vendor",
				Tags: []string{"Vendor Advisory"},
			}}},
		},
	}
	for i := 0; i < 3; i++ {
		model, _ = updateKey(t, model, "tab")
	}
	if model.focus != focusContext {
		t.Fatalf("foco = %v, quiero Noticias", model.focus)
	}
	panel := renderASCII(strings.Join(model.contextLines(120), "\n"))
	if !strings.Contains(panel, "https://example.com/hn-item") {
		t.Fatalf("el panel Noticias no muestra el enlace HN:\n%s", panel)
	}
	model, _ = updateKey(t, model, "enter")
	if !model.hasPopup() {
		t.Fatal("enter en Noticias no abrió el popup")
	}
	view := renderASCII(model.render())
	for _, needle := range []string{
		"Noticias",
		"Titular enlazado",
		"https://example.com/hn-item",
		"https://example.com/aviso-nvd",
	} {
		if !strings.Contains(view, needle) {
			t.Fatalf("popup de Noticias sin %q:\n%s", needle, view)
		}
	}
	model, _ = updateKey(t, model, "esc")
	if model.hasPopup() || model.focus != focusContext {
		t.Fatalf("esc no cerró el popup conservando el foco: popup=%v focus=%v", model.hasPopup(), model.focus)
	}
}

func TestFocoEnOtroPanelMantieneMarcaDelHallazgo(t *testing.T) {
	model := priorityTestModel()
	model.width, model.height = 100, 30
	model, _ = updateKey(t, model, "tab")
	if model.focus != focusDetail {
		t.Fatalf("foco = %v, quiero detalle", model.focus)
	}
	leftW, _ := model.priorityPanelWidths()
	found := false
	for _, line := range strings.Split(renderASCII(model.render()), "\n") {
		if len([]rune(line)) < leftW {
			continue
		}
		cell := string([]rune(line)[:leftW-1])
		if strings.Contains(cell, "CVE-2026-0002") {
			found = true
			if !strings.Contains(cell, "▸") {
				t.Fatalf("la lista no marca el hallazgo activo con el foco fuera:\n%s", cell)
			}
		}
	}
	if !found {
		t.Fatalf("no se encontró la fila seleccionada:\n%s", renderASCII(model.render()))
	}
}

func TestClickEnPanelesDaFoco(t *testing.T) {
	model := priorityTestModel()
	model.width, model.height = 100, 30
	bodyStart := model.headerHeight() + model.bannerHeight()
	topH, _, show := model.priorityLayout(model.bodyHeight())
	if !show {
		t.Fatal("el layout debe mostrar los paneles inferiores")
	}
	leftW, _ := model.priorityPanelWidths()
	model, _ = clickModel(t, model, leftW+3, bodyStart+2)
	if model.focus != focusDetail {
		t.Fatalf("clic en Detalle dejó foco=%v", model.focus)
	}
	solutionW, _ := model.bottomPanelWidths()
	model, _ = clickModel(t, model, 3, bodyStart+topH+2)
	if model.focus != focusSolution {
		t.Fatalf("clic en Solución dejó foco=%v", model.focus)
	}
	model, _ = clickModel(t, model, solutionW+3, bodyStart+topH+2)
	if model.focus != focusContext {
		t.Fatalf("clic en Noticias dejó foco=%v", model.focus)
	}
}

func TestEnterSinCVEEnInventarioYAvisa(t *testing.T) {
	model := testModel()
	model.view = viewInventory
	model.cves = nil
	model.cveCursor = 0
	model.focus = focusServices
	model, _ = updateKey(t, model, "enter")
	if !model.hasPopup() {
		t.Fatal("enter sin CVE en Inventario debe abrir un aviso")
	}
	view := renderASCII(model.render())
	for _, needle := range []string{"Sin CVEs", "apache2", "no tiene CVEs"} {
		if !strings.Contains(view, needle) {
			t.Fatalf("aviso de Inventario sin %q:\n%s", needle, view)
		}
	}
	model, _ = updateKey(t, model, "esc")
	if model.hasPopup() || model.view != viewInventory || model.cursor != 0 {
		t.Fatalf("cerrar aviso cambió estado: popup=%v view=%v cursor=%d",
			model.hasPopup(), model.view, model.cursor)
	}
}

func TestEnterSinCVEEnTecnologiasYAvisa(t *testing.T) {
	model := testModel()
	model.view = viewTechnologies
	model.catalogProducts = []string{"apache2"}
	model.watchlistItems = []watchlist.LocalItem{{ID: 1, Label: "apache2"}}
	model.watchlistCVEs = nil
	model = model.clampWatchlist()

	model, _ = updateKey(t, model, "enter")
	if !model.hasPopup() {
		t.Fatal("enter sin CVE en Tecnologías debe abrir un aviso")
	}
	view := renderASCII(model.render())
	for _, needle := range []string{"Sin CVEs", "apache2", "no tiene CVEs"} {
		if !strings.Contains(view, needle) {
			t.Fatalf("aviso de Tecnologías sin %q:\n%s", needle, view)
		}
	}
	model, _ = updateKey(t, model, "esc")
	if model.hasPopup() {
		t.Fatal("esc no cerró el aviso")
	}

	empty := testModel()
	empty.view = viewTechnologies
	empty.watchlistItems = nil
	empty, _ = updateKey(t, empty, "enter")
	if !empty.hasPopup() || !strings.Contains(renderASCII(empty.render()), "Sin CVEs") {
		t.Fatalf("Tecnologías vacía debe avisar al pulsar enter:\n%s", renderASCII(empty.render()))
	}
}

func TestResumenSinMarcadoresMarkdown(t *testing.T) {
	model := priorityTestModel()
	model.width, model.height = 140, 40
	markdown := "Corrige **Apache** con `mod_dav` y __riesgo__"
	for i := range model.candidates {
		if model.candidates[i].CVEID == "CVE-2026-0002" {
			model.candidates[i].Summary = markdown
		}
	}
	for i := range model.cves {
		if model.cves[i].CVEID == "CVE-2026-0002" {
			model.cves[i].Summary = markdown
		}
	}
	model = model.classifyForTest()

	detail := renderASCII(strings.Join(model.priorityDetailLines(80), "\n"))
	if strings.Contains(detail, "**") || strings.Contains(detail, "__") {
		t.Fatalf("el detalle muestra Markdown sin procesar:\n%s", detail)
	}
	if !strings.Contains(detail, "Corrige Apache") {
		t.Fatalf("el detalle perdió el texto del resumen:\n%s", detail)
	}

	row := renderASCII(model.renderCVERow(catalog.CVE{
		CVEID: "CVE-2026-0002", Severity: "ALTA", Summary: markdown,
	}, false, 80))
	if strings.Contains(row, "**") || strings.Contains(row, "__") {
		t.Fatalf("la fila de Inventario muestra Markdown sin procesar: %q", row)
	}

	model, _ = updateKey(t, model, "enter")
	popup := renderASCII(model.render())
	if strings.Contains(popup, "**") || strings.Contains(popup, "__") {
		t.Fatalf("el popup muestra Markdown sin procesar:\n%s", popup)
	}
}
