package tui

import (
	"strings"
	"testing"

	"github.com/fabian/skad/internal/catalog"
	"github.com/fabian/skad/internal/discovery"
	"github.com/fabian/skad/internal/priority"
	"github.com/fabian/skad/internal/watchlist"
)

func TestCaracterizacionWatchlistVariasEtiquetasYOrden(t *testing.T) {
	model := testModel()
	model.view = viewTechnologies
	model.width, model.height = 200, 60
	model.watchlistItems = []watchlist.LocalItem{
		{ID: 1, Label: "apache http server", Aliases: []string{"apache2"}},
		{ID: 2, Label: "apache"},
	}
	model.watchlistCursor = 0

	cves := []catalog.CVE{
		{CVEID: "CVE-2026-0004", Product: "apache2", Severity: "sin dato"},
		{CVEID: "CVE-2024-0001", Product: "apache2", Severity: "MEDIA"},
		{CVEID: "CVE-2024-0001", Product: "apache", Severity: "MEDIA"},
		{CVEID: "CVE-2025-0003", Product: "apache2", Severity: "ALTA"},
		{CVEID: "CVE-2026-0002", Product: "apache2", Severity: "CRITICA"},
	}
	next, _ := model.Update(watchlistMsg{seq: model.watchlistSeq, cves: cves})
	model = next.(Model)

	view := renderASCII(model.render())
	last := -1
	for _, id := range []string{"CVE-2026-0002", "CVE-2025-0003", "CVE-2024-0001", "CVE-2026-0004"} {
		at := strings.Index(view, id)
		if at < 0 {
			t.Fatalf("no se muestra %s:\n%s", id, view)
		}
		if at <= last {
			t.Fatalf("orden de coincidencias alterado en %s:\n%s", id, view)
		}
		last = at
	}
	if !strings.Contains(view, "apache, apache http server") {
		t.Fatalf("las etiquetas deduplicadas no se muestran:\n%s", view)
	}
}

func TestCaracterizacionObjetivoContenedor(t *testing.T) {
	candidate := priority.Candidate{
		Key: "cve:CVE-2026-7777:mysql", Kind: priority.KindCVE,
		Service: "mysql", CVEID: "CVE-2026-7777", Severity: "ALTA",
		FixedVersion: "8.0.32", Source: "mysql",
	}
	renderFor := func(services []discovery.Service) string {
		bundle := testBundle()
		bundle.Inventory.All = services
		bundle.Candidates = []priority.Candidate{candidate}
		model := testModel()
		model = model.withInventory(bundle)
		model.view = viewPriority
		model.width, model.height = 200, 60
		return renderASCII(model.render())
	}
	single := []discovery.Service{{
		Name: "compras-mysql8", Kind: discovery.KindContainer, Product: "mysql",
		Image: "docker.io/library/mysql:8.0.31",
	}}
	view := renderFor(single)
	if !strings.Contains(view, `Actualizar la imagen del contenedor "compras-mysql8"`) {
		t.Fatalf("el objetivo de un contenedor único no nombra el contenedor:\n%s", view)
	}
	if !strings.Contains(view, "docker.io/library/mysql:8.0.31") {
		t.Fatalf("el objetivo de un contenedor único no muestra la imagen:\n%s", view)
	}

	multiple := append([]discovery.Service{}, single...)
	multiple = append(multiple, discovery.Service{
		Name: "compras-mysql8-b", Kind: discovery.KindContainer, Product: "mysql",
		Image: "docker.io/library/mysql:8.0.31-b",
	})
	view = renderFor(multiple)
	if !strings.Contains(view, "contenedor podman") {
		t.Fatalf("varios contenedores deben conservar el objetivo contenedor:\n%s", view)
	}
	if strings.Contains(view, "compras-mysql8") {
		t.Fatalf("varios contenedores no deben nombrar uno concreto:\n%s", view)
	}

	withHost := append([]discovery.Service{}, single...)
	withHost = append(withHost, discovery.Service{
		Name: "mysqld", Kind: discovery.KindSystemd, Product: "mysql",
	})
	view = renderFor(withHost)
	if !strings.Contains(view, "debian/dpkg · host") {
		t.Fatalf("si el producto también está en host debe preferir host:\n%s", view)
	}
	if strings.Contains(view, "contenedor podman") {
		t.Fatalf("no debe elegir contenedor si el producto también está en host:\n%s", view)
	}
}

func TestCaracterizacionCambioNivelSeveridad(t *testing.T) {
	model := testModel()
	model.view = viewPriority
	model.width, model.height = 120, 40

	if model.level != priority.LevelAlta {
		t.Fatalf("nivel inicial = %v, quiero ALTA", model.level)
	}
	if got := len(model.visibleCandidates()); got != 3 {
		t.Fatalf("visibles en ALTA = %d, quiero 3", got)
	}

	next, _ := updateKey(t, model, "s")
	model = next
	if model.level != priority.LevelMedia {
		t.Fatalf("nivel tras s = %v, quiero MEDIA", model.level)
	}
	if got := len(model.visibleCandidates()); got != 4 {
		t.Fatalf("visibles en MEDIA = %d, quiero 4", got)
	}
	found := false
	for _, candidate := range model.visibleCandidates() {
		if candidate.Key == "exposure:all-interfaces:smbd" {
			found = true
		}
	}
	if !found {
		t.Fatal("el hallazgo MEDIA debe aparecer al bajar a MEDIA")
	}

	next, _ = updateKey(t, model, "s")
	model = next
	if model.level != priority.LevelBaja {
		t.Fatalf("nivel tras segundo s = %v, quiero BAJA", model.level)
	}
	if got := len(model.visibleCandidates()); got != 5 {
		t.Fatalf("visibles en BAJA = %d, quiero 5", got)
	}
}
