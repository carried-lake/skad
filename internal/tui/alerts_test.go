package tui

import (
	"context"
	"testing"
	"time"

	"github.com/fabian/api-noticias-y-cves/internal/catalog"
	"github.com/fabian/api-noticias-y-cves/internal/discovery"
	"github.com/fabian/api-noticias-y-cves/internal/inventory"
	"github.com/fabian/api-noticias-y-cves/internal/priority"
	"github.com/fabian/api-noticias-y-cves/internal/store"
)

func alertaDePrueba() catalog.Alert {
	return catalog.Alert{
		Country: "CL",
		Code:    "AVC26-00739",
		Title:   "Microsoft Update Tuesday 2026 Octubre",
		URL:     "https://csirt.gob.cl/alertas/avc26-00739/",
		Date:    "2026-10-13",
	}
}

func TestFilaYDetalleMarcanAlertaCSIRT(t *testing.T) {
	model := priorityTestModel()
	for i := range model.candidates {
		if model.candidates[i].CVEID == "CVE-2026-0002" {
			model.candidates[i].Alerted = true
			model.candidates[i].Alerts = []catalog.Alert{alertaDePrueba()}
		}
	}
	model.sources = []store.Source{
		{Name: store.CacheCSIRT, UpdatedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)},
	}
	model = model.classify()

	view := renderASCII(model.render())
	if !contains(view, "CL") {
		t.Fatalf("la fila no marca CL:\n%s", view)
	}

	for i, candidate := range model.visibleCandidates() {
		if candidate.CVEID == "CVE-2026-0002" {
			model.priorityCursor = i
		}
	}
	model.detailOffset = model.detailMaxScroll()
	view = renderASCII(model.render())
	for _, needle := range []string{"CSIRT Chile: sí · AVC26-00739", "Fecha alerta: 2026-10-13", "Microsoft Update Tuesday"} {
		if !contains(view, needle) {
			t.Fatalf("detalle sin %q:\n%s", needle, view)
		}
	}

	cve := catalog.CVE{
		CVEID: "CVE-2026-0002", Product: "apache2", Severity: "ALTA",
		Summary: "Fallo de ejemplo en Apache", Alerts: []catalog.Alert{alertaDePrueba()},
	}
	model.popup = &cve
	view = renderASCII(model.render())
	for _, needle := range []string{"CSIRT Chile: sí · AVC26-00739", "Fecha alerta: 2026-10-13", "https://csirt.gob.cl/alertas/avc26-00739/"} {
		if !contains(view, needle) {
			t.Fatalf("popup sin %q:\n%s", needle, view)
		}
	}
}

func TestDetalleSinFuenteCSIRTNoAfirmaSinAlerta(t *testing.T) {
	model := priorityTestModel()
	model.sources = nil
	for i := range model.candidates {
		if model.candidates[i].CVEID == "CVE-2026-0002" {
			model.candidates[i].Alerted = true
			model.candidates[i].Alerts = []catalog.Alert{alertaDePrueba()}
			model.priorityCursor = i
		}
	}
	model = model.classify()
	model.detailOffset = model.detailMaxScroll()
	view := renderASCII(model.render())
	if contains(view, "CSIRT Chile: no") {
		t.Fatalf("no debe afirmar ausencia de alertas sin fuente:\n%s", view)
	}
	if !contains(view, "CSIRT Chile: sin datos") {
		t.Fatalf("falta sin datos:\n%s", view)
	}
}

func TestConsistenciaTUIYJSONConAlertaCSIRT(t *testing.T) {
	alert := alertaDePrueba()
	candidates := []priority.Candidate{{
		Key: "cve:CVE-2026-93546:apache2", Kind: priority.KindCVE,
		Service: "apache2", Port: "80/todas", CVEID: "CVE-2026-93546",
		Severity: "ALTA", Exposed: true, Alerted: true, Alerts: []catalog.Alert{alert},
	}}
	inv := &discovery.Inventory{
		Services: []discovery.Service{{Name: "apache2", Product: "apache2", Catalog: true}},
		All:      []discovery.Service{{Name: "apache2", Product: "apache2", Catalog: true}},
	}
	bundle := &inventory.Bundle{
		Inventory:     inv,
		Candidates:    candidates,
		Priority:      priority.Build(candidates, priority.LevelAlta, priority.DefaultEPSSThreshold),
		Sources:       []store.Source{{Name: store.CacheCSIRT, UpdatedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}},
		MinSeverity:   priority.LevelAlta,
		EPSSThreshold: priority.DefaultEPSSThreshold,
	}

	model := NewModel(context.Background(), Options{Hostname: "demo"})
	model.width, model.height = 100, 30
	model = model.withInventory(bundle)
	view := renderASCII(model.render())

	out := bundle.Output()
	found := false
	for _, candidate := range out.Priority.Actuar {
		if candidate.CVEID == "CVE-2026-93546" {
			found = candidate.Alerted && len(candidate.Alerts) == 1
		}
	}
	if !found {
		t.Fatalf("el JSON no marca la alerta: %+v", out.Priority.Actuar)
	}
	if !contains(view, "CVE-2026-93546") || !contains(view, "CL") {
		t.Fatalf("la TUI no muestra la misma marca:\n%s", view)
	}
}
