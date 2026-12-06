package watch

import (
	"testing"

	"github.com/fabian/api-noticias-y-cves/internal/history"
	"github.com/fabian/api-noticias-y-cves/internal/inventory"
	"github.com/fabian/api-noticias-y-cves/internal/priority"
	"github.com/fabian/api-noticias-y-cves/internal/store"
	"github.com/fabian/api-noticias-y-cves/internal/triage"
)

func testBundle() *inventory.Bundle {
	return &inventory.Bundle{
		Saved:  true,
		ScanID: 42,
		Diff: &history.Diff{
			HasPrevious: true,
			New:         []history.Change{},
			Changed:     []history.Change{},
			Resolved:    []history.Change{},
		},
		Priority: priority.Report{Actuar: []priority.Candidate{}, Revisar: []priority.Candidate{}},
	}
}

func TestPlanNuevoActuar(t *testing.T) {
	bundle := testBundle()
	bundle.Diff.New = []history.Change{{Key: "cve:apache2:CVE-2026-0001"}}
	bundle.Priority.Actuar = []priority.Candidate{{
		Key: "cve:apache2:CVE-2026-0001", Kind: priority.KindCVE, CVEID: "CVE-2026-0001",
	}}

	plan := BuildPlan(bundle, nil)
	if len(plan.Alerts) != 1 {
		t.Fatalf("alertas = %+v", plan.Alerts)
	}
	if plan.Alerts[0].Key != "cve:apache2:CVE-2026-0001" || plan.Alerts[0].ScanID != 42 {
		t.Fatalf("alerta = %+v", plan.Alerts[0])
	}
	if plan.Actuar != 1 || plan.Revisar != 0 || plan.Silenciados != 0 {
		t.Fatalf("conteos = %+v", plan)
	}
}

func TestPlanCambiadoActuar(t *testing.T) {
	bundle := testBundle()
	bundle.Diff.Changed = []history.Change{{Key: "telnet-23"}}
	bundle.Priority.Actuar = []priority.Candidate{{Key: "telnet-23", Kind: "telnet"}}

	plan := BuildPlan(bundle, nil)
	if len(plan.Alerts) != 1 || plan.Alerts[0].Key != "telnet-23" {
		t.Fatalf("alertas = %+v", plan.Alerts)
	}
}

func TestPlanPrimerEscaneo(t *testing.T) {
	bundle := testBundle()
	bundle.Diff.HasPrevious = false
	bundle.Diff.Message = "sin escaneo anterior"
	bundle.Priority.Actuar = []priority.Candidate{{Key: "cve:apache2:CVE-2026-0001"}}

	plan := BuildPlan(bundle, nil)
	if len(plan.Alerts) != 0 {
		t.Fatalf("alertas = %+v, quiero ninguna", plan.Alerts)
	}
}

func TestPlanRevisarNoAlerta(t *testing.T) {
	bundle := testBundle()
	bundle.Diff.New = []history.Change{{Key: "cve:apache2:CVE-2026-0002"}}
	bundle.Priority.Revisar = []priority.Candidate{{Key: "cve:apache2:CVE-2026-0002"}}

	plan := BuildPlan(bundle, nil)
	if len(plan.Alerts) != 0 {
		t.Fatalf("alertas = %+v", plan.Alerts)
	}
	if plan.Revisar != 1 || plan.Actuar != 0 {
		t.Fatalf("conteos = %+v", plan)
	}
}

func TestPlanMitigadoNoAlerta(t *testing.T) {
	bundle := testBundle()
	bundle.Diff.New = []history.Change{{Key: "cve:apache2:CVE-2026-0001"}}
	bundle.Priority.Actuar = []priority.Candidate{{Key: "cve:apache2:CVE-2026-0001"}}
	states := map[string]store.TriageEntry{
		"cve:apache2:CVE-2026-0001": {Key: "cve:apache2:CVE-2026-0001", State: triage.Mitigado},
	}

	plan := BuildPlan(bundle, states)
	if len(plan.Alerts) != 0 {
		t.Fatalf("alertas = %+v", plan.Alerts)
	}
	if plan.Skipped != 1 || plan.Silenciados != 1 || plan.Actuar != 0 {
		t.Fatalf("conteos = %+v", plan)
	}
}

func TestPlanEnRevisionSinAlerta(t *testing.T) {
	bundle := testBundle()
	bundle.Diff.New = []history.Change{{Key: "cve:apache2:CVE-2026-0001"}}
	bundle.Priority.Actuar = []priority.Candidate{{Key: "cve:apache2:CVE-2026-0001"}}
	states := map[string]store.TriageEntry{
		"cve:apache2:CVE-2026-0001": {Key: "cve:apache2:CVE-2026-0001", State: triage.EnRevision},
	}

	plan := BuildPlan(bundle, states)
	if len(plan.Alerts) != 0 {
		t.Fatalf("alertas = %+v", plan.Alerts)
	}
	if plan.Skipped != 1 || plan.Actuar != 1 || plan.Silenciados != 0 {
		t.Fatalf("conteos = %+v", plan)
	}
}

func TestPlanSinGuardado(t *testing.T) {
	bundle := testBundle()
	bundle.Saved = false
	bundle.Diff.New = []history.Change{{Key: "cve:apache2:CVE-2026-0001"}}
	bundle.Priority.Actuar = []priority.Candidate{{Key: "cve:apache2:CVE-2026-0001"}}

	plan := BuildPlan(bundle, nil)
	if len(plan.Alerts) != 0 || plan.Actuar != 0 {
		t.Fatalf("plan = %+v", plan)
	}
}
